use std::path::{Path, PathBuf};

use super::{
    AdmittedList, OwnRelays, RelayKey, RelayList, RelayPack, admitted::MAX_ADMITTED_BYTES, broken,
    read_file, take,
};
use crate::{
    error::{Error, Result},
    fs::{promote, stage},
    id::NodeId,
    person::PersonId,
    revocation::RevocationList,
    rotation::KeyLog,
};

const TRUST_VERSION: u8 = 0x01;
const MAX_TRUST_BYTES: u64 = 1024 * 1024 + 9;

/// The files of a relay on a machine without the root keys.
#[derive(Debug, Clone)]
pub(crate) struct ListFiles {
    pub(crate) trust: PathBuf,
    pub(crate) admitted: PathBuf,
    pub(crate) revoked: PathBuf,
    pub(crate) relays: PathBuf,
    pub(crate) records: PathBuf,
}

/// What a relay on a machine without the root keys holds: the key log of its person, the
/// admitted list and the revocation list.
///
/// The lists come from a pack: the person brings it as a file, or a device of the admitted
/// list sends it. The relay serves a node key if the admitted list holds it and the
/// revocation list does not. So a device that the person revoked is served until a newer
/// pack comes. No pack moves a list backward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayLists {
    log: KeyLog,
    admitted: AdmittedList,
    revoked: Option<RevocationList>,
    taken_at: u64,
    relays_version: u64,
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let written = stage(path, bytes).and_then(|tmp| promote(&tmp, path));
    written.map_err(|source| Error::WriteFile {
        path: path.to_path_buf(),
        source,
    })
}

fn continues(held: &KeyLog, new: &KeyLog) -> Result<()> {
    if new == held || new.is_longer_than(held) {
        return Ok(());
    }
    let reason = if new.person_id() != held.person_id() {
        "it is the key log of another person"
    } else if new.conflicts_with(held) {
        "it has another rotation at the same place"
    } else {
        "it is shorter"
    };
    Err(Error::RelayTrustMismatch(reason))
}

impl RelayLists {
    /// The person whose devices the relay serves.
    pub fn person_id(&self) -> PersonId {
        self.log.person_id()
    }

    /// The admitted list.
    pub fn admitted(&self) -> &AdmittedList {
        &self.admitted
    }

    /// The revocation list, or `None` if the person had revoked no device when the pack
    /// was made.
    pub fn revoked(&self) -> Option<&RevocationList> {
        self.revoked.as_ref()
    }

    /// When the relay machine received the lists, in seconds since 1970, by its own clock.
    pub fn taken_at(&self) -> u64 {
        self.taken_at
    }

    /// The version of the relay list that came with the lists. 0 if the machine holds
    /// none.
    pub fn relays_version(&self) -> u64 {
        self.relays_version
    }

    /// The node keys that the relay serves: those of the admitted list that the
    /// revocation list does not hold.
    pub fn members(&self) -> Vec<NodeId> {
        let revoked = |node: &NodeId| {
            self.revoked
                .as_ref()
                .is_some_and(|list| list.contains(node))
        };
        self.admitted
            .nodes()
            .iter()
            .filter(|node| !revoked(node))
            .copied()
            .collect()
    }

    #[cfg(any(feature = "relay", test))]
    pub(crate) fn holds(&self, pack: &RelayPack) -> bool {
        self.log == pack.log && self.admitted == pack.admitted && self.revoked == pack.revoked
    }

    pub(crate) fn load(files: &ListFiles) -> Result<Option<Self>> {
        let Some(bytes) = read_file(&files.trust, MAX_TRUST_BYTES)? else {
            return Ok(None);
        };
        let bad = |source: Error| broken(&files.trust, source);
        let cut = || bad(Error::InvalidRelayPack("the bytes end too early"));
        let ([version], rest) = take::<1>(&bytes).ok_or_else(cut)?;
        if version != TRUST_VERSION {
            return Err(bad(Error::InvalidRelayPack("the version is not known")));
        }
        let (taken_at, rest) = take::<8>(rest).ok_or_else(cut)?;
        let log = KeyLog::from_canonical_bytes(rest).map_err(bad)?;

        let admitted = AdmittedList::load(&files.admitted)?.ok_or(Error::NoRelayLists)?;
        admitted
            .verify(&log)
            .map_err(|source| broken(&files.admitted, source))?;
        let revoked = match read_file(&files.revoked, MAX_ADMITTED_BYTES)? {
            Some(bytes) => {
                let list = RevocationList::from_canonical_bytes(&bytes)
                    .and_then(|list| list.verify(&log).map(|()| list))
                    .map_err(|source| broken(&files.revoked, source))?;
                Some(list)
            }
            None => None,
        };
        let relays_version = OwnRelays::load(&files.relays, &files.records, &log)
            .ok()
            .and_then(|book| book.list().map(RelayList::version))
            .unwrap_or(0);
        Ok(Some(Self {
            log,
            admitted,
            revoked,
            taken_at: u64::from_be_bytes(taken_at),
            relays_version,
        }))
    }

    pub(crate) fn take(
        files: &ListFiles,
        pack: &RelayPack,
        own: RelayKey,
        now: u64,
    ) -> Result<(Self, RelayList)> {
        pack.verify()?;
        if !pack.relays.contains(&own) {
            return Err(Error::RelayNotInPack { relay: own });
        }
        let held = Self::load_log(files)?;
        if let Some(held) = &held {
            continues(held, &pack.log)?;
        }
        let stored = match &held {
            Some(_) => Self::load(files).ok().flatten(),
            None => None,
        };
        if let Some(stored) = &stored {
            let (old, new) = (&stored.admitted, &pack.admitted);
            if new != old && !new.is_newer_than(old) {
                return Err(Error::AdmittedListNotNewer {
                    held: old.version(),
                    found: new.version(),
                });
            }
            let version = |list: Option<&RevocationList>| list.map_or(0, RevocationList::version);
            let (old, new) = (
                version(stored.revoked.as_ref()),
                version(pack.revoked.as_ref()),
            );
            let kept = |held: &RevocationList| {
                let brought = pack.revoked.as_ref();
                brought.is_some_and(|new| held.nodes().iter().all(|node| new.contains(node)))
            };
            if new < old || !stored.revoked.as_ref().is_none_or(kept) {
                return Err(Error::RevocationListNotNewer {
                    held: old,
                    found: new,
                });
            }
        }

        let mut book = OwnRelays::load(&files.relays, &files.records, &pack.log)?;
        if book.list() != Some(&pack.relays) {
            book.take_list(pack.relays.clone(), &pack.log)?;
        }

        let mut trust = vec![TRUST_VERSION];
        trust.extend_from_slice(&now.to_be_bytes());
        trust.extend_from_slice(&pack.log.to_canonical_bytes());
        write(&files.trust, &trust)?;
        write(&files.admitted, &pack.admitted.to_canonical_bytes())?;
        if let Some(revoked) = &pack.revoked {
            write(&files.revoked, &revoked.to_canonical_bytes())?;
        }
        book.store(&files.relays, &files.records)?;
        let lists = Self {
            log: pack.log.clone(),
            admitted: pack.admitted.clone(),
            revoked: pack.revoked.clone(),
            taken_at: now,
            relays_version: pack.relays.version(),
        };
        Ok((lists, pack.relays.clone()))
    }

    pub(crate) fn load_log(files: &ListFiles) -> Result<Option<KeyLog>> {
        let Some(bytes) = read_file(&files.trust, MAX_TRUST_BYTES)? else {
            return Ok(None);
        };
        let bad = |source: Error| broken(&files.trust, source);
        let (_, rest) = take::<9>(&bytes)
            .ok_or_else(|| bad(Error::InvalidRelayPack("the bytes end too early")))?;
        KeyLog::from_canonical_bytes(rest).map(Some).map_err(bad)
    }
}
