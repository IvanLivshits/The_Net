use std::{
    collections::BTreeSet,
    fs::{remove_dir_all, rename},
    io,
    path::{Path, PathBuf},
};

use super::{
    BUNDLE, CURRENT, DEVICES, KEY_LOG, NEXT, PENDING, PHRASE, QUORUM, RELAYS, REVOKED, RootMode,
    RootStatus, RootStore, exists, replaces,
};
use crate::{
    backup::RootSlot,
    bundle::RotationBundle,
    device_cert::DeviceCert,
    error::{Error, Result},
    fs::{
        Claim, Locked, Replacing, claim, create_private_dir, read_limited, remove_if_present,
        sync_parent, write_new, write_synced,
    },
    id::NodeId,
    issued::IssuedDevice,
    passphrase::Passphrase,
    phrase::RecoveryPhrase,
    quorum::{CollectedShares, MAX_DEVICES, QuorumState},
    relay::RelayList,
    revocation::RevocationList,
    root::RootKey,
    rotation::KeyLog,
    rotation::MAX_ROTATIONS,
    sealed,
    shamir::{Share, os_random},
    share::seal_pending,
};

const LOCK: &str = "rotation.lock";
const STAGING: &str = "rotation.new";
const READY: &str = "rotation.ready";
const MARK: &[u8] = b"rotation";
const GUARDED: [&str; 3] = [REVOKED, DEVICES, RELAYS];
const NEXT_GONE: &str = "next.gone";
const PHRASE_GONE: &str = "phrase.gone";
const MOVED: [&str; 9] = [
    DEVICES, REVOKED, RELAYS, BUNDLE, QUORUM, PHRASE, NEXT, CURRENT, KEY_LOG,
];

impl Plan<'_> {
    fn typed(&self) -> bool {
        match self {
            Self::Stored => false,
            Self::Start { phrase, .. }
            | Self::Quorum { phrase, .. }
            | Self::LostPhrase { phrase, .. }
            | Self::PhraseStart { phrase }
            | Self::Phrase { phrase } => phrase.typed(),
        }
    }
}

pub(super) enum Plan<'a> {
    Stored,
    Start {
        phrase: &'a RecoveryPhrase,
        threshold: u8,
    },
    Quorum {
        phrase: &'a RecoveryPhrase,
        collected: CollectedShares,
    },
    LostPhrase {
        phrase: &'a RecoveryPhrase,
        collected: CollectedShares,
    },
    PhraseStart {
        phrase: &'a RecoveryPhrase,
    },
    Phrase {
        phrase: &'a RecoveryPhrase,
    },
}

enum After<'a> {
    Stored,
    Phrase(&'a RecoveryPhrase),
    Quorum(&'a RecoveryPhrase, u8),
}

/// What a rotation of the root key did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationReport {
    root_seq: u32,
    reissued: usize,
    own_reissued: bool,
}

impl RotationReport {
    pub(super) fn new(root_seq: u32, reissued: usize, own_reissued: bool) -> Self {
        Self {
            root_seq,
            reissued,
            own_reissued,
        }
    }

    /// The number of the new current root key: the number of rotations of the person.
    pub fn root_seq(&self) -> u32 {
        self.root_seq
    }

    /// How many devices got a new certificate: each device of the registry that is not
    /// revoked. A device that is not in the registry got none.
    pub fn reissued(&self) -> usize {
        self.reissued
    }

    /// Tells if the device that holds the store is one of the devices with a new certificate.
    pub fn own_reissued(&self) -> bool {
        self.own_reissued
    }
}

struct Work<'a> {
    store: &'a RootStore,
    taken: Vec<PathBuf>,
    _lock: Locked,
    #[cfg(test)]
    steps: usize,
    #[cfg(test)]
    abandoned: bool,
}

impl Work<'_> {
    #[cfg(test)]
    fn step(&mut self) -> Result<()> {
        self.steps += 1;
        if self.store.stop_after == Some(self.steps) {
            self.abandoned = true;
            return Err(Error::WriteFile {
                path: self.store.dir.clone(),
                source: io::Error::other("the test stopped the rotation here"),
            });
        }
        Ok(())
    }

    #[cfg(not(test))]
    fn step(&mut self) -> Result<()> {
        Ok(())
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        if self.abandoned {
            return;
        }
        let _ = remove_dir_all(self.store.dir.join(STAGING));
        for tmp in &self.taken {
            let _ = remove_if_present(tmp);
        }
    }
}

impl RootStore {
    /// Moves the person from the current root key to the next one.
    ///
    /// The next key is read from the store and becomes the current key. A new next key is
    /// made, and the rotation goes into the key log. Each device of the registry that is
    /// not revoked gets a new certificate with the same role and name, the time `issued_at`
    /// and the new number of the root key. The revocation list is signed again with the new
    /// key: the same devices, and a version that is one higher. The relay list is signed
    /// again with the new key: the same relay keys and the same version. The new certificates and
    /// the new log go into the bundle of [`RootStore::rotation_bundle`]. The old current
    /// key is not needed and is removed. `own` is the device that holds this store.
    ///
    /// `passphrase` opens the next key, and it encrypts both new key files. A store with
    /// plain keys gets encrypted keys: there, the passphrase must have at least 10
    /// characters.
    ///
    /// The new files are written to a directory of their own, and one step commits them
    /// all. A crash before that step leaves the old state. After that step, the next use of
    /// the store finishes the rotation. While a revocation or an issue of a certificate
    /// runs, the rotation changes nothing and fails.
    pub fn rotate(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
    ) -> Result<RotationReport> {
        self.rotate_with(own, issued_at, passphrase, Plan::Stored)
    }

    pub(super) fn locked(&self) -> Result<Locked> {
        let path = self.dir.join(LOCK);
        let lock = match claim(&path, true) {
            Ok(Claim::Taken(lock)) => lock,
            Ok(Claim::Busy | Claim::Missing) => return Err(Error::RotationInProgress { path }),
            Err(source) => return Err(Error::WriteFile { path, source }),
        };
        self.settle()?;
        Ok(lock)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one rotation under one lock: it reads every file of the store, builds each new file and stages them together, so that a crash leaves the old state or the new one"
    )]
    pub(super) fn rotate_with(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        plan: Plan<'_>,
    ) -> Result<RotationReport> {
        self.permitted(&plan, &self.status()?)?;
        let typed = plan.typed();
        for name in GUARDED {
            let tmp = Replacing::tmp(&self.dir.join(name));
            if exists(&tmp)? {
                return Err(busy(name, tmp));
            }
        }

        let lock = self.locked()?;
        let mut work = Work {
            store: self,
            taken: Vec::new(),
            _lock: lock,
            #[cfg(test)]
            steps: 0,
            #[cfg(test)]
            abandoned: false,
        };
        work.step()?;

        let status = self.check()?;
        self.permitted(&plan, &status)?;
        let before = status.mode;
        if !status.encrypted() {
            passphrase.check_new()?;
        }
        let log = self.load_log()?;
        if log.rotations().len() >= MAX_ROTATIONS {
            return Err(Error::KeyLogFull);
        }
        for name in GUARDED {
            let tmp = Replacing::tmp(&self.dir.join(name));
            if let Err(source) = write_new(&tmp, MARK) {
                return Err(match source.kind() {
                    io::ErrorKind::AlreadyExists => busy(name, tmp),
                    _ => Error::WriteFile { path: tmp, source },
                });
            }
            work.taken.push(tmp);
            work.step()?;
        }

        let stored = self.read_list(&log)?;
        let relays = self.read_relays(&log)?;
        let mut devices = self.read_devices()?;
        let members = members(&devices, stored.as_ref(), own);
        let old = log;
        if before != RootMode::Stored {
            self.load_checked(RootSlot::Current, Some(passphrase), &old)?;
        }
        let kept = || self.load_checked(RootSlot::Next, Some(passphrase), &old);
        let (revealed, after) = match plan {
            Plan::Stored => (kept()?, After::Stored),
            Plan::PhraseStart { phrase } => (kept()?, After::Phrase(phrase)),
            Plan::Phrase { phrase } => (self.committed(phrase, &old)?, After::Phrase(phrase)),
            Plan::Start { phrase, threshold } => {
                enough(threshold, &members)?;
                let revealed = match before {
                    RootMode::Phrase => self.committed(phrase, &old)?,
                    _ => kept()?,
                };
                (revealed, After::Quorum(phrase, threshold))
            }
            Plan::Quorum { phrase, collected } => {
                let state = self.read_quorum()?.ok_or_else(|| Error::NotQuorumMode {
                    dir: self.dir.clone(),
                })?;
                collected.fits(&state, &old)?;
                enough(state.threshold(), &members)?;
                let revealed = self.recipe.recover(Some(phrase), &collected.shares, &old)?;
                (revealed, After::Quorum(phrase, state.threshold()))
            }
            Plan::LostPhrase { phrase, collected } => {
                let state = self.read_quorum()?.ok_or_else(|| Error::NotQuorumMode {
                    dir: self.dir.clone(),
                })?;
                collected.fits(&state, &old)?;
                enough(state.threshold(), &members)?;
                let need = usize::from(state.threshold());
                if collected.shares.len() < need {
                    return Err(Error::TooFewShares {
                        have: collected.shares.len(),
                        need,
                    });
                }
                let revealed = self.recipe.recover(None, &collected.shares, &old)?;
                (revealed, After::Quorum(phrase, state.threshold()))
            }
        };
        let seq = old.root_seq().saturating_add(1);
        let in_phrase_mode = matches!(after, After::Phrase(_));
        let (log, next, sets) = match after {
            After::Stored => {
                let (log, next) = old.rotate(&revealed)?;
                (log, Some(next), None)
            }
            After::Phrase(phrase) => {
                let next =
                    self.recipe
                        .next_key(phrase, &revealed.public(), seq.saturating_add(1))?;
                (old.rotate_to(&revealed, &next.public())?, None, None)
            }
            After::Quorum(phrase, threshold) => {
                let state = QuorumState::new(seq, 1, threshold, &members)?;
                let (next, shares) = self.recipe.create(
                    phrase,
                    &revealed.public(),
                    seq.saturating_add(1),
                    threshold,
                    &state.xs(),
                    1,
                    os_random,
                )?;
                let log = old.rotate_to(&revealed, &next.public())?;
                (log, None, Some((state, shares)))
            }
        };

        let list = match &stored {
            Some(stored) => {
                let version = stored
                    .version()
                    .checked_add(1)
                    .ok_or(Error::RevocationListFull)?;
                Some(RevocationList::sign(
                    &revealed,
                    &log,
                    version,
                    stored.nodes().to_vec(),
                )?)
            }
            None => None,
        };
        let relays = match &relays {
            Some(held) => Some(RelayList::sign(
                &revealed,
                &log,
                held.version(),
                held.keys().to_vec(),
            )?),
            None => None,
        };
        if let Some(list) = &list
            && !replaces(list, stored.as_ref())
        {
            return Err(Error::InvalidRevocationList(
                "the new list does not replace the stored one",
            ));
        }

        let mut certs = Vec::new();
        let mut seen = BTreeSet::new();
        for index in (0..devices.len()).rev() {
            #[expect(
                clippy::indexing_slicing,
                reason = "the index comes from the range 0..devices.len()"
            )]
            let device = &mut devices[index];
            let node = device.node();
            let revoked = list.as_ref().is_some_and(|list| list.contains(&node));
            if revoked || !seen.insert(*node.as_bytes()) {
                continue;
            }
            let (role, name) = (device.role().clone(), device.name().clone());
            certs.push(DeviceCert::issue(
                &revealed,
                &log,
                node,
                role.clone(),
                name.clone(),
                issued_at,
            )?);
            *device = IssuedDevice::new(node, role, issued_at, name);
        }
        certs.reverse();
        let report = RotationReport {
            root_seq: log.root_seq(),
            reissued: certs.len(),
            own_reissued: certs.iter().any(|cert| cert.node() == own),
        };

        let mut files = vec![(CURRENT, sealed::seal(&revealed, passphrase, &self.policy)?)];
        if let Some(next) = &next {
            files.push((NEXT, sealed::seal(next, passphrase, &self.policy)?));
        }
        files.push((KEY_LOG, log.to_canonical_bytes()));
        if let Some((state, _)) = &sets {
            files.push((QUORUM, state.encode_for(self.recipe.test())));
            files.push((NEXT_GONE, Vec::new()));
            if before == RootMode::Phrase {
                files.push((PHRASE_GONE, Vec::new()));
            }
        }
        if in_phrase_mode {
            files.push((PHRASE, self.phrase_state(log.root_seq())));
            if before == RootMode::Stored {
                files.push((NEXT_GONE, Vec::new()));
            }
        }
        if let Some(list) = &list {
            files.push((REVOKED, list.to_canonical_bytes()));
        }
        if let Some(relays) = &relays {
            files.push((RELAYS, relays.to_canonical_bytes()));
        }
        if !devices.is_empty() {
            files.push((DEVICES, self.devices_bytes(&devices)?));
        }
        let bundle = RotationBundle::new(log.clone(), certs);
        files.push((BUNDLE, self.bundle_bytes(&bundle)?));

        let staging = self.dir.join(STAGING);
        create_private_dir(&staging).map_err(|source| not_written(&staging, source))?;
        if let Some((state, shares)) = sets {
            let pending = staging.join(PENDING);
            seal_pending(shares, &state.devices(), &log, &revealed, &pending)?;
            work.step()?;
        }
        for (name, bytes) in &files {
            let path = staging.join(name);
            write_synced(&path, bytes).map_err(|source| not_written(&path, source))?;
            work.step()?;
        }
        sync_parent(&staging.join(BUNDLE)).map_err(|source| not_written(&staging, source))?;

        let ready = self.dir.join(READY);
        rename(&staging, &ready)
            .and_then(|()| sync_parent(&ready))
            .map_err(|source| not_written(&ready, source))?;
        work.step()?;

        self.apply(&mut || work.step())?;
        self.phrase_was_used(typed, issued_at);
        Ok(report)
    }

    fn permitted(&self, plan: &Plan<'_>, status: &RootStatus) -> Result<()> {
        let dir = self.dir.clone();
        let stored = status.mode == RootMode::Stored && status.next_on_device();
        Err(match (plan, status.mode) {
            (Plan::Quorum { .. } | Plan::LostPhrase { .. }, RootMode::Quorum) => return Ok(()),
            (Plan::Quorum { .. } | Plan::LostPhrase { .. }, _) => Error::NotQuorumMode { dir },
            (Plan::Phrase { .. }, RootMode::Phrase) => return Ok(()),
            (Plan::Phrase { .. }, _) => Error::NotPhraseMode { dir },
            (Plan::Start { .. }, RootMode::Phrase) => return Ok(()),
            (Plan::Start { .. } | Plan::PhraseStart { .. }, RootMode::Quorum) => {
                Error::AlreadyQuorumMode { dir }
            }
            (Plan::PhraseStart { .. }, RootMode::Phrase) => Error::AlreadyPhraseMode { dir },
            _ if stored => return Ok(()),
            _ => Error::NextNotOnDevice { dir },
        })
    }

    pub(super) fn resume(&self) -> Result<()> {
        let path = self.dir.join(LOCK);
        match claim(&path, false) {
            Ok(Claim::Missing) => Ok(()),
            Ok(Claim::Busy) => Err(Error::RotationInProgress { path }),
            Ok(Claim::Taken(_lock)) => self.settle(),
            Err(source) => Err(Error::ReadFile { path, source }),
        }
    }

    fn settle(&self) -> Result<()> {
        if exists(&self.dir.join(READY))? {
            self.apply(&mut || Ok(()))?;
        }

        let staging = self.dir.join(STAGING);
        if exists(&staging)? {
            remove_dir_all(&staging)
                .and_then(|()| sync_parent(&staging))
                .map_err(|source| not_written(&staging, source))?;
        }
        for name in GUARDED {
            let tmp = Replacing::tmp(&self.dir.join(name));
            let unfinished = Replacing::tmp(&tmp);
            remove_if_present(&unfinished).map_err(|source| not_written(&unfinished, source))?;
            if read_limited(&tmp, MARK.len() as u64).is_ok_and(|bytes| bytes == MARK) {
                remove_if_present(&tmp).map_err(|source| not_written(&tmp, source))?;
            }
        }
        Ok(())
    }

    pub(super) fn commit(&self, files: &[(&str, Vec<u8>)], sealed: SealedSet<'_>) -> Result<()> {
        let staging = self.dir.join(STAGING);
        create_private_dir(&staging).map_err(|source| not_written(&staging, source))?;
        let staged = (|| {
            let (shares, state, log, signer) = sealed;
            seal_pending(
                shares,
                &state.devices(),
                log,
                signer,
                &staging.join(PENDING),
            )?;
            for (name, bytes) in files {
                let path = staging.join(name);
                write_synced(&path, bytes).map_err(|source| not_written(&path, source))?;
            }
            sync_parent(&staging.join(PENDING)).map_err(|source| not_written(&staging, source))?;
            let ready = self.dir.join(READY);
            rename(&staging, &ready)
                .and_then(|()| sync_parent(&ready))
                .map_err(|source| not_written(&ready, source))
        })();
        if staged.is_err() {
            let _ = remove_dir_all(&staging);
        }
        staged?;
        self.apply(&mut || Ok(()))
    }

    fn apply(&self, step: &mut dyn FnMut() -> Result<()>) -> Result<()> {
        let ready = self.dir.join(READY);
        if exists(&ready.join(NEXT_GONE))? {
            let next = self.dir.join(NEXT);
            remove_if_present(&next).map_err(|source| not_written(&next, source))?;
            step()?;
        }
        if exists(&ready.join(PHRASE_GONE))? {
            let phrase = self.dir.join(PHRASE);
            remove_if_present(&phrase).map_err(|source| not_written(&phrase, source))?;
            step()?;
        }
        let pending = ready.join(PENDING);
        if exists(&pending)? {
            let target = self.dir.join(PENDING);
            if exists(&target)? {
                remove_dir_all(&target).map_err(|source| not_written(&target, source))?;
            }
            rename(&pending, &target).map_err(|source| not_written(&target, source))?;
            step()?;
        }
        for name in MOVED {
            let target = self.dir.join(name);
            match rename(ready.join(name), &target) {
                Ok(()) => {}
                Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => return Err(not_written(&target, source)),
            }
            step()?;
        }
        sync_parent(&ready)
            .and_then(|()| remove_dir_all(&ready))
            .and_then(|()| sync_parent(&ready))
            .map_err(|source| not_written(&ready, source))?;
        step()
    }
}

pub(super) type SealedSet<'a> = (Vec<Share>, &'a QuorumState, &'a KeyLog, &'a RootKey);

pub(super) fn members(
    devices: &[IssuedDevice],
    revoked: Option<&RevocationList>,
    own: impl Into<Option<NodeId>>,
) -> Vec<NodeId> {
    let own = own.into();
    let mut members: Vec<NodeId> = Vec::new();
    for device in devices {
        let node = device.node();
        let out = Some(node) == own || revoked.is_some_and(|list| list.contains(&node));
        if !out && !members.contains(&node) {
            members.push(node);
        }
    }
    members
}

pub(super) fn enough(threshold: u8, members: &[NodeId]) -> Result<()> {
    let need = usize::from(threshold).saturating_sub(1).max(2);
    if threshold < 2 || members.len() < need || members.len() > MAX_DEVICES {
        return Err(Error::TooFewDevices {
            threshold,
            have: members.len(),
            need,
        });
    }
    Ok(())
}

fn busy(name: &str, path: PathBuf) -> Error {
    if name == REVOKED {
        Error::RevocationBusy { path }
    } else {
        Error::DevicesBusy { path }
    }
}

fn not_written(path: &Path, source: io::Error) -> Error {
    Error::WriteFile {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests;
