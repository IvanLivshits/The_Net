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
    issued::{self, IssuedDevice},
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
            let device = &devices[index];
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
            devices[index] = IssuedDevice::new(node, role, issued_at, name);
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
            files.push((DEVICES, issued::encode(&devices)));
        }
        files.push((BUNDLE, RotationBundle::new(log.clone(), certs).encode()));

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
mod tests {
    use std::{
        fs::{read, read_dir, remove_file, write},
        path::Path,
    };

    use super::{LOCK, MARK, RootStore};
    use crate::{
        device_cert::{DeviceActions, DeviceRole},
        device_proof::DeviceProof,
        error::Error,
        fs::{Claim, claim, testing::TempDir},
        id::NodeId,
        passphrase::Passphrase,
        person::InceptionRecord,
        revocation::testing::node as device,
        root::{RootAlgorithm, RootKey},
        rotation::KeyLog,
    };

    const ISSUED: u64 = 1_765_000_000;
    const ROTATED: u64 = 1_770_000_000;
    const OWN: u8 = 7;
    const OTHER: u8 = 8;
    const REVOKED: u8 = 9;

    fn pass() -> Passphrase {
        Passphrase::new("correct horse battery".to_string())
    }

    fn key(seed: u8) -> RootKey {
        RootKey::from_seed([seed; 32])
    }

    fn empty(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        store.create(&key(1), &key(2), &pass()).unwrap();
        store
    }

    fn issue(store: &RootStore, seed: u8, role: DeviceRole, name: &str) -> DeviceProof {
        store
            .issue_device(
                device(seed),
                role,
                name.parse().unwrap(),
                ISSUED,
                Some(&pass()),
            )
            .unwrap()
    }

    fn full(dir: &TempDir) -> (RootStore, [DeviceProof; 3]) {
        let store = empty(dir);
        let proofs = [
            issue(&store, OWN, DeviceRole::Full, "desk"),
            issue(
                &store,
                OTHER,
                DeviceRole::Limited(DeviceActions::none()),
                "phone",
            ),
            issue(&store, REVOKED, DeviceRole::Full, "lost"),
        ];
        store
            .revoke(device(REVOKED), device(OWN), Some(&pass()))
            .unwrap();
        (store, proofs)
    }

    fn rotate(store: &RootStore) -> crate::error::Result<super::RotationReport> {
        store.rotate(device(OWN), ROTATED, &pass())
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
        names(&store.dir)
            .into_iter()
            .filter(|name| name != LOCK)
            .map(|name| {
                let bytes = read(store.dir.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    fn stopping(store: &RootStore, after: usize) -> RootStore {
        RootStore {
            stop_after: Some(after),
            ..store.clone()
        }
    }

    fn rotated_state(store: &RootStore, seq: u32, version: u64) {
        let status = store.status().unwrap();
        let log = store.key_log().unwrap();
        assert_eq!(log.root_seq(), seq);
        assert_eq!(status.current(), log.current());
        assert!(status.next_on_device());
        assert!(status.encrypted());

        let current = store.load_current(Some(&pass())).unwrap();
        assert_eq!(current.public(), *log.current());
        assert!(log.commits_to(&store.load_next(Some(&pass())).unwrap().public()));

        let list = store.revocation_list().unwrap().unwrap();
        list.verify(&log).unwrap();
        assert_eq!(list.root_seq(), seq);
        assert_eq!(list.version(), version);
        assert_eq!(list.nodes(), [device(REVOKED)]);

        let bundle = store.rotation_bundle().unwrap().unwrap();
        assert_eq!(*bundle.log(), log);
        let reissued: Vec<NodeId> = bundle.certs().iter().map(|cert| cert.node()).collect();
        assert_eq!(reissued, [device(OWN), device(OTHER)]);
        for cert in bundle.certs() {
            cert.verify(&log).unwrap();
            assert_eq!(cert.root_seq(), seq);
            assert_eq!(cert.issued_at(), ROTATED);
        }

        let issued: Vec<(NodeId, u64)> = store
            .devices()
            .unwrap()
            .iter()
            .map(|entry| (entry.node(), entry.issued_at()))
            .collect();
        assert_eq!(
            issued,
            [
                (device(OWN), ROTATED),
                (device(OTHER), ROTATED),
                (device(REVOKED), ISSUED)
            ]
        );
        assert_eq!(
            names(&store.dir),
            [
                "current.key",
                "devices.list",
                "inception.record",
                "key.log",
                "next.key",
                "revoked.list",
                "rotation.bundle",
                "rotation.lock"
            ]
        );
    }

    #[test]
    fn a_rotation_moves_the_store_to_the_next_key() {
        let dir = TempDir::new("rotate");
        let (store, _) = full(&dir);
        let old_next = store.load_next(Some(&pass())).unwrap().public();

        let report = rotate(&store).unwrap();

        assert_eq!(report.root_seq(), 1);
        assert_eq!(report.reissued(), 2);
        assert!(report.own_reissued());
        rotated_state(&store, 1, 2);
        let log = store.key_log().unwrap();
        assert_eq!(log.rotations().len(), 1);
        assert_eq!(*log.current(), old_next);
        assert_eq!(*log.current(), key(2).public());
        let next = store.load_next(Some(&pass())).unwrap().public();
        assert_eq!(next.algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_ne!(next, old_next);
    }

    #[test]
    fn the_old_current_key_is_removed_and_both_new_keys_are_encrypted() {
        let dir = TempDir::new("rotate-keys");
        let (store, _) = full(&dir);
        let old = read(store.dir.join("current.key")).unwrap();

        rotate(&store).unwrap();

        for name in ["current.key", "next.key"] {
            let bytes = read(store.dir.join(name)).unwrap();
            assert_ne!(bytes, old);
            assert!(matches!(
                store.load_key(name, None),
                Err(Error::PassphraseRequired)
            ));
            let wrong = Passphrase::new("another passphrase".to_string());
            assert!(matches!(
                store.load_key(name, Some(&wrong)),
                Err(Error::WrongPassphrase)
            ));
        }
        assert_eq!(crate::sealed::public(&old).unwrap(), key(1).public());
        for name in names(&store.dir) {
            let bytes = read(store.dir.join(name)).unwrap();
            if let Ok(public) = crate::sealed::public(&bytes) {
                assert_ne!(public, key(1).public());
            }
        }
    }

    #[test]
    fn the_new_certificates_verify_with_the_new_log_and_the_old_ones_are_outdated() {
        let dir = TempDir::new("rotate-certs");
        let (store, old) = full(&dir);

        rotate(&store).unwrap();

        let log = store.key_log().unwrap();
        let bundle = store.rotation_bundle().unwrap().unwrap();
        let roles = [
            (OWN, DeviceRole::Full, "desk"),
            (OTHER, DeviceRole::Limited(DeviceActions::none()), "phone"),
        ];
        for (seed, role, name) in roles {
            let proof = bundle.proof_for(device(seed)).unwrap();
            proof.verify().unwrap();
            assert_eq!(*proof.log(), log);
            assert_eq!(*proof.cert().role(), role);
            assert_eq!(proof.cert().name().as_str(), name);
        }
        assert_eq!(bundle.proof_for(device(REVOKED)), None);
        for proof in &old {
            let error = proof.cert().verify(&log).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::OutdatedRootSeq {
                        found: 0,
                        current: 1
                    }
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn the_old_current_key_signs_nothing_through_the_store_after_a_rotation() {
        let dir = TempDir::new("rotate-old-key");
        let (store, _) = full(&dir);
        let old = read(store.dir.join("current.key")).unwrap();
        rotate(&store).unwrap();
        let before = store.devices().unwrap();

        remove_file(store.dir.join("current.key")).unwrap();
        write(store.dir.join("current.key"), &old).unwrap();

        let refused = |error: Error| {
            assert!(
                matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
                "{error}"
            );
        };
        refused(store.status().unwrap_err());
        refused(
            store
                .issue_device(
                    device(20),
                    DeviceRole::Full,
                    "new".parse().unwrap(),
                    ROTATED,
                    Some(&pass()),
                )
                .unwrap_err(),
        );
        refused(
            store
                .revoke(device(OTHER), device(OWN), Some(&pass()))
                .unwrap_err(),
        );
        refused(rotate(&store).unwrap_err());
        assert_eq!(
            read(store.dir.join("devices.list")).unwrap(),
            crate::issued::encode(&before)
        );
    }

    #[test]
    fn a_crash_after_any_step_leaves_the_old_state_or_the_new_one() {
        let mut finished_from = None;
        let mut steps = 0;
        for after in 1.. {
            let dir = TempDir::new(&format!("rotate-crash-{after}"));
            let (store, _) = full(&dir);
            let before = contents(&store);

            let outcome = rotate(&stopping(&store, after));

            let Err(error) = outcome else {
                steps = after - 1;
                rotated_state(&store, 1, 2);
                break;
            };
            assert!(matches!(error, Error::WriteFile { .. }), "{error}");
            let seq = store.key_log().unwrap().root_seq();
            if seq == 0 {
                assert_eq!(finished_from, None, "step {after} went back");
                assert_eq!(contents(&store), before, "step {after}");
            } else {
                finished_from.get_or_insert(after);
                rotated_state(&store, 1, 2);
            }

            store
                .revoke(device(OTHER), device(OWN), Some(&pass()))
                .unwrap();
            let report = rotate(&store).unwrap();
            assert_eq!(report.root_seq(), seq + 1, "step {after}");
            assert_eq!(report.reissued(), 1);
        }

        assert_eq!(steps, 18);
        assert_eq!(finished_from, Some(11));
    }

    #[test]
    fn a_crash_leaves_the_files_of_the_step_and_the_next_use_of_the_store_removes_them() {
        let dir = TempDir::new("rotate-crash-files");
        let (store, _) = full(&dir);

        rotate(&stopping(&store, 6)).unwrap_err();
        let left = names(&store.dir);
        for name in [
            "revoked.list.tmp",
            "devices.list.tmp",
            "relays.list.tmp",
            "rotation.new",
        ] {
            assert!(left.iter().any(|found| found == name), "{left:?}");
        }
        assert_eq!(
            names(&store.dir.join("rotation.new")),
            ["current.key", "next.key"]
        );
        store.status().unwrap();
        assert!(!names(&store.dir).iter().any(|name| {
            name.ends_with(".tmp") || name == "rotation.new" || name == "rotation.ready"
        }));

        rotate(&stopping(&store, 13)).unwrap_err();
        let left = names(&store.dir);
        assert!(left.iter().any(|name| name == "rotation.ready"), "{left:?}");
        assert!(!left.iter().any(|name| name == "rotation.new"), "{left:?}");
        assert_eq!(
            names(&store.dir.join("rotation.ready")),
            ["current.key", "key.log", "next.key", "rotation.bundle"]
        );
        rotated_state(&store, 1, 2);
    }

    #[test]
    fn a_rotation_does_not_start_while_a_revocation_or_an_issue_holds_its_file() {
        for (name, revocation) in [("revoked.list.tmp", true), ("devices.list.tmp", false)] {
            let dir = TempDir::new(&format!("rotate-busy-{revocation}"));
            let (store, _) = full(&dir);
            let tmp = store.dir.join(name);
            write(&tmp, b"").unwrap();
            let before = names(&store.dir)
                .into_iter()
                .map(|name| read(store.dir.join(name)).unwrap())
                .collect::<Vec<_>>();

            let error = rotate(&store).unwrap_err();

            match (&error, revocation) {
                (Error::RevocationBusy { path }, true) | (Error::DevicesBusy { path }, false) => {
                    assert_eq!(*path, tmp)
                }
                _ => panic!("{error}"),
            }
            let after = names(&store.dir)
                .into_iter()
                .map(|name| read(store.dir.join(name)).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(after, before);
            assert!(!store.dir.join(LOCK).exists());
        }
    }

    #[test]
    fn a_file_that_a_revocation_takes_after_the_first_look_stops_the_rotation() {
        let dir = TempDir::new("rotate-busy-late");
        let (store, _) = full(&dir);
        rotate(&store).unwrap();
        let before = contents(&store);
        let tmp = store.dir.join("devices.list.tmp");
        write(store.dir.join("devices.list.tmp.tmp"), MARK).unwrap();
        std::fs::hard_link(store.dir.join("devices.list.tmp.tmp"), &tmp).unwrap();

        store.status().unwrap();
        assert!(!tmp.exists());
        assert!(!store.dir.join("devices.list.tmp.tmp").exists());

        write(&tmp, b"an issue that runs").unwrap();
        store.status().unwrap();
        let error = rotate(&store).unwrap_err();
        assert!(matches!(error, Error::DevicesBusy { .. }), "{error}");
        assert_eq!(read(&tmp).unwrap(), b"an issue that runs");
        remove_file(&tmp).unwrap();
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn the_store_is_closed_while_another_process_rotates() {
        let dir = TempDir::new("rotate-live");
        let (store, _) = full(&dir);
        let before = contents(&store);
        let Ok(Claim::Taken(held)) = claim(&store.dir.join(LOCK), true) else {
            panic!("the lock was not free");
        };

        for error in [
            store.status().unwrap_err(),
            store.devices().unwrap_err(),
            store.revocation_list().unwrap_err(),
            store
                .revoke(device(OTHER), device(OWN), Some(&pass()))
                .unwrap_err(),
            rotate(&store).unwrap_err(),
        ] {
            assert!(
                matches!(&error, Error::RotationInProgress { path } if *path == store.dir.join(LOCK)),
                "{error}"
            );
        }
        assert_eq!(contents(&store), before);

        drop(held);
        store.status().unwrap();
        rotate(&store).unwrap();
    }

    #[test]
    fn a_store_without_the_next_key_does_not_rotate() {
        let dir = TempDir::new("rotate-no-next");
        let (store, _) = full(&dir);
        remove_file(store.dir.join("next.key")).unwrap();
        let before = names(&store.dir);
        let bytes = contents(&store);

        let error = rotate(&store).unwrap_err();

        assert!(
            matches!(&error, Error::NextNotOnDevice { dir } if *dir == store.dir),
            "{error}"
        );
        assert_eq!(names(&store.dir), before);
        assert_eq!(contents(&store), bytes);
    }

    #[test]
    fn a_wrong_passphrase_rotates_nothing() {
        let dir = TempDir::new("rotate-wrong");
        let (store, _) = full(&dir);
        let before = contents(&store);

        let wrong = Passphrase::new("another passphrase".to_string());
        let error = store.rotate(device(OWN), ROTATED, &wrong).unwrap_err();

        assert!(matches!(error, Error::WrongPassphrase), "{error}");
        assert_eq!(contents(&store), before);
        rotate(&store).unwrap();
    }

    #[test]
    fn two_rotations_in_a_row_give_a_log_with_two_rotations() {
        let dir = TempDir::new("rotate-twice");
        let (store, first) = full(&dir);

        rotate(&store).unwrap();
        let second = store
            .rotation_bundle()
            .unwrap()
            .unwrap()
            .proof_for(device(OTHER))
            .unwrap();
        let report = rotate(&store).unwrap();

        assert_eq!(report.root_seq(), 2);
        assert_eq!(report.reissued(), 2);
        rotated_state(&store, 2, 3);
        let log = store.key_log().unwrap();
        assert_eq!(log.rotations().len(), 2);
        assert_eq!(log.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        for (proof, found) in [(&first[1], 0), (&second, 1)] {
            let error = proof.cert().verify(&log).unwrap_err();
            assert!(
                matches!(error, Error::OutdatedRootSeq { found: seq, current: 2 } if seq == found),
                "{error}"
            );
            assert!(log.is_longer_than(proof.log()));
        }
        issue(&store, 21, DeviceRole::Full, "tablet")
            .verify()
            .unwrap();
    }

    #[test]
    fn a_store_without_devices_and_without_a_list_rotates_and_gets_neither_file() {
        let dir = TempDir::new("rotate-bare");
        let store = empty(&dir);

        let report = rotate(&store).unwrap();

        assert_eq!(report.root_seq(), 1);
        assert_eq!(report.reissued(), 0);
        assert!(!report.own_reissued());
        assert_eq!(
            names(&store.dir),
            [
                "current.key",
                "inception.record",
                "key.log",
                "next.key",
                "rotation.bundle",
                "rotation.lock"
            ]
        );
        assert_eq!(store.revocation_list().unwrap(), None);
        assert!(store.rotation_bundle().unwrap().unwrap().certs().is_empty());
    }

    #[test]
    fn a_device_that_is_not_the_machine_of_the_store_is_not_reported_as_its_own() {
        let dir = TempDir::new("rotate-not-own");
        let (store, _) = full(&dir);

        let report = store.rotate(device(30), ROTATED, &pass()).unwrap();

        assert_eq!(report.reissued(), 2);
        assert!(!report.own_reissued());
    }

    #[test]
    fn a_device_that_was_issued_twice_gets_one_certificate_with_its_last_name() {
        let dir = TempDir::new("rotate-twice-issued");
        let store = empty(&dir);
        issue(&store, OTHER, DeviceRole::Full, "old name");
        issue(&store, OWN, DeviceRole::Full, "desk");
        issue(
            &store,
            OTHER,
            DeviceRole::Limited(DeviceActions::none()),
            "new name",
        );

        let report = rotate(&store).unwrap();

        assert_eq!(report.reissued(), 2);
        let bundle = store.rotation_bundle().unwrap().unwrap();
        let named: Vec<&str> = bundle
            .certs()
            .iter()
            .map(|cert| cert.name().as_str())
            .collect();
        assert_eq!(named, ["desk", "new name"]);
        assert_eq!(
            *bundle.proof_for(device(OTHER)).unwrap().cert().role(),
            DeviceRole::Limited(DeviceActions::none())
        );
        let issued: Vec<u64> = store
            .devices()
            .unwrap()
            .iter()
            .map(|entry| entry.issued_at())
            .collect();
        assert_eq!(issued, [ISSUED, ROTATED, ROTATED]);
    }

    fn plain(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        std::fs::create_dir_all(&store.dir).unwrap();
        write(store.dir.join("current.key"), key(1).to_secret_bytes()).unwrap();
        write(store.dir.join("next.key"), key(2).to_secret_bytes()).unwrap();
        store
            .save_record(&InceptionRecord::new(&key(1).public(), &key(2).public()))
            .unwrap();
        store
    }

    #[test]
    fn a_plain_store_of_an_older_version_gets_encrypted_keys_and_a_key_log() {
        let dir = TempDir::new("rotate-plain");
        let store = plain(&dir);
        assert!(!store.status().unwrap().encrypted());

        let report = rotate(&store).unwrap();

        assert_eq!(report.root_seq(), 1);
        assert!(store.status().unwrap().encrypted());
        assert!(store.dir.join("key.log").exists());
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            key(2).public()
        );
        assert!(matches!(
            store.load_next(None),
            Err(Error::PassphraseRequired)
        ));
    }

    #[test]
    fn a_plain_store_does_not_rotate_with_a_weak_passphrase() {
        let dir = TempDir::new("rotate-plain-weak");
        let store = plain(&dir);
        let before = contents(&store);

        let weak = Passphrase::new("short".to_string());
        let error = store.rotate(device(OWN), ROTATED, &weak).unwrap_err();

        assert!(matches!(error, Error::WeakPassphrase { .. }), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn a_store_with_a_full_key_log_does_not_rotate() {
        let dir = TempDir::new("rotate-full");
        let store = plain(&dir);
        let mut log = KeyLog::from(InceptionRecord::new(&key(1).public(), &key(2).public()));
        for seed in 2..18 {
            log = log.rotate_to(&key(seed), &key(seed + 1).public()).unwrap();
        }
        assert_eq!(log.rotations().len(), 16);
        write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();
        for (name, seed) in [("current.key", 17), ("next.key", 18)] {
            write(store.dir.join(name), key(seed).to_secret_bytes()).unwrap();
        }
        store.status().unwrap();
        let before = contents(&store);

        let error = rotate(&store).unwrap_err();

        assert!(matches!(error, Error::KeyLogFull), "{error}");
        assert_eq!(contents(&store), before);
        assert_eq!(store.key_log().unwrap(), log);
    }

    #[test]
    fn a_store_without_an_identity_does_not_rotate_and_stays_empty() {
        let dir = TempDir::new("rotate-none");
        let store = RootStore::cheap(&dir.file("root"));

        let error = rotate(&store).unwrap_err();

        assert!(matches!(error, Error::NoRoot { .. }), "{error}");
        assert!(!store.dir.exists());
    }

    #[test]
    fn the_bundle_is_absent_before_a_rotation_and_a_bad_file_is_an_error() {
        let dir = TempDir::new("rotate-bundle");
        let (store, _) = full(&dir);
        assert_eq!(store.rotation_bundle().unwrap(), None);
        let path = store.dir.join("rotation.bundle");

        rotate(&store).unwrap();
        let first = read(&path).unwrap();
        rotate(&store).unwrap();
        let second = read(&path).unwrap();

        for (bytes, reason) in [
            (first, "the bundle holds another key log"),
            (
                second[..second.len() - 1].to_vec(),
                "the bytes end too early",
            ),
            (
                vec![0u8; crate::bundle::MAX_BYTES as usize + 1],
                "the file is too large",
            ),
        ] {
            write(&path, bytes).unwrap();
            let error = store.rotation_bundle().unwrap_err();
            assert!(
                matches!(&error, Error::InvalidBundleFile { path: found, reason: why }
                    if *found == path && *why == reason),
                "{error}"
            );
        }
        write(&path, second).unwrap();
        store.rotation_bundle().unwrap().unwrap();
    }
}
