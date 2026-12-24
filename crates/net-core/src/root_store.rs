use std::{
    io,
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{
    backup::{self, Backup, BackupMode, Head, RootSlot},
    bundle::RotationBundle,
    device_cert::{DeviceCert, DeviceName, DeviceRole},
    device_proof::{self, DeviceProof},
    error::{Error, Result},
    fs::{Replacing, begin_replace, create_private_dir, read_limited, read_secret, write_new},
    id::NodeId,
    issued::{self, IssuedDevice, MAX_DEVICES},
    passphrase::Passphrase,
    person::{InceptionRecord, PersonId},
    recovery::{self, Recipe},
    relay::{RelayKey, RelayList},
    revocation::{MAX_BYTES, MAX_NODES, RevocationList},
    root::{RootKey, RootPublicKey},
    rotation::KeyLog,
    sealed::{self, Policy, Sealing},
    share,
};

const CURRENT: &str = "current.key";
const NEXT: &str = "next.key";
const RECORD: &str = "inception.record";
const KEY_LOG: &str = "key.log";
const REVOKED: &str = "revoked.list";
const DEVICES: &str = "devices.list";
const BUNDLE: &str = "rotation.bundle";
const QUORUM: &str = "quorum.state";
const PENDING: &str = "pending-shares";
const PHRASE: &str = "phrase.state";
const RELAYS: &str = "relays.list";
const ADMITTED: &str = "admitted.list";
const ADMITTED_NEXT: &str = "admitted.next";

mod admitted;
#[cfg(test)]
mod backup_tests;
mod phrase;
mod quorum;
mod recover;
mod rotate;
mod status;

pub use phrase::RootMode;
pub use quorum::AfterRevocation;
pub use recover::RecoveryPlan;
pub use rotate::RotationReport;
pub use status::{NamedDevice, RecoveryStatus, RecoveryWarning, Restores, Severity, ShareHolder};

/// The directory that holds the identity of a person: the current root key, the next root key
/// and the inception record. The keys are encrypted with a passphrase.
#[derive(Debug, Clone)]
pub struct RootStore {
    dir: PathBuf,
    policy: Policy,
    recipe: Recipe,
    #[cfg(test)]
    stop_after: Option<usize>,
}

impl RootStore {
    /// Names the directory of the store. Nothing is read or written yet.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            policy: Policy::standard(),
            recipe: recovery::V1,
            #[cfg(test)]
            stop_after: None,
        }
    }

    /// A store that derives the next root key with small parameters. Only a debug build has
    /// it, for the tests of the command line. An identity that it makes in phrase mode or
    /// in quorum mode is marked, and [`RootStore::new`] refuses it.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn with_small_recovery(dir: &Path) -> Self {
        Self {
            recipe: recovery::SMALL,
            ..Self::new(dir)
        }
    }

    #[cfg(test)]
    pub(crate) fn cheap(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            policy: Policy::cheap(),
            recipe: recovery::testing::SMALL,
            stop_after: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn stopping_after(&self, steps: usize) -> Self {
        Self {
            stop_after: Some(steps),
            ..self.clone()
        }
    }

    /// Creates a new person: two new root keys, the key log and the inception record. Returns
    /// the id of the person.
    ///
    /// The keys are encrypted with `passphrase`, which must have at least 10 characters.
    /// The record is written last, so a directory with a record is complete. If the directory
    /// already holds a record or a key, nothing is written. After a crash in the middle the
    /// directory is unfinished: `init` refuses it, and the person removes it by hand.
    pub fn init(&self, passphrase: &Passphrase) -> Result<PersonId> {
        passphrase.check_new()?;

        let current = RootKey::generate()?;
        let next = RootKey::generate()?;
        self.create(&current, &next, passphrase)
    }

    fn vacant(&self) -> Result<()> {
        match self.stage()? {
            Stage::Empty => Ok(()),
            Stage::Unfinished(present) => Err(self.incomplete(present)),
            Stage::Complete => Err(Error::RecordExists {
                path: self.dir.join(RECORD),
            }),
        }
    }

    /// Restores a person from the backup strings of the current key and the next key. Returns
    /// the id of the person.
    ///
    /// The keys are encrypted with `passphrase`, which must have at least 10 characters. With
    /// `expect`, the keys must belong to that person. The directory must be empty, as for
    /// [`RootStore::init`]. Nothing is written if the passphrase, a string, the person or the
    /// directory is refused.
    pub fn import(
        &self,
        current: &str,
        next: &str,
        expect: Option<&PersonId>,
        passphrase: &Passphrase,
    ) -> Result<PersonId> {
        passphrase.check_new()?;

        let current = RootKey::from_backup(current, RootSlot::Current)?;
        let next = RootKey::from_backup(next, RootSlot::Next)?;

        let found = InceptionRecord::new(&current.public(), &next.public()).person_id();
        if let Some(expected) = expect
            && *expected != found
        {
            return Err(Error::PersonMismatch {
                expected: *expected,
                found,
            });
        }

        self.create(&current, &next, passphrase)
    }

    /// Reads the stored identity and checks that the keys on disk belong to its key log.
    ///
    /// No passphrase is needed: an encrypted key file names its public key. That name is not
    /// protected until the key is decrypted, so this check finds files that were mixed up,
    /// not files that were forged. The next key may be absent: it can be kept off the device.
    ///
    /// A rotation that was interrupted is settled first: it is finished if it was
    /// committed, and its files are removed if it was not. While a rotation runs in another
    /// process, this is [`Error::RotationInProgress`]. Every method that checks the store
    /// first does the same.
    pub fn status(&self) -> Result<RootStatus> {
        self.drop_unfinished_recovery()?;
        self.resume()?;
        self.check()
    }

    fn check(&self) -> Result<RootStatus> {
        match self.stage()? {
            Stage::Empty => {
                return Err(Error::NoRoot {
                    dir: self.dir.clone(),
                });
            }
            Stage::Unfinished(present) => return Err(self.incomplete(present)),
            Stage::Complete => {}
        }

        let log = self.load_log()?;
        let (current, mut encrypted) = self.load_public(CURRENT)?;
        if current != *log.current() {
            return Err(Error::RootMismatch {
                path: self.dir.join(CURRENT),
            });
        }

        let next = self.dir.join(NEXT);
        let next_on_device = exists(&next)?;
        if next_on_device {
            let (public, next_encrypted) = self.load_public(NEXT)?;
            if !log.commits_to(&public) {
                return Err(Error::RootMismatch { path: next });
            }
            encrypted &= next_encrypted;
        }

        Ok(RootStatus {
            person_id: log.person_id(),
            current,
            next_on_device,
            encrypted,
            mode: self.read_mode(&log)?,
        })
    }

    /// Writes one root key of the stored identity as a backup string. The string is a plain secret.
    ///
    /// The store is checked first, as in [`RootStore::status`]. The key is then decrypted
    /// with `passphrase` and checked against the key log, so a key that does not
    /// belong to the identity is never exported. A store with plain keys needs no passphrase.
    pub fn export(
        &self,
        slot: RootSlot,
        passphrase: Option<&Passphrase>,
    ) -> Result<Zeroizing<String>> {
        let status = self.status()?;
        if slot == RootSlot::Next && !status.next_on_device() {
            return Err(Error::NextNotOnDevice {
                dir: self.dir.clone(),
            });
        }
        let log = self.load_log()?;
        if status.mode != RootMode::Stored || !log.rotations().is_empty() {
            return Err(Error::BackupNeedsFile {
                dir: self.dir.clone(),
            });
        }

        let key = self.load_checked(slot, passphrase, &log)?;
        Ok(key.to_backup(slot))
    }

    /// Writes the backup of the stored identity to the new file `path`. It never replaces a
    /// file.
    ///
    /// The backup holds the key log, the mode of the identity, the current root key, and
    /// the next root key if it is stored here. So it restores an identity that rotated,
    /// and an identity in phrase mode: there it holds no next key, and the phrase is still
    /// needed to rotate. An identity in quorum mode is [`Error::NoBackupInQuorumMode`]: its
    /// backup is the recovery phrase and the devices.
    ///
    /// The root keys in the file are encrypted with `backup_passphrase`, which must have at
    /// least 10 characters. The mode and the key log are public and are not encrypted, but
    /// the encryption covers them: a file with a changed byte does not open.
    ///
    /// The store is checked first, as in [`RootStore::status`]. Each key is decrypted with
    /// `passphrase` and checked against the key log. The call hashes two passphrases and is
    /// slow.
    pub fn export_backup(
        &self,
        path: &Path,
        passphrase: Option<&Passphrase>,
        backup_passphrase: &Passphrase,
    ) -> Result<()> {
        backup_passphrase.check_new()?;
        let sealing = Sealing::fresh(&self.policy)?;
        let bytes = self.backup_bytes(passphrase, backup_passphrase, sealing)?;
        write_new(path, &bytes).map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }

    pub(crate) fn backup_bytes(
        &self,
        passphrase: Option<&Passphrase>,
        backup_passphrase: &Passphrase,
        sealing: Sealing,
    ) -> Result<Vec<u8>> {
        let status = self.status()?;
        let mode = match status.mode {
            RootMode::Stored => BackupMode::Stored,
            RootMode::Phrase => BackupMode::Phrase {
                test: self.recipe.test(),
            },
            RootMode::Quorum => {
                return Err(Error::NoBackupInQuorumMode {
                    dir: self.dir.clone(),
                });
            }
        };
        let log = self.load_log()?;
        let current = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let next = match status.next_on_device() {
            true => Some(self.load_checked(RootSlot::Next, passphrase, &log)?),
            false => None,
        };
        let backup = Backup {
            mode,
            log,
            current,
            next,
        };
        backup.encode(backup_passphrase, sealing)
    }

    /// Reads the public part of the backup file `path`: the person, the number of the root
    /// key and the mode. It needs no passphrase and changes nothing.
    ///
    /// The check value of the file and its key log are verified. The keys are not opened,
    /// so this does not prove that the file opens.
    pub fn backup_info(&self, path: &Path) -> Result<BackupInfo> {
        let bytes = read_backup(path)?;
        let head = Head::read(&bytes, &self.policy)?;
        Ok(BackupInfo {
            person_id: head.log.person_id(),
            root_seq: head.log.root_seq(),
            mode: match head.mode {
                BackupMode::Stored => RootMode::Stored,
                BackupMode::Phrase { .. } => RootMode::Phrase,
            },
        })
    }

    /// Restores a person from the backup file `path`. Returns the id of the person.
    ///
    /// The file is checked first: its check value and the key log. Then
    /// `backup_passphrase` opens the root keys, and each key must belong to the log. A file
    /// that fails is [`Error::InvalidBackupFile`], and a wrong passphrase of the backup is
    /// [`Error::WrongBackupPassphrase`]. The identity comes back with its rotations and its
    /// mode. The registry of devices and the revocation list are not in a backup.
    ///
    /// A backup that was made before the last rotation restores an older root key. A
    /// rotation with it makes a second branch of the key log, which other devices report
    /// as a conflict. The caller shows [`RootStore::backup_info`] to the person first.
    ///
    /// The keys are encrypted with `passphrase`, which must have at least 10 characters.
    /// With `expect`, the log must belong to that person. The directory must be empty, as
    /// for [`RootStore::init`]. Nothing is written if anything is refused.
    pub fn import_backup(
        &self,
        path: &Path,
        backup_passphrase: &Passphrase,
        expect: Option<&PersonId>,
        passphrase: &Passphrase,
    ) -> Result<PersonId> {
        passphrase.check_new()?;
        let bytes = read_backup(path)?;
        self.restore_backup(&bytes, backup_passphrase, expect, passphrase)
    }

    pub(crate) fn restore_backup(
        &self,
        bytes: &[u8],
        backup_passphrase: &Passphrase,
        expect: Option<&PersonId>,
        passphrase: &Passphrase,
    ) -> Result<PersonId> {
        passphrase.check_new()?;
        let head = Head::read(bytes, &self.policy)?;
        let found = head.log.person_id();
        if let Some(expected) = expect
            && *expected != found
        {
            return Err(Error::PersonMismatch {
                expected: *expected,
                found,
            });
        }
        if let BackupMode::Phrase { test } = head.mode
            && !self.same_recipe(test)?
        {
            return Err(Error::InvalidPhraseFile(phrase::NOT_TEST));
        }
        self.vacant()?;
        let backup = head.open(backup_passphrase).map_err(|error| match error {
            Error::WrongPassphrase => Error::WrongBackupPassphrase,
            other => other,
        })?;

        if let BackupMode::Phrase { .. } = backup.mode {
            let state = self.phrase_state(backup.log.root_seq());
            self.save(PHRASE, &state, |present| self.incomplete(present))?;
        }
        if let Some(next) = &backup.next {
            self.save_next(next, passphrase)?;
        }
        self.save_current(&backup.current, passphrase)?;
        self.save(KEY_LOG, &backup.log.to_canonical_bytes(), |present| {
            self.incomplete(present)
        })?;
        self.save_record(backup.log.inception())?;
        Ok(found)
    }

    /// Issues a certificate for the device `node` and returns the proof that the device shows.
    ///
    /// The store is checked first, as in [`RootStore::status`]. The current root key is then
    /// decrypted with `passphrase`, checked against the key log, and signs the
    /// certificate. `issued_at` is the time in seconds since the Unix epoch. The proof is
    /// verified before it is returned.
    ///
    /// A device on the revocation list gets no certificate: the store refuses it before it
    /// decrypts the root key, and checks the list again after it signed. The store then adds
    /// the device to the registry of [`RootStore::devices`]. If the registry cannot be
    /// written, no proof is returned.
    pub fn issue_device(
        &self,
        node: NodeId,
        role: DeviceRole,
        name: DeviceName,
        issued_at: u64,
        passphrase: Option<&Passphrase>,
    ) -> Result<DeviceProof> {
        self.status()?;
        let log = self.load_log()?;
        self.refuse_revoked(&log, node)?;

        let path = self.dir.join(DEVICES);
        let mut replacing = begin_replace(&path).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => Error::DevicesBusy {
                path: Replacing::tmp(&path),
            },
            _ => Error::WriteFile {
                path: path.clone(),
                source,
            },
        })?;
        let mut devices = self.read_devices()?;
        if devices.len() >= MAX_DEVICES {
            return Err(Error::DevicesFull);
        }

        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let entry = IssuedDevice::new(node, role.clone(), issued_at, name.clone());
        let cert = DeviceCert::issue(&root, &log, node, role, name, issued_at)?;
        let proof = DeviceProof::new(log, cert);
        proof.verify()?;

        self.refuse_revoked(proof.log(), node)?;
        devices.push(entry);
        let bytes = self.devices_bytes(&devices)?;
        let written = replacing.write(&bytes).and_then(|()| replacing.commit());
        written.map_err(|source| Error::WriteFile { path, source })?;
        self.keep_admitted(&root, proof.log());
        Ok(proof)
    }

    /// Issues the proof of a device, as [`RootStore::issue_device`] does, and does not write
    /// the device into the registry. [`RootStore::record_device`] writes it later.
    ///
    /// A pairing uses the two steps: the device is recorded only after it confirmed that it
    /// stored its proof. The registry is not written. If the person has a relay, the store
    /// keeps an admitted list with the new device aside, and
    /// [`RootStore::record_device`] makes it the current list.
    pub fn sign_device(
        &self,
        node: NodeId,
        role: DeviceRole,
        name: DeviceName,
        issued_at: u64,
        passphrase: Option<&Passphrase>,
    ) -> Result<DeviceProof> {
        self.status()?;
        let log = self.load_log()?;
        self.refuse_revoked(&log, node)?;
        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let cert = DeviceCert::issue(&root, &log, node, role, name, issued_at)?;
        let proof = DeviceProof::new(log, cert);
        proof.verify()?;
        self.stage_admitted(&root, proof.log(), node);
        Ok(proof)
    }

    /// Writes the device of `proof` into the registry. Returns `false`, and writes nothing,
    /// if the registry already holds the device.
    ///
    /// The proof must hold the key log of this store and a certificate that the current
    /// root key signed: any other proof gives [`Error::NotOfCurrentRoot`]. A revoked device
    /// gives [`Error::DeviceIsRevoked`]. On an error nothing is written. No root key is
    /// read, so no passphrase is needed. The admitted list that
    /// [`RootStore::sign_device`] kept aside becomes the current one.
    pub fn record_device(&self, proof: &DeviceProof) -> Result<bool> {
        self.status()?;
        let log = self.load_log()?;
        let cert = proof.cert();
        let node = cert.node();
        if *proof.log() != log || proof.verify().is_err() {
            return Err(Error::NotOfCurrentRoot { node });
        }
        self.refuse_revoked(&log, node)?;
        let listed = |devices: &[IssuedDevice]| devices.iter().any(|device| device.node() == node);
        if listed(&self.read_devices()?) {
            return Ok(false);
        }

        let path = self.dir.join(DEVICES);
        let mut replacing = begin_replace(&path).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => Error::DevicesBusy {
                path: Replacing::tmp(&path),
            },
            _ => Error::WriteFile {
                path: path.clone(),
                source,
            },
        })?;
        let mut devices = self.read_devices()?;
        if listed(&devices) {
            return Ok(false);
        }
        if devices.len() >= MAX_DEVICES {
            return Err(Error::DevicesFull);
        }
        devices.push(IssuedDevice::new(
            node,
            cert.role().clone(),
            cert.issued_at(),
            cert.name().clone(),
        ));
        let bytes = self.devices_bytes(&devices)?;
        let written = replacing.write(&bytes).and_then(|()| replacing.commit());
        written.map_err(|source| Error::WriteFile { path, source })?;
        self.promote_admitted(&log);
        Ok(true)
    }

    /// Makes the machine with the root keys a device of the stored person.
    ///
    /// `node` is the node of this machine and `proof_file` is the file of its device proof.
    /// If that file holds a proof of `node` for the stored person, nothing changes and the
    /// result is `None`. A proof for another person is [`Error::ProofOfAnotherPerson`], and a
    /// proof for another node is [`Error::ProofForAnotherDevice`]. Nothing is written then.
    ///
    /// Without a proof, the store issues a certificate with the full role and the name
    /// `name`, as [`RootStore::issue_device`] does, and stores the proof in `proof_file`.
    /// The result is the new proof. `passphrase` is needed only for that step.
    pub fn own_device(
        &self,
        node: NodeId,
        proof_file: &Path,
        name: DeviceName,
        issued_at: u64,
        passphrase: Option<&Passphrase>,
    ) -> Result<Option<DeviceProof>> {
        let expected = *self.status()?.person_id();
        match DeviceProof::load(proof_file) {
            Ok(held) => {
                let found = held.cert().node();
                if found != node {
                    return Err(Error::ProofForAnotherDevice {
                        expected: node,
                        found,
                    });
                }
                let found = held.cert().person_id();
                if found != expected {
                    return Err(Error::ProofOfAnotherPerson { expected, found });
                }
                return Ok(None);
            }
            Err(Error::ProofMissing { .. }) => {}
            Err(error) => return Err(error),
        }

        let proof = self.issue_device(node, DeviceRole::Full, name, issued_at, passphrase)?;
        proof.install(proof_file, &node)?;
        Ok(Some(proof))
    }

    /// The devices that this store issued a certificate for, in the order of issue.
    ///
    /// The store is checked first, as in [`RootStore::status`]. The registry is a local file
    /// that is not signed. A device that got its certificate before the registry existed is
    /// not in it. A file that is damaged is an error.
    pub fn devices(&self) -> Result<Vec<IssuedDevice>> {
        self.status()?;
        self.read_devices()
    }

    fn devices_bytes(&self, devices: &[IssuedDevice]) -> Result<Vec<u8>> {
        issued::encode(devices).map_err(|reason| Error::InvalidDevicesFile {
            path: self.dir.join(DEVICES),
            reason,
        })
    }

    fn bundle_bytes(&self, bundle: &RotationBundle) -> Result<Vec<u8>> {
        bundle.encode().map_err(|reason| Error::InvalidBundleFile {
            path: self.dir.join(BUNDLE),
            reason,
        })
    }

    fn read_devices(&self) -> Result<Vec<IssuedDevice>> {
        let path = self.dir.join(DEVICES);
        let bytes = match read_limited(&path, issued::MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(Vec::new()),
                    io::ErrorKind::InvalidData => Err(Error::InvalidDevicesFile {
                        path,
                        reason: "the file is too large",
                    }),
                    _ => Err(Error::ReadFile { path, source }),
                };
            }
        };
        issued::decode(&bytes).map_err(|reason| Error::InvalidDevicesFile { path, reason })
    }

    fn refuse_revoked(&self, log: &KeyLog, node: NodeId) -> Result<()> {
        match self.read_list(log)? {
            Some(list) if list.contains(&node) => Err(Error::DeviceIsRevoked { node }),
            _ => Ok(()),
        }
    }

    /// The list of the devices that the person revoked, or `None` if no device is revoked.
    ///
    /// The store is checked first, as in [`RootStore::status`]. The list is verified with
    /// the key log. A file that is damaged or does not verify is an error.
    pub fn revocation_list(&self) -> Result<Option<RevocationList>> {
        self.status()?;
        self.read_list(&self.load_log()?)
    }

    /// Checks that the person did not revoke the device `node`.
    ///
    /// A revoked device gives [`Error::DeviceIsRevoked`]. This is the check that
    /// [`Node::host_invite`](crate::Node::host_invite) needs before a device joins.
    pub fn admits(&self, node: NodeId) -> Result<()> {
        match self.revocation_list()? {
            Some(list) if list.contains(&node) => Err(Error::DeviceIsRevoked { node }),
            _ => Ok(()),
        }
    }

    /// Revokes the device `node` and returns the new list.
    ///
    /// The new list holds the devices of the stored list and `node`, and its version is one
    /// higher. The current root key signs it. The new list replaces the stored one in one
    /// step, so a crash leaves the old list or the new one. `own` is the device that holds
    /// this store: it cannot revoke itself. A device that is already revoked is an error.
    /// On an error nothing is written. A share of the quorum that waits for the device in
    /// [`RootStore::pending_shares`] is removed.
    pub fn revoke(
        &self,
        node: NodeId,
        own: NodeId,
        passphrase: Option<&Passphrase>,
    ) -> Result<RevocationList> {
        if node == own {
            return Err(Error::CannotRevokeSelf);
        }
        self.status()?;
        let log = self.load_log()?;

        let path = self.dir.join(REVOKED);
        let mut replacing = begin_replace(&path).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => Error::RevocationBusy {
                path: Replacing::tmp(&path),
            },
            _ => Error::WriteFile {
                path: path.clone(),
                source,
            },
        })?;

        let stored = self.read_list(&log)?;
        let (version, mut nodes) = match &stored {
            Some(list) => (list.version(), list.nodes().to_vec()),
            None => (0, Vec::new()),
        };
        if stored.as_ref().is_some_and(|list| list.contains(&node)) {
            return Err(Error::AlreadyRevoked { node });
        }
        if nodes.len() >= MAX_NODES {
            return Err(Error::RevocationListFull);
        }
        nodes.push(node);
        let version = version.checked_add(1).ok_or(Error::RevocationListFull)?;

        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let list = RevocationList::sign(&root, &log, version, nodes)?;
        if !replaces(&list, stored.as_ref()) {
            return Err(Error::InvalidRevocationList(
                "the new list does not replace the stored one",
            ));
        }

        let written = replacing
            .write(&list.to_canonical_bytes())
            .and_then(|()| replacing.commit());
        written.map_err(|source| Error::WriteFile { path, source })?;
        let _ = share::remove_pending(&self.dir.join(PENDING), node);
        self.keep_admitted(&root, &log);
        Ok(list)
    }

    /// Stores the current root key, encrypted with `passphrase`. It never replaces a key that
    /// is already stored.
    pub fn save_current(&self, key: &RootKey, passphrase: &Passphrase) -> Result<()> {
        self.save_key(CURRENT, key, passphrase)
    }

    /// Reads the current root key. An encrypted key needs its passphrase.
    pub fn load_current(&self, passphrase: Option<&Passphrase>) -> Result<RootKey> {
        self.load_key(CURRENT, passphrase)
    }

    /// Stores the next root key, encrypted with `passphrase`. It never replaces a key that
    /// is already stored.
    pub fn save_next(&self, key: &RootKey, passphrase: &Passphrase) -> Result<()> {
        self.save_key(NEXT, key, passphrase)
    }

    /// Reads the next root key. An encrypted key needs its passphrase.
    pub fn load_next(&self, passphrase: Option<&Passphrase>) -> Result<RootKey> {
        self.load_key(NEXT, passphrase)
    }

    /// Stores the inception record. It never replaces a record that is already stored.
    pub fn save_record(&self, record: &InceptionRecord) -> Result<()> {
        self.save(RECORD, &record.to_canonical_bytes(), |path| {
            Error::RecordExists { path }
        })
    }

    /// Reads the inception record.
    pub fn load_record(&self) -> Result<InceptionRecord> {
        self.load(
            RECORD,
            InceptionRecord::from_canonical_bytes,
            |path| Error::RecordMissing { path },
            |path, source| Error::InvalidRecord { path, source },
        )
    }

    /// The key log of the stored identity: the inception record and the rotations after it.
    ///
    /// The store is checked first, as in [`RootStore::status`]. A store that an older
    /// version made has no file of the log. Its log is the inception record without
    /// rotations, and no file is created.
    pub fn key_log(&self) -> Result<KeyLog> {
        self.status()?;
        self.load_log()
    }

    /// The bundle of the last rotation: the key log and the new certificates of the devices.
    /// `None` if the person never rotated on this machine.
    ///
    /// The store is checked first, as in [`RootStore::status`]. A file that is damaged, or
    /// that holds another key log than the store, is an error.
    pub fn rotation_bundle(&self) -> Result<Option<RotationBundle>> {
        self.status()?;
        let log = self.load_log()?;

        let path = self.dir.join(BUNDLE);
        let Some(bundle) = RotationBundle::load(&path)? else {
            return Ok(None);
        };
        if *bundle.log() != log {
            return Err(Error::InvalidBundleFile {
                path,
                reason: "the bundle holds another key log",
            });
        }
        Ok(Some(bundle))
    }

    fn load_log(&self) -> Result<KeyLog> {
        let record = self.load_record()?;
        let path = self.dir.join(KEY_LOG);
        let refused = |path: PathBuf, source: Error| Error::InvalidKeyLogFile {
            path,
            source: Box::new(source),
        };
        let bytes = match read_limited(&path, device_proof::MAX_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(KeyLog::from(record)),
                    io::ErrorKind::InvalidData => {
                        Err(refused(path, Error::InvalidKeyLog("the file is too large")))
                    }
                    _ => Err(Error::ReadFile { path, source }),
                };
            }
        };
        let log = match KeyLog::from_canonical_bytes(&bytes) {
            Ok(log) => log,
            Err(source) => return Err(refused(path, source)),
        };
        if *log.inception() != record {
            return Err(refused(
                path,
                Error::InvalidKeyLog("the log starts with another inception record"),
            ));
        }
        Ok(log)
    }

    /// The relay list of the person, or `None` if the person has no relay.
    ///
    /// The store is checked first, as in [`RootStore::status`]. The list is verified with
    /// the key log. A file that is damaged or does not verify is an error.
    pub fn relay_list(&self) -> Result<Option<RelayList>> {
        self.status()?;
        self.read_relays(&self.load_log()?)
    }

    /// Makes `keys` the relays of the person and returns the new relay list.
    ///
    /// The new list holds exactly `keys`, so a key of the stored list that is not in `keys`
    /// is removed. Its version is one higher than the version of the stored list, and the
    /// first list has the version 1. The current root key signs it. The new list replaces
    /// the stored one in one step, so a crash leaves the old list or the new one. More than
    /// 8 keys are [`Error::RelayListFull`]. On an error nothing is written.
    pub fn set_relays(
        &self,
        keys: &[RelayKey],
        passphrase: Option<&Passphrase>,
    ) -> Result<RelayList> {
        self.change_relays(passphrase, |_| Ok(keys.to_vec()))
    }

    /// Adds one relay key to the relays of the person and returns the new relay list.
    ///
    /// The list changes as in [`RootStore::set_relays`]. A key that the list already holds
    /// is [`Error::RelayAlreadyListed`], and a ninth key is [`Error::RelayListFull`]. On an
    /// error nothing is written.
    pub fn add_relay(&self, key: RelayKey, passphrase: Option<&Passphrase>) -> Result<RelayList> {
        self.change_relays(passphrase, |held| {
            if held.contains(&key) {
                return Err(Error::RelayAlreadyListed { relay: key });
            }
            Ok(held.iter().copied().chain([key]).collect())
        })
    }

    /// Removes one relay key from the relays of the person and returns the new relay list.
    ///
    /// The list changes as in [`RootStore::set_relays`]. A device that takes the new list
    /// stops using that relay and drops its address record. A key that the list does not
    /// hold is [`Error::RelayNotListed`]. On an error nothing is written.
    pub fn remove_relay(
        &self,
        key: RelayKey,
        passphrase: Option<&Passphrase>,
    ) -> Result<RelayList> {
        self.change_relays(passphrase, |held| {
            if !held.contains(&key) {
                return Err(Error::RelayNotListed { relay: key });
            }
            Ok(held.iter().copied().filter(|one| *one != key).collect())
        })
    }

    fn change_relays(
        &self,
        passphrase: Option<&Passphrase>,
        change: impl FnOnce(&[RelayKey]) -> Result<Vec<RelayKey>>,
    ) -> Result<RelayList> {
        self.status()?;
        let log = self.load_log()?;

        let path = self.dir.join(RELAYS);
        let mut replacing = begin_replace(&path).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => Error::RelayListBusy {
                path: Replacing::tmp(&path),
            },
            _ => Error::WriteFile {
                path: path.clone(),
                source,
            },
        })?;

        let stored = self.read_relays(&log)?;
        let version = match &stored {
            Some(stored) => stored
                .version()
                .checked_add(1)
                .ok_or(Error::RelayListFull)?,
            None => 1,
        };
        let held = stored.as_ref().map(RelayList::keys).unwrap_or_default();
        let keys = change(held)?;
        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let list = RelayList::sign(&root, &log, version, keys)?;

        let written = replacing
            .write(&list.to_canonical_bytes())
            .and_then(|()| replacing.commit());
        written.map_err(|source| Error::WriteFile { path, source })?;
        self.keep_admitted(&root, &log);
        Ok(list)
    }

    fn read_relays(&self, log: &KeyLog) -> Result<Option<RelayList>> {
        let path = self.dir.join(RELAYS);
        match RelayList::load(&path)? {
            Some(list) => match list.verify(log) {
                Ok(()) => Ok(Some(list)),
                Err(source) => Err(Error::InvalidRelayFile {
                    path,
                    source: Box::new(source),
                }),
            },
            None => Ok(None),
        }
    }

    fn read_list(&self, log: &KeyLog) -> Result<Option<RevocationList>> {
        let path = self.dir.join(REVOKED);
        let bytes = match read_limited(&path, MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(Error::InvalidRevocationFile {
                        path,
                        source: Box::new(source),
                    }),
                    _ => Err(Error::ReadFile { path, source }),
                };
            }
        };

        RevocationList::from_canonical_bytes(&bytes)
            .and_then(|list| list.verify(log).map(|()| list))
            .map(Some)
            .map_err(|source| Error::InvalidRevocationFile {
                path,
                source: Box::new(source),
            })
    }

    fn create(
        &self,
        current: &RootKey,
        next: &RootKey,
        passphrase: &Passphrase,
    ) -> Result<PersonId> {
        self.vacant()?;
        self.save_next(next, passphrase)?;
        self.finish(current, &next.public(), passphrase)
    }

    fn finish(
        &self,
        current: &RootKey,
        next: &RootPublicKey,
        passphrase: &Passphrase,
    ) -> Result<PersonId> {
        let record = InceptionRecord::new(&current.public(), next);

        self.save_current(current, passphrase)?;
        let log = KeyLog::from(record);
        self.save(KEY_LOG, &log.to_canonical_bytes(), |present| {
            self.incomplete(present)
        })?;
        self.save_record(log.inception())?;
        Ok(log.person_id())
    }

    fn load_checked(
        &self,
        slot: RootSlot,
        passphrase: Option<&Passphrase>,
        log: &KeyLog,
    ) -> Result<RootKey> {
        let (name, key) = match slot {
            RootSlot::Current => (CURRENT, self.load_current(passphrase)?),
            RootSlot::Next => (NEXT, self.load_next(passphrase)?),
        };
        let public = key.public();
        let belongs = match slot {
            RootSlot::Current => public == *log.current(),
            RootSlot::Next => log.commits_to(&public),
        };
        if !belongs {
            return Err(Error::RootMismatch {
                path: self.dir.join(name),
            });
        }
        Ok(key)
    }

    fn stage(&self) -> Result<Stage> {
        if exists(&self.dir.join(RECORD))? {
            return Ok(Stage::Complete);
        }
        for name in [CURRENT, NEXT, KEY_LOG, PHRASE] {
            let present = self.dir.join(name);
            if exists(&present)? {
                return Ok(Stage::Unfinished(present));
            }
        }
        Ok(Stage::Empty)
    }

    fn incomplete(&self, present: PathBuf) -> Error {
        Error::IncompleteRoot {
            dir: self.dir.clone(),
            present,
        }
    }

    fn save_key(&self, name: &str, key: &RootKey, passphrase: &Passphrase) -> Result<()> {
        let bytes = sealed::seal(key, passphrase, &self.policy)?;
        self.save(name, &bytes, |path| Error::RootKeyExists { path })
    }

    fn load_key(&self, name: &str, passphrase: Option<&Passphrase>) -> Result<RootKey> {
        self.load(
            name,
            |bytes| match (is_encrypted(bytes), passphrase) {
                (true, Some(passphrase)) => sealed::open(bytes, passphrase, &self.policy),
                (true, None) => Err(Error::PassphraseRequired),
                (false, _) => RootKey::from_secret_bytes(bytes),
            },
            |path| Error::RootKeyMissing { path },
            |path, source| Error::InvalidRootSecret { path, source },
        )
    }

    fn load_public(&self, name: &str) -> Result<(RootPublicKey, bool)> {
        self.load(
            name,
            |bytes| {
                if is_encrypted(bytes) {
                    Ok((sealed::public(bytes)?, true))
                } else {
                    Ok((RootKey::from_secret_bytes(bytes)?.public(), false))
                }
            },
            |path| Error::RootKeyMissing { path },
            |path, source| Error::InvalidRootSecret { path, source },
        )
    }

    fn save(&self, name: &str, bytes: &[u8], exists: impl FnOnce(PathBuf) -> Error) -> Result<()> {
        create_private_dir(&self.dir).map_err(|source| Error::WriteFile {
            path: self.dir.clone(),
            source,
        })?;

        let path = self.dir.join(name);
        write_new(&path, bytes).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => exists(path),
            _ => Error::WriteFile { path, source },
        })
    }

    fn load<T>(
        &self,
        name: &str,
        parse: impl FnOnce(&[u8]) -> Result<T>,
        missing: impl FnOnce(PathBuf) -> Error,
        invalid: impl FnOnce(PathBuf, Source) -> Error,
    ) -> Result<T> {
        let path = self.dir.join(name);
        let bytes = match read_secret(&path) {
            Ok(bytes) => bytes,
            Err(source) => {
                return Err(match source.kind() {
                    io::ErrorKind::NotFound => missing(path),
                    io::ErrorKind::InvalidData => invalid(path, Box::new(source)),
                    _ => Error::ReadFile { path, source },
                });
            }
        };

        parse(&bytes).map_err(|source| match source {
            Error::WrongPassphrase | Error::PassphraseRequired => source,
            other => invalid(path, Box::new(other)),
        })
    }
}

fn read_backup(path: &Path) -> Result<Vec<u8>> {
    read_limited(path, backup::MAX_FILE).map_err(|source| match source.kind() {
        io::ErrorKind::InvalidData => Error::InvalidBackupFile(backup::TOO_LARGE),
        _ => Error::ReadFile {
            path: path.to_path_buf(),
            source,
        },
    })
}

/// What a backup file says without its passphrase. [`RootStore::backup_info`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    person_id: PersonId,
    root_seq: u32,
    mode: RootMode,
}

impl BackupInfo {
    /// The id of the person of the backup.
    pub fn person_id(&self) -> &PersonId {
        &self.person_id
    }

    /// The number of the root key that was current when the backup was made: the number
    /// of rotations before it.
    pub fn root_seq(&self) -> u32 {
        self.root_seq
    }

    /// The mode of the identity in the backup. It is never [`RootMode::Quorum`].
    pub fn mode(&self) -> RootMode {
        self.mode
    }
}

enum Stage {
    Empty,
    Unfinished(PathBuf),
    Complete,
}

/// The identity that a store holds, after its files were checked against each other.
#[derive(Debug, Clone)]
pub struct RootStatus {
    person_id: PersonId,
    current: RootPublicKey,
    next_on_device: bool,
    encrypted: bool,
    mode: RootMode,
}

impl RootStatus {
    /// The id of the person.
    pub fn person_id(&self) -> &PersonId {
        &self.person_id
    }

    /// The root public key that signs for the person now.
    pub fn current(&self) -> &RootPublicKey {
        &self.current
    }

    /// Tells if the next root key is stored in the same directory.
    pub fn next_on_device(&self) -> bool {
        self.next_on_device
    }

    /// Where the next root key comes from.
    pub fn mode(&self) -> RootMode {
        self.mode
    }

    /// Tells if every root key in the directory is encrypted with a passphrase.
    pub fn encrypted(&self) -> bool {
        self.encrypted
    }
}

type Source = Box<dyn std::error::Error + Send + Sync>;

fn replaces(new: &RevocationList, stored: Option<&RevocationList>) -> bool {
    stored.is_none_or(|stored| new.is_newer_than(stored) && !new.drops_from(stored))
}

fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.first() == Some(&sealed::FORMAT)
}

fn exists(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|source| Error::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests;
