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
        let written = replacing
            .write(&issued::encode(&devices))
            .and_then(|()| replacing.commit());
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
        let written = replacing
            .write(&issued::encode(&devices))
            .and_then(|()| replacing.commit());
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
mod tests {
    use std::fs::{read, read_dir, write};

    use super::{IssuedDevice, MAX_DEVICES, RootStore, replaces};
    use crate::rotation::KeyLog;
    use crate::{
        backup::RootSlot,
        device_cert::{DeviceActions, DeviceRole},
        device_proof::DeviceProof,
        error::{Error, report},
        fs::testing::TempDir,
        id::NodeId,
        passphrase::Passphrase,
        person::{InceptionRecord, PersonId},
        revocation::{RevocationList, testing::node as device},
        root::{RootAlgorithm, RootKey},
    };

    fn pass() -> Passphrase {
        Passphrase::new("correct horse battery".to_string())
    }

    fn plain(store: &RootStore, name: &str, key: &RootKey) {
        std::fs::create_dir_all(&store.dir).unwrap();
        write(store.dir.join(name), key.to_secret_bytes()).unwrap();
    }

    fn known(store: &RootStore) -> PersonId {
        store
            .create(
                &RootKey::from_seed([1; 32]),
                &RootKey::from_seed([2; 32]),
                &pass(),
            )
            .unwrap()
    }

    fn record() -> InceptionRecord {
        InceptionRecord::new(
            &RootKey::from_seed([1; 32]).public(),
            &RootKey::from_seed([2; 32]).public(),
        )
    }

    fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
        names(store)
            .into_iter()
            .map(|name| {
                let bytes = read(store.dir.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    #[test]
    fn init_creates_the_two_keys_and_the_record() {
        let dir = TempDir::new("init");
        let store = store(&dir);

        let id = store.init(&pass()).unwrap();

        assert_eq!(
            names(&store),
            ["current.key", "inception.record", "key.log", "next.key"]
        );
        let record = store.load_record().unwrap();
        assert_eq!(record.person_id(), id);
        assert!(record.commits_to(&store.load_next(Some(&pass())).unwrap().public()));
        assert_eq!(
            *record.current(),
            store.load_current(Some(&pass())).unwrap().public()
        );
    }

    #[test]
    fn init_makes_a_new_person_each_time() {
        let dir = TempDir::new("init-twice");
        let first = RootStore::cheap(&dir.file("a"));
        let second = RootStore::cheap(&dir.file("b"));

        assert_ne!(first.init(&pass()).unwrap(), second.init(&pass()).unwrap());
        assert_ne!(
            first.load_current(Some(&pass())).unwrap().public(),
            first.load_next(Some(&pass())).unwrap().public()
        );
    }

    #[test]
    fn init_refuses_a_complete_identity_and_writes_nothing() {
        let dir = TempDir::new("init-complete");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);

        let error = store.init(&pass()).unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_record_and_writes_nothing() {
        let dir = TempDir::new("init-record");
        let store = store(&dir);
        store.save_record(&record()).unwrap();
        let before = contents(&store);

        let error = store.init(&pass()).unwrap_err();

        assert!(matches!(error, Error::RecordExists { .. }), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_current_key_as_unfinished_and_writes_nothing() {
        let dir = TempDir::new("init-current");
        let store = store(&dir);
        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();
        let before = contents(&store);

        let error = store.init(&pass()).unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_next_key_as_unfinished_and_writes_nothing() {
        let dir = TempDir::new("init-next");
        let store = store(&dir);
        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();
        let before = contents(&store);

        let error = store.init(&pass()).unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_reports_both_keys_without_a_record_as_unfinished() {
        let dir = TempDir::new("init-keys");
        let store = store(&dir);
        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();
        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();
        let before = contents(&store);

        let error = store.init(&pass()).unwrap_err();

        assert!(matches!(error, Error::IncompleteRoot { .. }), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_reports_a_directory_that_cannot_be_looked_into() {
        let dir = TempDir::new("init-blocked");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::cheap(&blocker.join("root"));

        let error = store.init(&pass()).unwrap_err();

        assert!(
            matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. }),
            "{error}"
        );
        assert_eq!(read(&blocker).unwrap(), b"file");
    }

    fn replace(store: &RootStore, name: &str, bytes: &[u8]) {
        let path = store.dir.join(name);
        std::fs::remove_file(&path).unwrap();
        write(&path, bytes).unwrap();
    }

    #[test]
    fn status_of_a_new_identity_names_the_person_and_both_keys() {
        let dir = TempDir::new("status");
        let store = store(&dir);
        let id = store.init(&pass()).unwrap();

        let status = store.status().unwrap();

        assert_eq!(*status.person_id(), id);
        assert_eq!(
            *status.current(),
            store.load_current(Some(&pass())).unwrap().public()
        );
        assert!(status.next_on_device());
    }

    #[test]
    fn status_accepts_an_identity_without_the_next_key() {
        let dir = TempDir::new("status-no-next");
        let store = store(&dir);
        let id = store.init(&pass()).unwrap();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let status = store.status().unwrap();

        assert_eq!(*status.person_id(), id);
        assert!(!status.next_on_device());
    }

    #[test]
    fn status_changes_nothing_on_disk() {
        let dir = TempDir::new("status-quiet");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);

        store.status().unwrap();

        assert_eq!(contents(&store), before);
    }

    #[test]
    fn status_of_a_missing_directory_is_no_root() {
        let dir = TempDir::new("status-missing");
        let store = store(&dir);

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::NoRoot { dir } if *dir == store.dir),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn status_of_an_empty_directory_is_no_root() {
        let dir = TempDir::new("status-empty");
        let store = store(&dir);
        std::fs::create_dir_all(&store.dir).unwrap();

        let error = store.status().unwrap_err();

        assert!(matches!(error, Error::NoRoot { .. }), "{error}");
    }

    #[test]
    fn status_of_keys_without_a_record_is_an_unfinished_identity() {
        let dir = TempDir::new("status-unfinished");
        let store = store(&dir);
        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn status_of_a_record_without_the_current_key_names_the_missing_file() {
        let dir = TempDir::new("status-no-current");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        std::fs::remove_file(store.dir.join("current.key")).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_a_current_key_of_another_person() {
        let dir = TempDir::new("status-other-current");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        replace(
            &store,
            "current.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_a_next_key_of_another_person() {
        let dir = TempDir::new("status-other-next");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        replace(
            &store,
            "next.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_keys_that_changed_places() {
        let dir = TempDir::new("status-swapped");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let current = read(store.dir.join("current.key")).unwrap();
        let next = read(store.dir.join("next.key")).unwrap();
        replace(&store, "current.key", &next);
        replace(&store, "next.key", &current);

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_reports_a_broken_record_and_a_broken_key_as_such() {
        let dir = TempDir::new("status-broken");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        replace(&store, "next.key", b"broken");

        let error = store.status().unwrap_err();
        assert!(matches!(error, Error::InvalidRootSecret { .. }), "{error}");

        replace(&store, "inception.record", b"broken");

        let error = store.status().unwrap_err();
        assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
    }

    #[test]
    fn debug_output_of_a_status_shows_no_secret() {
        let dir = TempDir::new("status-debug");
        let store = store(&dir);
        known(&store);
        let secret = hex(&[1; 32]);

        let text = format!("{:?}", store.status().unwrap());

        assert!(text.contains("tnp_"), "{text}");
        assert!(!text.contains(&secret), "{text}");
    }

    #[test]
    fn export_of_the_current_key_gives_the_key_of_the_identity() {
        let dir = TempDir::new("export-current");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        let text = store.export(RootSlot::Current, Some(&pass())).unwrap();

        let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
        assert_eq!(imported.public(), *store.status().unwrap().current());
    }

    #[test]
    fn export_of_the_next_key_gives_the_key_that_the_record_commits_to() {
        let dir = TempDir::new("export-next");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        let text = store.export(RootSlot::Next, Some(&pass())).unwrap();

        let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();
        assert!(store.load_record().unwrap().commits_to(&imported.public()));
        assert_ne!(
            *text,
            *store.export(RootSlot::Current, Some(&pass())).unwrap()
        );
    }

    #[test]
    fn export_changes_nothing_on_disk() {
        let dir = TempDir::new("export-quiet");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);

        store.export(RootSlot::Current, Some(&pass())).unwrap();
        store.export(RootSlot::Next, Some(&pass())).unwrap();

        assert_eq!(contents(&store), before);
    }

    #[test]
    fn export_of_a_next_key_that_is_not_on_the_device_fails() {
        let dir = TempDir::new("export-no-next");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::NextNotOnDevice { dir } if *dir == store.dir),
            "{error}"
        );
        let text = store.export(RootSlot::Current, Some(&pass())).unwrap();
        let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
        assert_eq!(
            imported.public(),
            store.load_current(Some(&pass())).unwrap().public()
        );
    }

    #[test]
    fn export_without_an_identity_is_no_root() {
        let dir = TempDir::new("export-missing");
        let store = store(&dir);

        for slot in [RootSlot::Current, RootSlot::Next] {
            let error = store.export(slot, Some(&pass())).unwrap_err();

            assert!(matches!(error, Error::NoRoot { .. }), "{error}");
        }
        assert!(!store.dir.exists());
    }

    #[test]
    fn export_refuses_a_store_with_a_key_of_another_person() {
        let dir = TempDir::new("export-other");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        replace(
            &store,
            "current.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );
        let before = contents(&store);

        for slot in [RootSlot::Current, RootSlot::Next] {
            let error = store.export(slot, Some(&pass())).unwrap_err();

            assert!(
                matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
                "{error}"
            );
        }
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn export_does_not_give_a_next_key_of_another_person() {
        let dir = TempDir::new("export-other-next");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        replace(
            &store,
            "next.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn errors_of_export_show_no_secret() {
        let dir = TempDir::new("export-errors");
        let store = store(&dir);
        known(&store);
        let secret = hex(&[1; 32]);
        let backup = store
            .export(RootSlot::Current, Some(&pass()))
            .unwrap()
            .to_string();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

        for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
            assert!(!text.contains(&secret), "{text}");
            assert!(!text.contains(&backup), "{text}");
        }
    }

    fn exported(dir: &TempDir) -> (RootStore, PersonId, String, String) {
        let source = RootStore::cheap(&dir.file("source"));
        let id = source.init(&pass()).unwrap();
        let current = source
            .export(RootSlot::Current, Some(&pass()))
            .unwrap()
            .to_string();
        let next = source
            .export(RootSlot::Next, Some(&pass()))
            .unwrap()
            .to_string();
        (source, id, current, next)
    }

    fn typo(text: &str) -> String {
        let at = text.len() - 6;
        let other = if text[at..].starts_with('a') {
            'b'
        } else {
            'a'
        };
        format!("{}{other}{}", &text[..at], &text[at + 1..])
    }

    #[test]
    fn import_restores_the_exported_identity_in_an_empty_store() {
        let dir = TempDir::new("import");
        let (source, id, current, next) = exported(&dir);
        let store = store(&dir);

        let imported = store.import(&current, &next, None, &pass()).unwrap();

        assert_eq!(imported, id);
        let status = store.status().unwrap();
        assert_eq!(*status.person_id(), id);
        assert!(status.next_on_device());
        assert!(status.encrypted());
        assert_eq!(names(&store), names(&source));
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            source.load_current(Some(&pass())).unwrap().public()
        );
        assert_eq!(
            store.load_next(Some(&pass())).unwrap().public(),
            source.load_next(Some(&pass())).unwrap().public()
        );
        assert_eq!(
            read(store.dir.join("inception.record")).unwrap(),
            read(source.dir.join("inception.record")).unwrap()
        );
    }

    #[test]
    fn import_refuses_strings_that_changed_places_and_writes_nothing() {
        let dir = TempDir::new("import-swapped");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);

        let error = store.import(&next, &current, None, &pass()).unwrap_err();

        assert!(
            matches!(
                error,
                Error::WrongRootSlot {
                    expected: RootSlot::Current,
                    found: RootSlot::Next
                }
            ),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn import_refuses_a_mistyped_string_and_writes_nothing() {
        let dir = TempDir::new("import-typo");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);

        for (current, next) in [(typo(&current), next.clone()), (current, typo(&next))] {
            let error = store.import(&current, &next, None, &pass()).unwrap_err();

            assert!(matches!(error, Error::BackupChecksum), "{error}");
            assert!(!store.dir.exists());
        }
    }

    #[test]
    fn import_accepts_the_expected_person() {
        let dir = TempDir::new("import-expect");
        let (_, id, current, next) = exported(&dir);
        let store = store(&dir);

        assert_eq!(
            store.import(&current, &next, Some(&id), &pass()).unwrap(),
            id
        );
    }

    #[test]
    fn import_refuses_keys_of_another_person_and_writes_nothing() {
        let dir = TempDir::new("import-other");
        let (_, id, current, next) = exported(&dir);
        let other = record().person_id();
        let store = store(&dir);

        let error = store
            .import(&current, &next, Some(&other), &pass())
            .unwrap_err();

        assert!(
            matches!(&error, Error::PersonMismatch { expected, found }
                if *expected == other && *found == id),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn import_refuses_a_complete_identity_and_changes_nothing() {
        let dir = TempDir::new("import-complete");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);

        let error = store.import(&current, &next, None, &pass()).unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn import_refuses_an_unfinished_identity_and_changes_nothing() {
        let dir = TempDir::new("import-unfinished");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);
        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();
        let before = contents(&store);

        let error = store.import(&current, &next, None, &pass()).unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn errors_of_import_show_no_backup_string() {
        let dir = TempDir::new("import-errors");
        let (_, _, current, next) = exported(&dir);
        let other = record().person_id();
        let store = store(&dir);
        let mistyped = typo(&current);

        for error in [
            store.import(&next, &current, None, &pass()).unwrap_err(),
            store.import(&mistyped, &next, None, &pass()).unwrap_err(),
            store.import("tnk_short", &next, None, &pass()).unwrap_err(),
            store
                .import(&current, &next, Some(&other), &pass())
                .unwrap_err(),
        ] {
            for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
                for secret in [&current, &next, &mistyped] {
                    assert!(!text.contains(secret.as_str()), "{text}");
                }
                assert!(!text.contains("tnk_"), "{text}");
            }
        }
    }

    fn short() -> Passphrase {
        Passphrase::new("short".to_string())
    }

    fn other_pass() -> Passphrase {
        Passphrase::new("another horse battery".to_string())
    }

    #[test]
    fn a_new_identity_is_encrypted() {
        let dir = TempDir::new("encrypted");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        assert!(store.status().unwrap().encrypted());
        for name in ["current.key", "next.key"] {
            assert_eq!(read(store.dir.join(name)).unwrap()[0], 0x02, "{name}");
        }
    }

    #[test]
    fn a_new_identity_has_hybrid_keys() {
        let dir = TempDir::new("hybrid");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        let status = store.status().unwrap();

        assert_eq!(status.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_eq!(
            store.load_next(Some(&pass())).unwrap().public().algorithm(),
            RootAlgorithm::Ed25519MlDsa65
        );
        assert_eq!(read(store.dir.join("current.key")).unwrap().len(), 2118);
        assert_eq!(read(store.dir.join("next.key")).unwrap().len(), 2118);
        assert_eq!(
            read(store.dir.join("inception.record")).unwrap().len(),
            2021
        );
    }

    #[test]
    fn a_hybrid_identity_survives_export_and_import() {
        let dir = TempDir::new("hybrid-cycle");
        let (source, id, current, next) = exported(&dir);
        let store = store(&dir);

        let imported = store.import(&current, &next, None, &pass()).unwrap();

        assert_eq!(imported, id);
        assert_eq!(current.len(), 148);
        assert_eq!(
            store.status().unwrap().current(),
            source.status().unwrap().current()
        );
        assert_eq!(
            store.status().unwrap().current().algorithm(),
            RootAlgorithm::Ed25519MlDsa65
        );
    }

    #[test]
    fn keys_of_the_old_algorithm_import_and_stay_ed25519() {
        let dir = TempDir::new("old-cycle");
        let store = store(&dir);
        let current = RootKey::from_seed([1; 32]);
        let next = RootKey::from_seed([2; 32]);
        let id = InceptionRecord::new(&current.public(), &next.public()).person_id();

        let imported = store
            .import(
                &current.to_backup(RootSlot::Current),
                &next.to_backup(RootSlot::Next),
                Some(&id),
                &pass(),
            )
            .unwrap();

        assert_eq!(imported, id);
        assert_eq!(
            store.status().unwrap().current().algorithm(),
            RootAlgorithm::Ed25519
        );
        assert_eq!(read(store.dir.join("current.key")).unwrap().len(), 134);
        assert_eq!(
            *store.export(RootSlot::Current, Some(&pass())).unwrap(),
            *current.to_backup(RootSlot::Current)
        );
    }

    #[test]
    fn init_refuses_a_weak_passphrase_and_writes_nothing() {
        let dir = TempDir::new("init-weak");
        let store = store(&dir);

        let error = store.init(&short()).unwrap_err();

        assert!(
            matches!(error, Error::WeakPassphrase { min: 10 }),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn import_refuses_a_weak_passphrase_and_writes_nothing() {
        let dir = TempDir::new("import-weak");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);

        let error = store.import(&current, &next, None, &short()).unwrap_err();

        assert!(
            matches!(error, Error::WeakPassphrase { min: 10 }),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn a_store_with_a_short_passphrase_still_unlocks() {
        let dir = TempDir::new("short-unlocks");
        let store = store(&dir);
        let id = store
            .create(
                &RootKey::from_seed([1; 32]),
                &RootKey::from_seed([2; 32]),
                &short(),
            )
            .unwrap();

        assert_eq!(*store.status().unwrap().person_id(), id);
        assert_eq!(
            store.load_current(Some(&short())).unwrap().public(),
            RootKey::from_seed([1; 32]).public()
        );
        let text = store.export(RootSlot::Next, Some(&short())).unwrap();
        let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();
        assert_eq!(imported.public(), RootKey::from_seed([2; 32]).public());
    }

    #[test]
    fn a_wrong_passphrase_is_reported_as_such_and_changes_nothing() {
        let dir = TempDir::new("wrong-passphrase");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);

        for error in [
            store.load_current(Some(&other_pass())).unwrap_err(),
            store.load_next(Some(&other_pass())).unwrap_err(),
            store
                .export(RootSlot::Current, Some(&other_pass()))
                .unwrap_err(),
            store
                .export(RootSlot::Next, Some(&other_pass()))
                .unwrap_err(),
        ] {
            assert!(matches!(error, Error::WrongPassphrase), "{error}");
        }
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn an_encrypted_key_needs_a_passphrase() {
        let dir = TempDir::new("no-passphrase");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        for error in [
            store.load_current(None).unwrap_err(),
            store.load_next(None).unwrap_err(),
            store.export(RootSlot::Current, None).unwrap_err(),
        ] {
            assert!(matches!(error, Error::PassphraseRequired), "{error}");
        }
    }

    #[test]
    fn status_needs_no_passphrase_and_finds_an_encrypted_key_of_another_person() {
        let dir = TempDir::new("status-encrypted-other");
        for (name, own_passphrase) in [
            ("current.key", true),
            ("current.key", false),
            ("next.key", true),
        ] {
            let store = RootStore::cheap(&dir.file(&format!("{name}-{own_passphrase}")));
            store.init(&pass()).unwrap();
            let foreign = RootStore::cheap(&dir.file("foreign"));
            let passphrase = if own_passphrase { pass() } else { other_pass() };
            foreign
                .save_current(&RootKey::from_seed([9; 32]), &passphrase)
                .unwrap();
            replace(
                &store,
                name,
                &read(foreign.dir.join("current.key")).unwrap(),
            );
            std::fs::remove_dir_all(&foreign.dir).unwrap();

            let error = store.status().unwrap_err();

            assert!(
                matches!(&error, Error::RootMismatch { path } if *path == store.dir.join(name)),
                "{error}"
            );
        }
    }

    #[test]
    fn a_plain_store_of_an_older_version_works_without_a_passphrase() {
        let dir = TempDir::new("plain-store");
        let store = store(&dir);
        plain(&store, "current.key", &RootKey::from_seed([1; 32]));
        plain(&store, "next.key", &RootKey::from_seed([2; 32]));
        store.save_record(&record()).unwrap();

        let status = store.status().unwrap();

        assert_eq!(*status.person_id(), record().person_id());
        assert!(!status.encrypted());
        assert!(status.next_on_device());
        for passphrase in [None, Some(&pass())] {
            let text = store.export(RootSlot::Current, passphrase).unwrap();
            let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
            assert_eq!(imported.public(), RootKey::from_seed([1; 32]).public());
        }
    }

    #[test]
    fn a_store_with_one_plain_key_is_not_encrypted() {
        let dir = TempDir::new("mixed-store");
        for plain_name in ["current.key", "next.key"] {
            let store = RootStore::cheap(&dir.file(plain_name));
            let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
            if plain_name == "current.key" {
                plain(&store, "current.key", &current);
                store.save_next(&next, &pass()).unwrap();
            } else {
                store.save_current(&current, &pass()).unwrap();
                plain(&store, "next.key", &next);
            }
            store.save_record(&record()).unwrap();

            assert!(!store.status().unwrap().encrypted(), "{plain_name}");
        }
    }

    #[test]
    fn an_encrypted_store_without_the_next_key_is_encrypted() {
        let dir = TempDir::new("encrypted-no-next");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        assert!(store.status().unwrap().encrypted());
    }

    #[test]
    fn a_key_is_checked_against_the_record_after_it_is_decrypted() {
        let dir = TempDir::new("checked-after");
        let store = store(&dir);
        known(&store);
        let own = store.load_record().unwrap();
        let other = InceptionRecord::new(
            &RootKey::from_seed([7; 32]).public(),
            &RootKey::from_seed([8; 32]).public(),
        );

        for (slot, name) in [
            (RootSlot::Current, "current.key"),
            (RootSlot::Next, "next.key"),
        ] {
            assert!(
                store
                    .load_checked(slot, Some(&pass()), &own.clone().into())
                    .is_ok()
            );

            let error = store
                .load_checked(slot, Some(&pass()), &other.clone().into())
                .unwrap_err();

            assert!(
                matches!(&error, Error::RootMismatch { path } if *path == store.dir.join(name)),
                "{error}"
            );
        }
    }

    #[test]
    fn a_key_with_a_cost_out_of_range_is_a_broken_file_and_not_a_wrong_passphrase() {
        let dir = TempDir::new("cost-out-of-range");
        let cheap = store(&dir);
        cheap.init(&pass()).unwrap();
        let strict = RootStore::new(&cheap.dir);

        let error = strict.load_current(Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::InvalidRootSecret { path, .. } if *path == cheap.dir.join("current.key")),
            "{error}"
        );
        assert!(
            report(&error).contains("out of range"),
            "{}",
            report(&error)
        );
        assert!(strict.status().is_ok());
    }

    #[test]
    fn a_broken_encrypted_key_file_is_reported_with_its_path() {
        let dir = TempDir::new("encrypted-broken");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let mut bytes = read(store.dir.join("current.key")).unwrap();
        bytes.truncate(100);
        replace(&store, "current.key", &bytes);

        for error in [
            store.status().unwrap_err(),
            store.load_current(Some(&pass())).unwrap_err(),
        ] {
            assert!(
                matches!(&error, Error::InvalidRootSecret { path, .. } if *path == store.dir.join("current.key")),
                "{error}"
            );
            assert!(
                report(&error).contains("wrong length"),
                "{}",
                report(&error)
            );
        }
    }

    #[test]
    fn errors_of_a_locked_store_show_no_passphrase() {
        let dir = TempDir::new("passphrase-errors");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        for error in [
            store.load_current(Some(&other_pass())).unwrap_err(),
            store.load_current(None).unwrap_err(),
            store.init(&short()).unwrap_err(),
        ] {
            let text = format!("{error} {error:?} {}", report(&error));

            for secret in ["correct horse", "another horse", "short"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }

    #[test]
    fn file_errors_do_not_speak_of_a_key() {
        let dir = TempDir::new("file-errors");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::cheap(&blocker.join("root"));

        for error in [
            store.status().unwrap_err(),
            store.save_record(&record()).unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. })
                    || (cfg!(windows) && matches!(error, Error::NoRoot { .. })),
                "{error}"
            );
            assert!(!error.to_string().contains("key"), "{error}");
        }
    }

    #[test]
    fn the_record_round_trips() {
        let dir = TempDir::new("record");
        let store = store(&dir);
        let record = record();

        store.save_record(&record).unwrap();

        assert_eq!(store.load_record().unwrap(), record);
        assert_eq!(
            read(store.dir.join("inception.record")).unwrap(),
            record.to_canonical_bytes()
        );
        assert_eq!(names(&store), ["inception.record"]);
    }

    #[test]
    fn a_missing_record_is_reported_with_its_path() {
        let dir = TempDir::new("record-missing");
        let store = store(&dir);

        let error = store.load_record().unwrap_err();

        assert!(
            matches!(&error, Error::RecordMissing { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
    }

    #[test]
    fn a_second_save_of_the_record_is_refused_and_changes_nothing() {
        let dir = TempDir::new("record-twice");
        let store = store(&dir);
        let first = record();
        store.save_record(&first).unwrap();
        let other = InceptionRecord::new(
            &RootKey::from_seed([3; 32]).public(),
            &RootKey::from_seed([4; 32]).public(),
        );

        let error = store.save_record(&other).unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(store.load_record().unwrap(), first);
        assert_eq!(names(&store), ["inception.record"]);
    }

    #[test]
    fn a_broken_record_is_rejected() {
        let dir = TempDir::new("record-broken");
        let store = store(&dir);
        store.save_record(&record()).unwrap();
        let path = store.dir.join("inception.record");
        let mut bytes = read(&path).unwrap();
        bytes[0] = 0x02;
        std::fs::remove_file(&path).unwrap();
        write(&path, &bytes).unwrap();

        let error = store.load_record().unwrap_err();

        assert!(
            matches!(&error, Error::InvalidRecord { path: reported, .. } if *reported == path),
            "{error}"
        );
        assert!(
            report(&error).contains("unknown record version 0x02"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_record_that_is_too_large_is_rejected() {
        let dir = TempDir::new("record-large");
        let store = store(&dir);
        std::fs::create_dir_all(&store.dir).unwrap();
        write(store.dir.join("inception.record"), vec![1u8; 5000]).unwrap();

        let error = store.load_record().unwrap_err();

        assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
    }

    fn store(dir: &TempDir) -> RootStore {
        RootStore::cheap(&dir.file("root"))
    }

    fn names(store: &RootStore) -> Vec<String> {
        let mut names: Vec<String> = read_dir(&store.dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn new_touches_nothing_on_disk() {
        let dir = TempDir::new("store-new");

        let store = store(&dir);

        assert!(!store.dir.exists());
    }

    #[test]
    fn the_current_key_round_trips() {
        let dir = TempDir::new("store-current");
        let store = store(&dir);
        let key = RootKey::from_seed([1; 32]);

        store.save_current(&key, &pass()).unwrap();

        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            key.public()
        );
    }

    #[test]
    fn the_next_key_round_trips() {
        let dir = TempDir::new("store-next");
        let store = store(&dir);
        let key = RootKey::from_seed([2; 32]);

        store.save_next(&key, &pass()).unwrap();

        assert_eq!(
            store.load_next(Some(&pass())).unwrap().public(),
            key.public()
        );
    }

    #[test]
    fn a_generated_key_round_trips() {
        let dir = TempDir::new("store-generated");
        let store = store(&dir);
        let key = RootKey::generate().unwrap();

        store.save_current(&key, &pass()).unwrap();

        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            key.public()
        );
    }

    #[test]
    fn saving_the_current_key_does_not_create_the_next_key() {
        let dir = TempDir::new("store-only-current");
        let store = store(&dir);

        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();

        assert_eq!(names(&store), ["current.key"]);
        let error = store.load_next(Some(&pass())).unwrap_err();
        assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
    }

    #[test]
    fn saving_the_next_key_does_not_create_the_current_key() {
        let dir = TempDir::new("store-only-next");
        let store = store(&dir);

        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();

        assert_eq!(names(&store), ["next.key"]);
        let error = store.load_current(Some(&pass())).unwrap_err();
        assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
    }

    #[test]
    fn current_and_next_are_separate_files() {
        let dir = TempDir::new("store-both");
        let store = store(&dir);
        let current = RootKey::from_seed([1; 32]);
        let next = RootKey::from_seed([2; 32]);

        store.save_current(&current, &pass()).unwrap();
        store.save_next(&next, &pass()).unwrap();

        assert_eq!(names(&store), ["current.key", "next.key"]);
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            current.public()
        );
        assert_eq!(
            store.load_next(Some(&pass())).unwrap().public(),
            next.public()
        );
    }

    #[test]
    fn a_second_save_of_the_current_key_is_refused_and_changes_nothing() {
        let dir = TempDir::new("store-twice-current");
        let store = store(&dir);
        let first = RootKey::from_seed([1; 32]);
        store.save_current(&first, &pass()).unwrap();
        let before = read(store.dir.join("current.key")).unwrap();

        let error = store
            .save_current(&RootKey::from_seed([3; 32]), &pass())
            .unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(read(store.dir.join("current.key")).unwrap(), before);
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            first.public()
        );
        assert_eq!(names(&store), ["current.key"]);
    }

    #[test]
    fn a_second_save_of_the_next_key_is_refused_and_changes_nothing() {
        let dir = TempDir::new("store-twice-next");
        let store = store(&dir);
        let first = RootKey::from_seed([2; 32]);
        store.save_next(&first, &pass()).unwrap();

        let error = store
            .save_next(&RootKey::from_seed([3; 32]), &pass())
            .unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
        assert_eq!(
            store.load_next(Some(&pass())).unwrap().public(),
            first.public()
        );
        assert_eq!(names(&store), ["next.key"]);
    }

    #[test]
    fn no_temporary_file_is_left_after_a_save() {
        let dir = TempDir::new("store-tmp");
        let store = store(&dir);

        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();
        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();

        assert_eq!(names(&store), ["current.key", "next.key"]);
    }

    #[test]
    fn a_missing_key_file_is_reported_with_its_path() {
        let dir = TempDir::new("store-missing");
        let store = store(&dir);

        let error = store.load_current(Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn a_saved_key_file_is_encrypted() {
        let dir = TempDir::new("store-layout");
        let store = store(&dir);

        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();

        let bytes = read(store.dir.join("current.key")).unwrap();
        assert_eq!(bytes.len(), 134);
        assert_eq!(bytes[0], 0x02);
        assert!(!bytes.windows(8).any(|window| window == [1; 8]));
    }

    #[test]
    fn a_plain_key_file_of_an_older_store_still_loads() {
        let dir = TempDir::new("store-plain");
        let store = store(&dir);
        let key = RootKey::from_seed([1; 32]);
        plain(&store, "current.key", &key);

        let mut expected = vec![0x01, 0x01];
        expected.extend_from_slice(&[1; 32]);
        assert_eq!(read(store.dir.join("current.key")).unwrap(), expected);
        assert_eq!(store.load_current(None).unwrap().public(), key.public());
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            key.public()
        );
    }

    fn broken(name: &str, change: impl FnOnce(&mut Vec<u8>)) -> Error {
        let dir = TempDir::new(name);
        let store = store(&dir);
        plain(&store, "current.key", &RootKey::from_seed([1; 32]));
        let path = store.dir.join("current.key");
        let mut bytes = read(&path).unwrap();
        change(&mut bytes);
        std::fs::remove_file(&path).unwrap();
        write(&path, &bytes).unwrap();

        let error = store.load_current(None).unwrap_err();

        assert!(
            matches!(&error, Error::InvalidRootSecret { path: reported, .. } if *reported == path),
            "{error}"
        );
        error
    }

    #[test]
    fn a_truncated_key_file_is_rejected() {
        let error = broken("store-truncated", |bytes| bytes.truncate(33));

        assert!(
            report(&error).contains("wrong length"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn an_empty_key_file_is_rejected() {
        broken("store-empty", |bytes| bytes.clear());
    }

    #[test]
    fn a_key_file_with_an_extra_byte_is_rejected() {
        broken("store-extra", |bytes| bytes.push(0));
    }

    #[test]
    fn a_key_file_with_an_unknown_format_is_rejected() {
        let error = broken("store-format", |bytes| bytes[0] = 0x03);

        assert!(
            report(&error).contains("unknown root secret format 0x03"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_key_file_with_an_unknown_algorithm_is_rejected() {
        let error = broken("store-algorithm", |bytes| bytes[1] = 0x03);

        assert!(
            report(&error).contains("unknown root key algorithm 0x03"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_key_file_that_is_too_large_is_rejected() {
        broken("store-large", |bytes| bytes.resize(5000, 0));
    }

    #[test]
    fn a_broken_key_file_is_reported_without_its_bytes() {
        let error = broken("store-quiet", |bytes| bytes.push(0));
        let secret = hex(&[1; 32]);

        let text = format!("{} {error:?}", report(&error));

        assert!(!text.contains(&secret), "{text}");
    }

    #[test]
    fn a_directory_in_place_of_the_key_file_is_a_read_error() {
        let dir = TempDir::new("store-dir");
        let store = store(&dir);
        std::fs::create_dir_all(store.dir.join("current.key")).unwrap();

        let error = store.load_current(Some(&pass())).unwrap_err();

        assert!(matches!(error, Error::ReadFile { .. }), "{error}");
    }

    #[test]
    fn a_store_that_cannot_be_created_is_a_write_error() {
        let dir = TempDir::new("store-blocked");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::cheap(&blocker.join("root"));

        let error = store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap_err();

        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
    }

    #[test]
    fn a_file_in_place_of_the_store_directory_is_a_write_error_and_not_an_existing_key() {
        let dir = TempDir::new("store-file");
        let store = store(&dir);
        write(&store.dir, b"file").unwrap();

        let error = store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap_err();

        assert!(
            matches!(&error, Error::WriteFile { path, .. } if *path == store.dir),
            "{error}"
        );
        assert_eq!(read(&store.dir).unwrap(), b"file");
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_for_the_owner_only_and_so_is_the_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("store-modes");
        let store = store(&dir);
        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();
        store
            .save_next(&RootKey::from_seed([2; 32]), &pass())
            .unwrap();

        let mode = |name: &str| {
            std::fs::metadata(store.dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };

        assert_eq!(mode(""), 0o700);
        assert_eq!(mode("current.key"), 0o600);
        assert_eq!(mode("next.key"), 0o600);
    }

    fn node() -> NodeId {
        NodeId::new(iroh::SecretKey::from_bytes(&[4; 32]).public())
    }

    fn issue(
        store: &RootStore,
        role: DeviceRole,
        passphrase: Option<&Passphrase>,
    ) -> crate::error::Result<DeviceProof> {
        store.issue_device(
            node(),
            role,
            "laptop".parse().unwrap(),
            1_765_000_000,
            passphrase,
        )
    }

    #[test]
    fn issue_device_from_an_encrypted_store_gives_a_proof_that_verifies() {
        let dir = TempDir::new("issue");
        let store = store(&dir);
        let id = store.init(&pass()).unwrap();
        let before = contents(&store);

        let limited = DeviceRole::Limited(DeviceActions::none());
        let proof = issue(&store, limited.clone(), Some(&pass())).unwrap();

        proof.verify().unwrap();
        assert_eq!(*proof.log(), store.load_record().unwrap().into());
        assert_eq!(proof.cert().person_id(), id);
        assert_eq!(
            proof.cert().person_id(),
            *store.status().unwrap().person_id()
        );
        assert_eq!(proof.cert().node(), node());
        assert_eq!(*proof.cert().role(), limited);
        assert_eq!(proof.cert().name().as_str(), "laptop");
        assert_eq!(proof.cert().issued_at(), 1_765_000_000);
        assert_eq!(proof.cert().root_seq(), 0);
        let mut after = contents(&store);
        after.retain(|(name, _)| name != "devices.list");
        assert_eq!(after, before);
    }

    #[test]
    fn a_store_admits_each_device_that_is_not_revoked() {
        let dir = TempDir::new("admits");
        let store = store(&dir);
        known(&store);

        store.admits(device(4)).unwrap();
        store.revoke(device(4), own(), Some(&pass())).unwrap();

        let error = store.admits(device(4)).unwrap_err();
        assert!(
            matches!(error, Error::DeviceIsRevoked { node } if node == device(4)),
            "{error}"
        );
        store.admits(device(5)).unwrap();
    }

    fn sign(store: &RootStore, seed: u8) -> DeviceProof {
        store
            .sign_device(
                device(seed),
                DeviceRole::Limited(DeviceActions::none()),
                "tablet".parse().unwrap(),
                1_765_000_009,
                Some(&pass()),
            )
            .unwrap()
    }

    #[test]
    fn a_signed_device_comes_into_the_registry_only_when_it_is_recorded() {
        let dir = TempDir::new("record");
        let store = store(&dir);
        known(&store);
        let before = contents(&store);

        let proof = sign(&store, 4);

        proof.verify().unwrap();
        assert_eq!(contents(&store), before);
        assert!(store.devices().unwrap().is_empty());
        assert!(store.record_device(&proof).unwrap());
        assert!(!store.record_device(&proof).unwrap());
        let devices = store.devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].node(), device(4));
        assert_eq!(devices[0].name().as_str(), "tablet");
        assert_eq!(
            *devices[0].role(),
            DeviceRole::Limited(DeviceActions::none())
        );
        assert_eq!(devices[0].issued_at(), 1_765_000_009);
    }

    #[test]
    fn a_revoked_a_foreign_and_an_outdated_certificate_are_not_recorded() {
        let dir = TempDir::new("record-refused");
        let store = store(&dir);
        known(&store);
        let other_dir = TempDir::new("record-other");
        let other = super::RootStore::with_small_recovery(&other_dir.file("root"));
        other.init(&pass()).unwrap();

        let revoked = sign(&store, 5);
        store.revoke(device(5), own(), Some(&pass())).unwrap();
        let error = store.record_device(&revoked).unwrap_err();
        assert!(
            matches!(error, Error::DeviceIsRevoked { node } if node == device(5)),
            "{error}"
        );

        let error = store.record_device(&sign(&other, 6)).unwrap_err();
        assert!(
            matches!(error, Error::NotOfCurrentRoot { node } if node == device(6)),
            "{error}"
        );

        let outdated = sign(&store, 7);
        store.rotate(own(), 1_765_000_100, &pass()).unwrap();
        let error = store.record_device(&outdated).unwrap_err();
        assert!(
            matches!(error, Error::NotOfCurrentRoot { node } if node == device(7)),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the certificate of {} was not issued with the current root key of this store",
                device(7)
            )
        );
        assert!(store.devices().unwrap().is_empty());
        assert!(store.record_device(&sign(&store, 7)).unwrap());
    }

    fn machine(dir: &TempDir) -> (crate::Locations, crate::NodeId) {
        let locations = crate::Locations {
            key_file: dir.file("node.key"),
            root_dir: dir.file("root"),
        };
        let node = crate::Identity::load_or_create(&locations.key_file)
            .unwrap()
            .id();
        (locations, node)
    }

    #[test]
    fn a_reset_leaves_a_new_key_and_none_of_the_files_of_the_device() {
        let dir = TempDir::new("reset-device");
        let (locations, node) = machine(&dir);
        let store = store(&dir);
        known(&store);
        store
            .own_device(
                node,
                &locations.proof_file(),
                "desktop".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap();
        for file in [locations.bundle_file(), locations.share_file()] {
            std::fs::write(file, b"left over").unwrap();
        }

        let reset = locations.reset_device().unwrap();

        assert_eq!(reset.old_node(), Some(node));
        assert_ne!(reset.new_node(), node);
        let loaded = crate::Identity::load_or_create(&locations.key_file).unwrap();
        assert_eq!(loaded.id(), reset.new_node());
        for file in [
            locations.proof_file(),
            locations.revocation_file(),
            locations.bundle_file(),
            locations.share_file(),
        ] {
            assert!(!file.exists(), "{}", file.display());
        }
        assert_eq!(store.devices().unwrap().len(), 1);
    }

    #[test]
    fn a_machine_keeps_a_list_only_next_to_a_proof_of_its_own_node() {
        let dir = TempDir::new("keep-list");
        let (locations, node) = machine(&dir);
        let store = store(&dir);
        known(&store);
        let list = store.revoke(device(4), node, Some(&pass())).unwrap();

        assert!(!locations.keep_list(&list, node).unwrap());
        assert_eq!(locations.seed_list(&store, node).unwrap(), None);
        assert_eq!(
            locations.catch_up(&store, node).unwrap(),
            crate::CaughtUp::default()
        );
        assert!(!locations.revocation_file().exists());

        store
            .own_device(
                node,
                &locations.proof_file(),
                "desktop".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap();
        let caught = locations.catch_up(&store, node).unwrap();

        assert!(!caught.proof_replaced);
        assert_eq!(caught.list, Some(list.clone()));
        assert_eq!(
            RevocationList::load(&locations.revocation_file()).unwrap(),
            list
        );
        assert_eq!(
            locations.catch_up(&store, node).unwrap(),
            crate::CaughtUp::default()
        );
    }

    fn config_of(locations: &crate::Locations) -> crate::error::Result<crate::NodeConfig> {
        locations.node_config(
            crate::Identity::load_or_create(&locations.key_file).unwrap(),
            crate::Discovery::Local(crate::LocalDirectory::new()),
        )
    }

    #[test]
    fn the_node_config_of_a_machine_with_a_key_alone_has_no_proof_and_names_its_files() {
        let dir = TempDir::new("config-bare");
        let (locations, _) = machine(&dir);

        let config = config_of(&locations).unwrap();

        assert!(config.proof.is_none() && config.revocation.is_none() && config.bundle.is_none());
        assert_eq!(config.port, None);
        assert_eq!(config.proof_file, Some(dir.file("node.proof")));
        assert_eq!(config.revocation_file, Some(dir.file("node.revoked")));
        assert_eq!(config.bundle_file, Some(dir.file("node.bundle")));
        assert_eq!(config.share_file, Some(dir.file("node.share")));
        assert_eq!(
            config.pending_shares,
            Some(dir.file("root").join("pending-shares"))
        );
    }

    #[test]
    fn the_node_config_takes_the_proof_and_the_checked_list_of_the_machine() {
        let dir = TempDir::new("config-proof");
        let (locations, node) = machine(&dir);
        let store = RootStore::cheap(&locations.root_dir);
        store.init(&pass()).unwrap();
        let proof = store
            .own_device(
                node,
                &locations.proof_file(),
                "desk".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap();
        let list = store.revoke(device(4), node, Some(&pass())).unwrap();
        list.store(&locations.revocation_file()).unwrap();

        let config = config_of(&locations).unwrap();

        assert_eq!(config.proof, proof);
        assert_eq!(config.revocation, Some(list));
    }

    #[test]
    fn the_node_config_refuses_a_machine_that_its_list_revokes() {
        let dir = TempDir::new("config-revoked");
        let (locations, node) = machine(&dir);
        let store = RootStore::cheap(&locations.root_dir);
        store.init(&pass()).unwrap();
        store
            .own_device(
                node,
                &locations.proof_file(),
                "desk".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap();
        let list = store.revoke(node, device(9), Some(&pass())).unwrap();
        list.store(&locations.revocation_file()).unwrap();

        let error = config_of(&locations).unwrap_err();

        assert!(matches!(error, Error::ThisDeviceIsRevoked), "{error}");
    }

    #[test]
    fn the_node_config_refuses_a_list_without_a_proof_and_a_proof_of_another_node() {
        let dir = TempDir::new("config-refused");
        let (locations, _) = machine(&dir);
        let store = RootStore::cheap(&locations.root_dir);
        store.init(&pass()).unwrap();
        let list = store.revoke(device(4), device(9), Some(&pass())).unwrap();
        list.store(&locations.revocation_file()).unwrap();

        let alone = config_of(&locations).unwrap_err();
        assert!(
            matches!(&alone, Error::ListWithoutProof { path } if *path == dir.file("node.revoked")),
            "{alone}"
        );

        store
            .issue_device(
                device(5),
                DeviceRole::Full,
                "other".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap()
            .save(&locations.proof_file())
            .unwrap();
        let foreign = config_of(&locations).unwrap_err();
        let Error::NodeFile { path, source } = &foreign else {
            panic!("{foreign}");
        };
        assert_eq!(*path, dir.file("node.proof"));
        assert!(
            matches!(**source, Error::ProofForAnotherDevice { found, .. } if found == device(5)),
            "{source}"
        );
        assert!(
            foreign
                .to_string()
                .starts_with(&format!("{}: ", path.display()))
        );
    }

    #[test]
    fn own_device_issues_a_full_proof_for_this_machine_and_stores_it() {
        let dir = TempDir::new("own-device");
        let store = store(&dir);
        let id = store.init(&pass()).unwrap();
        let file = dir.file("node.proof");

        let proof = store
            .own_device(
                node(),
                &file,
                "desk".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap()
            .unwrap();

        assert_eq!(DeviceProof::load(&file).unwrap(), proof);
        assert_eq!(proof.cert().person_id(), id);
        assert_eq!(proof.cert().node(), node());
        assert_eq!(*proof.cert().role(), DeviceRole::Full);
        assert_eq!(proof.cert().name().as_str(), "desk");
        assert_eq!(store.devices().unwrap().len(), 1);
    }

    #[test]
    fn own_device_keeps_a_proof_that_this_machine_already_has() {
        let dir = TempDir::new("own-device-twice");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let file = dir.file("node.proof");
        let own = |name: &str| {
            store.own_device(node(), &file, name.parse().unwrap(), 1_765_000_000, None)
        };
        store
            .own_device(
                node(),
                &file,
                "desk".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
            .unwrap();
        let before = (read(&file).unwrap(), contents(&store));

        assert!(own("other name").unwrap().is_none());

        assert_eq!((read(&file).unwrap(), contents(&store)), before);
    }

    #[test]
    fn own_device_refuses_the_proof_of_another_person_and_of_another_node() {
        let dir = TempDir::new("own-device-foreign");
        let store = store(&dir);
        let id = store.init(&pass()).unwrap();
        let other_dir = TempDir::new("own-device-foreign-other");
        let other = RootStore::cheap(&other_dir.file("root"));
        let other_id = other.init(&pass()).unwrap();
        let foreign = dir.file("foreign.proof");
        issue(&other, DeviceRole::Full, Some(&pass()))
            .unwrap()
            .save(&foreign)
            .unwrap();
        let elsewhere = dir.file("elsewhere.proof");
        issue_as(&store, 9, "phone", DeviceRole::Full, 1_765_000_000)
            .save(&elsewhere)
            .unwrap();
        let before = contents(&store);
        let own = |file| {
            store.own_device(
                node(),
                file,
                "desk".parse().unwrap(),
                1_765_000_000,
                Some(&pass()),
            )
        };

        assert!(matches!(
            own(&foreign),
            Err(Error::ProofOfAnotherPerson { expected, found }) if expected == id && found == other_id
        ));
        assert!(matches!(
            own(&elsewhere),
            Err(Error::ProofForAnotherDevice { expected, found })
                if expected == node() && found == device(9)
        ));
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn own_device_without_the_passphrase_or_with_a_damaged_proof_writes_nothing() {
        let dir = TempDir::new("own-device-refused");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let file = dir.file("node.proof");
        let before = contents(&store);
        let own = |passphrase| {
            store.own_device(
                node(),
                &file,
                "desk".parse().unwrap(),
                1_765_000_000,
                passphrase,
            )
        };

        assert!(matches!(own(None), Err(Error::PassphraseRequired)));
        assert!(!file.exists());
        write(&file, b"broken").unwrap();
        assert!(matches!(
            own(Some(&pass())),
            Err(Error::InvalidDeviceProof(_))
        ));

        assert_eq!(read(&file).unwrap(), b"broken");
        assert_eq!(contents(&store), before);
    }

    fn issue_as(store: &RootStore, seed: u8, name: &str, role: DeviceRole, at: u64) -> DeviceProof {
        store
            .issue_device(device(seed), role, name.parse().unwrap(), at, Some(&pass()))
            .unwrap()
    }

    fn devices_file(store: &RootStore) -> std::path::PathBuf {
        store.dir.join("devices.list")
    }

    #[test]
    fn the_registry_lists_the_issued_devices_in_the_order_of_issue() {
        let dir = TempDir::new("devices");
        let store = store(&dir);
        known(&store);
        let limited = DeviceRole::Limited(DeviceActions::none());
        assert_eq!(store.devices().unwrap(), []);
        assert!(!devices_file(&store).exists());

        issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
        issue_as(&store, 5, "phone", limited.clone(), 1_765_000_500);
        issue_as(&store, 4, "laptop two", DeviceRole::Full, 1_765_000_900);

        let devices = store.devices().unwrap();
        let fields: Vec<_> = devices
            .iter()
            .map(|entry| {
                (
                    entry.node(),
                    entry.name().as_str(),
                    entry.role().clone(),
                    entry.issued_at(),
                )
            })
            .collect();
        assert_eq!(
            fields,
            [
                (device(4), "laptop", DeviceRole::Full, 1_765_000_000),
                (device(5), "phone", limited, 1_765_000_500),
                (device(4), "laptop two", DeviceRole::Full, 1_765_000_900),
            ]
        );
        assert_eq!(
            read(devices_file(&store)).unwrap(),
            crate::issued::encode(&devices)
        );
        assert!(!names(&store).iter().any(|name| name.ends_with(".tmp")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(devices_file(&store))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn the_registry_needs_an_identity() {
        let dir = TempDir::new("devices-no-root");
        let error = store(&dir).devices().unwrap_err();

        assert!(matches!(error, Error::NoRoot { .. }), "{error}");
    }

    #[test]
    fn an_issue_that_fails_adds_no_device() {
        let dir = TempDir::new("devices-failed");
        let store = store(&dir);
        known(&store);
        issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
        let before = contents(&store);
        let wrong = Passphrase::new("another horse battery".to_string());

        let error = store
            .issue_device(
                device(5),
                DeviceRole::Full,
                "phone".parse().unwrap(),
                1_765_000_001,
                Some(&wrong),
            )
            .unwrap_err();

        assert!(matches!(error, Error::WrongPassphrase), "{error}");
        assert_eq!(contents(&store), before);
        assert_eq!(store.devices().unwrap().len(), 1);
    }

    #[test]
    fn a_revoked_device_gets_no_certificate_and_no_passphrase_is_needed_to_refuse_it() {
        let dir = TempDir::new("issue-revoked");
        let store = store(&dir);
        known(&store);
        store.revoke(device(4), own(), Some(&pass())).unwrap();
        let before = contents(&store);
        let attempt = |passphrase: Option<&Passphrase>| {
            store
                .issue_device(
                    device(4),
                    DeviceRole::Full,
                    "laptop".parse().unwrap(),
                    1_765_000_000,
                    passphrase,
                )
                .unwrap_err()
        };

        for error in [attempt(None), attempt(Some(&pass()))] {
            assert!(
                matches!(&error, Error::DeviceIsRevoked { node } if *node == device(4)),
                "{error}"
            );
            assert_eq!(
                error.to_string(),
                format!("the device {} is revoked", device(4).short())
            );
        }
        assert_eq!(contents(&store), before);
        assert_eq!(store.devices().unwrap(), []);
        issue_as(&store, 5, "phone", DeviceRole::Full, 1_765_000_000);
    }

    #[test]
    fn a_broken_revocation_list_stops_the_issue() {
        let dir = TempDir::new("issue-broken-list");
        let store = store(&dir);
        known(&store);
        write(revoked_file(&store), b"broken").unwrap();
        let before = contents(&store);

        let error = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

        assert!(
            matches!(error, Error::InvalidRevocationFile { .. }),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn a_broken_registry_is_an_error_and_is_never_replaced() {
        let dir = TempDir::new("devices-broken");
        let store = store(&dir);
        known(&store);
        issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
        let mut bytes = read(devices_file(&store)).unwrap();
        bytes[0] = 0x09;
        write(devices_file(&store), &bytes).unwrap();
        let before = contents(&store);

        let listed = store.devices().unwrap_err();
        let issued = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

        for error in [listed, issued] {
            assert!(
                matches!(
                    &error,
                    Error::InvalidDevicesFile { path, reason }
                        if *path == devices_file(&store) && *reason == "the version is not known"
                ),
                "{error}"
            );
        }
        assert_eq!(contents(&store), before);

        write(
            devices_file(&store),
            vec![0u8; crate::issued::MAX_BYTES as usize + 1],
        )
        .unwrap();
        let large = store.devices().unwrap_err();
        assert!(
            matches!(
                large,
                Error::InvalidDevicesFile {
                    reason: "the file is too large",
                    ..
                }
            ),
            "{large}"
        );
    }

    #[test]
    fn an_issue_changes_nothing_while_the_temporary_file_of_the_registry_exists() {
        let dir = TempDir::new("devices-busy");
        let store = store(&dir);
        known(&store);
        let tmp = store.dir.join("devices.list.tmp");
        write(&tmp, b"left over").unwrap();
        let before = contents(&store);

        let error = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::DevicesBusy { path } if *path == tmp),
            "{error}"
        );
        assert_eq!(contents(&store), before);
        assert_eq!(store.devices().unwrap(), []);
    }

    #[test]
    fn a_full_registry_takes_no_more_devices() {
        let dir = TempDir::new("devices-full");
        let store = store(&dir);
        known(&store);
        let entry = IssuedDevice::new(
            device(4),
            DeviceRole::Full,
            1_765_000_000,
            "laptop".parse().unwrap(),
        );
        let fill = |count: usize| {
            write(
                devices_file(&store),
                crate::issued::encode(&vec![entry.clone(); count]),
            )
            .unwrap();
        };

        fill(MAX_DEVICES);
        let before = contents(&store);
        let error = issue(&store, DeviceRole::Full, None).unwrap_err();
        assert!(matches!(error, Error::DevicesFull), "{error}");
        assert_eq!(contents(&store), before);

        fill(MAX_DEVICES - 1);
        issue(&store, DeviceRole::Full, Some(&pass())).unwrap();
        assert_eq!(store.devices().unwrap().len(), MAX_DEVICES);
    }

    #[test]
    fn issue_device_with_a_wrong_passphrase_fails_and_writes_nothing() {
        let dir = TempDir::new("issue-wrong");
        let store = store(&dir);
        store.init(&pass()).unwrap();
        let before = contents(&store);
        let wrong = Passphrase::new("correct horse batterz".to_string());

        let error = issue(&store, DeviceRole::Full, Some(&wrong)).unwrap_err();

        assert!(matches!(error, Error::WrongPassphrase), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn issue_device_from_an_encrypted_store_needs_a_passphrase() {
        let dir = TempDir::new("issue-locked");
        let store = store(&dir);
        store.init(&pass()).unwrap();

        let error = issue(&store, DeviceRole::Full, None).unwrap_err();

        assert!(matches!(error, Error::PassphraseRequired), "{error}");
    }

    #[test]
    fn issue_device_from_a_plain_store_needs_no_passphrase() {
        let dir = TempDir::new("issue-plain");
        let store = store(&dir);
        plain(&store, "current.key", &RootKey::from_seed([1; 32]));
        plain(&store, "next.key", &RootKey::from_seed([2; 32]));
        store.save_record(&record()).unwrap();

        let proof = issue(&store, DeviceRole::Full, None).unwrap();

        proof.verify().unwrap();
        assert_eq!(*proof.log(), record().into());
        assert_eq!(*proof.cert().role(), DeviceRole::Full);
    }

    #[test]
    fn issue_device_runs_the_checks_of_status_first() {
        let dir = TempDir::new("issue-status");
        let empty = RootStore::cheap(&dir.file("empty"));
        let mixed = store(&dir);
        known(&mixed);
        std::fs::remove_file(mixed.dir.join("next.key")).unwrap();
        mixed
            .save_next(&RootKey::from_seed([9; 32]), &pass())
            .unwrap();

        let error = issue(&empty, DeviceRole::Full, Some(&pass())).unwrap_err();
        assert!(matches!(error, Error::NoRoot { .. }), "{error}");

        let error = issue(&mixed, DeviceRole::Full, Some(&pass())).unwrap_err();
        assert!(
            matches!(&error, Error::RootMismatch { path } if path.ends_with("next.key")),
            "{error}"
        );
    }

    #[test]
    fn issue_device_refuses_a_current_key_of_another_person() {
        let dir = TempDir::new("issue-foreign");
        let store = store(&dir);
        plain(&store, "current.key", &RootKey::from_seed([9; 32]));
        store.save_record(&record()).unwrap();

        let error = issue(&store, DeviceRole::Full, None).unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if path.ends_with("current.key")),
            "{error}"
        );
    }

    #[test]
    fn debug_output_shows_the_directory_and_no_secret() {
        let dir = TempDir::new("store-debug");
        let store = store(&dir);
        store
            .save_current(&RootKey::from_seed([1; 32]), &pass())
            .unwrap();

        let text = format!("{store:?}");

        assert!(text.contains("root"), "{text}");
        assert!(!text.contains(&hex(&[1; 32])), "{text}");
        assert!(!text.contains("[1, 1, 1"), "{text}");
    }

    fn revoked_file(store: &RootStore) -> std::path::PathBuf {
        store.dir.join("revoked.list")
    }

    fn own() -> NodeId {
        device(9)
    }

    #[test]
    fn two_revoked_devices_give_the_versions_1_and_2_and_a_list_with_both() {
        let dir = TempDir::new("revoke-two");
        let store = store(&dir);
        known(&store);
        assert_eq!(store.revocation_list().unwrap(), None);

        let first = store.revoke(device(4), own(), Some(&pass())).unwrap();
        let second = store.revoke(device(5), own(), Some(&pass())).unwrap();

        assert_eq!(first.version(), 1);
        assert_eq!(first.nodes(), [device(4)]);
        assert_eq!(second.version(), 2);
        assert!(second.contains(&device(4)) && second.contains(&device(5)));
        assert_eq!(second.nodes().len(), 2);
        assert!(second.is_newer_than(&first));
        second.verify(&record().into()).unwrap();
        assert_eq!(store.revocation_list().unwrap(), Some(second.clone()));
        assert_eq!(
            read(revoked_file(&store)).unwrap(),
            second.to_canonical_bytes()
        );
        assert_eq!(
            names(&store),
            [
                "current.key",
                "inception.record",
                "key.log",
                "next.key",
                "revoked.list"
            ]
        );
    }

    #[test]
    fn a_wrong_or_missing_passphrase_revokes_nothing() {
        let dir = TempDir::new("revoke-wrong");
        let store = store(&dir);
        known(&store);
        let wrong = Passphrase::new("another horse battery".to_string());

        let error = store.revoke(device(4), own(), Some(&wrong)).unwrap_err();
        let missing = store.revoke(device(4), own(), None).unwrap_err();

        assert!(matches!(error, Error::WrongPassphrase), "{error}");
        assert!(matches!(missing, Error::PassphraseRequired), "{missing}");
        assert_eq!(
            names(&store),
            ["current.key", "inception.record", "key.log", "next.key"]
        );

        let first = store.revoke(device(4), own(), Some(&pass())).unwrap();
        let before = read(revoked_file(&store)).unwrap();
        let error = store.revoke(device(5), own(), Some(&wrong)).unwrap_err();

        assert!(matches!(error, Error::WrongPassphrase), "{error}");
        assert_eq!(read(revoked_file(&store)).unwrap(), before);
        assert_eq!(store.revocation_list().unwrap(), Some(first));
        assert_eq!(
            names(&store),
            [
                "current.key",
                "inception.record",
                "key.log",
                "next.key",
                "revoked.list"
            ]
        );
    }

    #[test]
    fn a_device_is_not_revoked_twice() {
        let dir = TempDir::new("revoke-twice");
        let store = store(&dir);
        known(&store);
        store.revoke(device(4), own(), Some(&pass())).unwrap();
        let before = read(revoked_file(&store)).unwrap();

        let error = store
            .revoke(
                device(4),
                own(),
                Some(&Passphrase::new("not read".to_string())),
            )
            .unwrap_err();

        assert!(
            matches!(error, Error::AlreadyRevoked { node: found } if found == device(4)),
            "{error}"
        );
        assert_eq!(read(revoked_file(&store)).unwrap(), before);
        assert_eq!(
            names(&store),
            [
                "current.key",
                "inception.record",
                "key.log",
                "next.key",
                "revoked.list"
            ]
        );
    }

    #[test]
    fn the_machine_of_the_store_does_not_revoke_itself() {
        let dir = TempDir::new("revoke-self");
        let store = store(&dir);
        known(&store);

        let error = store.revoke(own(), own(), Some(&pass())).unwrap_err();

        assert!(matches!(error, Error::CannotRevokeSelf), "{error}");
        assert_eq!(
            names(&store),
            ["current.key", "inception.record", "key.log", "next.key"]
        );
        assert_eq!(store.revocation_list().unwrap(), None);
    }

    #[test]
    fn a_store_without_an_identity_revokes_nothing_and_has_no_list() {
        let dir = TempDir::new("revoke-no-root");
        let store = store(&dir);

        let revoked = store.revoke(device(4), own(), Some(&pass())).unwrap_err();
        let listed = store.revocation_list().unwrap_err();

        assert!(matches!(revoked, Error::NoRoot { .. }), "{revoked}");
        assert!(matches!(listed, Error::NoRoot { .. }), "{listed}");
        assert!(!store.dir.exists());
    }

    #[test]
    fn a_temporary_file_in_the_way_stops_the_revocation() {
        let dir = TempDir::new("revoke-busy");
        let store = store(&dir);
        known(&store);
        store.revoke(device(4), own(), Some(&pass())).unwrap();
        let before = read(revoked_file(&store)).unwrap();
        let tmp = store.dir.join("revoked.list.tmp");
        write(&tmp, b"left by a crash").unwrap();

        let error = store.revoke(device(5), own(), Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::RevocationBusy { path } if *path == tmp),
            "{error}"
        );
        assert_eq!(read(revoked_file(&store)).unwrap(), before);
        assert_eq!(read(&tmp).unwrap(), b"left by a crash");

        std::fs::remove_file(&tmp).unwrap();
        let second = store.revoke(device(5), own(), Some(&pass())).unwrap();
        assert_eq!(second.version(), 2);
    }

    #[test]
    fn a_damaged_list_is_an_error_and_is_not_replaced() {
        let dir = TempDir::new("revoke-damaged");
        let store = store(&dir);
        known(&store);
        let list = store.revoke(device(4), own(), Some(&pass())).unwrap();
        let good = list.to_canonical_bytes();
        let mut flipped = good.clone();
        *flipped.last_mut().unwrap() ^= 0x01;
        let foreign = {
            let root = RootKey::from_seed([7; 32]);
            let next = RootKey::from_seed([8; 32]);
            let record = InceptionRecord::new(&root.public(), &next.public()).into();
            RevocationList::sign(&root, &record, 5, vec![device(4)])
                .unwrap()
                .to_canonical_bytes()
        };
        let huge = vec![0u8; 64 * 1024];

        for bytes in [&flipped[..], &good[..40], &foreign, &huge, b""] {
            write(revoked_file(&store), bytes).unwrap();

            let listed = store.revocation_list().unwrap_err();
            let revoked = store.revoke(device(5), own(), Some(&pass())).unwrap_err();

            for error in [listed, revoked] {
                assert!(
                    matches!(&error, Error::InvalidRevocationFile { path, .. }
                        if *path == revoked_file(&store)),
                    "{error}"
                );
            }
            assert_eq!(read(revoked_file(&store)).unwrap(), bytes);
            assert_eq!(
                names(&store),
                [
                    "current.key",
                    "inception.record",
                    "key.log",
                    "next.key",
                    "revoked.list"
                ]
            );
        }
    }

    #[test]
    fn a_new_list_replaces_only_an_older_list_of_the_same_person() {
        let root = RootKey::from_seed([1; 32]);
        let sign = |version| {
            RevocationList::sign(&root, &record().into(), version, vec![device(4)]).unwrap()
        };

        assert!(replaces(&sign(1), None));
        assert!(replaces(&sign(2), Some(&sign(1))));
        assert!(!replaces(&sign(2), Some(&sign(2))));
        assert!(!replaces(&sign(1), Some(&sign(2))));
    }

    #[test]
    fn a_new_list_replaces_a_stored_list_only_if_it_keeps_every_device() {
        let root = RootKey::from_seed([1; 32]);
        let sign = |version, nodes: &[u8]| {
            let nodes = nodes.iter().map(|seed| device(*seed)).collect();
            RevocationList::sign(&root, &record().into(), version, nodes).unwrap()
        };
        let stored = sign(1, &[4, 5]);

        assert!(replaces(&sign(2, &[4, 5, 6]), Some(&stored)));
        assert!(replaces(&sign(2, &[6, 5, 4]), Some(&stored)));
        assert!(replaces(&sign(2, &[4, 5]), Some(&stored)));
        assert!(!replaces(&sign(2, &[4, 6]), Some(&stored)));
        assert!(!replaces(&sign(2, &[5]), Some(&stored)));
        assert!(!replaces(&sign(2, &[]), Some(&stored)));
        assert!(replaces(&sign(2, &[]), Some(&sign(1, &[]))));
    }

    #[test]
    fn each_revocation_keeps_the_devices_that_were_revoked_before() {
        let dir = TempDir::new("revoke-keeps");
        let store = store(&dir);
        known(&store);
        let mut before: Vec<NodeId> = Vec::new();

        for seed in [4, 5, 6] {
            let list = store.revoke(device(seed), own(), Some(&pass())).unwrap();

            assert!(before.iter().all(|node| list.contains(node)));
            before = list.nodes().to_vec();
        }
        assert_eq!(before.len(), 3);
        assert!([4, 5, 6].iter().all(|seed| before.contains(&device(*seed))));
    }

    #[test]
    fn a_plain_store_of_an_older_version_revokes_without_a_passphrase() {
        let dir = TempDir::new("revoke-plain");
        let store = store(&dir);
        let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
        plain(&store, "current.key", &current);
        plain(&store, "next.key", &next);
        store.save_record(&record()).unwrap();

        let list = store.revoke(device(4), own(), None).unwrap();

        assert_eq!(list.version(), 1);
        list.verify(&record().into()).unwrap();
    }

    fn older(store: &RootStore) {
        plain(store, "current.key", &RootKey::from_seed([1; 32]));
        plain(store, "next.key", &RootKey::from_seed([2; 32]));
        store.save_record(&record()).unwrap();
    }

    #[test]
    fn init_writes_a_key_log_without_rotations() {
        let dir = TempDir::new("init-log");
        let store = store(&dir);

        let id = store.init(&pass()).unwrap();

        let log = store.key_log().unwrap();
        assert_eq!(log.person_id(), id);
        assert_eq!(log.root_seq(), 0);
        assert_eq!(*log.inception(), store.load_record().unwrap());
        assert_eq!(
            read(store.dir.join("key.log")).unwrap(),
            log.to_canonical_bytes()
        );
    }

    #[test]
    fn a_store_of_an_older_version_works_without_a_key_log_and_creates_none() {
        let dir = TempDir::new("no-log");
        let store = store(&dir);
        older(&store);

        let status = store.status().unwrap();
        let log = store.key_log().unwrap();
        let proof = store
            .issue_device(
                device(4),
                DeviceRole::Full,
                "laptop".parse().unwrap(),
                7,
                None,
            )
            .unwrap();
        let list = store.revoke(device(5), own(), None).unwrap();

        assert_eq!(*status.person_id(), record().person_id());
        assert_eq!(log, KeyLog::from(record()));
        proof.verify().unwrap();
        assert_eq!(proof.cert().root_seq(), 0);
        list.verify(&log).unwrap();
        assert_eq!(store.devices().unwrap().len(), 1);
        assert_eq!(
            names(&store),
            [
                "current.key",
                "devices.list",
                "inception.record",
                "next.key",
                "revoked.list"
            ]
        );
    }

    #[test]
    fn a_store_with_a_rotation_in_its_log_signs_with_the_revealed_key() {
        let dir = TempDir::new("rotated-log");
        let store = store(&dir);
        let revealed = RootKey::from_seed([2; 32]);
        let (log, next) = KeyLog::from(record()).rotate(&revealed).unwrap();
        plain(&store, "current.key", &revealed);
        plain(&store, "next.key", &next);
        write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();
        store.save_record(&record()).unwrap();

        let status = store.status().unwrap();
        let proof = store
            .issue_device(
                device(4),
                DeviceRole::Full,
                "laptop".parse().unwrap(),
                7,
                None,
            )
            .unwrap();
        let list = store.revoke(device(5), own(), None).unwrap();

        assert_eq!(*status.person_id(), record().person_id());
        assert_eq!(*status.current(), revealed.public());
        assert!(status.next_on_device());
        assert_eq!(store.key_log().unwrap(), log);
        assert_eq!(*proof.log(), log);
        assert_eq!(proof.cert().root_seq(), 1);
        proof.verify().unwrap();
        assert_eq!(list.root_seq(), 1);
        list.verify(&log).unwrap();
        assert_eq!(store.revocation_list().unwrap(), Some(list));
    }

    #[test]
    fn the_keys_of_the_inception_record_do_not_fit_a_log_with_a_rotation() {
        let dir = TempDir::new("rotated-old-keys");
        let store = store(&dir);
        let (log, _) = KeyLog::from(record())
            .rotate(&RootKey::from_seed([2; 32]))
            .unwrap();
        older(&store);
        write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if path.ends_with("current.key")),
            "{error}"
        );
    }

    #[test]
    fn a_key_log_that_is_damaged_or_of_another_person_is_an_error() {
        let dir = TempDir::new("bad-log");
        let store = store(&dir);
        known(&store);
        let path = store.dir.join("key.log");
        let good = read(&path).unwrap();
        let foreign = KeyLog::from(InceptionRecord::new(
            &RootKey::from_seed([7; 32]).public(),
            &RootKey::from_seed([8; 32]).public(),
        ))
        .to_canonical_bytes();
        let mut longer = good.clone();
        longer.push(0);

        for (bytes, reason) in [
            (foreign, "the log starts with another inception record"),
            (longer, "bytes follow the last record"),
            (good[..good.len() - 1].to_vec(), "the log ends too early"),
            (vec![1u8; 128 * 1024 + 1], "the file is too large"),
        ] {
            write(&path, &bytes).unwrap();

            let error = store.status().unwrap_err();

            assert!(
                matches!(
                    &error,
                    Error::InvalidKeyLogFile { path: found, source }
                        if *found == path
                            && matches!(**source, Error::InvalidKeyLog(found) if found == reason)
                ),
                "{reason}: {error}"
            );
            assert_eq!(
                error.to_string(),
                format!("{} is not a valid key log", path.display())
            );
            assert!(store.key_log().is_err());
            assert!(
                store
                    .issue_device(
                        device(4),
                        DeviceRole::Full,
                        "laptop".parse().unwrap(),
                        7,
                        Some(&pass())
                    )
                    .is_err()
            );
            assert!(store.revoke(device(5), own(), Some(&pass())).is_err());
            assert_eq!(read(&path).unwrap(), bytes);
        }
        write(&path, &good).unwrap();
        store.status().unwrap();
    }

    #[test]
    fn a_lone_key_log_is_an_unfinished_identity() {
        let dir = TempDir::new("lone-log");
        let store = store(&dir);
        std::fs::create_dir_all(&store.dir).unwrap();
        let path = store.dir.join("key.log");
        write(&path, KeyLog::from(record()).to_canonical_bytes()).unwrap();

        for error in [
            store.init(&pass()).unwrap_err(),
            store.status().unwrap_err(),
        ] {
            assert!(
                matches!(&error, Error::IncompleteRoot { present, .. } if *present == path),
                "{error}"
            );
        }
        assert_eq!(names(&store), ["key.log"]);
    }
}
