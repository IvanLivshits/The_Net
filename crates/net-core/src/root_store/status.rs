use std::{fmt, io, path::PathBuf};

use super::{PENDING, RootMode, RootStore, exists, rotate::members};
use crate::{
    device_cert::DeviceName,
    error::{Error, Result},
    fs::{promote, read_limited, stage},
    id::NodeId,
    issued::IssuedDevice,
    phrase::RecoveryPhrase,
    quorum::CollectedShares,
    rotation::MAX_ROTATIONS,
    share::pending_path,
};

const CHECKED: &str = "phrase.checked";
const VERSION: u8 = 0x01;
const LENGTH: usize = 9;
const DAY: u64 = 24 * 60 * 60;

/// After this many days without a check of the phrase, the status reminds the person.
pub(crate) const REMIND_AFTER_DAYS: u64 = 90;
/// With this many rotations left, or fewer, the status warns the person.
pub(crate) const FEW_ROTATIONS: u8 = 3;

/// A device of the person, as a status names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedDevice {
    node: NodeId,
    name: Option<DeviceName>,
}

impl NamedDevice {
    /// The key of the device.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The name of the device in the registry of this machine, or `None` if the registry
    /// does not know the device.
    pub fn name(&self) -> Option<&DeviceName> {
        self.name.as_ref()
    }
}

impl fmt::Display for NamedDevice {
    /// The name of the device and the short form of its key, or the short key alone for a
    /// device without a name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let short = self.node.short();
        match self.name.as_ref().map(DeviceName::as_str) {
            Some(name) if !name.is_empty() => write!(f, "{name} ({short})"),
            _ => f.write_str(&short),
        }
    }
}

/// A device of the quorum and what this machine knows about its share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareHolder {
    device: NamedDevice,
    delivered: bool,
    revoked: bool,
}

impl ShareHolder {
    /// The device.
    pub fn device(&self) -> &NamedDevice {
        &self.device
    }

    /// Tells if the device confirmed that it stored its share. This machine cannot see if
    /// the device lost the share later.
    pub fn delivered(&self) -> bool {
        self.delivered
    }

    /// Tells if the device is on the revocation list.
    pub fn revoked(&self) -> bool {
        self.revoked
    }
}

/// What restores the next root key of an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Restores {
    /// The recovery phrase alone.
    Phrase,
    /// Any `threshold` of the recovery phrase and the shares of the devices of
    /// [`RecoveryStatus::holders`].
    Quorum {
        /// How many shares restore the key.
        threshold: u8,
    },
    /// The file of the next key, or a backup of it.
    StoredNextKey,
}

/// How much a warning matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The identity cannot be restored or cannot rotate. Act now.
    Critical,
    /// The protection is weaker than the mode promises. Act soon.
    Warning,
    /// A fact to know. Nothing is wrong.
    Info,
}

/// One thing about the protection of an identity that the person must know, with the data
/// to act on it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryWarning {
    /// Quorum mode: fewer shares are on devices that are not revoked than a recovery needs
    /// next to the phrase. The next key cannot be restored now, also with the phrase.
    NotRestorable {
        /// The shares that devices that are not revoked confirmed.
        have: usize,
        /// The shares that a recovery needs next to the phrase.
        need: usize,
    },
    /// The key log is full. The root key cannot rotate.
    NoRotationsLeft,
    /// Quorum mode: the share of this device still waits on this machine.
    ShareNotDelivered {
        /// The device.
        device: NamedDevice,
    },
    /// Quorum mode: this device joined after the last set of shares and has no share.
    NoShare {
        /// The device.
        device: NamedDevice,
    },
    /// Quorum mode: too few devices are left to make a new set of shares, so a rotation
    /// and a new set are refused.
    TooFewDevices {
        /// The devices that could get a share.
        have: usize,
        /// The devices that a set needs.
        need: usize,
    },
    /// Quorum mode: a revoked device holds a share that works until the next rotation.
    RevokedHoldsShare {
        /// The device.
        device: NamedDevice,
    },
    /// Few rotations are left before the key log is full.
    FewRotationsLeft {
        /// The rotations that are left.
        left: u8,
    },
    /// The next root key lies in a file next to the current key. A thief of the machine
    /// with the passphrase has both.
    NextKeyStored,
    /// The person never showed that they still have the phrase.
    PhraseNeverChecked,
    /// The last check of the phrase is long ago.
    PhraseNotChecked {
        /// The whole days since the last check.
        days: u64,
    },
    /// Quorum mode: as many devices hold a share as the threshold, so these devices
    /// together restore the next key without the phrase.
    DevicesAloneRestore {
        /// How many devices are enough.
        threshold: u8,
    },
}

impl RecoveryWarning {
    /// How much the warning matters.
    pub fn severity(&self) -> Severity {
        match self {
            Self::NotRestorable { .. } | Self::NoRotationsLeft => Severity::Critical,
            Self::ShareNotDelivered { .. }
            | Self::NoShare { .. }
            | Self::TooFewDevices { .. }
            | Self::RevokedHoldsShare { .. }
            | Self::FewRotationsLeft { .. }
            | Self::NextKeyStored
            | Self::PhraseNeverChecked => Severity::Warning,
            Self::PhraseNotChecked { .. } | Self::DevicesAloneRestore { .. } => Severity::Info,
        }
    }
}

impl fmt::Display for RecoveryWarning {
    /// One sentence or two for the person: what is wrong, with the devices and the numbers.
    /// The text names no command and no button. A program adds what the person does next.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRestorable { have, need } => write!(
                f,
                "The next root key cannot be restored now, also with the phrase: your devices \
                 hold {have} of the {need} shares that a recovery needs."
            ),
            Self::NoRotationsLeft => {
                f.write_str("The key log is full: the root key cannot rotate any more.")
            }
            Self::ShareNotDelivered { device } => write!(f, "{device} has not taken its share."),
            Self::NoShare { device } => write!(
                f,
                "{device} joined after the last set of shares and has none."
            ),
            Self::TooFewDevices { have, need } => write!(
                f,
                "{have} devices can hold a share, and a set needs {need}. \
                 A rotation and a new set are refused until you pair more devices."
            ),
            Self::RevokedHoldsShare { device } => {
                write!(f, "{device} is revoked and holds a share that still works.")
            }
            Self::FewRotationsLeft { left } => {
                write!(f, "Only {left} of {MAX_ROTATIONS} rotations are left.")
            }
            Self::NextKeyStored => f.write_str(
                "The next root key lies next to the current key. \
                 A thief of this machine with the passphrase has both.",
            ),
            Self::PhraseNeverChecked => {
                f.write_str("You never typed the recovery phrase on this machine after you got it.")
            }
            Self::PhraseNotChecked { days } => {
                write!(f, "You last typed the recovery phrase {days} days ago.")
            }
            Self::DevicesAloneRestore { threshold } => write!(
                f,
                "Any {threshold} of your devices together restore the next root key without \
                 the phrase. Do not keep {threshold} of them in one place."
            ),
        }
    }
}

/// How an identity is protected against the loss of its next root key, as the files of
/// the store show it. [`RootStore::recovery_status`] makes it. It holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryStatus {
    mode: RootMode,
    restores: Restores,
    set: Option<u32>,
    holders: Vec<ShareHolder>,
    rotations_left: u8,
    phrase_checked_at: Option<u64>,
    warnings: Vec<RecoveryWarning>,
}

impl RecoveryStatus {
    /// The mode of the identity.
    pub fn mode(&self) -> RootMode {
        self.mode
    }

    /// What restores the next root key.
    pub fn restores(&self) -> Restores {
        self.restores
    }

    /// The number of the current set of shares, in quorum mode.
    pub fn set(&self) -> Option<u32> {
        self.set
    }

    /// The devices of the quorum, in the order of their shares. Empty outside quorum mode.
    pub fn holders(&self) -> &[ShareHolder] {
        &self.holders
    }

    /// How many more times the root key can rotate.
    pub fn rotations_left(&self) -> u8 {
        self.rotations_left
    }

    /// When the person last showed the phrase, in seconds since the Unix epoch. `None`:
    /// never, or the identity has no phrase.
    pub fn phrase_checked_at(&self) -> Option<u64> {
        self.phrase_checked_at
    }

    /// The warnings, the most severe first.
    pub fn warnings(&self) -> &[RecoveryWarning] {
        &self.warnings
    }
}

fn named(devices: &[IssuedDevice], node: NodeId) -> NamedDevice {
    let name = devices
        .iter()
        .rev()
        .find(|device| device.node() == node)
        .map(|device| device.name().clone());
    NamedDevice { node, name }
}

impl RootStore {
    fn checked_path(&self) -> PathBuf {
        self.dir.join(CHECKED)
    }

    fn read_checked(&self) -> Result<Option<u64>> {
        let path = self.checked_path();
        let bytes = match read_limited(&path, LENGTH as u64) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(Error::InvalidCheckFile { path }),
                    _ => Err(Error::ReadFile { path, source }),
                };
            }
        };
        match bytes.as_slice() {
            [VERSION, seconds @ ..] => match <[u8; 8]>::try_from(seconds) {
                Ok(seconds) => Ok(Some(u64::from_be_bytes(seconds))),
                Err(_) => Err(Error::InvalidCheckFile { path }),
            },
            _ => Err(Error::InvalidCheckFile { path }),
        }
    }

    fn write_checked(&self, now: u64) -> Result<()> {
        let path = self.checked_path();
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&now.to_be_bytes());
        stage(&path, &bytes)
            .and_then(|tmp| promote(&tmp, &path))
            .map_err(|source| Error::WriteFile { path, source })
    }

    pub(super) fn phrase_was_used(&self, typed: bool, now: u64) {
        if typed {
            let _ = self.write_checked(now);
        }
    }

    /// How the stored identity is protected, with the warnings for the person. Read-only:
    /// it needs no passphrase and no phrase, and it reads no secret.
    ///
    /// The store is checked first, as in [`RootStore::status`]. `own` is the node of this
    /// machine, which holds no share. With `None`, for a machine that has no node key yet,
    /// no device of the registry is taken as this machine. `now` is the time in seconds since the Unix epoch.
    /// A file of the last phrase check that is damaged is [`Error::InvalidCheckFile`].
    ///
    /// The status knows what the files of this machine show. It cannot know where the
    /// phrase and the devices are, or if a device lost its share after it confirmed it.
    pub fn recovery_status(
        &self,
        own: impl Into<Option<NodeId>>,
        now: u64,
    ) -> Result<RecoveryStatus> {
        let own = own.into();
        let status = self.status()?;
        let log = self.load_log()?;
        let used = u8::try_from(log.rotations().len()).unwrap_or(u8::MAX);
        let rotations_left = (MAX_ROTATIONS as u8).saturating_sub(used);
        let mut warnings = Vec::new();
        let mut holders = Vec::new();
        let mut set = None;

        let restores = match status.mode {
            RootMode::Stored => {
                if status.next_on_device() {
                    warnings.push(RecoveryWarning::NextKeyStored);
                }
                Restores::StoredNextKey
            }
            RootMode::Phrase => Restores::Phrase,
            RootMode::Quorum => {
                let state = self.read_quorum()?.ok_or_else(|| Error::NotQuorumMode {
                    dir: self.dir.clone(),
                })?;
                let devices = self.read_devices()?;
                let list = self.read_list(&log)?;
                let pending = self.dir.join(PENDING);
                let threshold = state.threshold();
                set = Some(state.set());
                for node in state.devices() {
                    holders.push(ShareHolder {
                        device: named(&devices, node),
                        delivered: !exists(&pending_path(&pending, node))?,
                        revoked: list.as_ref().is_some_and(|list| list.contains(&node)),
                    });
                }

                let live = |holder: &&ShareHolder| holder.delivered && !holder.revoked;
                let (have, need) = (
                    holders.iter().filter(live).count(),
                    usize::from(threshold).saturating_sub(1),
                );
                if have < need {
                    warnings.push(RecoveryWarning::NotRestorable { have, need });
                }
                for holder in &holders {
                    let device = holder.device.clone();
                    match (holder.delivered, holder.revoked) {
                        (false, false) => {
                            warnings.push(RecoveryWarning::ShareNotDelivered { device });
                        }
                        (true, true) => {
                            warnings.push(RecoveryWarning::RevokedHoldsShare { device });
                        }
                        _ => {}
                    }
                }
                let members = members(&devices, list.as_ref(), own);
                for node in &members {
                    if !holders.iter().any(|holder| holder.device.node == *node) {
                        let device = named(&devices, *node);
                        warnings.push(RecoveryWarning::NoShare { device });
                    }
                }
                let need = usize::from(threshold).saturating_sub(1).max(2);
                if members.len() < need {
                    warnings.push(RecoveryWarning::TooFewDevices {
                        have: members.len(),
                        need,
                    });
                }
                let delivered = holders.iter().filter(|holder| holder.delivered).count();
                if delivered >= usize::from(threshold) {
                    warnings.push(RecoveryWarning::DevicesAloneRestore { threshold });
                }
                Restores::Quorum { threshold }
            }
        };

        match rotations_left {
            0 => warnings.push(RecoveryWarning::NoRotationsLeft),
            left if left <= FEW_ROTATIONS => {
                warnings.push(RecoveryWarning::FewRotationsLeft { left });
            }
            _ => {}
        }

        let mut phrase_checked_at = None;
        if status.mode != RootMode::Stored {
            phrase_checked_at = self.read_checked()?;
            match phrase_checked_at {
                None => warnings.push(RecoveryWarning::PhraseNeverChecked),
                Some(at) => {
                    let days = now.saturating_sub(at) / DAY;
                    if days >= REMIND_AFTER_DAYS {
                        warnings.push(RecoveryWarning::PhraseNotChecked { days });
                    }
                }
            }
        }

        warnings.sort_by_key(RecoveryWarning::severity);
        Ok(RecoveryStatus {
            mode: status.mode,
            restores,
            set,
            holders,
            rotations_left,
            phrase_checked_at,
            warnings,
        })
    }

    /// Tells if `phrase` is the phrase of an identity in phrase mode. Offline.
    ///
    /// The key of the phrase is derived and compared with the commitment of the key log.
    /// No passphrase is needed: the key log is public. If the phrase matches and is
    /// [`typed_by_person`](RecoveryPhrase::typed_by_person), `now` is stored as the time
    /// of the last check. An identity in another mode is [`Error::NotPhraseMode`]. A file
    /// of the last check that is damaged is [`Error::InvalidCheckFile`].
    ///
    /// The call is slow, as [`RecoveryPhrase::next_key`].
    pub fn check_phrase(&self, phrase: &RecoveryPhrase, now: u64) -> Result<bool> {
        if self.status()?.mode != RootMode::Phrase {
            return Err(Error::NotPhraseMode {
                dir: self.dir.clone(),
            });
        }
        self.read_checked()?;
        match self.committed(phrase, &self.load_log()?) {
            Ok(_) => self.checked(phrase, now),
            Err(Error::RecoveryMismatch) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Tells if `phrase` is the phrase of an identity in quorum mode.
    ///
    /// This machine holds no share and stores nothing that a guess of the phrase could be
    /// tested against. So the check needs devices: `collected` holds the shares of as many
    /// devices as the threshold less one, as for a rotation. The phrase and the shares
    /// restore the next key in memory, and the key log confirms it. Nothing changes but the
    /// time of the last check, as in [`RootStore::check_phrase`].
    pub fn quorum_check_phrase(
        &self,
        phrase: &RecoveryPhrase,
        collected: CollectedShares,
        now: u64,
    ) -> Result<bool> {
        self.status()?;
        let state = self.read_quorum()?.ok_or_else(|| Error::NotQuorumMode {
            dir: self.dir.clone(),
        })?;
        let log = self.load_log()?;
        collected.fits(&state, &log)?;
        self.read_checked()?;
        let need = usize::from(state.threshold()).saturating_sub(1);
        if collected.shares.len() < need {
            return Err(Error::TooFewShares {
                have: collected.shares.len(),
                need,
            });
        }
        match self.recipe.recover(Some(phrase), &collected.shares, &log) {
            Ok(_) => self.checked(phrase, now),
            Err(Error::RecoveryMismatch | Error::SharesDoNotCombine(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn checked(&self, phrase: &RecoveryPhrase, now: u64) -> Result<bool> {
        if phrase.typed() {
            self.write_checked(now)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{read, remove_file, write};

    use ed25519_dalek::SigningKey;

    use super::{
        CHECKED, DAY, FEW_ROTATIONS, REMIND_AFTER_DAYS, RecoveryStatus, RecoveryWarning, Restores,
        Severity,
    };
    use crate::{
        device_cert::DeviceRole,
        error::Error,
        fs::testing::TempDir,
        id::NodeId,
        passphrase::Passphrase,
        phrase::RecoveryPhrase,
        quorum::CollectedShares,
        revocation::testing::node,
        root::RootKey,
        root_store::{RootMode, RootStore},
        share::{load_pending, remove_pending, testing::PHRASE},
    };

    const OWN: u8 = 7;
    const TIME: u64 = 1_770_000_000;
    const OTHER: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

    #[test]
    fn a_device_is_named_with_its_short_key_and_alone_by_it_without_a_name() {
        let named = super::NamedDevice {
            node: node(3),
            name: Some("phone".parse().unwrap()),
        };
        let empty = super::NamedDevice {
            node: node(3),
            name: Some("".parse().unwrap()),
        };
        let bare = super::NamedDevice {
            node: node(3),
            name: None,
        };
        let short = node(3).short();

        assert_eq!(named.to_string(), format!("phone ({short})"));
        assert_eq!(empty.to_string(), short);
        assert_eq!(bare.to_string(), short);
    }

    #[test]
    fn each_warning_says_what_is_wrong_with_its_numbers_and_devices() {
        let device = super::NamedDevice {
            node: node(3),
            name: Some("phone".parse().unwrap()),
        };
        let phone = format!("phone ({})", node(3).short());
        let texts = [
            (
                RecoveryWarning::NotRestorable { have: 1, need: 2 },
                "The next root key cannot be restored now, also with the phrase: your devices \
                 hold 1 of the 2 shares that a recovery needs."
                    .to_string(),
            ),
            (
                RecoveryWarning::NoRotationsLeft,
                "The key log is full: the root key cannot rotate any more.".to_string(),
            ),
            (
                RecoveryWarning::ShareNotDelivered {
                    device: device.clone(),
                },
                format!("{phone} has not taken its share."),
            ),
            (
                RecoveryWarning::NoShare {
                    device: device.clone(),
                },
                format!("{phone} joined after the last set of shares and has none."),
            ),
            (
                RecoveryWarning::TooFewDevices { have: 1, need: 2 },
                "1 devices can hold a share, and a set needs 2. A rotation and a new set are \
                 refused until you pair more devices."
                    .to_string(),
            ),
            (
                RecoveryWarning::RevokedHoldsShare { device },
                format!("{phone} is revoked and holds a share that still works."),
            ),
            (
                RecoveryWarning::FewRotationsLeft { left: 2 },
                "Only 2 of 16 rotations are left.".to_string(),
            ),
            (
                RecoveryWarning::NextKeyStored,
                "The next root key lies next to the current key. A thief of this machine with \
                 the passphrase has both."
                    .to_string(),
            ),
            (
                RecoveryWarning::PhraseNeverChecked,
                "You never typed the recovery phrase on this machine after you got it.".to_string(),
            ),
            (
                RecoveryWarning::PhraseNotChecked { days: 120 },
                "You last typed the recovery phrase 120 days ago.".to_string(),
            ),
            (
                RecoveryWarning::DevicesAloneRestore { threshold: 3 },
                "Any 3 of your devices together restore the next root key without the phrase. \
                 Do not keep 3 of them in one place."
                    .to_string(),
            ),
        ];

        for (warning, text) in texts {
            assert_eq!(warning.to_string(), text);
            assert!(!text.contains('`') && !text.contains("net "), "{text}");
        }
    }

    fn pass() -> Passphrase {
        Passphrase::new("correct horse battery".to_string())
    }

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::parse(PHRASE).unwrap()
    }

    fn typed() -> RecoveryPhrase {
        phrase().typed_by_person()
    }

    fn other() -> RecoveryPhrase {
        RecoveryPhrase::parse(OTHER).unwrap().typed_by_person()
    }

    fn issue(store: &RootStore, seed: u8) {
        let name = format!("device{seed}").parse().unwrap();
        store
            .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap();
    }

    fn stored(dir: &TempDir, devices: &[u8]) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
        store.create(&current, &next, &pass()).unwrap();
        issue(&store, OWN);
        for seed in devices {
            issue(&store, *seed);
        }
        store
    }

    fn quorum(dir: &TempDir, devices: &[u8], threshold: u8) -> RootStore {
        let store = stored(dir, devices);
        store
            .quorum_start(node(OWN), TIME, &pass(), &typed(), threshold)
            .unwrap();
        store
    }

    #[test]
    fn a_status_without_a_node_of_this_machine_takes_no_device_as_this_machine() {
        let dir = TempDir::new("status-no-own");
        let store = quorum(&dir, &[3, 4], 2);
        deliver(&store, &[3, 4]);
        let without_share = |own: Option<NodeId>| -> Vec<NodeId> {
            let status = store.recovery_status(own, TIME).unwrap();
            let mut found = Vec::new();
            for warning in status.warnings() {
                if let RecoveryWarning::NoShare { device } = warning {
                    found.push(device.node());
                }
            }
            found
        };

        assert!(without_share(Some(node(OWN))).is_empty());
        assert_eq!(without_share(None), [node(OWN)]);
        assert_eq!(
            store.recovery_status(None, TIME).unwrap().holders().len(),
            2
        );
    }

    fn in_phrase_mode(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        store.init_with_phrase(&pass(), &typed(), TIME).unwrap();
        issue(&store, OWN);
        store
    }

    fn deliver(store: &RootStore, seeds: &[u8]) {
        for seed in seeds {
            remove_pending(&store.pending_shares(), node(*seed)).unwrap();
        }
    }

    fn collected(store: &RootStore, seeds: &[u8]) -> CollectedShares {
        let state = store.quorum().unwrap().unwrap();
        let log = store.key_log().unwrap();
        let held = |seed: &u8| {
            let message = load_pending(&store.pending_shares(), node(*seed))
                .unwrap()
                .unwrap();
            message.verify(&log).unwrap();
            message.open(&SigningKey::from_bytes(&[*seed; 32])).unwrap()
        };
        CollectedShares {
            root_seq: state.root_seq(),
            set: state.set(),
            shares: seeds.iter().map(held).collect(),
            from: seeds.iter().map(|seed| node(*seed)).collect(),
        }
    }

    fn status(store: &RootStore) -> RecoveryStatus {
        store.recovery_status(node(OWN), TIME).unwrap()
    }

    fn of(status: &RecoveryStatus, wanted: fn(&RecoveryWarning) -> bool) -> Vec<RecoveryWarning> {
        let found = status.warnings().iter().filter(|warning| wanted(warning));
        found.cloned().collect()
    }

    fn nodes(warnings: &[RecoveryWarning]) -> Vec<NodeId> {
        warnings
            .iter()
            .map(|warning| match warning {
                RecoveryWarning::ShareNotDelivered { device }
                | RecoveryWarning::NoShare { device }
                | RecoveryWarning::RevokedHoldsShare { device } => device.node(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_stored_identity_warns_only_about_the_next_key_next_to_the_current_one() {
        let dir = TempDir::new("status-stored");
        let store = stored(&dir, &[3]);

        let found = status(&store);

        assert_eq!(found.mode(), RootMode::Stored);
        assert_eq!(found.restores(), Restores::StoredNextKey);
        assert_eq!((found.set(), found.holders().len()), (None, 0));
        assert_eq!(found.rotations_left(), 16);
        assert_eq!(found.phrase_checked_at(), None);
        assert_eq!(found.warnings(), [RecoveryWarning::NextKeyStored]);

        remove_file(store.dir.join("next.key")).unwrap();
        assert!(status(&store).warnings().is_empty());
    }

    #[test]
    fn phrase_mode_is_restored_by_the_phrase_and_reminds_of_the_check() {
        let dir = TempDir::new("status-phrase");
        let store = RootStore::cheap(&dir.file("root"));
        store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();

        let found = status(&store);
        assert_eq!(
            (found.mode(), found.restores()),
            (RootMode::Phrase, Restores::Phrase)
        );
        assert_eq!(found.warnings(), [RecoveryWarning::PhraseNeverChecked]);
        assert!(!store.dir.join(CHECKED).exists());

        assert!(store.check_phrase(&phrase(), TIME).unwrap());
        assert!(!store.dir.join(CHECKED).exists());
        assert!(!store.check_phrase(&other(), TIME).unwrap());
        assert!(!store.dir.join(CHECKED).exists());

        assert!(store.check_phrase(&typed(), TIME).unwrap());
        let found = status(&store);
        assert_eq!(found.phrase_checked_at(), Some(TIME));
        assert!(found.warnings().is_empty());

        let at = |days: u64, seconds: u64| {
            let now = TIME + days * DAY + seconds;
            store.recovery_status(node(OWN), now).unwrap()
        };
        assert!(at(REMIND_AFTER_DAYS - 1, DAY - 1).warnings().is_empty());
        assert_eq!(
            at(REMIND_AFTER_DAYS, 0).warnings(),
            [RecoveryWarning::PhraseNotChecked { days: 90 }]
        );
        assert_eq!(
            at(200, 5).warnings(),
            [RecoveryWarning::PhraseNotChecked { days: 200 }]
        );
        let early = store.recovery_status(node(OWN), TIME - 5).unwrap();
        assert!(early.warnings().is_empty());

        assert!(!store.check_phrase(&other(), TIME + DAY).unwrap());
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME));
        assert!(store.check_phrase(&typed(), TIME + DAY).unwrap());
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + DAY));
    }

    #[test]
    fn the_check_file_holds_only_the_time() {
        let dir = TempDir::new("status-file");
        let store = in_phrase_mode(&dir);

        let bytes = read(store.dir.join(CHECKED)).unwrap();

        let mut expected = vec![0x01];
        expected.extend_from_slice(&TIME.to_be_bytes());
        assert_eq!(bytes, expected);
        let again = TempDir::new("status-file-other");
        let second = RootStore::cheap(&again.file("root"));
        second.init_with_phrase(&pass(), &other(), TIME).unwrap();
        assert_eq!(read(second.dir.join(CHECKED)).unwrap(), expected);
        assert!(!format!("{:?}", status(&store)).contains("abacus"));
    }

    #[test]
    fn a_check_is_refused_outside_its_mode() {
        let dir = TempDir::new("status-wrong-mode");
        let store = stored(&dir, &[3, 4]);
        assert!(matches!(
            store.check_phrase(&typed(), TIME),
            Err(Error::NotPhraseMode { .. })
        ));

        store
            .quorum_start(node(OWN), TIME, &pass(), &phrase(), 2)
            .unwrap();
        assert!(matches!(
            store.check_phrase(&typed(), TIME),
            Err(Error::NotPhraseMode { .. })
        ));
        let phrase_dir = TempDir::new("status-wrong-mode-phrase");
        let in_phrase = in_phrase_mode(&phrase_dir);
        let shares = collected(&store, &[3]);
        assert!(matches!(
            in_phrase.quorum_check_phrase(&typed(), shares, TIME),
            Err(Error::NotQuorumMode { .. })
        ));
    }

    #[test]
    fn a_quorum_names_its_holders_and_the_shares_that_wait() {
        let dir = TempDir::new("status-quorum");
        let store = quorum(&dir, &[3, 4, 5], 2);

        let found = status(&store);

        assert_eq!(found.mode(), RootMode::Quorum);
        assert_eq!(found.restores(), Restores::Quorum { threshold: 2 });
        assert_eq!(found.set(), Some(1));
        assert_eq!(found.rotations_left(), 15);
        assert_eq!(found.phrase_checked_at(), Some(TIME));
        let holders: Vec<_> = found
            .holders()
            .iter()
            .map(|holder| {
                let name = holder.device().name().unwrap().as_str().to_string();
                (
                    holder.device().node(),
                    name,
                    holder.delivered(),
                    holder.revoked(),
                )
            })
            .collect();
        assert_eq!(
            holders,
            [
                (node(3), "device3".to_string(), false, false),
                (node(4), "device4".to_string(), false, false),
                (node(5), "device5".to_string(), false, false),
            ]
        );
        assert_eq!(
            found.warnings()[0],
            RecoveryWarning::NotRestorable { have: 0, need: 1 }
        );
        let waiting = of(&found, |warning| {
            matches!(warning, RecoveryWarning::ShareNotDelivered { .. })
        });
        assert_eq!(nodes(&waiting), [node(3), node(4), node(5)]);
        assert_eq!(found.warnings().len(), 4);

        deliver(&store, &[3]);
        let found = status(&store);
        let waiting = of(&found, |warning| {
            matches!(warning, RecoveryWarning::ShareNotDelivered { .. })
        });
        assert_eq!(nodes(&waiting), [node(4), node(5)]);
        assert_eq!(found.warnings().len(), 2);
        assert!(found.holders()[0].delivered());

        deliver(&store, &[4, 5]);
        assert_eq!(
            status(&store).warnings(),
            [RecoveryWarning::DevicesAloneRestore { threshold: 2 }]
        );
    }

    #[test]
    fn devices_restore_alone_only_when_as_many_hold_a_share_as_the_threshold() {
        let dir = TempDir::new("status-alone");
        let store = quorum(&dir, &[3, 4, 5], 3);
        let alone = |status: &RecoveryStatus| {
            of(status, |warning| {
                matches!(warning, RecoveryWarning::DevicesAloneRestore { .. })
            })
        };

        deliver(&store, &[3]);
        let found = status(&store);
        assert_eq!(
            found.warnings()[0],
            RecoveryWarning::NotRestorable { have: 1, need: 2 }
        );
        assert!(alone(&found).is_empty());

        deliver(&store, &[4]);
        let found = status(&store);
        assert!(alone(&found).is_empty());
        assert!(of(&found, |warning| warning.severity() == Severity::Critical).is_empty());

        deliver(&store, &[5]);
        assert_eq!(
            alone(&status(&store)),
            [RecoveryWarning::DevicesAloneRestore { threshold: 3 }]
        );
    }

    #[test]
    fn a_new_device_has_no_share_and_a_revoked_one_holds_a_share_that_works() {
        let dir = TempDir::new("status-devices");
        let store = quorum(&dir, &[3, 4], 2);
        deliver(&store, &[3, 4]);
        issue(&store, 5);

        let found = status(&store);
        let none = of(&found, |warning| {
            matches!(warning, RecoveryWarning::NoShare { .. })
        });
        assert_eq!(nodes(&none), [node(5)]);
        assert_eq!(found.holders().len(), 2);

        store.revoke(node(4), node(OWN), Some(&pass())).unwrap();
        let found = status(&store);
        let revoked = of(&found, |warning| {
            matches!(warning, RecoveryWarning::RevokedHoldsShare { .. })
        });
        assert_eq!(nodes(&revoked), [node(4)]);
        assert!(found.holders()[1].revoked());
        assert!(
            of(&found, |warning| {
                matches!(
                    warning,
                    RecoveryWarning::TooFewDevices { .. } | RecoveryWarning::NotRestorable { .. }
                )
            })
            .is_empty()
        );

        store.revoke(node(5), node(OWN), Some(&pass())).unwrap();
        let found = status(&store);
        assert_eq!(
            of(&found, |warning| matches!(
                warning,
                RecoveryWarning::TooFewDevices { .. }
            )),
            [RecoveryWarning::TooFewDevices { have: 1, need: 2 }]
        );
        assert!(
            of(&found, |warning| matches!(
                warning,
                RecoveryWarning::NoShare { .. }
            ))
            .is_empty()
        );

        store.revoke(node(3), node(OWN), Some(&pass())).unwrap();
        let found = status(&store);
        assert_eq!(
            found.warnings()[0],
            RecoveryWarning::NotRestorable { have: 0, need: 1 }
        );
        assert_eq!(
            of(&found, |warning| matches!(
                warning,
                RecoveryWarning::TooFewDevices { .. }
            )),
            [RecoveryWarning::TooFewDevices { have: 0, need: 2 }]
        );
    }

    #[test]
    fn the_phrase_of_a_quorum_is_checked_with_the_shares_of_devices() {
        let dir = TempDir::new("status-quorum-check");
        let store = stored(&dir, &[3, 4, 5]);
        store
            .quorum_start(node(OWN), TIME, &pass(), &phrase(), 3)
            .unwrap();
        assert!(!store.dir.join(CHECKED).exists());
        let before = read(store.dir.join("quorum.state")).unwrap();

        assert!(matches!(
            store.quorum_check_phrase(&typed(), collected(&store, &[3]), TIME),
            Err(Error::TooFewShares { have: 1, need: 2 })
        ));
        let shares = collected(&store, &[3, 4]);
        assert!(!store.quorum_check_phrase(&other(), shares, TIME).unwrap());
        assert!(!store.dir.join(CHECKED).exists());
        let shares = collected(&store, &[3, 4]);
        assert!(store.quorum_check_phrase(&phrase(), shares, TIME).unwrap());
        assert!(!store.dir.join(CHECKED).exists());

        let shares = collected(&store, &[4, 5]);
        assert!(
            store
                .quorum_check_phrase(&typed(), shares, TIME + 9)
                .unwrap()
        );
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 9));
        assert_eq!(read(store.dir.join("quorum.state")).unwrap(), before);

        let mut stale = collected(&store, &[3, 4]);
        stale.set = 2;
        assert!(store.quorum_check_phrase(&typed(), stale, TIME).is_err());
    }

    #[test]
    fn few_rotations_are_a_warning_and_none_is_critical() {
        let dir = TempDir::new("status-rotations");
        let store = stored(&dir, &[]);
        let warned = |status: &RecoveryStatus| {
            of(status, |warning| {
                matches!(
                    warning,
                    RecoveryWarning::FewRotationsLeft { .. } | RecoveryWarning::NoRotationsLeft
                )
            })
        };

        for left in (0..16u8).rev() {
            store.rotate(node(OWN), TIME, &pass()).unwrap();
            let found = status(&store);
            assert_eq!(found.rotations_left(), left);
            let expected = match left {
                0 => vec![RecoveryWarning::NoRotationsLeft],
                left if left <= FEW_ROTATIONS => vec![RecoveryWarning::FewRotationsLeft { left }],
                _ => Vec::new(),
            };
            assert_eq!(warned(&found), expected, "{left}");
        }
        assert_eq!(
            status(&store).warnings()[0],
            RecoveryWarning::NoRotationsLeft
        );
        assert_eq!(FEW_ROTATIONS, 3);
    }

    #[test]
    fn warnings_come_sorted_and_each_has_its_severity() {
        let device = super::named(&[], node(3));
        let critical = [
            RecoveryWarning::NotRestorable { have: 0, need: 1 },
            RecoveryWarning::NoRotationsLeft,
        ];
        let warning = [
            RecoveryWarning::ShareNotDelivered {
                device: device.clone(),
            },
            RecoveryWarning::NoShare {
                device: device.clone(),
            },
            RecoveryWarning::TooFewDevices { have: 1, need: 2 },
            RecoveryWarning::RevokedHoldsShare { device },
            RecoveryWarning::FewRotationsLeft { left: 1 },
            RecoveryWarning::NextKeyStored,
            RecoveryWarning::PhraseNeverChecked,
        ];
        let info = [
            RecoveryWarning::PhraseNotChecked { days: 90 },
            RecoveryWarning::DevicesAloneRestore { threshold: 2 },
        ];
        assert!(
            critical
                .iter()
                .all(|one| one.severity() == Severity::Critical)
        );
        assert!(
            warning
                .iter()
                .all(|one| one.severity() == Severity::Warning)
        );
        assert!(info.iter().all(|one| one.severity() == Severity::Info));
        assert!(Severity::Critical < Severity::Warning && Severity::Warning < Severity::Info);

        let dir = TempDir::new("status-sorted");
        let store = stored(&dir, &[3, 4]);
        store
            .quorum_start(node(OWN), TIME, &pass(), &phrase(), 2)
            .unwrap();
        let found = status(&store);
        let order: Vec<Severity> = found
            .warnings()
            .iter()
            .map(RecoveryWarning::severity)
            .collect();
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(order, sorted);
        assert_eq!(order[0], Severity::Critical);
        assert!(
            found
                .warnings()
                .contains(&RecoveryWarning::PhraseNeverChecked)
        );
    }

    #[test]
    fn a_damaged_check_file_stops_the_status_and_the_check_and_no_operation() {
        let dir = TempDir::new("status-damaged");
        let store = in_phrase_mode(&dir);
        issue(&store, 3);
        issue(&store, 4);
        let path = store.dir.join(CHECKED);
        let damaged = |bytes: &[u8]| write(&path, bytes).unwrap();
        let refused = |store: &RootStore| {
            assert!(matches!(
                store.recovery_status(node(OWN), TIME),
                Err(Error::InvalidCheckFile { .. })
            ));
        };

        for bytes in [
            &[][..],
            &[0x02, 0, 0, 0, 0, 0, 0, 0, 1],
            &[0x01, 1],
            &[0x01; 10],
        ] {
            damaged(bytes);
            refused(&store);
            assert!(matches!(
                store.check_phrase(&typed(), TIME),
                Err(Error::InvalidCheckFile { .. })
            ));
        }
        assert_eq!(store.mode().unwrap(), RootMode::Phrase);

        store
            .phrase_rotate(node(OWN), TIME + 1, &pass(), &typed())
            .unwrap();
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 1));

        damaged(b"x");
        store
            .phrase_rotate(node(OWN), TIME + 2, &pass(), &phrase())
            .unwrap();
        refused(&store);

        store
            .quorum_start(node(OWN), TIME + 3, &pass(), &typed(), 2)
            .unwrap();
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 3));

        damaged(b"x");
        let shares = collected(&store, &[3]);
        assert!(matches!(
            store.quorum_check_phrase(&typed(), shares, TIME),
            Err(Error::InvalidCheckFile { .. })
        ));
        let shares = collected(&store, &[3]);
        store
            .quorum_renew(node(OWN), TIME + 4, Some(&pass()), &typed(), shares)
            .unwrap();
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 4));

        damaged(b"x");
        let shares = collected(&store, &[3]);
        store
            .quorum_rotate(node(OWN), TIME + 5, &pass(), &typed(), shares)
            .unwrap();
        assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 5));
    }
}
