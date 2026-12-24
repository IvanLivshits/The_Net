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
    #[expect(
        clippy::too_many_lines,
        reason = "one pass over one loaded state that collects every warning of the protection status"
    )]
    pub fn recovery_status(
        &self,
        own: impl Into<Option<NodeId>>,
        now: u64,
    ) -> Result<RecoveryStatus> {
        let own = own.into();
        let status = self.status()?;
        let log = self.load_log()?;
        let used = u8::try_from(log.rotations().len()).unwrap_or(u8::MAX);
        let rotations_left = u8::try_from(MAX_ROTATIONS)
            .unwrap_or(u8::MAX)
            .saturating_sub(used);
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
mod tests;
