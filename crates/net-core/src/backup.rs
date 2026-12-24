use std::fmt;

use data_encoding::BASE32_NOPAD_NOCASE;
use zeroize::Zeroizing;

use crate::{
    domain::{BACKUP, BACKUP_FILE, hash},
    error::{Error, Result},
    passphrase::Passphrase,
    root::{RootAlgorithm, RootKey},
    rotation::KeyLog,
    sealed::{Policy, SEALING, Sealing},
};

const MAGIC: &[u8; 4] = b"tnkb";
const FILE_VERSION: u8 = 0x02;
const STORED: u8 = 0x00;
const PHRASE: u8 = 0x01;
const PHRASE_TEST: u8 = 0xF1;
const DIGEST: usize = 32;
const FIXED: usize = 6 + SEALING;

pub(crate) const MAX_FILE: u64 = 256 * 1024;
pub(crate) const TOO_LARGE: &str = "the file is too large for a backup";
pub(crate) const NOT_A_FILE: &str = "the file does not start as a backup file";
pub(crate) const UNKNOWN_VERSION: &str = "the version is not known";
pub(crate) const DAMAGED: &str = "the check value does not match, so the file is damaged";
pub(crate) const CUT_SHORT: &str = "the file ends too early";
pub(crate) const UNKNOWN_MODE: &str = "the mode is not known";
pub(crate) const BAD_SEALING: &str = "the passphrase hash is not known or its cost is out of range";
pub(crate) const BAD_LOG: &str = "the key log is not valid";
pub(crate) const BAD_KEY: &str = "a root key is not valid";
pub(crate) const FOREIGN_KEY: &str = "a root key does not belong to the key log";
pub(crate) const NEXT_WITH_PHRASE: &str = "a next key comes with the mark of phrase mode";
pub(crate) const TRAILING: &str = "bytes follow the last field";

fn bad(reason: &'static str) -> Error {
    Error::InvalidBackupFile(reason)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupMode {
    Stored,
    Phrase { test: bool },
}

pub(crate) struct Backup {
    pub(crate) mode: BackupMode,
    pub(crate) log: KeyLog,
    pub(crate) current: RootKey,
    pub(crate) next: Option<RootKey>,
}

pub(crate) struct Head<'a> {
    pub(crate) mode: BackupMode,
    pub(crate) log: KeyLog,
    sealing: Sealing,
    public: &'a [u8],
    sealed: &'a [u8],
}

impl<'a> Head<'a> {
    pub(crate) fn read(bytes: &'a [u8], policy: &Policy) -> Result<Self> {
        let (magic, _) = bytes.split_first_chunk::<4>().ok_or(bad(NOT_A_FILE))?;
        if magic != MAGIC {
            return Err(bad(NOT_A_FILE));
        }
        let split = bytes.len().checked_sub(DIGEST).ok_or(bad(CUT_SHORT))?;
        let (body, digest) = bytes.split_at_checked(split).ok_or(bad(CUT_SHORT))?;
        let (fixed, rest) = body.split_first_chunk::<FIXED>().ok_or(bad(CUT_SHORT))?;
        let [_, _, _, _, version, mode, sealing @ ..] = fixed;
        if *version != FILE_VERSION {
            return Err(bad(UNKNOWN_VERSION));
        }
        if hash(BACKUP_FILE, body) != digest {
            return Err(bad(DAMAGED));
        }
        let mode = match *mode {
            STORED => BackupMode::Stored,
            PHRASE => BackupMode::Phrase { test: false },
            PHRASE_TEST => BackupMode::Phrase { test: true },
            _ => return Err(bad(UNKNOWN_MODE)),
        };
        let sealing = Sealing::from_bytes(sealing, policy).ok_or(bad(BAD_SEALING))?;

        let (log, rest) = field(rest)?;
        let public = body
            .len()
            .checked_sub(rest.len())
            .and_then(|end| body.get(..end))
            .ok_or(bad(CUT_SHORT))?;
        let log = KeyLog::from_canonical_bytes(log).map_err(|_| bad(BAD_LOG))?;
        let (sealed, rest) = field(rest)?;
        if !rest.is_empty() {
            return Err(bad(TRAILING));
        }
        Ok(Self {
            mode,
            log,
            sealing,
            public,
            sealed,
        })
    }

    pub(crate) fn open(self, passphrase: &Passphrase) -> Result<Backup> {
        let plain = self.sealing.open(passphrase, self.sealed, self.public)?;
        let (current, rest) = secret(&plain)?;
        let (next, rest) = secret(rest)?;
        if !rest.is_empty() {
            return Err(bad(TRAILING));
        }
        let current = current.ok_or(bad(BAD_KEY))?;
        if current.public() != *self.log.current() {
            return Err(bad(FOREIGN_KEY));
        }
        match (&next, self.mode) {
            (Some(next), BackupMode::Stored) if !self.log.commits_to(&next.public()) => {
                return Err(bad(FOREIGN_KEY));
            }
            (Some(_), BackupMode::Phrase { .. }) => return Err(bad(NEXT_WITH_PHRASE)),
            _ => {}
        }
        Ok(Backup {
            mode: self.mode,
            log: self.log,
            current,
            next,
        })
    }
}

impl Backup {
    pub(crate) fn encode(&self, passphrase: &Passphrase, sealing: Sealing) -> Result<Vec<u8>> {
        let log = self.log.to_canonical_bytes();
        let mut bytes = Vec::with_capacity(log.len() + 512);
        bytes.extend_from_slice(MAGIC);
        bytes.push(FILE_VERSION);
        bytes.push(match self.mode {
            BackupMode::Stored => STORED,
            BackupMode::Phrase { test: false } => PHRASE,
            BackupMode::Phrase { test: true } => PHRASE_TEST,
        });
        bytes.extend_from_slice(&sealing.to_bytes());
        let length = u32::try_from(log.len()).map_err(|_| bad(TOO_LARGE))?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&log);

        let mut plain = Zeroizing::new(Vec::new());
        for key in [Some(&self.current), self.next.as_ref()] {
            let secret = key.map(RootKey::to_secret_bytes).unwrap_or_default();
            let length = u16::try_from(secret.len()).map_err(|_| bad(TOO_LARGE))?;
            plain.extend_from_slice(&length.to_be_bytes());
            plain.extend_from_slice(&secret);
        }
        let sealed = sealing.seal(passphrase, &plain, &bytes)?;
        let length = u32::try_from(sealed.len()).map_err(|_| bad(TOO_LARGE))?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&sealed);
        let digest = hash(BACKUP_FILE, &bytes);
        bytes.extend_from_slice(&digest);
        Ok(bytes)
    }
}

fn field(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or(bad(CUT_SHORT))?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(bad(CUT_SHORT))
}

fn secret(bytes: &[u8]) -> Result<(Option<RootKey>, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(bad(CUT_SHORT))?;
    let (secret, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(bad(CUT_SHORT))?;
    if secret.is_empty() {
        return Ok((None, rest));
    }
    let key = RootKey::from_secret_bytes(secret).map_err(|_| bad(BAD_KEY))?;
    Ok((Some(key), rest))
}

const VERSION: u8 = 0x01;
const CURRENT_ID: u8 = 0x01;
const NEXT_ID: u8 = 0x02;
const PREFIX: &str = "tnk_";
const CHECKSUM_LENGTH: usize = 4;
const GROUP: usize = 4;

/// Which of the two root keys of a person a key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RootSlot {
    /// The key that signs for the person now.
    Current,
    /// The key that replaces the current one at the next rotation.
    Next,
}

impl RootSlot {
    fn id(self) -> u8 {
        match self {
            Self::Current => CURRENT_ID,
            Self::Next => NEXT_ID,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        match id {
            CURRENT_ID => Some(Self::Current),
            NEXT_ID => Some(Self::Next),
            _ => None,
        }
    }
}

impl fmt::Display for RootSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Current => "current",
            Self::Next => "next",
        })
    }
}

impl RootKey {
    /// Writes this key as a backup string that a person can copy. The string is a plain secret.
    pub fn to_backup(&self, slot: RootSlot) -> Zeroizing<String> {
        let secret = self.to_secret_bytes();
        let mut body = Zeroizing::new(Vec::with_capacity(length(secret.len())));
        body.push(VERSION);
        body.push(slot.id());
        body.extend_from_slice(&secret);
        encode(body)
    }

    /// Reads a key from a backup string. The string must be a backup of the `slot` key.
    ///
    /// Case, `-` and ASCII white space are ignored. Every version of the format computes the
    /// last 4 bytes in the same way, with the tag `thenet/backup/v1`. A new version that
    /// changes the checksum also changes the prefix.
    pub fn from_backup(text: &str, slot: RootSlot) -> Result<Self> {
        let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
        cleaned.extend(
            text.chars()
                .filter(|c| *c != '-' && !c.is_ascii_whitespace()),
        );

        let (prefix, encoded) = cleaned
            .split_at_checked(PREFIX.len())
            .ok_or(Error::InvalidBackup)?;
        if !prefix.eq_ignore_ascii_case(PREFIX) {
            return Err(Error::InvalidBackup);
        }

        let decoded = BASE32_NOPAD_NOCASE
            .decode_len(encoded.len())
            .map_err(|_| Error::InvalidBackup)?;
        let known = RootAlgorithm::ALL
            .iter()
            .any(|algorithm| length(algorithm.secret_length()) == decoded);
        if !known || BASE32_NOPAD_NOCASE.encode_len(decoded) != encoded.len() {
            return Err(Error::InvalidBackup);
        }
        let mut bytes = Zeroizing::new(vec![0u8; decoded]);
        BASE32_NOPAD_NOCASE
            .decode_mut(encoded.as_bytes(), bytes.as_mut_slice())
            .map_err(|_| Error::InvalidBackup)?;

        let (body, found) = decoded
            .checked_sub(CHECKSUM_LENGTH)
            .and_then(|at| bytes.split_at_checked(at))
            .ok_or(Error::InvalidBackup)?;
        if checksum(body) != found {
            return Err(Error::BackupChecksum);
        }

        let [version, slot_id, secret @ ..] = body else {
            return Err(Error::InvalidBackup);
        };
        if *version != VERSION {
            return Err(Error::InvalidBackup);
        }
        let found = RootSlot::from_id(*slot_id).ok_or(Error::InvalidBackup)?;
        if found != slot {
            return Err(Error::WrongRootSlot {
                expected: slot,
                found,
            });
        }

        Self::from_secret_bytes(secret)
    }
}

fn length(secret: usize) -> usize {
    2 + secret + CHECKSUM_LENGTH
}

fn encode(mut bytes: Zeroizing<Vec<u8>>) -> Zeroizing<String> {
    let checksum = checksum(&bytes);
    bytes.extend_from_slice(&checksum);

    let mut encoded = Zeroizing::new(vec![0u8; BASE32_NOPAD_NOCASE.encode_len(bytes.len())]);
    BASE32_NOPAD_NOCASE.encode_mut(&bytes, &mut encoded);
    encoded.make_ascii_lowercase();

    let mut text = Zeroizing::new(String::with_capacity(
        PREFIX.len() + encoded.len() + encoded.len() / GROUP,
    ));
    text.push_str(PREFIX);
    for (index, group) in encoded.chunks(GROUP).enumerate() {
        if index > 0 {
            text.push('-');
        }
        text.extend(group.iter().map(|byte| char::from(*byte)));
    }
    text
}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LENGTH] {
    let digest = hash(BACKUP, body);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests;
