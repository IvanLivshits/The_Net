use std::{fmt, str::FromStr};

use data_encoding::BASE32_NOPAD_NOCASE;

use crate::{
    domain::{NEXT_ROOT, PERSON, hash},
    error::{Error, Result},
    root::RootPublicKey,
};

const RECORD_VERSION: u8 = 0x01;
const SHA256_ID: u8 = 0x01;
const PREFIX: &str = "tnp_";
const ENCODED_LENGTH: usize = 52;

/// The first record of a person: the current root key and a commitment to the next one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InceptionRecord {
    current: RootPublicKey,
    next_digest: [u8; 32],
}

impl InceptionRecord {
    /// Creates the record for a current root key and the root key that replaces it later.
    pub fn new(current: &RootPublicKey, next: &RootPublicKey) -> Self {
        Self {
            current: *current,
            next_digest: next_digest(next),
        }
    }

    /// The version of the record layout.
    pub fn version(&self) -> u8 {
        RECORD_VERSION
    }

    /// The root key that signs for the person now.
    pub fn current(&self) -> &RootPublicKey {
        &self.current
    }

    /// Tells if `next` is the root key that this record commits to.
    pub fn commits_to(&self, next: &RootPublicKey) -> bool {
        self.next_digest == next_digest(next)
    }

    pub(crate) fn next(&self) -> [u8; 32] {
        self.next_digest
    }

    /// The id of the person. It is the hash of this record and never changes.
    pub fn person_id(&self) -> PersonId {
        PersonId(hash(PERSON, &self.to_canonical_bytes()))
    }

    /// The record in its fixed layout. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![RECORD_VERSION];
        self.current.write_framed(&mut bytes);
        bytes.push(SHA256_ID);
        bytes.extend_from_slice(&self.next_digest);
        bytes
    }

    pub(crate) fn write_framed(&self, bytes: &mut Vec<u8>) {
        let record = self.to_canonical_bytes();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an inception record has 35 bytes and a public key of at most 1985 bytes"
        )]
        let length = record.len() as u16;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&record);
    }

    /// Reads a record from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (version, rest) = bytes.split_first().ok_or(Error::InvalidInceptionRecord)?;
        if *version != RECORD_VERSION {
            return Err(Error::UnknownRecordVersion(*version));
        }

        let (length, rest) = rest
            .split_first_chunk::<2>()
            .ok_or(Error::InvalidInceptionRecord)?;
        let length = usize::from(u16::from_be_bytes(*length));
        let (current, rest) = rest
            .split_at_checked(length)
            .ok_or(Error::InvalidInceptionRecord)?;
        let current = RootPublicKey::from_canonical_bytes(current)?;

        let (digest_id, rest) = rest.split_first().ok_or(Error::InvalidInceptionRecord)?;
        if *digest_id != SHA256_ID {
            return Err(Error::UnknownDigestAlgorithm(*digest_id));
        }
        let next_digest = rest.try_into().map_err(|_| Error::InvalidInceptionRecord)?;

        Ok(Self {
            current,
            next_digest,
        })
    }
}

pub(crate) fn next_digest(next: &RootPublicKey) -> [u8; 32] {
    hash(NEXT_ROOT, &next.to_canonical_bytes())
}

/// The permanent id of a person. It stays the same when the root key rotates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PersonId([u8; 32]);

impl PersonId {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for PersonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = BASE32_NOPAD_NOCASE.encode(&self.0).to_ascii_lowercase();
        write!(f, "{PREFIX}{encoded}")
    }
}

impl fmt::Debug for PersonId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PersonId({self})")
    }
}

impl FromStr for PersonId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let invalid = || Error::InvalidPersonId(text.to_string());

        let encoded = text.strip_prefix(PREFIX).ok_or_else(invalid)?;
        if encoded.len() != ENCODED_LENGTH {
            return Err(invalid());
        }
        let bytes = BASE32_NOPAD_NOCASE
            .decode(encoded.as_bytes())
            .map_err(|_| invalid())?;

        Ok(Self(bytes.try_into().map_err(|_| invalid())?))
    }
}

#[cfg(test)]
mod tests;
