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

    /// The id of the person. It is the hash of this record and never changes.
    pub fn person_id(&self) -> PersonId {
        PersonId(hash(PERSON, &self.to_canonical_bytes()))
    }

    /// The record in its fixed layout. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let current = self.current.to_canonical_bytes();
        let length = current.len() as u16;

        let mut bytes = Vec::with_capacity(1 + 2 + current.len() + 1 + self.next_digest.len());
        bytes.push(RECORD_VERSION);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&current);
        bytes.push(SHA256_ID);
        bytes.extend_from_slice(&self.next_digest);
        bytes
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
mod tests {
    use std::collections::HashSet;

    use super::{InceptionRecord, PersonId};
    use crate::{
        domain::{PERSON, hash},
        error::Error,
        root::{RootKey, RootPublicKey},
    };

    const GOLDEN_RECORD: &str = "010021018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c01fc42064cb84c9d0e7cd27498ce700ab521c1e4156d5ab8381cfa60169e04e59f";
    const GOLDEN_PERSON_ID: &str = "tnp_iwsoe3nyr37ijlzp24m6ctayr4w76vnuvm47g7jxkeimpec6sagq";

    fn key(seed: u8) -> RootPublicKey {
        RootKey::from_seed([seed; 32]).public()
    }

    fn record() -> InceptionRecord {
        InceptionRecord::new(&key(1), &key(2))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn the_record_bytes_and_the_person_id_of_fixed_keys_never_change() {
        let record = record();

        assert_eq!(hex(&record.to_canonical_bytes()), GOLDEN_RECORD);
        assert_eq!(record.person_id().to_string(), GOLDEN_PERSON_ID);
    }

    #[test]
    fn a_record_of_hybrid_keys_is_2021_bytes_and_reads_back() {
        let current = RootKey::from_seeds([1; 32], [2; 32]).public();
        let next = RootKey::from_seeds([3; 32], [4; 32]).public();
        let record = InceptionRecord::new(&current, &next);

        let bytes = record.to_canonical_bytes();

        assert_eq!(bytes.len(), 1 + 2 + 1985 + 1 + 32);
        assert_eq!(bytes[1..3], 1985u16.to_be_bytes());
        assert_eq!(bytes[3..1988], current.to_canonical_bytes());
        let read = InceptionRecord::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(read.person_id(), record.person_id());
        assert_eq!(*read.current(), current);
        assert!(read.commits_to(&next));
        assert_ne!(
            record.person_id(),
            InceptionRecord::new(&key(1), &next).person_id()
        );
    }

    #[test]
    fn record_bytes_are_version_then_current_key_then_digest() {
        let current = key(1).to_canonical_bytes();

        let bytes = record().to_canonical_bytes();

        assert_eq!(bytes.len(), 1 + 2 + 33 + 1 + 32);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1..3], [0, 33]);
        assert_eq!(bytes[3..36], current);
        assert_eq!(bytes[36], 0x01);
    }

    #[test]
    fn the_same_keys_give_the_same_person_id() {
        assert_eq!(record().person_id(), record().person_id());
    }

    #[test]
    fn another_current_key_gives_another_person_id() {
        let other = InceptionRecord::new(&key(3), &key(2));

        assert_ne!(other.person_id(), record().person_id());
    }

    #[test]
    fn another_next_key_gives_another_person_id() {
        let other = InceptionRecord::new(&key(1), &key(3));

        assert_ne!(other.person_id(), record().person_id());
    }

    #[test]
    fn the_record_commits_to_its_next_key_only() {
        let record = record();

        assert!(record.commits_to(&key(2)));
        assert!(!record.commits_to(&key(1)));
        assert!(!record.commits_to(&key(3)));
    }

    #[test]
    fn the_record_keeps_its_version_and_current_key() {
        let record = record();

        assert_eq!(record.version(), 1);
        assert_eq!(*record.current(), key(1));
    }

    #[test]
    fn record_bytes_round_trip() {
        let record = record();

        let read = InceptionRecord::from_canonical_bytes(&record.to_canonical_bytes()).unwrap();

        assert_eq!(read, record);
        assert_eq!(read.person_id(), record.person_id());
        assert!(read.commits_to(&key(2)));
    }

    #[test]
    fn a_record_with_an_unknown_version_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes[0] = 0x02;

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownRecordVersion(0x02)),
            "{error}"
        );
    }

    #[test]
    fn a_record_with_an_unknown_digest_algorithm_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes[36] = 0x02;

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownDigestAlgorithm(0x02)),
            "{error}"
        );
    }

    #[test]
    fn a_record_cut_short_at_any_byte_is_rejected() {
        let bytes = record().to_canonical_bytes();

        for length in 0..bytes.len() {
            let error = InceptionRecord::from_canonical_bytes(&bytes[..length]).unwrap_err();

            assert!(
                matches!(error, Error::InvalidInceptionRecord),
                "{length} bytes: {error}"
            );
        }
    }

    #[test]
    fn a_record_with_trailing_bytes_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes.push(0);

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidInceptionRecord), "{error}");
    }

    #[test]
    fn a_record_with_a_wrong_key_length_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes[2] = 32;

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn a_record_with_an_unknown_key_algorithm_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes[3] = 0x03;

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x03)),
            "{error}"
        );
    }

    #[test]
    fn a_record_with_a_weak_current_key_is_rejected() {
        let mut bytes = record().to_canonical_bytes();
        bytes[4] = 0x01;
        bytes[5..36].fill(0x00);

        let error = InceptionRecord::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn person_id_text_is_the_prefix_and_52_lowercase_base32_characters() {
        let text = record().person_id().to_string();

        assert_eq!(text.len(), 56);
        assert!(text.starts_with("tnp_"));
        assert!(
            text[4..]
                .chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c)),
            "{text}"
        );
    }

    #[test]
    fn person_id_text_round_trips() {
        let id = record().person_id();

        let read: PersonId = id.to_string().parse().unwrap();

        assert_eq!(read, id);
    }

    #[test]
    fn person_id_text_in_upper_case_parses_to_the_same_id() {
        let id = record().person_id();
        let upper = format!("tnp_{}", id.to_string()[4..].to_ascii_uppercase());

        let read: PersonId = upper.parse().unwrap();

        assert_eq!(read, id);
        assert_eq!(read.to_string(), id.to_string());
    }

    #[test]
    fn person_id_text_without_the_prefix_is_rejected() {
        let text = record().person_id().to_string();

        for wrong in [
            text[4..].to_string(),
            format!("TNP_{}", &text[4..]),
            format!("tnq_{}", &text[4..]),
        ] {
            let error = wrong.parse::<PersonId>().unwrap_err();

            assert!(matches!(error, Error::InvalidPersonId(_)), "{error}");
        }
    }

    #[test]
    fn person_id_text_of_the_wrong_length_is_rejected() {
        let text = record().person_id().to_string();

        for wrong in ["tnp_", &text[..55], &format!("{text}a"), &text[..12]] {
            let error = wrong.parse::<PersonId>().unwrap_err();

            assert!(matches!(error, Error::InvalidPersonId(_)), "{error}");
        }
    }

    #[test]
    fn person_id_text_with_bad_characters_is_rejected() {
        let text = record().person_id().to_string();

        for bad in ["1", "8", "0", "=", "-", " "] {
            let wrong = format!("{}{bad}{}", &text[..10], &text[11..]);

            let error = wrong.parse::<PersonId>().unwrap_err();

            assert!(matches!(error, Error::InvalidPersonId(_)), "{error}");
        }
    }

    #[test]
    fn person_id_text_with_extra_bits_in_the_last_character_is_rejected() {
        let wrong = format!("tnp_{}b", "a".repeat(51));

        let error = wrong.parse::<PersonId>().unwrap_err();

        assert!(matches!(error, Error::InvalidPersonId(_)), "{error}");
        assert!(
            format!("tnp_{}", "a".repeat(52))
                .parse::<PersonId>()
                .is_ok()
        );
    }

    #[test]
    fn a_node_id_is_not_a_person_id() {
        let node_id = "ab".repeat(32);

        let error = node_id.parse::<PersonId>().unwrap_err();

        assert!(matches!(error, Error::InvalidPersonId(_)), "{error}");
        assert!(error.to_string().contains(&node_id));
    }

    #[test]
    fn the_bytes_of_a_person_id_are_its_hash_and_read_back() {
        let id = record().person_id();

        assert_eq!(*id.as_bytes(), hash(PERSON, &record().to_canonical_bytes()));
        assert_eq!(PersonId::from_bytes(*id.as_bytes()), id);
        assert_ne!(PersonId::from_bytes([0; 32]), id);
    }

    #[test]
    fn debug_output_shows_the_text_form() {
        let id = record().person_id();

        assert_eq!(format!("{id:?}"), format!("PersonId({id})"));
    }

    #[test]
    fn equal_person_ids_hash_alike() {
        let ids: HashSet<PersonId> = [record().person_id(), record().person_id()].into();

        assert_eq!(ids.len(), 1);
    }
}
