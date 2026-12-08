use crate::{
    domain::{ROTATION_PREV, hash},
    error::{Error, Result},
    person::{InceptionRecord, PersonId, next_digest},
    root::{RootKey, RootPublicKey, RootSignature},
};

const RECORD_VERSION: u8 = 0x01;
const SHA256_ID: u8 = 0x01;
const CONTEXT: &str = "thenet/rotation/v1";
const LOG_VERSION: u8 = 0x01;
pub(crate) const LOG_CUT_SHORT: &str = "the log ends too early";
pub(crate) const LOG_TOO_LONG: &str = "the log has more than 16 rotations";

/// The largest number of rotations that the encoded form of a key log can hold.
pub(crate) const MAX_ROTATIONS: usize = 16;

/// One rotation of the root key of a person.
///
/// The record reveals the root key that the record before it committed to, and commits to
/// the root key that comes after. The revealed key signs the record. The key that was
/// current before does not sign: a rotation is how a person leaves a key that is lost or
/// stolen. A record is checked only as a part of a [`KeyLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRecord {
    body: Body,
    signature: RootSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Body {
    person_id: PersonId,
    seq: u32,
    previous: [u8; 32],
    revealed: RootPublicKey,
    next_digest: [u8; 32],
}

impl Body {
    fn to_bytes(&self) -> Vec<u8> {
        let revealed = self.revealed.to_canonical_bytes();
        let mut bytes = Vec::with_capacity(104 + revealed.len());
        bytes.push(RECORD_VERSION);
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.previous);
        bytes.extend_from_slice(&(revealed.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&revealed);
        bytes.push(SHA256_ID);
        bytes.extend_from_slice(&self.next_digest);
        bytes
    }
}

impl RotationRecord {
    fn sign(body: Body, signer: &RootKey) -> Result<Self> {
        let signature = signer.sign(CONTEXT, &body.to_bytes())?;
        Ok(Self { body, signature })
    }

    /// The version of the record layout.
    pub fn version(&self) -> u8 {
        RECORD_VERSION
    }

    /// The person that the record belongs to.
    pub fn person_id(&self) -> PersonId {
        self.body.person_id
    }

    /// The number of the rotation: 1 for the first rotation of a person.
    pub fn seq(&self) -> u32 {
        self.body.seq
    }

    /// The root key that this rotation reveals. It signs for the person after the rotation.
    pub fn revealed(&self) -> &RootPublicKey {
        &self.body.revealed
    }

    /// Tells if `next` is the root key that this record commits to.
    pub fn commits_to(&self, next: &RootPublicKey) -> bool {
        self.body.next_digest == next_digest(next)
    }

    /// The record in its fixed layout. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let signature = self.signature.to_canonical_bytes();
        let mut bytes = self.body.to_bytes();
        bytes.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&signature);
        bytes
    }

    /// Reads a record from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. The record is verified when it goes into a [`KeyLog`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidRotationRecord;
        let (version, rest) = bytes.split_first().ok_or(invalid("the record is empty"))?;
        if *version != RECORD_VERSION {
            return Err(Error::UnknownRecordVersion(*version));
        }
        let short = || invalid("the record is too short");
        let (person_id, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (seq, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (previous, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (revealed, rest) = field(rest).ok_or_else(short)?;
        let revealed = RootPublicKey::from_canonical_bytes(revealed)?;
        let (digest_id, rest) = rest.split_first().ok_or_else(short)?;
        if *digest_id != SHA256_ID {
            return Err(Error::UnknownDigestAlgorithm(*digest_id));
        }
        let (next_digest, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (signature, rest) = field(rest).ok_or_else(short)?;
        let signature = RootSignature::from_canonical_bytes(signature)?;
        if !rest.is_empty() {
            return Err(invalid("bytes follow the signature"));
        }
        if signature.algorithm() != revealed.algorithm() {
            return Err(invalid(
                "the signature and the revealed key have different algorithms",
            ));
        }

        Ok(Self {
            body: Body {
                person_id: PersonId::from_bytes(*person_id),
                seq: u32::from_be_bytes(*seq),
                previous: *previous,
                revealed,
                next_digest: *next_digest,
            },
            signature,
        })
    }

    fn link(&self) -> [u8; 32] {
        hash(ROTATION_PREV, &self.to_canonical_bytes())
    }

    fn follows(&self, state: &State<'_>) -> Result<()> {
        if self.body.person_id != state.person_id {
            return Err(Error::RotationPersonMismatch {
                expected: state.person_id,
                found: self.body.person_id,
            });
        }
        let expected = state.seq.checked_add(1).ok_or(Error::KeyLogFull)?;
        if self.body.seq != expected {
            return Err(Error::RotationOutOfOrder {
                expected,
                found: self.body.seq,
            });
        }
        if self.body.previous != state.link {
            return Err(Error::RotationNotLinked { seq: expected });
        }
        if !state.commits_to(&self.body.revealed) {
            return Err(Error::RotationKeyNotCommitted { seq: expected });
        }
        if self.commits_to(&self.body.revealed) {
            return Err(Error::RotationKeepsKey { seq: expected });
        }
        self.body
            .revealed
            .verify(CONTEXT, &self.body.to_bytes(), &self.signature)
    }
}

impl From<InceptionRecord> for KeyLog {
    /// The log of a person who never rotated: the inception record alone.
    fn from(inception: InceptionRecord) -> Self {
        Self {
            inception,
            rotations: Vec::new(),
        }
    }
}

fn put(bytes: &mut Vec<u8>, part: &[u8]) {
    bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
    bytes.extend_from_slice(part);
}

fn field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

struct State<'a> {
    person_id: PersonId,
    seq: u32,
    link: [u8; 32],
    inception: &'a InceptionRecord,
    last: Option<&'a RotationRecord>,
}

impl<'a> State<'a> {
    fn of(inception: &'a InceptionRecord, rotations: &'a [RotationRecord]) -> Result<Self> {
        let last = rotations.last();
        Ok(Self {
            person_id: inception.person_id(),
            seq: u32::try_from(rotations.len()).map_err(|_| Error::KeyLogFull)?,
            link: match last {
                Some(record) => record.link(),
                None => hash(ROTATION_PREV, &inception.to_canonical_bytes()),
            },
            inception,
            last,
        })
    }

    fn commits_to(&self, next: &RootPublicKey) -> bool {
        match self.last {
            Some(record) => record.commits_to(next),
            None => self.inception.commits_to(next),
        }
    }
}

/// The root keys of a person in order: the inception record and the rotations after it.
///
/// A key log is always verified. Each rotation reveals the key that the record before it
/// committed to, names the hash of the record before it, has the next number, and has a
/// valid signature of the revealed key. The log holds no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLog {
    inception: InceptionRecord,
    rotations: Vec<RotationRecord>,
}

impl KeyLog {
    /// Verifies the rotations against the inception record and makes the log.
    pub fn new(inception: InceptionRecord, rotations: Vec<RotationRecord>) -> Result<Self> {
        for (index, record) in rotations.iter().enumerate() {
            record.follows(&State::of(&inception, &rotations[..index])?)?;
        }
        Ok(Self {
            inception,
            rotations,
        })
    }

    /// The log in its fixed layout: the version, the inception record behind its length, the
    /// number of rotations, then each rotation record behind its length. The bytes are the
    /// same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![LOG_VERSION];
        self.encode_into(&mut bytes);
        bytes
    }

    /// Reads a log from the bytes that `to_canonical_bytes` returns, and verifies it.
    ///
    /// A log with more than 16 rotations is refused.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (version, rest) = bytes
            .split_first()
            .ok_or(Error::InvalidKeyLog("the log is empty"))?;
        if *version != LOG_VERSION {
            return Err(Error::InvalidKeyLog("the version is not known"));
        }
        let (log, rest) = Self::decode(rest)?;
        if !rest.is_empty() {
            return Err(Error::InvalidKeyLog("bytes follow the last record"));
        }
        Ok(log)
    }

    pub(crate) fn encode_into(&self, bytes: &mut Vec<u8>) {
        put(bytes, &self.inception.to_canonical_bytes());
        bytes.extend_from_slice(&(self.rotations.len() as u16).to_be_bytes());
        for record in &self.rotations {
            put(bytes, &record.to_canonical_bytes());
        }
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<(Self, &[u8])> {
        let short = || Error::InvalidKeyLog(LOG_CUT_SHORT);
        let (inception, rest) = field(bytes).ok_or_else(short)?;
        let inception = InceptionRecord::from_canonical_bytes(inception)?;
        let (count, mut rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if count > MAX_ROTATIONS {
            return Err(Error::InvalidKeyLog(LOG_TOO_LONG));
        }
        let mut rotations = Vec::with_capacity(count);
        for _ in 0..count {
            let (record, after) = field(rest).ok_or_else(short)?;
            rotations.push(RotationRecord::from_canonical_bytes(record)?);
            rest = after;
        }
        Ok((Self::new(inception, rotations)?, rest))
    }

    /// The first record of the person.
    pub fn inception(&self) -> &InceptionRecord {
        &self.inception
    }

    /// The rotations of the person, the oldest first.
    pub fn rotations(&self) -> &[RotationRecord] {
        &self.rotations
    }

    /// The id of the person. It is the hash of the inception record and never changes.
    pub fn person_id(&self) -> PersonId {
        self.inception.person_id()
    }

    /// The root key that signs for the person now: the key that the last rotation revealed,
    /// or the key of the inception record if the person never rotated.
    pub fn current(&self) -> &RootPublicKey {
        match self.rotations.last() {
            Some(record) => record.revealed(),
            None => self.inception.current(),
        }
    }

    /// The number of the current root key: the number of rotations.
    pub fn root_seq(&self) -> u32 {
        self.rotations.last().map_or(0, RotationRecord::seq)
    }

    /// Tells if `next` is the root key that the log commits to for the next rotation.
    pub fn commits_to(&self, next: &RootPublicKey) -> bool {
        match self.rotations.last() {
            Some(record) => record.commits_to(next),
            None => self.inception.commits_to(next),
        }
    }

    /// Whether this log replaces `other`: both are logs of one person, and this log is
    /// `other` with more rotations after it.
    pub fn is_longer_than(&self, other: &KeyLog) -> bool {
        self.inception == other.inception
            && self.rotations.len() > other.rotations.len()
            && self.rotations.starts_with(&other.rotations)
    }

    /// Whether the two logs are logs of one person that have different rotations with the
    /// same number. This means that the next root key of the person leaked.
    pub fn conflicts_with(&self, other: &KeyLog) -> bool {
        self.inception == other.inception
            && self
                .rotations
                .iter()
                .zip(&other.rotations)
                .any(|(own, theirs)| own != theirs)
    }

    pub(crate) fn tip(&self) -> [u8; 32] {
        match self.rotations.last() {
            Some(record) => record.link(),
            None => hash(ROTATION_PREV, &self.inception.to_canonical_bytes()),
        }
    }

    pub(crate) fn prefix(&self, root_seq: u32) -> Option<Self> {
        let rotations = self.rotations.get(..usize::try_from(root_seq).ok()?)?;
        Some(Self {
            inception: self.inception.clone(),
            rotations: rotations.to_vec(),
        })
    }

    pub(crate) fn after(&self, root_seq: u32) -> &[RotationRecord] {
        usize::try_from(root_seq)
            .ok()
            .and_then(|from| self.rotations.get(from..))
            .unwrap_or_default()
    }

    pub(crate) fn extended(&self, records: Vec<RotationRecord>) -> Result<Self> {
        let mut rotations = self.rotations.clone();
        rotations.extend(records);
        if rotations.len() > MAX_ROTATIONS {
            return Err(Error::InvalidKeyLog(LOG_TOO_LONG));
        }
        Self::new(self.inception.clone(), rotations)
    }

    pub(crate) fn rotate(&self, revealed: &RootKey) -> Result<(Self, RootKey)> {
        let next = RootKey::generate()?;
        let log = self.rotate_to(revealed, &next.public())?;
        Ok((log, next))
    }

    pub(crate) fn rotate_to(&self, revealed: &RootKey, next: &RootPublicKey) -> Result<Self> {
        let state = State::of(&self.inception, &self.rotations)?;
        let body = Body {
            person_id: state.person_id,
            seq: state.seq.checked_add(1).ok_or(Error::KeyLogFull)?,
            previous: state.link,
            revealed: revealed.public(),
            next_digest: next_digest(next),
        };
        let record = RotationRecord::sign(body, revealed)?;
        record.follows(&state)?;

        let mut rotations = self.rotations.clone();
        rotations.push(record);
        Ok(Self {
            inception: self.inception.clone(),
            rotations,
        })
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{Body, CONTEXT, KeyLog, LOG_TOO_LONG, RotationRecord, State};
    use crate::{
        domain::{ROTATION_PREV, hash},
        error::Error,
        person::{InceptionRecord, next_digest},
        root::{RootAlgorithm, RootKey},
    };

    const GOLDEN_SHA256: &str = "7dfe1665f19bd69bdfecace51c5e6d8d7de46df90b290472a8d71c9cda218f17";
    const HYBRID_LENGTH: usize = 5465;
    const ED25519_LENGTH: usize = 204;

    fn hybrid(seed: u8) -> RootKey {
        RootKey::from_seeds([seed; 32], [seed; 32])
    }

    fn plain(seed: u8) -> RootKey {
        RootKey::from_seed([seed; 32])
    }

    fn golden_inception() -> InceptionRecord {
        let current = RootKey::from_seeds([1; 32], [2; 32]);
        InceptionRecord::new(&current.public(), &hybrid(3).public())
    }

    fn golden() -> KeyLog {
        let log = KeyLog::new(golden_inception(), Vec::new()).unwrap();
        log.rotate_to(&hybrid(3), &hybrid(5).public()).unwrap()
    }

    fn small(person: u8) -> KeyLog {
        let record = InceptionRecord::new(&plain(person).public(), &plain(person + 1).public());
        KeyLog::new(record, Vec::new()).unwrap()
    }

    fn rotated(person: u8, rotations: u8) -> KeyLog {
        (1..=rotations).fold(small(person), |log, step| {
            log.rotate_to(&plain(person + step), &plain(person + step + 1).public())
                .unwrap()
        })
    }

    fn body_after(log: &KeyLog, revealed: &RootKey, next: &RootKey) -> Body {
        let state = State::of(&log.inception, &log.rotations).unwrap();
        Body {
            person_id: state.person_id,
            seq: state.seq + 1,
            previous: state.link,
            revealed: revealed.public(),
            next_digest: next_digest(&next.public()),
        }
    }

    fn with(log: &KeyLog, record: RotationRecord) -> crate::error::Result<KeyLog> {
        let mut rotations = log.rotations.clone();
        rotations.push(record);
        KeyLog::new(log.inception.clone(), rotations)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn a_log_with_0_1_and_2_rotations_verifies_and_names_the_last_revealed_key() {
        for rotations in 0..=2u8 {
            let log = rotated(10, rotations);

            let checked = KeyLog::new(log.inception().clone(), log.rotations().to_vec()).unwrap();

            assert_eq!(checked, log);
            assert_eq!(checked.root_seq(), u32::from(rotations));
            assert_eq!(checked.rotations().len(), usize::from(rotations));
            assert_eq!(checked.current(), &plain(10 + rotations).public());
            assert!(checked.commits_to(&plain(11 + rotations).public()));
            assert!(!checked.commits_to(&plain(10 + rotations).public()));
            assert_eq!(checked.person_id(), small(10).person_id());
            assert_eq!(checked.inception(), small(10).inception());
        }
    }

    #[test]
    fn a_record_shows_its_fields() {
        let log = rotated(10, 2);
        let record = &log.rotations()[1];

        assert_eq!(record.version(), 1);
        assert_eq!(record.seq(), 2);
        assert_eq!(record.person_id(), log.person_id());
        assert_eq!(record.revealed(), &plain(12).public());
        assert!(record.commits_to(&plain(13).public()));
        assert!(!record.commits_to(&plain(12).public()));
    }

    #[test]
    fn the_golden_rotation_has_fixed_bytes() {
        let log = golden();
        let record = &log.rotations()[0];
        let bytes = record.to_canonical_bytes();

        assert_eq!(bytes.len(), HYBRID_LENGTH);
        assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_SHA256);
        assert_eq!(
            log.person_id().to_string(),
            golden_inception().person_id().to_string()
        );
        assert_eq!(log.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_eq!(log.root_seq(), 1);
        assert_eq!(
            rotated(10, 1).rotations()[0].to_canonical_bytes().len(),
            ED25519_LENGTH
        );
    }

    #[test]
    fn the_bytes_have_the_fixed_layout() {
        let log = rotated(10, 1);
        let record = &log.rotations()[0];
        let bytes = record.to_canonical_bytes();
        let revealed = plain(11).public().to_canonical_bytes();
        let inception = small(10).inception().to_canonical_bytes();

        assert_eq!(bytes[0], 0x01);
        assert_eq!(&bytes[1..33], log.person_id().as_bytes());
        assert_eq!(bytes[33..37], 1u32.to_be_bytes());
        assert_eq!(bytes[37..69], hash(ROTATION_PREV, &inception));
        assert_ne!(&bytes[37..69], log.person_id().as_bytes());
        assert_eq!(bytes[69..71], (revealed.len() as u16).to_be_bytes());
        assert_eq!(bytes[71..104], revealed[..]);
        assert_eq!(bytes[104], 0x01);
        assert_eq!(bytes[105..137], next_digest(&plain(12).public()));
        assert_eq!(bytes[137..139], 65u16.to_be_bytes());
        let signature = plain(11).sign(CONTEXT, &bytes[..137]).unwrap();
        assert_eq!(bytes[139..], signature.to_canonical_bytes()[..]);
        assert_eq!(CONTEXT, "thenet/rotation/v1");
    }

    #[test]
    fn the_second_rotation_names_the_hash_of_the_whole_first_one() {
        let log = rotated(10, 2);
        let first = log.rotations()[0].to_canonical_bytes();

        let second = log.rotations()[1].to_canonical_bytes();

        assert_eq!(second[37..69], hash(ROTATION_PREV, &first));
    }

    #[test]
    fn the_bytes_parse_back_to_the_same_record() {
        for log in [rotated(10, 2), golden()] {
            for record in log.rotations() {
                let bytes = record.to_canonical_bytes();

                let parsed = RotationRecord::from_canonical_bytes(&bytes).unwrap();

                assert_eq!(&parsed, record);
                assert_eq!(parsed.to_canonical_bytes(), bytes);
            }
        }
    }

    #[test]
    fn a_rotation_that_the_old_current_key_signed_does_not_verify() {
        let log = small(10);
        let body = body_after(&log, &plain(11), &plain(12));

        let by_old = RotationRecord::sign(body.clone(), &plain(10)).unwrap();
        let by_new = RotationRecord::sign(body, &plain(11)).unwrap();

        assert!(matches!(with(&log, by_old), Err(Error::BadSignature)));
        assert_eq!(with(&log, by_new).unwrap(), rotated(10, 1));
    }

    #[test]
    fn a_revealed_key_that_was_not_committed_does_not_verify() {
        let log = small(10);
        let stranger = RotationRecord::sign(body_after(&log, &plain(50), &plain(51)), &plain(50));
        let current = RotationRecord::sign(body_after(&log, &plain(10), &plain(12)), &plain(10));

        for record in [stranger, current] {
            let error = with(&log, record.unwrap()).unwrap_err();

            assert!(
                matches!(error, Error::RotationKeyNotCommitted { seq: 1 }),
                "{error}"
            );
        }
    }

    #[test]
    fn a_wrong_hash_of_the_previous_record_does_not_verify() {
        let log = rotated(10, 1);
        let mut body = body_after(&log, &plain(12), &plain(13));
        body.previous = hash(ROTATION_PREV, &log.inception().to_canonical_bytes());
        let to_inception = RotationRecord::sign(body.clone(), &plain(12)).unwrap();
        body.previous = [0; 32];
        let to_nothing = RotationRecord::sign(body, &plain(12)).unwrap();

        for record in [to_inception, to_nothing] {
            let error = with(&log, record).unwrap_err();

            assert!(
                matches!(error, Error::RotationNotLinked { seq: 2 }),
                "{error}"
            );
        }
    }

    #[test]
    fn a_number_that_skips_or_repeats_does_not_verify() {
        let log = rotated(10, 1);
        for found in [0, 1, 3, u32::MAX] {
            let mut body = body_after(&log, &plain(12), &plain(13));
            body.seq = found;
            let record = RotationRecord::sign(body, &plain(12)).unwrap();

            let error = with(&log, record).unwrap_err();

            assert!(
                matches!(error, Error::RotationOutOfOrder { expected: 2, found: seen } if seen == found),
                "{error}"
            );
        }

        let twice = vec![log.rotations()[0].clone(), log.rotations()[0].clone()];
        let error = KeyLog::new(log.inception().clone(), twice).unwrap_err();
        assert!(
            matches!(
                error,
                Error::RotationOutOfOrder {
                    expected: 2,
                    found: 1
                }
            ),
            "{error}"
        );
        let later = rotated(10, 2).rotations()[1..].to_vec();
        let error = KeyLog::new(log.inception().clone(), later).unwrap_err();
        assert!(
            matches!(
                error,
                Error::RotationOutOfOrder {
                    expected: 1,
                    found: 2
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn a_rotation_of_another_person_does_not_verify() {
        let log = small(10);
        let other = rotated(30, 1);
        let mut body = body_after(&log, &plain(11), &plain(12));
        body.person_id = other.person_id();
        let renamed = RotationRecord::sign(body, &plain(11)).unwrap();

        for record in [renamed, other.rotations()[0].clone()] {
            let error = with(&log, record).unwrap_err();

            assert!(
                matches!(&error, Error::RotationPersonMismatch { expected, found }
                    if *expected == log.person_id() && *found == other.person_id()),
                "{error}"
            );
        }
    }

    #[test]
    fn a_rotation_to_the_key_that_it_reveals_does_not_verify() {
        let log = small(10);
        let body = body_after(&log, &plain(11), &plain(11));
        let record = RotationRecord::sign(body, &plain(11)).unwrap();

        let error = with(&log, record).unwrap_err();
        let helper = log.rotate_to(&plain(11), &plain(11).public()).unwrap_err();

        assert!(
            matches!(error, Error::RotationKeepsKey { seq: 1 }),
            "{error}"
        );
        assert!(
            matches!(helper, Error::RotationKeepsKey { seq: 1 }),
            "{helper}"
        );
    }

    #[test]
    fn every_changed_byte_of_a_record_fails() {
        let log = rotated(10, 1);
        let bytes = log.rotations()[0].to_canonical_bytes();

        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            let checked = RotationRecord::from_canonical_bytes(&changed)
                .and_then(|record| KeyLog::new(log.inception().clone(), vec![record]));

            assert!(checked.is_err(), "byte {index}");
        }
    }

    #[test]
    fn a_changed_byte_of_a_hybrid_record_fails() {
        let log = golden();
        let bytes = log.rotations()[0].to_canonical_bytes();
        let places = (0..139).chain((139..bytes.len()).step_by(211)).chain([
            2055,
            2056,
            2089,
            2091,
            2155,
            2156,
            bytes.len() - 1,
        ]);

        for index in places {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            let checked = RotationRecord::from_canonical_bytes(&changed)
                .and_then(|record| KeyLog::new(log.inception().clone(), vec![record]));

            assert!(checked.is_err(), "byte {index}");
        }
    }

    #[test]
    fn a_changed_first_record_breaks_the_second_one() {
        let log = rotated(10, 2);
        let other = small(10)
            .rotate_to(&plain(11), &plain(40).public())
            .unwrap();
        let mixed = vec![other.rotations()[0].clone(), log.rotations()[1].clone()];

        let error = KeyLog::new(log.inception().clone(), mixed).unwrap_err();

        assert!(
            matches!(error, Error::RotationNotLinked { seq: 2 }),
            "{error}"
        );
    }

    #[test]
    fn bytes_that_are_not_a_record_are_refused() {
        let bytes = rotated(10, 1).rotations()[0].to_canonical_bytes();
        let changed = |index: usize, value: u8| {
            let mut bytes = bytes.clone();
            bytes[index] = value;
            RotationRecord::from_canonical_bytes(&bytes).unwrap_err()
        };
        let mut longer = bytes.clone();
        longer.push(0);

        assert!(matches!(
            changed(0, 0x02),
            Error::UnknownRecordVersion(0x02)
        ));
        assert!(matches!(
            changed(104, 0x02),
            Error::UnknownDigestAlgorithm(0x02)
        ));
        assert!(matches!(
            RotationRecord::from_canonical_bytes(&longer).unwrap_err(),
            Error::InvalidRotationRecord("bytes follow the signature")
        ));
        assert!(matches!(
            RotationRecord::from_canonical_bytes(&[]).unwrap_err(),
            Error::InvalidRotationRecord("the record is empty")
        ));
        for length in [
            1,
            32,
            33,
            37,
            69,
            70,
            103,
            104,
            105,
            137,
            138,
            bytes.len() - 1,
        ] {
            let error = RotationRecord::from_canonical_bytes(&bytes[..length]).unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::InvalidRotationRecord("the record is too short")
                ),
                "{length}: {error}"
            );
        }
    }

    #[test]
    fn a_signature_of_another_algorithm_than_the_revealed_key_is_refused() {
        let log = small(10);
        let body = body_after(&log, &plain(11), &plain(12));
        let record = RotationRecord::sign(body, &hybrid(11)).unwrap();

        let error = RotationRecord::from_canonical_bytes(&record.to_canonical_bytes()).unwrap_err();

        assert!(
            matches!(
                error,
                Error::InvalidRotationRecord(
                    "the signature and the revealed key have different algorithms"
                )
            ),
            "{error}"
        );
        assert!(matches!(with(&log, record), Err(Error::BadSignature)));
    }

    #[test]
    fn a_log_moves_from_ed25519_keys_to_hybrid_keys_in_two_rotations() {
        let log = small(10);

        let first = log.rotate_to(&plain(11), &hybrid(12).public()).unwrap();
        let second = first.rotate_to(&hybrid(12), &hybrid(13).public()).unwrap();

        assert_eq!(first.current().algorithm(), RootAlgorithm::Ed25519);
        assert_eq!(second.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_eq!(second.person_id(), log.person_id());
        KeyLog::new(second.inception().clone(), second.rotations().to_vec()).unwrap();
    }

    #[test]
    fn the_tip_is_the_hash_that_the_next_rotation_must_name() {
        let (none, one, two) = (rotated(10, 0), rotated(10, 1), rotated(10, 2));

        assert_eq!(
            none.tip(),
            hash(ROTATION_PREV, &none.inception().to_canonical_bytes())
        );
        assert_eq!(
            one.tip(),
            hash(ROTATION_PREV, &one.rotations()[0].to_canonical_bytes())
        );
        assert_eq!(two.tip(), two.rotations()[1].link());
        assert_ne!(one.tip(), two.tip());
        assert_ne!(none.tip(), one.tip());
    }

    #[test]
    fn a_prefix_is_the_log_as_it_was_at_an_earlier_number() {
        let two = rotated(10, 2);

        assert_eq!(two.prefix(0), Some(rotated(10, 0)));
        assert_eq!(two.prefix(1), Some(rotated(10, 1)));
        assert_eq!(two.prefix(2), Some(two.clone()));
        assert_eq!(two.prefix(3), None);
        assert_eq!(two.prefix(u32::MAX), None);
    }

    #[test]
    fn the_records_after_a_number_are_the_ones_that_a_shorter_log_misses() {
        let two = rotated(10, 2);

        assert_eq!(two.after(0), two.rotations());
        assert_eq!(two.after(1), &two.rotations()[1..]);
        assert_eq!(two.after(2), []);
        assert_eq!(two.after(3), []);
    }

    #[test]
    fn a_log_is_extended_only_with_records_that_follow_it() {
        let (none, one, two) = (rotated(10, 0), rotated(10, 1), rotated(10, 2));
        let fork = one.rotate_to(&plain(12), &plain(40).public()).unwrap();

        assert_eq!(none.extended(two.rotations().to_vec()).unwrap(), two);
        assert_eq!(one.extended(two.after(1).to_vec()).unwrap(), two);
        assert_eq!(one.extended(Vec::new()).unwrap(), one);
        assert_eq!(one.extended(fork.after(1).to_vec()).unwrap(), fork);
        assert!(matches!(
            none.extended(two.after(1).to_vec()),
            Err(Error::RotationOutOfOrder { .. })
        ));
        assert!(matches!(
            fork.extended(rotated(10, 3).after(2).to_vec()),
            Err(Error::RotationNotLinked { .. })
        ));
        assert!(matches!(
            one.extended(rotated(20, 2).after(1).to_vec()),
            Err(Error::RotationPersonMismatch { .. })
        ));
    }

    #[test]
    fn a_log_is_not_extended_past_16_rotations() {
        let full = rotated(10, 16);
        let fifteen = full.prefix(15).unwrap();
        let more = fifteen.rotate_to(&plain(26), &plain(60).public()).unwrap();
        let past = more.rotate_to(&plain(60), &plain(61).public()).unwrap();

        assert_eq!(fifteen.extended(full.after(15).to_vec()).unwrap(), full);
        assert!(matches!(
            fifteen.extended(past.after(15).to_vec()),
            Err(Error::InvalidKeyLog(LOG_TOO_LONG))
        ));
    }

    #[test]
    fn a_longer_log_is_the_other_log_with_more_rotations() {
        let (none, one, two) = (rotated(10, 0), rotated(10, 1), rotated(10, 2));
        let branch = one.rotate_to(&plain(12), &plain(40).public()).unwrap();
        let other = rotated(30, 2);

        assert!(one.is_longer_than(&none));
        assert!(two.is_longer_than(&none));
        assert!(two.is_longer_than(&one));
        assert!(!none.is_longer_than(&one));
        assert!(!one.is_longer_than(&two));
        assert!(!two.is_longer_than(&two));
        assert!(!none.is_longer_than(&none));
        assert!(!other.is_longer_than(&none));
        assert!(!other.is_longer_than(&one));
        let fork = small(10)
            .rotate_to(&plain(11), &plain(41).public())
            .unwrap();
        let longer_fork = fork.rotate_to(&plain(41), &plain(42).public()).unwrap();
        assert!(!longer_fork.is_longer_than(&one));
        assert!(branch.is_longer_than(&one));
        assert!(!branch.is_longer_than(&two));
    }

    #[test]
    fn two_logs_conflict_when_they_differ_at_the_same_number() {
        let (none, one, two) = (rotated(10, 0), rotated(10, 1), rotated(10, 2));
        let fork = small(10)
            .rotate_to(&plain(11), &plain(41).public())
            .unwrap();
        let late_fork = one.rotate_to(&plain(12), &plain(40).public()).unwrap();
        let other = rotated(30, 2);

        assert!(fork.conflicts_with(&one));
        assert!(one.conflicts_with(&fork));
        assert!(fork.conflicts_with(&two));
        assert!(two.conflicts_with(&fork));
        assert!(late_fork.conflicts_with(&two));
        assert!(!late_fork.conflicts_with(&one));
        assert!(!one.conflicts_with(&one));
        assert!(!two.conflicts_with(&one));
        assert!(!one.conflicts_with(&two));
        assert!(!none.conflicts_with(&two));
        assert!(!fork.conflicts_with(&none));
        assert!(!other.conflicts_with(&two));
        assert!(!two.conflicts_with(&other));
    }

    #[test]
    fn the_helper_makes_a_rotation_to_a_new_hybrid_key_that_it_returns() {
        let log = small(10);

        let (first, next) = log.rotate(&plain(11)).unwrap();
        let (again, other) = log.rotate(&plain(11)).unwrap();
        let (second, _) = first.rotate(&next).unwrap();

        assert_eq!(first.root_seq(), 1);
        assert_eq!(first.current(), &plain(11).public());
        assert!(first.commits_to(&next.public()));
        assert_eq!(next.public().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_ne!(next.public(), other.public());
        assert!(first.conflicts_with(&again));
        assert_eq!(second.root_seq(), 2);
        assert_eq!(second.current(), &next.public());
        assert!(second.is_longer_than(&first));
        KeyLog::new(second.inception().clone(), second.rotations().to_vec()).unwrap();
    }

    #[test]
    fn the_helper_refuses_a_key_that_the_log_does_not_commit_to() {
        let log = rotated(10, 1);

        let error = log.rotate(&plain(11)).unwrap_err();

        assert!(
            matches!(error, Error::RotationKeyNotCommitted { seq: 2 }),
            "{error}"
        );
    }

    #[test]
    fn the_debug_output_of_a_log_holds_no_secret() {
        let (log, next) = small(10).rotate(&plain(11)).unwrap();

        let debug = format!("{log:?}");

        assert!(!debug.contains(&hex(&next.to_secret_bytes())), "{debug}");
        assert!(!debug.contains(&hex(&[11u8; 32])), "{debug}");
    }

    #[test]
    fn the_bytes_of_a_log_are_the_version_the_records_and_their_number() {
        let log = rotated(10, 2);
        let inception = log.inception().to_canonical_bytes();
        let records: Vec<Vec<u8>> = log
            .rotations()
            .iter()
            .map(RotationRecord::to_canonical_bytes)
            .collect();

        let bytes = log.to_canonical_bytes();

        let expected = [
            &[0x01][..],
            &[0, 69],
            &inception,
            &[0, 2],
            &[0, 204],
            &records[0],
            &[0, 204],
            &records[1],
        ]
        .concat();
        assert_eq!(bytes, expected);
        assert_eq!(small(10).to_canonical_bytes().len(), 1 + 2 + 69 + 2);
    }

    #[test]
    fn the_bytes_of_a_log_parse_back_to_the_same_log() {
        for log in [small(10), rotated(10, 1), rotated(10, 3), golden()] {
            let bytes = log.to_canonical_bytes();

            let parsed = KeyLog::from_canonical_bytes(&bytes).unwrap();

            assert_eq!(parsed, log);
            assert_eq!(parsed.to_canonical_bytes(), bytes);
        }
    }

    fn log_reason(bytes: &[u8]) -> &'static str {
        match KeyLog::from_canonical_bytes(bytes).unwrap_err() {
            Error::InvalidKeyLog(reason) => reason,
            other => panic!("{other}"),
        }
    }

    #[test]
    fn bytes_that_are_not_a_log_are_refused() {
        let bytes = rotated(10, 2).to_canonical_bytes();
        let mut version = bytes.clone();
        version[0] = 0x02;
        let mut longer = bytes.clone();
        longer.push(0);

        assert_eq!(log_reason(&[]), "the log is empty");
        for length in 1..bytes.len() {
            assert_eq!(log_reason(&bytes[..length]), "the log ends too early");
        }
        assert_eq!(log_reason(&version), "the version is not known");
        assert_eq!(log_reason(&longer), "bytes follow the last record");
    }

    #[test]
    fn the_bytes_of_a_log_are_verified_when_they_are_read() {
        let bytes = rotated(10, 2).to_canonical_bytes();
        let first = 1 + 2 + 69 + 2 + 2;

        for index in (3..bytes.len()).filter(|index| ![72, 73, 74, 75].contains(index)) {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            assert!(KeyLog::from_canonical_bytes(&changed).is_err(), "{index}");
        }
        let mut swapped = bytes.clone();
        let (left, right) = swapped[first..].split_at_mut(206);
        left[..204].swap_with_slice(&mut right[..204]);
        let error = KeyLog::from_canonical_bytes(&swapped).unwrap_err();
        assert!(
            matches!(
                error,
                Error::RotationOutOfOrder {
                    expected: 1,
                    found: 2
                }
            ),
            "{error}"
        );
    }

    #[test]
    fn a_log_holds_at_most_16_rotations_in_its_bytes() {
        let most = rotated(10, 16);
        let above = rotated(10, 17);

        assert_eq!(super::MAX_ROTATIONS, 16);
        assert_eq!(
            KeyLog::from_canonical_bytes(&most.to_canonical_bytes()).unwrap(),
            most
        );
        assert_eq!(
            log_reason(&above.to_canonical_bytes()),
            "the log has more than 16 rotations"
        );
    }

    #[test]
    fn an_inception_record_alone_is_a_log_without_rotations() {
        let record = golden_inception();

        let log = KeyLog::from(record.clone());

        assert_eq!(log, KeyLog::new(record.clone(), Vec::new()).unwrap());
        assert_eq!(log.root_seq(), 0);
        assert_eq!(log.current(), record.current());
    }
}
