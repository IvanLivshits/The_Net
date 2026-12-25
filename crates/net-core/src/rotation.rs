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
        let mut bytes = vec![RECORD_VERSION];
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.previous);
        self.revealed.write_framed(&mut bytes);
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
        let mut bytes = self.body.to_bytes();
        self.signature.write_framed(&mut bytes);
        bytes
    }

    pub(crate) fn write_framed(&self, bytes: &mut Vec<u8>) {
        let record = self.to_canonical_bytes();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a rotation record has fixed fields, a public key of at most 1985 bytes and a signature of at most 3374 bytes"
        )]
        let length = record.len() as u16;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&record);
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

    fn follows(&self, state: &Tip) -> Result<()> {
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

fn field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

/// The newest record of a key log: all that the check of the next record, of a
/// certificate and of a revocation list needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tip {
    person_id: PersonId,
    seq: u32,
    link: [u8; 32],
    next: [u8; 32],
    key: RootPublicKey,
}

/// The record that a tip is made from: the inception record, or a rotation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TipRecord {
    Inception(InceptionRecord),
    Rotation(RotationRecord),
}

impl Tip {
    fn of_inception(inception: &InceptionRecord) -> Self {
        Self {
            person_id: inception.person_id(),
            seq: 0,
            link: hash(ROTATION_PREV, &inception.to_canonical_bytes()),
            next: inception.next(),
            key: *inception.current(),
        }
    }

    fn of_rotation(record: &RotationRecord) -> Self {
        Self {
            person_id: record.body.person_id,
            seq: record.body.seq,
            link: record.link(),
            next: record.body.next_digest,
            key: record.body.revealed,
        }
    }

    fn at(inception: &InceptionRecord, rotations: &[RotationRecord]) -> Self {
        match rotations.last() {
            Some(record) => Self::of_rotation(record),
            None => Self::of_inception(inception),
        }
    }

    pub(crate) fn of(log: &KeyLog) -> Self {
        Self::at(&log.inception, &log.rotations)
    }

    /// The tip that `record` makes, if `record` is the record number `seq` of `person_id`
    /// and has the hash `link`. The hash stands for each check that the holder of the hash
    /// made before, so the signature of the record is not checked again.
    pub(crate) fn held(
        record: &TipRecord,
        person_id: PersonId,
        seq: u32,
        link: &[u8; 32],
    ) -> Option<Self> {
        let tip = match record {
            TipRecord::Inception(record) => Self::of_inception(record),
            TipRecord::Rotation(record) => Self::of_rotation(record),
        };
        (tip.person_id == person_id && tip.seq == seq && tip.link == *link).then_some(tip)
    }

    /// The tip that the inception record `record` makes, if it is the first record of the
    /// key log of `person_id`. The id of a person is the hash of that record.
    pub(crate) fn first(record: &TipRecord, person_id: PersonId) -> Option<Self> {
        let TipRecord::Inception(record) = record else {
            return None;
        };
        let tip = Self::of_inception(record);
        (tip.person_id == person_id).then_some(tip)
    }

    /// The tip after `record`, if `record` is the rotation that follows this tip.
    pub(crate) fn extended(&self, record: &RotationRecord) -> Result<Self> {
        if usize::try_from(record.body.seq).map_or(true, |seq| seq > MAX_ROTATIONS) {
            return Err(Error::InvalidKeyLog(LOG_TOO_LONG));
        }
        record.follows(self)?;
        Ok(Self::of_rotation(record))
    }

    pub(crate) fn person_id(&self) -> PersonId {
        self.person_id
    }

    pub(crate) fn seq(&self) -> u32 {
        self.seq
    }

    pub(crate) fn link(&self) -> [u8; 32] {
        self.link
    }

    pub(crate) fn key(&self) -> &RootPublicKey {
        &self.key
    }

    fn commits_to(&self, next: &RootPublicKey) -> bool {
        self.next == next_digest(next)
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
        if rotations.len() > MAX_ROTATIONS {
            return Err(Error::InvalidKeyLog(LOG_TOO_LONG));
        }
        for (index, record) in rotations.iter().enumerate() {
            #[expect(
                clippy::indexing_slicing,
                reason = "the index comes from the enumeration of the same records"
            )]
            record.follows(&Tip::at(&inception, &rotations[..index]))?;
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
        self.inception.write_framed(bytes);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a log has at most MAX_ROTATIONS rotations, which is 16"
        )]
        let count = self.rotations.len() as u16;
        bytes.extend_from_slice(&count.to_be_bytes());
        for record in &self.rotations {
            record.write_framed(bytes);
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

    pub(crate) fn tip_record(&self, root_seq: u32) -> Option<TipRecord> {
        let Some(before) = root_seq.checked_sub(1) else {
            return Some(TipRecord::Inception(self.inception.clone()));
        };
        let record = self.rotations.get(usize::try_from(before).ok()?)?;
        Some(TipRecord::Rotation(record.clone()))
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
        if self.rotations.len() >= MAX_ROTATIONS {
            return Err(Error::InvalidKeyLog(LOG_TOO_LONG));
        }
        let state = Tip::of(self);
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
mod tests;
