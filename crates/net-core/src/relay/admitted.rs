use std::path::Path;

use super::{MAX_LIST_BYTES, MAX_SIGNATURE, RelayList, broken, read_file, take};
use crate::{
    error::{Error, Result},
    fs::{promote, stage},
    id::NodeId,
    issued::MAX_DEVICES,
    person::PersonId,
    revocation::RevocationList,
    root::{RootKey, RootSignature},
    rotation::KeyLog,
};

const LIST_VERSION: u8 = 0x01;
const LIST_CONTEXT: &str = "thenet/relay-admitted/v1";
const NODE_LENGTH: usize = 32;
const LIST_HEAD: usize = 1 + 32 + 4 + 8 + 8 + 2;
pub(crate) const MAX_ADMITTED_BYTES: u64 =
    (LIST_HEAD + MAX_DEVICES * NODE_LENGTH + 2 + MAX_SIGNATURE) as u64;
const MAX_LOG_BYTES: u64 = 1024 * 1024;
const MAX_REVOKED_BYTES: u64 = 256 * 1024;
const PACK_MAGIC: &[u8; 4] = b"TNRP";
const PACK_VERSION: u8 = 0x01;
const PACK_HEAD: usize = 4 + 1 + 8;
pub(crate) const MAX_PACK_BYTES: u64 = PACK_HEAD as u64
    + 4 * 4
    + MAX_LOG_BYTES
    + MAX_LIST_BYTES
    + MAX_ADMITTED_BYTES
    + MAX_REVOKED_BYTES;
const CUT_SHORT: &str = "the bytes end too early";

/// The node keys that the relays of a person serve, signed by the root key of the person.
///
/// A relay on a machine without the root keys admits a node key only if this list holds
/// it. The list holds keys only: no name, no role and no certificate of a device. It has
/// a version, which starts at 1, and the time when it was signed. A list of a later root
/// key replaces a list of an earlier one, and between two lists of one root key the list
/// with the higher version replaces the other. A list holds at most 4096 keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedList {
    body: Body,
    signature: RootSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Body {
    person_id: PersonId,
    root_seq: u32,
    version: u64,
    signed_at: u64,
    nodes: Vec<NodeId>,
}

impl Body {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(LIST_HEAD + self.nodes.len() * NODE_LENGTH);
        bytes.push(LIST_VERSION);
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.root_seq.to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.signed_at.to_be_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "an admitted list has at most MAX_DEVICES nodes, which is 4096"
        )]
        let count = self.nodes.len() as u16;
        bytes.extend_from_slice(&count.to_be_bytes());
        for node in &self.nodes {
            bytes.extend_from_slice(node.as_bytes());
        }
        bytes
    }
}

pub(crate) fn sorted(mut nodes: Vec<NodeId>) -> Vec<NodeId> {
    nodes.sort_unstable_by(|one, other| one.as_bytes().cmp(other.as_bytes()));
    nodes.dedup();
    nodes
}

impl AdmittedList {
    pub(crate) fn sign(
        root: &RootKey,
        log: &KeyLog,
        version: u64,
        signed_at: u64,
        nodes: Vec<NodeId>,
    ) -> Result<Self> {
        if root.public() != *log.current() {
            return Err(Error::NotCurrentRoot);
        }
        if version == 0 {
            return Err(Error::InvalidAdmittedList("the list version is 0"));
        }
        let nodes = sorted(nodes);
        if nodes.len() > MAX_DEVICES {
            return Err(Error::InvalidAdmittedList(
                "the list holds too many node keys",
            ));
        }
        let body = Body {
            person_id: log.person_id(),
            root_seq: log.root_seq(),
            version,
            signed_at,
            nodes,
        };
        let signature = root.sign(LIST_CONTEXT, &body.to_bytes())?;
        Ok(Self { body, signature })
    }

    /// Checks that the person of `log` signed this list with the current root key.
    ///
    /// The list must name the person of the log and the number of its current root key. A
    /// higher number is [`Error::UnknownRootSeq`], and a lower one is
    /// [`Error::OutdatedRootSeq`]. A relay takes a list only after this check.
    pub fn verify(&self, log: &KeyLog) -> Result<()> {
        let expected = log.person_id();
        if self.body.person_id != expected {
            return Err(Error::RelayListPersonMismatch {
                expected,
                found: self.body.person_id,
            });
        }
        let (found, current) = (self.body.root_seq, log.root_seq());
        if found > current {
            return Err(Error::UnknownRootSeq(found));
        }
        if found < current {
            return Err(Error::OutdatedRootSeq { found, current });
        }
        log.current()
            .verify(LIST_CONTEXT, &self.body.to_bytes(), &self.signature)
    }

    /// The person whose devices the list names.
    pub fn person_id(&self) -> PersonId {
        self.body.person_id
    }

    /// Which root key of the person signed the list. 0 is the key of the inception record.
    pub fn root_seq(&self) -> u32 {
        self.body.root_seq
    }

    /// The version of the list. It starts at 1 and grows with each change.
    pub fn version(&self) -> u64 {
        self.body.version
    }

    /// When the list was signed, in seconds since 1970, by the clock of the machine with
    /// the root keys.
    pub fn signed_at(&self) -> u64 {
        self.body.signed_at
    }

    /// The node keys, sorted by their bytes.
    pub fn nodes(&self) -> &[NodeId] {
        &self.body.nodes
    }

    /// Whether the list holds the node key `node`.
    pub fn contains(&self, node: &NodeId) -> bool {
        self.body
            .nodes
            .binary_search_by(|other| other.as_bytes().cmp(node.as_bytes()))
            .is_ok()
    }

    /// Whether this list replaces `other`. Both must be lists of one person. A list of a
    /// later root key replaces a list of an earlier one. Between two lists of one root key,
    /// the list with the higher version replaces the other. Verify both lists first.
    pub fn is_newer_than(&self, other: &AdmittedList) -> bool {
        self.body.person_id == other.body.person_id
            && (self.body.root_seq, self.body.version) > (other.body.root_seq, other.body.version)
    }

    /// The list in its fixed layout: the signed fields, then the signature behind its
    /// length. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.body.to_bytes();
        self.signature.write_framed(&mut bytes);
        bytes
    }

    /// Reads a list from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. Call [`AdmittedList::verify`] before the list is
    /// trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidAdmittedList;
        let ([version], rest) = take::<1>(bytes).ok_or(invalid(CUT_SHORT))?;
        if version != LIST_VERSION {
            return Err(invalid("the version is not known"));
        }
        let (person_id, rest) = take::<32>(rest).ok_or(invalid(CUT_SHORT))?;
        let (root_seq, rest) = take::<4>(rest).ok_or(invalid(CUT_SHORT))?;
        let (list_version, rest) = take::<8>(rest).ok_or(invalid(CUT_SHORT))?;
        let list_version = u64::from_be_bytes(list_version);
        if list_version == 0 {
            return Err(invalid("the list version is 0"));
        }
        let (signed_at, rest) = take::<8>(rest).ok_or(invalid(CUT_SHORT))?;
        let (count, mut rest) = take::<2>(rest).ok_or(invalid(CUT_SHORT))?;
        let count = usize::from(u16::from_be_bytes(count));
        if count > MAX_DEVICES {
            return Err(invalid("the list holds too many node keys"));
        }
        let mut nodes: Vec<NodeId> = Vec::with_capacity(count);
        for _ in 0..count {
            let (node, after) = take::<NODE_LENGTH>(rest).ok_or(invalid(CUT_SHORT))?;
            rest = after;
            let node = NodeId::from_bytes(&node).ok_or(invalid("a node key is not a key"))?;
            if nodes
                .last()
                .is_some_and(|last| last.as_bytes() >= node.as_bytes())
            {
                return Err(invalid("the node keys are not sorted and unique"));
            }
            nodes.push(node);
        }
        let (length, rest) = take::<2>(rest).ok_or(invalid(CUT_SHORT))?;
        if usize::from(u16::from_be_bytes(length)) != rest.len() {
            return Err(invalid("the length of the signature is wrong"));
        }
        let signature = RootSignature::from_canonical_bytes(rest)
            .map_err(|_| invalid("the signature is not a root signature"))?;
        Ok(Self {
            body: Body {
                person_id: PersonId::from_bytes(person_id),
                root_seq: u32::from_be_bytes(root_seq),
                version: list_version,
                signed_at: u64::from_be_bytes(signed_at),
                nodes,
            },
            signature,
        })
    }

    /// Reads a list from a file that holds its canonical bytes. A file that does not exist
    /// is `None`.
    ///
    /// This checks the layout only. Call [`AdmittedList::verify`] before the list is
    /// trusted.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let Some(bytes) = read_file(path, MAX_ADMITTED_BYTES)? else {
            return Ok(None);
        };
        Self::from_canonical_bytes(&bytes)
            .map(Some)
            .map_err(|source| broken(path, source))
    }
}

/// What a relay on a machine without the root keys needs: the key log of the person, the
/// relay list, the admitted list and the revocation list.
///
/// [`RootStore::relay_pack`](crate::RootStore::relay_pack) makes it on the machine with
/// the root keys, and the person carries it to the relay machine as one file. It holds no
/// secret. Each part is signed, and
/// [`Locations::import_relay_pack`](crate::Locations::import_relay_pack) checks each part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPack {
    pub(crate) made_at: u64,
    pub(crate) log: KeyLog,
    pub(crate) relays: RelayList,
    pub(crate) admitted: AdmittedList,
    pub(crate) revoked: Option<RevocationList>,
}

fn put(bytes: &mut Vec<u8>, part: &[u8]) {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a part is a key log of at most 16 rotations or a list of at most 4096 nodes, far less than 4 GiB"
    )]
    let length = part.len() as u32;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(part);
}

fn part(bytes: &[u8], limit: u64) -> Option<(&[u8], &[u8])> {
    let (length, rest) = take::<4>(bytes)?;
    let length = u32::from_be_bytes(length);
    if u64::from(length) > limit {
        return None;
    }
    rest.split_at_checked(length as usize)
}

impl RelayPack {
    /// Checks each part of the pack against its key log: the relay list, the admitted
    /// list and the revocation list must be signed by the current root key of the log.
    pub fn verify(&self) -> Result<()> {
        self.relays.verify(&self.log)?;
        self.admitted.verify(&self.log)?;
        match &self.revoked {
            Some(revoked) => revoked.verify(&self.log),
            None => Ok(()),
        }
    }

    /// The person of the pack.
    pub fn person_id(&self) -> PersonId {
        self.log.person_id()
    }

    /// When the pack was made, in seconds since 1970, by the clock of the machine with the
    /// root keys. No signature covers this time.
    pub fn made_at(&self) -> u64 {
        self.made_at
    }

    /// The admitted list of the pack.
    pub fn admitted(&self) -> &AdmittedList {
        &self.admitted
    }

    /// The relay list of the pack.
    pub fn relays(&self) -> &RelayList {
        &self.relays
    }

    /// The revocation list of the pack, or `None` if the person revoked no device.
    pub fn revoked(&self) -> Option<&RevocationList> {
        self.revoked.as_ref()
    }

    /// The pack in its fixed layout.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = PACK_MAGIC.to_vec();
        bytes.push(PACK_VERSION);
        bytes.extend_from_slice(&self.made_at.to_be_bytes());
        put(&mut bytes, &self.log.to_canonical_bytes());
        put(&mut bytes, &self.relays.to_canonical_bytes());
        put(&mut bytes, &self.admitted.to_canonical_bytes());
        match &self.revoked {
            Some(revoked) => put(&mut bytes, &revoked.to_canonical_bytes()),
            None => put(&mut bytes, &[]),
        }
        bytes
    }

    /// Whether `bytes` start as a pack does. A relay list and an address record do not.
    pub fn is_pack(bytes: &[u8]) -> bool {
        bytes.starts_with(PACK_MAGIC)
    }

    /// Reads a pack from the bytes that `to_bytes` returns.
    ///
    /// This checks the layout and the key log. Call [`RelayPack::verify`] before the pack
    /// is trusted.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = Error::InvalidRelayPack;
        let (magic, rest) = take::<4>(bytes).ok_or(invalid(CUT_SHORT))?;
        if &magic != PACK_MAGIC {
            return Err(invalid("the bytes do not start as a pack"));
        }
        let ([version], rest) = take::<1>(rest).ok_or(invalid(CUT_SHORT))?;
        if version != PACK_VERSION {
            return Err(invalid("the version is not known"));
        }
        let (made_at, rest) = take::<8>(rest).ok_or(invalid(CUT_SHORT))?;
        let cut = invalid("a part is cut short or too large");
        let (log, rest) = part(rest, MAX_LOG_BYTES).ok_or(cut)?;
        let (relays, rest) = part(rest, MAX_LIST_BYTES).ok_or(invalid(CUT_SHORT))?;
        let (admitted, rest) = part(rest, MAX_ADMITTED_BYTES).ok_or(invalid(CUT_SHORT))?;
        let (revoked, rest) = part(rest, MAX_REVOKED_BYTES).ok_or(invalid(CUT_SHORT))?;
        if !rest.is_empty() {
            return Err(invalid("bytes follow the last part"));
        }
        let revoked = match revoked.is_empty() {
            true => None,
            false => Some(RevocationList::from_canonical_bytes(revoked)?),
        };
        Ok(Self {
            made_at: u64::from_be_bytes(made_at),
            log: KeyLog::from_canonical_bytes(log)?,
            relays: RelayList::from_canonical_bytes(relays)?,
            admitted: AdmittedList::from_canonical_bytes(admitted)?,
            revoked,
        })
    }

    /// Reads a pack from a file. A file that is damaged is an
    /// [`Error::InvalidRelayFile`].
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, MAX_PACK_BYTES)?.ok_or_else(|| Error::ReadFile {
            path: path.to_path_buf(),
            source: std::io::ErrorKind::NotFound.into(),
        })?;
        Self::from_bytes(&bytes).map_err(|source| broken(path, source))
    }

    /// Writes the pack to a file, in one step. A file that exists is replaced.
    pub fn store(&self, path: &Path) -> Result<()> {
        let written = stage(path, &self.to_bytes()).and_then(|tmp| promote(&tmp, path));
        written.map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }
}
