use std::{io, path::Path};

use crate::{
    error::{Error, Result},
    fs::{Replacing, begin_replace, read_limited},
    id::NodeId,
    person::PersonId,
    root::{RootKey, RootPublicKey, RootSignature},
    rotation::KeyLog,
};

const VERSION: u8 = 0x01;
const CONTEXT: &str = "thenet/revocation/v1";
const NODE_LENGTH: usize = 32;
const HEAD_LENGTH: usize = 1 + 32 + 4 + 8 + 2;
const MAX_SIGNATURE: usize = 8 * 1024;

pub(crate) const MAX_NODES: usize = 1024;
pub(crate) const MAX_BYTES: u64 =
    (HEAD_LENGTH + MAX_NODES * NODE_LENGTH + 2 + MAX_SIGNATURE) as u64;

/// The devices that a person revoked, signed by the root key of the person.
///
/// Each list has a version, which starts at 1. A list with a higher version replaces a list
/// with a lower one. A list holds at most 1024 devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    body: Body,
    signature: RootSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Body {
    person_id: PersonId,
    root_seq: u32,
    version: u64,
    nodes: Vec<NodeId>,
}

impl Body {
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEAD_LENGTH + self.nodes.len() * NODE_LENGTH);
        bytes.push(VERSION);
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.root_seq.to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a revocation list has at most MAX_NODES nodes, which is 1024"
        )]
        let count = self.nodes.len() as u16;
        bytes.extend_from_slice(&count.to_be_bytes());
        for node in &self.nodes {
            bytes.extend_from_slice(node.as_bytes());
        }
        bytes
    }
}

impl RevocationList {
    pub(crate) fn sign(
        root: &RootKey,
        log: &KeyLog,
        version: u64,
        mut nodes: Vec<NodeId>,
    ) -> Result<Self> {
        if root.public() != *log.current() {
            return Err(Error::NotCurrentRoot);
        }
        if version == 0 {
            return Err(invalid("the list version is 0"));
        }
        nodes.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
        nodes.dedup();
        if nodes.len() > MAX_NODES {
            return Err(Error::RevocationListFull);
        }

        let body = Body {
            person_id: log.person_id(),
            root_seq: log.root_seq(),
            version,
            nodes,
        };
        let signature = root.sign(CONTEXT, &body.to_bytes())?;
        Ok(Self { body, signature })
    }

    /// Checks that the person of `log` signed this list with the current root key.
    ///
    /// The list must name the person of the log and the number of its current root key. A
    /// higher number is [`Error::UnknownRootSeq`], and a lower one is
    /// [`Error::OutdatedRootSeq`]: the person rotated away from that key. The current root
    /// key of the log must have signed the list.
    pub fn verify(&self, log: &KeyLog) -> Result<()> {
        let expected = log.person_id();
        if self.body.person_id != expected {
            return Err(Error::RevocationPersonMismatch {
                expected,
                found: self.body.person_id,
            });
        }
        self.verify_at(log.root_seq(), log.current())
    }

    /// The same check with the number and the key of the current root key and no log. The
    /// caller checked the person.
    pub(crate) fn verify_at(&self, current: u32, key: &RootPublicKey) -> Result<()> {
        let found = self.body.root_seq;
        if found > current {
            return Err(Error::UnknownRootSeq(found));
        }
        if found < current {
            return Err(Error::OutdatedRootSeq { found, current });
        }
        key.verify(CONTEXT, &self.body.to_bytes(), &self.signature)
    }

    /// The version of the layout of the list.
    pub fn format_version(&self) -> u8 {
        VERSION
    }

    /// The person who revoked the devices.
    pub fn person_id(&self) -> PersonId {
        self.body.person_id
    }

    /// Which root key of the person signed the list. 0 is the key of the inception record.
    pub fn root_seq(&self) -> u32 {
        self.body.root_seq
    }

    /// The version of the list. It starts at 1 and grows with each revoked device.
    pub fn version(&self) -> u64 {
        self.body.version
    }

    /// The revoked devices, sorted by the bytes of their keys.
    pub fn nodes(&self) -> &[NodeId] {
        &self.body.nodes
    }

    /// The signature of the root key.
    pub fn signature(&self) -> &RootSignature {
        &self.signature
    }

    /// Whether the list revokes `node`.
    pub fn contains(&self, node: &NodeId) -> bool {
        self.body
            .nodes
            .binary_search_by(|other| other.as_bytes().cmp(node.as_bytes()))
            .is_ok()
    }

    /// Whether this list replaces `other`: both are lists of one person, and this list has
    /// the higher version. Verify both lists first.
    pub fn is_newer_than(&self, other: &RevocationList) -> bool {
        self.body.person_id == other.body.person_id && self.body.version > other.body.version
    }

    pub(crate) fn drops_from(&self, older: &RevocationList) -> bool {
        older.body.nodes.iter().any(|node| !self.contains(node))
    }

    /// Reads a list from a file that holds its canonical bytes.
    ///
    /// This checks the layout only. Call [`RevocationList::verify`] before the list is
    /// trusted. A file that is too large for a list is refused.
    pub fn load(path: &Path) -> Result<Self> {
        let unreadable = |source: Error| Error::InvalidRevocationFile {
            path: path.to_path_buf(),
            source: Box::new(source),
        };
        let bytes = read_limited(path, MAX_BYTES).map_err(|source| match source.kind() {
            io::ErrorKind::NotFound => Error::RevocationListMissing {
                path: path.to_path_buf(),
            },
            io::ErrorKind::InvalidData => unreadable(invalid("the file is too large")),
            _ => Error::ReadFile {
                path: path.to_path_buf(),
                source,
            },
        })?;
        Self::from_canonical_bytes(&bytes).map_err(unreadable)
    }

    /// Writes the canonical bytes of the list to `path`. A list that is stored there is
    /// replaced in one step, so a crash leaves the old list or the new one.
    ///
    /// While the list is written, a temporary file lies next to `path`. If that file
    /// already exists, nothing is written and the error names it.
    pub fn store(&self, path: &Path) -> Result<()> {
        let mut replacing = begin_replace(path).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => Error::RevocationBusy {
                path: Replacing::tmp(path),
            },
            _ => Error::WriteFile {
                path: path.to_path_buf(),
                source,
            },
        })?;
        let written = replacing
            .write(&self.to_canonical_bytes())
            .and_then(|()| replacing.commit());
        written.map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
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
    /// This checks the layout only. Call [`RevocationList::verify`] before the list is
    /// trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let ([version], rest) = take::<1>(bytes)?;
        if version != VERSION {
            return Err(invalid("the version is not known"));
        }
        let (person_id, rest) = take::<32>(rest)?;
        let (root_seq, rest) = take::<4>(rest)?;
        let (list_version, rest) = take::<8>(rest)?;
        let list_version = u64::from_be_bytes(list_version);
        if list_version == 0 {
            return Err(invalid("the list version is 0"));
        }

        let (count, mut rest) = take::<2>(rest)?;
        let count = usize::from(u16::from_be_bytes(count));
        if count > MAX_NODES {
            return Err(invalid("the list holds too many nodes"));
        }
        let mut nodes: Vec<NodeId> = Vec::with_capacity(count);
        for _ in 0..count {
            let (key, after) = take::<NODE_LENGTH>(rest)?;
            rest = after;
            let node = NodeId::from_bytes(&key).ok_or_else(|| invalid("a node id is not a key"))?;
            if let Some(last) = nodes.last()
                && last.as_bytes() >= node.as_bytes()
            {
                return Err(invalid("the node ids are not sorted and unique"));
            }
            nodes.push(node);
        }

        let (length, rest) = take::<2>(rest)?;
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
                nodes,
            },
            signature,
        })
    }
}

fn take<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8])> {
    let (head, rest) = bytes
        .split_first_chunk::<N>()
        .ok_or_else(|| invalid("the bytes end too early"))?;
    Ok((*head, rest))
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidRevocationList(reason)
}

#[cfg(test)]
pub(crate) mod testing {
    use iroh::SecretKey;

    use crate::id::NodeId;

    pub(crate) fn node(seed: u8) -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
    }
}

#[cfg(test)]
mod tests;
