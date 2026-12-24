use std::collections::BTreeSet;

use super::FriendEntry;
use crate::{
    domain::{FRIEND_DIGEST, hash},
    id::NodeId,
    person::PersonId,
    revocation::{self, RevocationList},
    rotation::{Tip, TipRecord},
};

pub(crate) const MAX_DEVICES: usize = 8;
pub(crate) const DIGEST_LENGTH: usize = 32 + 8 + 4 + 1 + 4 + 8 + 8;
pub(crate) const MAX_RECORD: usize = 1
    + 2
    + super::MAX_ENTRY
    + 1
    + 4
    + 32
    + 1
    + MAX_DEVICES * (32 + 8)
    + 8
    + 2
    + revocation::MAX_NODES * 32;

const VERSION: u8 = 0x01;
const NO_STATE: u8 = 0x00;
const HAS_STATE: u8 = 0x01;
const NO_LOG: u32 = u32::MAX;

pub(crate) const CUT_SHORT: &str = "the record of a friend ends too early";
pub(crate) const UNKNOWN_VERSION: &str = "the version of the record of a friend is not known";
pub(crate) const MALFORMED: &str = "the record of a friend is not well formed";
pub(crate) const TOO_LARGE: &str = "the record of a friend is too large";
pub(crate) const NOT_VALID: &str = "the entry of a friend is not valid";
pub(crate) const STATE_MISMATCH: &str =
    "the record of a friend has a key log for a removal, or none for a friend";

type Outcome<T> = Result<T, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) node: NodeId,
    pub(crate) seen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) root_seq: u32,
    pub(crate) tip: [u8; 32],
    pub(crate) devices: Vec<Known>,
    pub(crate) list: u64,
    pub(crate) revoked: BTreeSet<[u8; 32]>,
}

impl State {
    pub(crate) fn new(tip: &Tip) -> Self {
        Self {
            root_seq: tip.seq(),
            tip: tip.link(),
            devices: Vec::new(),
            list: 0,
            revoked: BTreeSet::new(),
        }
    }

    pub(crate) fn revokes(&self, node: &NodeId) -> bool {
        self.revoked.contains(node.as_bytes())
    }

    pub(crate) fn nodes(&self) -> Vec<NodeId> {
        self.devices.iter().map(|known| known.node).collect()
    }

    pub(crate) fn tip_of(&self, friend: PersonId, record: &TipRecord) -> Option<Tip> {
        Tip::held(record, friend, self.root_seq, &self.tip)
    }

    pub(crate) fn grow(&mut self, tip: &Tip) -> bool {
        self.moved(tip.seq(), tip.link())
    }

    fn moved(&mut self, root_seq: u32, tip: [u8; 32]) -> bool {
        if root_seq <= self.root_seq {
            return false;
        }
        (self.root_seq, self.tip, self.list) = (root_seq, tip, 0);
        self.revoked.clear();
        true
    }

    pub(crate) fn take_list(&mut self, list: &RevocationList, tip: &Tip) -> bool {
        if tip.seq() != self.root_seq
            || list.person_id() != tip.person_id()
            || list.verify_at(tip.seq(), tip.key()).is_err()
            || list.version() <= self.list
        {
            return false;
        }
        self.list = list.version();
        self.revoke(list.nodes().iter().map(|node| *node.as_bytes()));
        true
    }

    fn revoke(&mut self, nodes: impl Iterator<Item = [u8; 32]>) {
        for node in nodes {
            if self.revoked.len() >= revocation::MAX_NODES {
                break;
            }
            self.revoked.insert(node);
        }
        self.tidy();
    }

    pub(crate) fn see(&mut self, node: NodeId, seen: u64) {
        match self.devices.iter_mut().find(|known| known.node == node) {
            Some(known) => known.seen = known.seen.max(seen),
            None => self.devices.push(Known { node, seen }),
        }
        self.tidy();
    }

    pub(crate) fn merge(&mut self, theirs: State) {
        let same = self.moved(theirs.root_seq, theirs.tip) || theirs.root_seq == self.root_seq;
        if same {
            self.revoke(theirs.revoked.into_iter());
        }
        for known in theirs.devices {
            self.see(known.node, known.seen);
        }
    }

    fn tidy(&mut self) {
        let revoked = &self.revoked;
        self.devices
            .retain(|known| !revoked.contains(known.node.as_bytes()));
        self.devices.sort_by(|a, b| {
            b.seen
                .cmp(&a.seen)
                .then_with(|| a.node.as_bytes().cmp(b.node.as_bytes()))
        });
        self.devices.truncate(MAX_DEVICES);
    }

    fn devices_digest(&self) -> [u8; 8] {
        let mut nodes: Vec<[u8; 32]> = self
            .devices
            .iter()
            .map(|known| *known.node.as_bytes())
            .collect();
        nodes.sort();
        short(&hash(FRIEND_DIGEST, &nodes.concat()))
    }

    fn revoked_digest(&self) -> [u8; 8] {
        if self.revoked.is_empty() {
            return [0; 8];
        }
        let nodes: Vec<[u8; 32]> = self.revoked.iter().copied().collect();
        short(&hash(FRIEND_DIGEST, &nodes.concat()))
    }
}

fn short(digest: &[u8; 32]) -> [u8; 8] {
    let (head, _) = digest.split_first_chunk::<8>().unwrap_or((&[0; 8], &[]));
    *head
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FriendRecord {
    pub(crate) entry: FriendEntry,
    pub(crate) state: Option<State>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Digest {
    pub(crate) friend: [u8; 32],
    entry: [u8; 8],
    version: u32,
    removed: bool,
    log: u32,
    revoked: [u8; 8],
    devices: [u8; 8],
}

impl Digest {
    pub(crate) fn to_bytes(self) -> [u8; DIGEST_LENGTH] {
        let mut bytes = Vec::with_capacity(DIGEST_LENGTH);
        bytes.extend_from_slice(&self.friend);
        bytes.extend_from_slice(&self.entry);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.push(u8::from(self.removed));
        bytes.extend_from_slice(&self.log.to_be_bytes());
        bytes.extend_from_slice(&self.revoked);
        bytes.extend_from_slice(&self.devices);
        bytes.try_into().unwrap_or([0; DIGEST_LENGTH])
    }

    pub(crate) fn from_bytes(bytes: &[u8; DIGEST_LENGTH]) -> Option<Self> {
        let (friend, rest) = bytes.split_first_chunk::<32>()?;
        let (entry, rest) = rest.split_first_chunk::<8>()?;
        let (version, rest) = rest.split_first_chunk::<4>()?;
        let (removed, rest) = rest.split_first()?;
        let (log, rest) = rest.split_first_chunk::<4>()?;
        let (revoked, rest) = rest.split_first_chunk::<8>()?;
        let devices: [u8; 8] = rest.try_into().ok()?;
        Some(Self {
            friend: *friend,
            entry: *entry,
            version: u32::from_be_bytes(*version),
            removed: match removed {
                0 => false,
                1 => true,
                _ => return None,
            },
            log: u32::from_be_bytes(*log),
            revoked: *revoked,
            devices,
        })
    }

    pub(crate) fn has_news_for(&self, other: &Digest) -> bool {
        if self.entry != other.entry {
            return (self.version, self.removed) >= (other.version, other.removed);
        }
        let log = |digest: &Digest| digest.log.wrapping_add(1);
        log(self) > log(other)
            || (self.log == other.log && self.revoked != other.revoked)
            || self.devices != other.devices
    }
}

impl FriendRecord {
    pub(crate) fn digest(&self) -> Digest {
        let state = self.state.as_ref();
        Digest {
            friend: *self.entry.friend().as_bytes(),
            entry: short(&hash(FRIEND_DIGEST, &self.entry.to_canonical_bytes())),
            version: self.entry.version(),
            removed: self.entry.is_removal(),
            log: state.map_or(NO_LOG, |state| state.root_seq),
            revoked: state.map_or([0; 8], State::revoked_digest),
            devices: state.map_or([0; 8], State::devices_digest),
        }
    }

    /// Checks the record for the person `own`. The caller holds the certificate of the
    /// signer of the entry and checked it: a certificate of a device of `own` with the
    /// full role.
    pub(crate) fn check(&self, own: PersonId) -> Outcome<()> {
        self.entry.signed_for(own).map_err(|_| NOT_VALID)?;
        match self.state.is_some() == self.entry.is_removal() {
            true => Err(STATE_MISMATCH),
            false => Ok(()),
        }
    }

    pub(crate) fn to_bytes(&self) -> Outcome<Vec<u8>> {
        let mut bytes = vec![VERSION];
        framed16(&mut bytes, &self.entry.to_canonical_bytes())?;
        let Some(state) = &self.state else {
            bytes.push(NO_STATE);
            return Ok(bytes);
        };
        bytes.push(HAS_STATE);
        bytes.extend_from_slice(&state.root_seq.to_be_bytes());
        bytes.extend_from_slice(&state.tip);
        bytes.push(u8::try_from(state.devices.len()).map_err(|_| TOO_LARGE)?);
        for known in &state.devices {
            bytes.extend_from_slice(known.node.as_bytes());
            bytes.extend_from_slice(&known.seen.to_be_bytes());
        }
        bytes.extend_from_slice(&state.list.to_be_bytes());
        let revoked = u16::try_from(state.revoked.len()).map_err(|_| TOO_LARGE)?;
        bytes.extend_from_slice(&revoked.to_be_bytes());
        for node in &state.revoked {
            bytes.extend_from_slice(node);
        }
        Ok(bytes)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Outcome<Self> {
        let (version, rest) = bytes.split_first().ok_or(CUT_SHORT)?;
        if *version != VERSION {
            return Err(UNKNOWN_VERSION);
        }
        let (entry, rest) = field16(rest)?;
        let entry = FriendEntry::from_canonical_bytes(entry).map_err(|_| MALFORMED)?;
        let (state, rest) = match rest.split_first().ok_or(CUT_SHORT)? {
            (&NO_STATE, rest) => (None, rest),
            (&HAS_STATE, rest) => {
                let (state, rest) = state_from(rest)?;
                (Some(state), rest)
            }
            _ => return Err(MALFORMED),
        };
        if !rest.is_empty() {
            return Err(MALFORMED);
        }
        Ok(Self { entry, state })
    }
}

fn state_from(bytes: &[u8]) -> Outcome<(State, &[u8])> {
    let (root_seq, rest) = bytes.split_first_chunk::<4>().ok_or(CUT_SHORT)?;
    let (tip, rest) = rest.split_first_chunk::<32>().ok_or(CUT_SHORT)?;
    let (count, mut rest) = rest.split_first().ok_or(CUT_SHORT)?;
    if usize::from(*count) > MAX_DEVICES {
        return Err(MALFORMED);
    }
    let mut devices = Vec::with_capacity(usize::from(*count));
    for _ in 0..*count {
        let (node, after) = rest.split_first_chunk::<32>().ok_or(CUT_SHORT)?;
        let (seen, after) = after.split_first_chunk::<8>().ok_or(CUT_SHORT)?;
        rest = after;
        devices.push(Known {
            node: NodeId::from_bytes(node).ok_or(MALFORMED)?,
            seen: u64::from_be_bytes(*seen),
        });
    }
    let (list, rest) = rest.split_first_chunk::<8>().ok_or(CUT_SHORT)?;
    let (count, mut rest) = rest.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
    let count = usize::from(u16::from_be_bytes(*count));
    if count > revocation::MAX_NODES {
        return Err(MALFORMED);
    }
    let mut revoked = BTreeSet::new();
    for _ in 0..count {
        let (node, after) = rest.split_first_chunk::<32>().ok_or(CUT_SHORT)?;
        rest = after;
        if revoked.last().is_some_and(|last| last >= node) {
            return Err(MALFORMED);
        }
        revoked.insert(*node);
    }
    let mut state = State {
        root_seq: u32::from_be_bytes(*root_seq),
        tip: *tip,
        devices: Vec::new(),
        list: u64::from_be_bytes(*list),
        revoked,
    };
    if state.root_seq == NO_LOG {
        return Err(MALFORMED);
    }
    for known in devices {
        if state.devices.iter().any(|held| held.node == known.node) {
            return Err(MALFORMED);
        }
        state.see(known.node, known.seen);
    }
    Ok((state, rest))
}

fn framed16(bytes: &mut Vec<u8>, field: &[u8]) -> Outcome<()> {
    let length = u16::try_from(field.len()).map_err(|_| TOO_LARGE)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(field);
    Ok(())
}

fn field16(bytes: &[u8]) -> Outcome<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(CUT_SHORT)
}
