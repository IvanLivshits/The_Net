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
pub(crate) const DIGEST_LENGTH: usize = 32 + 8 + 4 + 1 + 8;
pub(crate) const MAX_RECORD: usize = 1
    + 2
    + super::MAX_ENTRY
    + 1
    + 1
    + 4
    + 32
    + 1
    + MAX_DEVICES * (32 + 8)
    + 8
    + 2
    + revocation::MAX_NODES * 32
    + 1
    + 2
    + revocation::MAX_NODES * 32;

const VERSION: u8 = 0x01;
const NO_STATE: u8 = 0x00;
const HAS_STATE: u8 = 0x01;
const CONFIRMED: u8 = 0x00;
const UNCONFIRMED: u8 = 0x01;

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

/// What this device knows about the key log of a friend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mark {
    /// This device checked the key log itself: in the ceremony, or from the first record
    /// at a hello.
    Checked,
    /// Another device of the person named the tip, and this device did not check it.
    OnTrust,
    /// This device checked the key log, and it was not the one that another device named.
    Corrected,
    /// The tip is on trust, and a device of the friend showed a key log that ends before
    /// it.
    OlderShown,
}

impl Mark {
    pub(crate) fn is_on_trust(self) -> bool {
        matches!(self, Self::OnTrust | Self::OlderShown)
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::Checked => 0x00,
            Self::OnTrust => 0x01,
            Self::Corrected => 0x02,
            Self::OlderShown => 0x03,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        [
            Self::Checked,
            Self::OnTrust,
            Self::Corrected,
            Self::OlderShown,
        ]
        .into_iter()
        .find(|mark| mark.to_byte() == byte)
    }
}

/// What a hello with a device of a friend did to the tip that this device holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Met {
    Taken,
    Older,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) mark: Mark,
    pub(crate) root_seq: u32,
    pub(crate) tip: [u8; 32],
    pub(crate) devices: Vec<Known>,
    pub(crate) list: u64,
    pub(crate) revoked: BTreeSet<[u8; 32]>,
    /// The revoked keys that another device of the person named. `None` after this device
    /// met a device of the friend that is not among them: from then on it takes revoked
    /// keys only from a list that the friend signed.
    pub(crate) unconfirmed: Option<BTreeSet<[u8; 32]>>,
}

impl State {
    pub(crate) fn new(tip: &Tip) -> Self {
        Self {
            mark: Mark::Checked,
            root_seq: tip.seq(),
            tip: tip.link(),
            devices: Vec::new(),
            list: 0,
            revoked: BTreeSet::new(),
            unconfirmed: Some(BTreeSet::new()),
        }
    }

    pub(crate) fn revokes(&self, node: &NodeId) -> bool {
        self.revoked.contains(node.as_bytes()) || self.names(node)
    }

    fn names(&self, node: &NodeId) -> bool {
        self.unconfirmed
            .as_ref()
            .is_some_and(|named| named.contains(node.as_bytes()))
    }

    pub(crate) fn nodes(&self) -> Vec<NodeId> {
        self.devices.iter().map(|known| known.node).collect()
    }

    /// The number of the root key and the version of the revocation list that this device
    /// names in a hello with a device of the friend whose head names `their_seq`. A tip on
    /// trust names number 0, so the device shows its key log from the first record.
    pub(crate) fn known(&self, their_seq: u32) -> (u32, u64) {
        let root_seq = match self.mark.is_on_trust() {
            true => 0,
            false => self.root_seq,
        };
        let list = match their_seq > self.root_seq || self.unconfirmed.is_some() {
            true => 0,
            false => self.list,
        };
        (root_seq, list)
    }

    /// Takes the key log that a device of the friend showed. `tip` is its checked end, and
    /// `at_held` is the hash of its record with the number that this device holds.
    pub(crate) fn meet(&mut self, tip: &Tip, at_held: Option<[u8; 32]>) -> Met {
        if !self.mark.is_on_trust() {
            self.moved(tip.seq(), tip.link());
            return Met::Taken;
        }
        if tip.seq() < self.root_seq {
            self.mark = Mark::OlderShown;
            return Met::Older;
        }
        let named_right = at_held == Some(self.tip);
        if !named_right {
            self.root_seq = tip.seq();
            self.tip = tip.link();
            self.start_again();
        }
        self.moved(tip.seq(), tip.link());
        self.mark = match named_right {
            true => Mark::Checked,
            false => Mark::Corrected,
        };
        Met::Taken
    }

    fn start_again(&mut self) {
        self.list = 0;
        self.revoked.clear();
        if let Some(named) = &mut self.unconfirmed {
            named.clear();
        }
    }

    fn moved(&mut self, root_seq: u32, tip: [u8; 32]) -> bool {
        if root_seq <= self.root_seq {
            return false;
        }
        (self.root_seq, self.tip) = (root_seq, tip);
        self.start_again();
        true
    }

    pub(crate) fn tip_of(&self, friend: PersonId, record: &TipRecord) -> Option<Tip> {
        match self.mark.is_on_trust() {
            true => Tip::first(record, friend),
            false => Tip::held(record, friend, self.root_seq, &self.tip),
        }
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
        for node in list.nodes() {
            self.revoked.insert(*node.as_bytes());
        }
        self.tidy();
        true
    }

    /// Ends the trust in the revoked keys that another device named, after a hello with
    /// the device `remote` of the friend. A device that they name ends nothing.
    pub(crate) fn confirm(&mut self, remote: &NodeId) -> bool {
        if self.names(remote) {
            return false;
        }
        self.unconfirmed = None;
        true
    }

    pub(crate) fn see(&mut self, node: NodeId, seen: u64) {
        match self.devices.iter_mut().find(|known| known.node == node) {
            Some(known) => known.seen = known.seen.max(seen),
            None => self.devices.push(Known { node, seen }),
        }
        self.tidy();
    }

    fn named_by(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        let named = self.unconfirmed.iter().flatten();
        self.revoked.iter().chain(named).copied()
    }

    /// What this device holds after it took `self` from another device of the person:
    /// everything is on trust.
    pub(crate) fn on_trust(self) -> Self {
        let named: BTreeSet<[u8; 32]> = self.named_by().take(revocation::MAX_NODES).collect();
        let mut state = Self {
            mark: Mark::OnTrust,
            list: 0,
            revoked: BTreeSet::new(),
            unconfirmed: Some(named),
            ..self
        };
        state.tidy();
        state
    }

    /// Takes what another device of the person holds about the friend. A tip that this
    /// device checked stays. Revoked keys are taken only until this device met the friend.
    pub(crate) fn merge(&mut self, theirs: State) {
        if self.mark.is_on_trust() {
            self.moved(theirs.root_seq, theirs.tip);
        }
        if theirs.root_seq == self.root_seq
            && let Some(named) = &mut self.unconfirmed
        {
            for node in theirs.named_by() {
                if named.len() >= revocation::MAX_NODES {
                    break;
                }
                named.insert(node);
            }
        }
        for known in theirs.devices {
            self.see(known.node, known.seen);
        }
        self.tidy();
    }

    fn tidy(&mut self) {
        let mut devices = std::mem::take(&mut self.devices);
        devices.retain(|known| !self.revokes(&known.node));
        devices.sort_by(|a, b| {
            b.seen
                .cmp(&a.seen)
                .then_with(|| a.node.as_bytes().cmp(b.node.as_bytes()))
        });
        devices.truncate(MAX_DEVICES);
        self.devices = devices;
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
    devices: [u8; 8],
}

impl Digest {
    pub(crate) fn to_bytes(self) -> [u8; DIGEST_LENGTH] {
        let mut bytes = Vec::with_capacity(DIGEST_LENGTH);
        bytes.extend_from_slice(&self.friend);
        bytes.extend_from_slice(&self.entry);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.push(u8::from(self.removed));
        bytes.extend_from_slice(&self.devices);
        bytes.try_into().unwrap_or([0; DIGEST_LENGTH])
    }

    pub(crate) fn from_bytes(bytes: &[u8; DIGEST_LENGTH]) -> Option<Self> {
        let (friend, rest) = bytes.split_first_chunk::<32>()?;
        let (entry, rest) = rest.split_first_chunk::<8>()?;
        let (version, rest) = rest.split_first_chunk::<4>()?;
        let (removed, rest) = rest.split_first()?;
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
            devices,
        })
    }

    pub(crate) fn has_news_for(&self, other: &Digest) -> bool {
        if self.entry != other.entry {
            return (self.version, self.removed) >= (other.version, other.removed);
        }
        self.devices != other.devices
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
        bytes.push(state.mark.to_byte());
        bytes.extend_from_slice(&state.root_seq.to_be_bytes());
        bytes.extend_from_slice(&state.tip);
        bytes.push(u8::try_from(state.devices.len()).map_err(|_| TOO_LARGE)?);
        for known in &state.devices {
            bytes.extend_from_slice(known.node.as_bytes());
            bytes.extend_from_slice(&known.seen.to_be_bytes());
        }
        bytes.extend_from_slice(&state.list.to_be_bytes());
        nodes_to(&mut bytes, &state.revoked)?;
        match &state.unconfirmed {
            None => bytes.push(CONFIRMED),
            Some(named) => {
                bytes.push(UNCONFIRMED);
                nodes_to(&mut bytes, named)?;
            }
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

fn nodes_to(bytes: &mut Vec<u8>, nodes: &BTreeSet<[u8; 32]>) -> Outcome<()> {
    let count = u16::try_from(nodes.len()).map_err(|_| TOO_LARGE)?;
    bytes.extend_from_slice(&count.to_be_bytes());
    for node in nodes {
        bytes.extend_from_slice(node);
    }
    Ok(())
}

fn nodes_from(bytes: &[u8]) -> Outcome<(BTreeSet<[u8; 32]>, &[u8])> {
    let (count, mut rest) = bytes.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
    let count = usize::from(u16::from_be_bytes(*count));
    if count > revocation::MAX_NODES {
        return Err(MALFORMED);
    }
    let mut nodes = BTreeSet::new();
    for _ in 0..count {
        let (node, after) = rest.split_first_chunk::<32>().ok_or(CUT_SHORT)?;
        rest = after;
        if nodes.last().is_some_and(|last| last >= node) {
            return Err(MALFORMED);
        }
        nodes.insert(*node);
    }
    Ok((nodes, rest))
}

fn state_from(bytes: &[u8]) -> Outcome<(State, &[u8])> {
    let (mark, rest) = bytes.split_first().ok_or(CUT_SHORT)?;
    let mark = Mark::from_byte(*mark).ok_or(MALFORMED)?;
    let (root_seq, rest) = rest.split_first_chunk::<4>().ok_or(CUT_SHORT)?;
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
    let (revoked, rest) = nodes_from(rest)?;
    let (unconfirmed, rest) = match rest.split_first().ok_or(CUT_SHORT)? {
        (&CONFIRMED, rest) => (None, rest),
        (&UNCONFIRMED, rest) => {
            let (named, rest) = nodes_from(rest)?;
            (Some(named), rest)
        }
        _ => return Err(MALFORMED),
    };
    let mut state = State {
        mark,
        root_seq: u32::from_be_bytes(*root_seq),
        tip: *tip,
        devices: Vec::new(),
        list: u64::from_be_bytes(*list),
        revoked,
        unconfirmed,
    };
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
