use super::FriendEntry;
use crate::{
    device_cert::DeviceCert,
    device_proof,
    domain::{FRIEND_DIGEST, hash},
    fs::in_memory,
    id::NodeId,
    revocation::{self, RevocationList},
    rotation::KeyLog,
};

pub(crate) const MAX_DEVICES: usize = 8;
pub(crate) const DIGEST_LENGTH: usize = 32 + 8 + 4 + 1 + 4 + 8 + 8;
pub(crate) const MAX_RECORD: usize = 1
    + 2
    + super::MAX_ENTRY
    + 2
    + MAX_CERT
    + 1
    + 4
    + device_proof::MAX_BYTES
    + 1
    + MAX_DEVICES * (8 + 2 + MAX_CERT)
    + 4
    + MAX_LIST;

const VERSION: u8 = 0x01;
const NO_STATE: u8 = 0x00;
const HAS_STATE: u8 = 0x01;
const MAX_CERT: usize = 8 * 1024;
const NO_LOG: u32 = u32::MAX;
const MAX_LIST: usize = in_memory(revocation::MAX_BYTES);

pub(crate) const CUT_SHORT: &str = "the record of a friend ends too early";
pub(crate) const UNKNOWN_VERSION: &str = "the version of the record of a friend is not known";
pub(crate) const MALFORMED: &str = "the record of a friend is not well formed";
pub(crate) const TOO_LARGE: &str = "the record of a friend is too large";
pub(crate) const NOT_VALID: &str = "the entry of a friend is not valid";
pub(crate) const STATE_MISMATCH: &str =
    "the record of a friend has a key log for a removal, or none for a friend";
pub(crate) const ANOTHER_FRIEND: &str = "the key log is not the key log of the friend";

type Outcome<T> = Result<T, &'static str>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Known {
    pub(crate) cert: DeviceCert,
    pub(crate) seen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) log: KeyLog,
    pub(crate) devices: Vec<Known>,
    pub(crate) revoked: Option<RevocationList>,
}

impl State {
    pub(crate) fn new(log: KeyLog) -> Self {
        Self {
            log,
            devices: Vec::new(),
            revoked: None,
        }
    }

    pub(crate) fn revokes(&self, node: &NodeId) -> bool {
        self.revoked
            .as_ref()
            .is_some_and(|list| list.contains(node))
    }

    pub(crate) fn list_version(&self) -> u64 {
        self.revoked.as_ref().map_or(0, RevocationList::version)
    }

    pub(crate) fn nodes(&self) -> Vec<NodeId> {
        self.devices.iter().map(|known| known.cert.node()).collect()
    }

    pub(crate) fn grow(&mut self, log: KeyLog) -> bool {
        if !log.is_longer_than(&self.log) {
            return false;
        }
        self.log = log;
        self.tidy();
        true
    }

    pub(crate) fn take_list(&mut self, list: RevocationList) -> bool {
        let newer = self
            .revoked
            .as_ref()
            .is_none_or(|held| list.is_newer_than(held));
        if !newer || list.verify(&self.log).is_err() {
            return false;
        }
        self.revoked = Some(list);
        self.tidy();
        true
    }

    pub(crate) fn see(&mut self, cert: DeviceCert, seen: u64) -> bool {
        if cert.verify(&self.log).is_err() || self.revokes(&cert.node()) {
            return false;
        }
        let held = self
            .devices
            .iter_mut()
            .find(|known| known.cert.node() == cert.node());
        let changed = match held {
            Some(known) => {
                let changed = known.cert != cert;
                known.seen = known.seen.max(seen);
                known.cert = cert;
                changed
            }
            None => {
                self.devices.push(Known { cert, seen });
                true
            }
        };
        let before = self.devices.len();
        self.tidy();
        changed || self.devices.len() != before
    }

    fn tidy(&mut self) {
        let log = &self.log;
        if self
            .revoked
            .as_ref()
            .is_some_and(|list| list.verify(log).is_err())
        {
            self.revoked = None;
        }
        let revoked = self.revoked.as_ref();
        self.devices.retain(|known| {
            known.cert.verify(log).is_ok()
                && !revoked.is_some_and(|list| list.contains(&known.cert.node()))
        });
        self.devices.sort_by(|a, b| {
            b.seen
                .cmp(&a.seen)
                .then_with(|| a.cert.node().as_bytes().cmp(b.cert.node().as_bytes()))
        });
        self.devices.truncate(MAX_DEVICES);
    }

    fn devices_digest(&self) -> [u8; 8] {
        let mut certs: Vec<Vec<u8>> = self
            .devices
            .iter()
            .map(|known| known.cert.to_canonical_bytes())
            .collect();
        certs.sort();
        short(&hash(FRIEND_DIGEST, &certs.concat()))
    }
}

fn short(digest: &[u8; 32]) -> [u8; 8] {
    let (head, _) = digest.split_first_chunk::<8>().unwrap_or((&[0; 8], &[]));
    *head
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FriendRecord {
    pub(crate) entry: FriendEntry,
    pub(crate) signer: DeviceCert,
    pub(crate) state: Option<State>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Digest {
    pub(crate) friend: [u8; 32],
    entry: [u8; 8],
    version: u32,
    removed: bool,
    log: u32,
    list: u64,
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
        bytes.extend_from_slice(&self.list.to_be_bytes());
        bytes.extend_from_slice(&self.devices);
        bytes.try_into().unwrap_or([0; DIGEST_LENGTH])
    }

    pub(crate) fn from_bytes(bytes: &[u8; DIGEST_LENGTH]) -> Option<Self> {
        let (friend, rest) = bytes.split_first_chunk::<32>()?;
        let (entry, rest) = rest.split_first_chunk::<8>()?;
        let (version, rest) = rest.split_first_chunk::<4>()?;
        let (removed, rest) = rest.split_first()?;
        let (log, rest) = rest.split_first_chunk::<4>()?;
        let (list, rest) = rest.split_first_chunk::<8>()?;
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
            list: u64::from_be_bytes(*list),
            devices,
        })
    }

    pub(crate) fn has_news_for(&self, other: &Digest) -> bool {
        if self.entry != other.entry {
            return (self.version, self.removed) >= (other.version, other.removed);
        }
        let log = |digest: &Digest| digest.log.wrapping_add(1);
        log(self) > log(other) || self.list > other.list || self.devices != other.devices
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
            log: state.map_or(NO_LOG, |state| state.log.root_seq()),
            list: state.map_or(0, State::list_version),
            devices: state.map_or([0; 8], State::devices_digest),
        }
    }

    pub(crate) fn check(&self, own: &KeyLog) -> Outcome<()> {
        self.entry
            .verify(&self.signer, own)
            .map_err(|_| NOT_VALID)?;
        match &self.state {
            None if self.entry.is_removal() => Ok(()),
            Some(state) if !self.entry.is_removal() => {
                if state.log.person_id() != self.entry.friend() {
                    return Err(ANOTHER_FRIEND);
                }
                Ok(())
            }
            _ => Err(STATE_MISMATCH),
        }
    }

    pub(crate) fn to_bytes(&self) -> Outcome<Vec<u8>> {
        let mut bytes = vec![VERSION];
        framed16(&mut bytes, &self.entry.to_canonical_bytes())?;
        framed16(&mut bytes, &self.signer.to_canonical_bytes())?;
        let Some(state) = &self.state else {
            bytes.push(NO_STATE);
            return Ok(bytes);
        };
        bytes.push(HAS_STATE);
        framed32(&mut bytes, &state.log.to_canonical_bytes())?;
        bytes.push(u8::try_from(state.devices.len()).map_err(|_| TOO_LARGE)?);
        for known in &state.devices {
            bytes.extend_from_slice(&known.seen.to_be_bytes());
            framed16(&mut bytes, &known.cert.to_canonical_bytes())?;
        }
        let list = state
            .revoked
            .as_ref()
            .map(RevocationList::to_canonical_bytes)
            .unwrap_or_default();
        framed32(&mut bytes, &list)?;
        Ok(bytes)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Outcome<Self> {
        let (version, rest) = bytes.split_first().ok_or(CUT_SHORT)?;
        if *version != VERSION {
            return Err(UNKNOWN_VERSION);
        }
        let (entry, rest) = field16(rest)?;
        let (signer, rest) = field16(rest)?;
        let entry = FriendEntry::from_canonical_bytes(entry).map_err(|_| MALFORMED)?;
        let signer = DeviceCert::from_canonical_bytes(signer).map_err(|_| MALFORMED)?;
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
        Ok(Self {
            entry,
            signer,
            state,
        })
    }
}

fn state_from(bytes: &[u8]) -> Outcome<(State, &[u8])> {
    let (log, rest) = field32(bytes, device_proof::MAX_BYTES)?;
    let mut state = State::new(KeyLog::from_canonical_bytes(log).map_err(|_| MALFORMED)?);
    let (count, mut rest) = rest.split_first().ok_or(CUT_SHORT)?;
    if usize::from(*count) > MAX_DEVICES {
        return Err(MALFORMED);
    }
    let mut devices = Vec::with_capacity(usize::from(*count));
    for _ in 0..*count {
        let (seen, after) = rest.split_first_chunk::<8>().ok_or(CUT_SHORT)?;
        let (cert, after) = field16(after)?;
        rest = after;
        devices.push(Known {
            cert: DeviceCert::from_canonical_bytes(cert).map_err(|_| MALFORMED)?,
            seen: u64::from_be_bytes(*seen),
        });
    }
    let (list, rest) = field32(rest, MAX_LIST)?;
    if !list.is_empty() {
        let list = RevocationList::from_canonical_bytes(list).map_err(|_| MALFORMED)?;
        state.take_list(list);
    }
    for known in devices {
        state.see(known.cert, known.seen);
    }
    Ok((state, rest))
}

fn framed16(bytes: &mut Vec<u8>, field: &[u8]) -> Outcome<()> {
    let length = u16::try_from(field.len()).map_err(|_| TOO_LARGE)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(field);
    Ok(())
}

fn framed32(bytes: &mut Vec<u8>, field: &[u8]) -> Outcome<()> {
    let length = u32::try_from(field.len()).map_err(|_| TOO_LARGE)?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(field);
    Ok(())
}

fn field16(bytes: &[u8]) -> Outcome<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(CUT_SHORT)
}

fn field32(bytes: &[u8], limit: usize) -> Outcome<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or(CUT_SHORT)?;
    let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| TOO_LARGE)?;
    if length > limit {
        return Err(TOO_LARGE);
    }
    rest.split_at_checked(length).ok_or(CUT_SHORT)
}
