use std::{fmt, io, path::Path};

use ed25519_dalek::SigningKey;

use crate::{
    domain::{SHARE_CALL, hash},
    error::{Error, Result},
    fs::read_limited,
    id::NodeId,
    pair::PairCode,
    person::PersonId,
    root::{RootKey, RootSignature},
    rotation::KeyLog,
    shamir::{PHRASE_X, SEED, Share},
    share::{SEALED, seal, unseal},
};

const VERSION: u8 = 0x01;
const TEST_VERSION: u8 = 0xF1;
const ANSWER: u8 = 0x02;
const CONTEXT: &str = "thenet/share-request/v1";
const NONCE: usize = 32;
const BODY: usize = 1 + 32 + 4 + 4 + NONCE + 32;
const ANSWER_HEADER: usize = 1 + 4 + 1 + 1 + 32 + 32;
const MAX_STATE: u64 = 16 * 1024;

pub(crate) const MAX_DEVICES: usize = 254;
pub(crate) const GIVEN: usize = 4 + 1 + 1 + SEALED;

pub(crate) const CUT_SHORT: &str = "the bytes end too early";
pub(crate) const UNKNOWN_VERSION: &str = "the version is not known";
pub(crate) const NOT_A_KEY: &str = "the node id is not a key";
pub(crate) const TRAILING: &str = "bytes follow the end";
pub(crate) const ANOTHER_PERSON: &str = "the request is of another person";
pub(crate) const ANOTHER_ROOT_KEY: &str = "the request is not of the current root key";
pub(crate) const NOT_SIGNED: &str = "the current root key did not sign the request";
pub(crate) const ANOTHER_REQUESTER: &str =
    "the request names another node than the one that sent it";
pub(crate) const NOT_OWN_CALL: &str = "the request was made for another node";
pub(crate) const BAD_ANSWER: &str = "the answer does not hold the share that was asked for";
pub(crate) const BAD_STATE: &str = "the threshold or a position is not valid";
pub(crate) const OTHER_SET: &str = "the shares are of another set than the set of the store";
pub(crate) const TOO_LARGE: &str = "the file is too large";

fn invalid(reason: &'static str) -> Error {
    Error::InvalidShareRequest(reason)
}

/// The quorum that restores the next root key of a person: which devices hold a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumState {
    root_seq: u32,
    set: u32,
    threshold: u8,
    devices: Vec<(NodeId, u8)>,
}

impl QuorumState {
    pub(crate) fn new(root_seq: u32, set: u32, threshold: u8, devices: &[NodeId]) -> Result<Self> {
        if devices.len() > MAX_DEVICES {
            return Err(Error::InvalidQuorumFile(BAD_STATE));
        }
        let devices = devices.iter().copied().zip(1..PHRASE_X).collect();
        Self::checked(Self {
            root_seq,
            set,
            threshold,
            devices,
        })
    }

    fn checked(self) -> Result<Self> {
        let twice = |(place, (node, x)): (usize, &(NodeId, u8))| {
            self.devices
                .iter()
                .take(place)
                .any(|(other, taken)| other == node || taken == x)
        };
        let bad = self.threshold < 2
            || usize::from(self.threshold) > self.devices.len() + 1
            || self.devices.iter().any(|(_, x)| *x == 0 || *x == PHRASE_X)
            || self.devices.iter().enumerate().any(twice);
        if bad {
            return Err(Error::InvalidQuorumFile(BAD_STATE));
        }
        Ok(self)
    }

    /// The number of the root key that signed the shares of the quorum.
    pub fn root_seq(&self) -> u32 {
        self.root_seq
    }

    /// The number of the set of shares. A new set of the same root key has a higher number.
    pub fn set(&self) -> u32 {
        self.set
    }

    /// How many shares restore the next root key. The phrase gives one of them.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The devices that hold a share of the set, or wait for it.
    pub fn devices(&self) -> Vec<NodeId> {
        self.devices.iter().map(|(node, _)| *node).collect()
    }

    pub(crate) fn xs(&self) -> Vec<u8> {
        self.devices.iter().map(|(_, x)| *x).collect()
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![VERSION];
        bytes.extend_from_slice(&self.root_seq.to_be_bytes());
        bytes.extend_from_slice(&self.set.to_be_bytes());
        bytes.push(self.threshold);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a state has at most MAX_DEVICES devices, which is 254"
        )]
        let count = self.devices.len() as u16;
        bytes.extend_from_slice(&count.to_be_bytes());
        for (node, x) in &self.devices {
            bytes.extend_from_slice(node.as_bytes());
            bytes.push(*x);
        }
        bytes
    }

    pub(crate) fn encode_for(&self, test: bool) -> Vec<u8> {
        let mut bytes = self.encode();
        if test && let Some(first) = bytes.first_mut() {
            *first = TEST_VERSION;
        }
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let refused = |reason| Error::InvalidQuorumFile(reason);
        let short = || refused(CUT_SHORT);
        let (version, rest) = bytes.split_first().ok_or_else(short)?;
        if *version != VERSION {
            return Err(refused(UNKNOWN_VERSION));
        }
        let (root_seq, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (set, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (threshold, rest) = rest.split_first().ok_or_else(short)?;
        let (count, mut rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let mut devices = Vec::new();
        for _ in 0..u16::from_be_bytes(*count) {
            let (node, after) = rest.split_first_chunk::<32>().ok_or_else(short)?;
            let (x, after) = after.split_first().ok_or_else(short)?;
            devices.push((NodeId::from_bytes(node).ok_or(refused(NOT_A_KEY))?, *x));
            rest = after;
        }
        if !rest.is_empty() {
            return Err(refused(TRAILING));
        }
        Self::checked(Self {
            root_seq: u32::from_be_bytes(*root_seq),
            set: u32::from_be_bytes(*set),
            threshold: *threshold,
            devices,
        })
    }

    pub(crate) fn load(path: &Path) -> Result<Option<(Self, bool)>> {
        let mut bytes = match read_limited(path, MAX_STATE) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(Error::InvalidQuorumFile(TOO_LARGE)),
                    _ => Err(Error::ReadFile {
                        path: path.to_path_buf(),
                        source,
                    }),
                };
            }
        };
        let test = bytes.first() == Some(&TEST_VERSION);
        if test && let Some(first) = bytes.first_mut() {
            *first = VERSION;
        }
        Ok(Some((Self::decode(&bytes)?, test)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Request {
    person: PersonId,
    root_seq: u32,
    set: u32,
    nonce: [u8; NONCE],
    requester: NodeId,
    signature: RootSignature,
}

impl Request {
    pub(crate) fn sign(
        log: &KeyLog,
        signer: &RootKey,
        set: u32,
        requester: NodeId,
        nonce: [u8; NONCE],
    ) -> Result<Self> {
        if signer.public() != *log.current() {
            return Err(invalid(NOT_SIGNED));
        }
        let (person, root_seq) = (log.person_id(), log.root_seq());
        let signature = signer.sign(CONTEXT, &body(person, root_seq, set, &nonce, requester))?;
        Ok(Self {
            person,
            root_seq,
            set,
            nonce,
            requester,
            signature,
        })
    }

    #[cfg(test)]
    pub(crate) fn forged(
        log: &KeyLog,
        signer: &RootKey,
        set: u32,
        requester: NodeId,
        nonce: [u8; NONCE],
    ) -> Self {
        let (person, root_seq) = (log.person_id(), log.root_seq());
        let body = body(person, root_seq, set, &nonce, requester);
        Self {
            person,
            root_seq,
            set,
            nonce,
            requester,
            signature: signer.sign(CONTEXT, &body).unwrap(),
        }
    }

    fn body(&self) -> [u8; BODY] {
        body(
            self.person,
            self.root_seq,
            self.set,
            &self.nonce,
            self.requester,
        )
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.body().to_vec();
        self.signature.write_framed(&mut bytes);
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let short = || invalid(CUT_SHORT);
        let (version, rest) = bytes.split_first().ok_or_else(short)?;
        if *version != VERSION {
            return Err(invalid(UNKNOWN_VERSION));
        }
        let (person, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (root_seq, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (set, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (nonce, rest) = rest.split_first_chunk::<NONCE>().ok_or_else(short)?;
        let (requester, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (length, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let (signature, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*length)))
            .ok_or_else(short)?;
        if !rest.is_empty() {
            return Err(invalid(TRAILING));
        }
        Ok(Self {
            person: PersonId::from_bytes(*person),
            root_seq: u32::from_be_bytes(*root_seq),
            set: u32::from_be_bytes(*set),
            nonce: *nonce,
            requester: NodeId::from_bytes(requester).ok_or(invalid(NOT_A_KEY))?,
            signature: RootSignature::from_canonical_bytes(signature)
                .map_err(|_| invalid(NOT_SIGNED))?,
        })
    }

    pub(crate) fn verify(&self, log: &KeyLog, sender: NodeId) -> Result<()> {
        if self.person != log.person_id() {
            return Err(invalid(ANOTHER_PERSON));
        }
        if self.root_seq != log.root_seq() {
            return Err(invalid(ANOTHER_ROOT_KEY));
        }
        log.current()
            .verify(CONTEXT, &self.body(), &self.signature)
            .map_err(|_| invalid(NOT_SIGNED))?;
        if self.requester != sender {
            return Err(invalid(ANOTHER_REQUESTER));
        }
        Ok(())
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        hash(SHARE_CALL, &self.to_bytes())
    }

    pub(crate) fn code(&self) -> PairCode {
        PairCode::of(&self.digest())
    }

    pub(crate) fn set(&self) -> u32 {
        self.set
    }

    pub(crate) fn root_seq(&self) -> u32 {
        self.root_seq
    }

    pub(crate) fn requester(&self) -> NodeId {
        self.requester
    }
}

fn body(
    person: PersonId,
    root_seq: u32,
    set: u32,
    nonce: &[u8; NONCE],
    requester: NodeId,
) -> [u8; BODY] {
    let mut bytes = [0u8; BODY];
    bytes[0] = VERSION;
    bytes[1..33].copy_from_slice(person.as_bytes());
    bytes[33..37].copy_from_slice(&root_seq.to_be_bytes());
    bytes[37..41].copy_from_slice(&set.to_be_bytes());
    bytes[41..41 + NONCE].copy_from_slice(nonce);
    bytes[41 + NONCE..].copy_from_slice(requester.as_bytes());
    bytes
}

fn answer_header(
    set: u32,
    threshold: u8,
    x: u8,
    device: NodeId,
    digest: &[u8; 32],
) -> [u8; ANSWER_HEADER] {
    let mut bytes = [0u8; ANSWER_HEADER];
    bytes[0] = ANSWER;
    bytes[1..5].copy_from_slice(&set.to_be_bytes());
    bytes[5] = threshold;
    bytes[6] = x;
    bytes[7..39].copy_from_slice(device.as_bytes());
    bytes[39..].copy_from_slice(digest);
    bytes
}

pub(crate) fn give(
    share: &Share,
    device: NodeId,
    request: &Request,
    random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
) -> Result<[u8; GIVEN]> {
    let (set, threshold, x) = (share.set(), share.threshold(), share.x());
    let header = answer_header(set, threshold, x, device, &request.digest());
    let sealed = seal(share.y(), request.requester, &header, random)?;
    let mut bytes = [0u8; GIVEN];
    bytes[..4].copy_from_slice(&set.to_be_bytes());
    bytes[4] = threshold;
    bytes[5] = x;
    bytes[6..].copy_from_slice(&sealed);
    Ok(bytes)
}

pub(crate) fn taken(
    answer: &[u8; GIVEN],
    device: NodeId,
    x: u8,
    call: &ShareCall,
    own: &SigningKey,
) -> Result<Share> {
    let refused = || invalid(BAD_ANSWER);
    let (set, rest) = answer.split_first_chunk::<4>().ok_or_else(refused)?;
    let ([threshold, found], rest) = rest.split_first_chunk::<2>().ok_or_else(refused)?;
    let sealed: &[u8; SEALED] = rest.try_into().map_err(|_| refused())?;
    let set = u32::from_be_bytes(*set);
    if set != call.request.set || *threshold != call.threshold || *found != x {
        return Err(refused());
    }
    let header = answer_header(set, *threshold, x, device, &call.request.digest());
    let y = unseal(sealed, own, &header).map_err(|_| refused())?;
    Share::new(set, *threshold, x, y).map_err(|_| refused())
}

/// A request for the shares of the quorum, signed by the current root key.
///
/// [`RootStore::share_call`](crate::RootStore::share_call) makes it for one operation, and
/// [`Node::collect_shares`](crate::Node::collect_shares) sends it to the devices.
#[derive(Debug, Clone)]
pub struct ShareCall {
    pub(crate) request: Request,
    pub(crate) threshold: u8,
    pub(crate) devices: Vec<(NodeId, u8)>,
    pub(crate) with_phrase: bool,
}

impl ShareCall {
    pub(crate) fn new(request: Request, state: &QuorumState) -> Self {
        Self {
            request,
            threshold: state.threshold,
            devices: state.devices.clone(),
            with_phrase: true,
        }
    }

    pub(crate) fn without_phrase(request: Request, state: &QuorumState) -> Self {
        Self {
            with_phrase: false,
            ..Self::new(request, state)
        }
    }

    /// The 6 digits that each device shows with its question. The person compares them
    /// with the digits on this machine before they approve.
    pub fn code(&self) -> PairCode {
        self.request.code()
    }

    /// How many devices must give their share. The phrase gives one more, so this is the
    /// threshold less one. A call of
    /// [`RootStore::share_call_without_phrase`](crate::RootStore::share_call_without_phrase)
    /// uses no phrase, so it needs as many devices as the threshold.
    pub fn need(&self) -> usize {
        usize::from(self.threshold).saturating_sub(usize::from(self.with_phrase))
    }

    /// The devices that are asked.
    pub fn devices(&self) -> Vec<NodeId> {
        self.devices.iter().map(|(node, _)| *node).collect()
    }
}

/// The shares that devices gave for one [`ShareCall`]. They are secret, live only in memory
/// and are wiped when this value is dropped.
pub struct CollectedShares {
    pub(crate) root_seq: u32,
    pub(crate) set: u32,
    pub(crate) shares: Vec<Share>,
    pub(crate) from: Vec<NodeId>,
}

impl CollectedShares {
    pub(crate) fn fits(&self, state: &QuorumState, log: &KeyLog) -> Result<()> {
        let same = self.root_seq == log.root_seq()
            && state.root_seq == log.root_seq()
            && self.set == state.set;
        if !same {
            return Err(invalid(OTHER_SET));
        }
        Ok(())
    }

    /// The devices that gave their share.
    pub fn from(&self) -> &[NodeId] {
        &self.from
    }
}

impl fmt::Debug for CollectedShares {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CollectedShares")
            .field("from", &self.from)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::{
        ANOTHER_PERSON, ANOTHER_REQUESTER, ANOTHER_ROOT_KEY, BAD_ANSWER, BAD_STATE, CUT_SHORT,
        NOT_SIGNED, QuorumState, Request, ShareCall, TRAILING, UNKNOWN_VERSION, give, taken,
    };
    use crate::{
        error::{Error, Result},
        fs::testing::TempDir,
        id::NodeId,
        person::InceptionRecord,
        root::RootKey,
        rotation::KeyLog,
        shamir::{SEED, Share},
        share::testing::{Quorum, node_of},
    };

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn node(seed: u8) -> NodeId {
        node_of(&key(seed))
    }

    fn fixed(byte: u8) -> impl FnMut(&mut [u8; SEED]) -> Result<()> {
        move |bytes| {
            bytes.fill(byte);
            Ok(())
        }
    }

    fn reason<T: std::fmt::Debug>(result: Result<T>) -> &'static str {
        match result.unwrap_err() {
            Error::InvalidShareRequest(reason) | Error::InvalidQuorumFile(reason) => reason,
            other => panic!("another error: {other}"),
        }
    }

    fn request(quorum: &Quorum, nonce: u8) -> Request {
        Request::sign(&quorum.log, &quorum.root, 3, node(9), [nonce; 32]).unwrap()
    }

    fn call(quorum: &Quorum, nonce: u8) -> ShareCall {
        let state = QuorumState::new(0, 3, 2, &[node(3), node(4)]).unwrap();
        ShareCall::new(request(quorum, nonce), &state)
    }

    fn share(x: u8) -> Share {
        Share::new(3, 2, x, zeroize::Zeroizing::new([0x5a; SEED])).unwrap()
    }

    #[test]
    fn a_state_goes_to_bytes_and_back_and_gives_each_device_its_position() {
        let state = QuorumState::new(2, 5, 3, &[node(3), node(4), node(5)]).unwrap();
        assert_eq!(
            (state.root_seq(), state.set(), state.threshold()),
            (2, 5, 3)
        );
        assert_eq!(state.devices(), [node(3), node(4), node(5)]);
        assert_eq!(state.xs(), [1, 2, 3]);
        assert_eq!(QuorumState::decode(&state.encode()).unwrap(), state);

        let dir = TempDir::new("quorum-state");
        let path = dir.file("quorum.state");
        assert!(QuorumState::load(&path).unwrap().is_none());
        std::fs::write(&path, state.encode()).unwrap();
        assert_eq!(
            QuorumState::load(&path).unwrap(),
            Some((state.clone(), false))
        );
        std::fs::write(&path, state.encode_for(true)).unwrap();
        assert_eq!(QuorumState::load(&path).unwrap(), Some((state, true)));
    }

    #[test]
    fn each_proper_prefix_of_a_state_file_is_refused() {
        let state = QuorumState::new(2, 5, 3, &[node(3), node(4), node(5)]).unwrap();
        let dir = TempDir::new("quorum-state-short");
        let path = dir.file("quorum.state");

        for bytes in [state.encode(), state.encode_for(true)] {
            crate::short_input::each_proper_prefix_is_refused(&bytes, |prefix| {
                std::fs::write(&path, prefix).unwrap();
                matches!(QuorumState::load(&path), Err(Error::InvalidQuorumFile(_)))
            });
        }
    }

    #[test]
    fn a_state_that_is_not_valid_is_refused() {
        let new = |threshold, devices: &[NodeId]| QuorumState::new(0, 1, threshold, devices);
        assert_eq!(reason(new(1, &[node(3), node(4)])), BAD_STATE);
        assert_eq!(reason(new(4, &[node(3), node(4)])), BAD_STATE);
        assert_eq!(reason(new(2, &[node(3), node(3)])), BAD_STATE);
        assert!(new(3, &[node(3), node(4)]).is_ok());

        let bytes = new(2, &[node(3), node(4)]).unwrap().encode();
        let decode = |bytes: &[u8]| reason(QuorumState::decode(bytes));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), CUT_SHORT);
        assert_eq!(decode(&[&bytes[..], &[0]].concat()), TRAILING);
        let with = |place: usize, byte: u8| {
            let mut changed = bytes.clone();
            changed[place] = byte;
            changed
        };
        assert_eq!(decode(&with(0, 9)), UNKNOWN_VERSION);
        assert_eq!(decode(&with(9, 1)), BAD_STATE);
        assert_eq!(decode(&with(bytes.len() - 1, 1)), BAD_STATE);
        assert_eq!(decode(&with(bytes.len() - 1, 0)), BAD_STATE);
        assert_eq!(decode(&with(bytes.len() - 1, 255)), BAD_STATE);
    }

    #[test]
    fn a_request_goes_to_bytes_and_back_and_is_good_only_from_its_requester() {
        let (quorum, _) = Quorum::new(2, 2, 3);
        let request = request(&quorum, 1);
        let read = Request::from_bytes(&request.to_bytes()).unwrap();

        assert_eq!(read, request);
        assert_eq!(
            (read.root_seq(), read.set(), read.requester()),
            (0, 3, node(9))
        );
        read.verify(&quorum.log, node(9)).unwrap();
        assert_eq!(reason(read.verify(&quorum.log, node(8))), ANOTHER_REQUESTER);
        assert_eq!(read.code(), request.code());
        assert_eq!(read.code().to_string().len(), 6);
        assert_ne!(read.digest(), super::tests::request(&quorum, 2).digest());
    }

    #[test]
    fn a_request_signed_by_an_old_root_key_or_by_a_node_key_is_refused() {
        let (quorum, _) = Quorum::new(2, 2, 3);
        let good = request(&quorum, 1);
        let signed_by = |signer: &RootKey| {
            let mut forged = good.clone();
            forged.signature = signer.sign(super::CONTEXT, &forged.body()).unwrap();
            forged
        };

        let node_key = RootKey::from_seed([9; 32]);
        let by_node = signed_by(&node_key);
        assert_eq!(reason(by_node.verify(&quorum.log, node(9))), NOT_SIGNED);
        assert_eq!(
            reason(Request::sign(&quorum.log, &node_key, 3, node(9), [1; 32])),
            NOT_SIGNED
        );

        let after = RootKey::from_seed([50; 32]);
        let rotated = quorum.log.rotate_to(&quorum.next, &after.public()).unwrap();
        assert_eq!(reason(good.verify(&rotated, node(9))), ANOTHER_ROOT_KEY);
        let mut claimed = good.clone();
        claimed.root_seq = 1;
        claimed.signature = quorum.root.sign(super::CONTEXT, &claimed.body()).unwrap();
        assert_eq!(reason(claimed.verify(&rotated, node(9))), NOT_SIGNED);

        let stranger = RootKey::from_seed([60; 32]);
        let other = KeyLog::from(InceptionRecord::new(&stranger.public(), &after.public()));
        assert_eq!(reason(good.verify(&other, node(9))), ANOTHER_PERSON);
    }

    #[test]
    fn a_change_of_any_byte_of_a_request_is_refused() {
        let (quorum, _) = Quorum::new(2, 2, 3);
        let bytes = request(&quorum, 1).to_bytes();
        for place in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[place] ^= 1;
            let verified = Request::from_bytes(&changed)
                .and_then(|request| request.verify(&quorum.log, node(9)));
            assert!(verified.is_err(), "byte {place}");
        }
        assert_eq!(reason(Request::from_bytes(&bytes[..40])), CUT_SHORT);
        assert_eq!(
            reason(Request::from_bytes(&[&bytes[..], &[0]].concat())),
            TRAILING
        );
    }

    #[test]
    fn an_answer_opens_only_for_its_request_its_device_and_its_requester() {
        let (quorum, _) = Quorum::new(2, 2, 3);
        let call = call(&quorum, 1);
        let answer = give(&share(1), node(3), &call.request, fixed(7)).unwrap();

        let share = taken(&answer, node(3), 1, &call, &key(9)).unwrap();
        assert_eq!((share.set(), share.threshold(), share.x()), (3, 2, 1));
        assert_eq!(*share.y(), [0x5a; SEED]);
        assert!(!answer.windows(8).any(|window| window == [0x5a; 8]));

        let replayed = super::tests::call(&quorum, 2);
        assert_eq!(
            reason(taken(&answer, node(3), 1, &replayed, &key(9))),
            BAD_ANSWER
        );
        assert_eq!(
            reason(taken(&answer, node(4), 1, &call, &key(9))),
            BAD_ANSWER
        );
        assert_eq!(
            reason(taken(&answer, node(3), 2, &call, &key(9))),
            BAD_ANSWER
        );
        assert_eq!(
            reason(taken(&answer, node(3), 1, &call, &key(8))),
            BAD_ANSWER
        );
        for place in 0..answer.len() {
            let mut changed = answer;
            changed[place] ^= 1;
            assert!(
                taken(&changed, node(3), 1, &call, &key(9)).is_err(),
                "byte {place}"
            );
        }

        let mut other_threshold = super::tests::call(&quorum, 1);
        other_threshold.threshold = 3;
        assert_eq!(
            reason(taken(&answer, node(3), 1, &other_threshold, &key(9))),
            BAD_ANSWER
        );
        assert_eq!((call.need(), call.devices()), (1, vec![node(3), node(4)]));
    }
}
