use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use iroh::{
    Endpoint,
    endpoint::{ConnectError, ConnectingError, Connection, RecvStream, SendStream},
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};
use zeroize::Zeroizing;

use crate::{
    device_cert::{DeviceName, DeviceRole},
    device_proof::DeviceProof,
    domain::{PAIR_CODE, PAIR_PROOF, RECOVER_SESSION, hash},
    error::{Error, Result},
    event::{ConnectionFailure, NetEvent},
    hello,
    id::NodeId,
    invite::{Invite, SECRET_LENGTH},
    node::CONNECT_TIMEOUT,
    person::PersonId,
    ping::PEER_TIMEOUT,
    relay::net::Relays,
    sync::relays,
};

pub(crate) const ALPN: &[u8] = b"thenet/pair/0";
pub(crate) const LIFETIME: Duration = Duration::from_secs(600);

const VERSION: u8 = 0x01;
const REQUEST: u8 = 0x01;
const ISSUED: u8 = 0x02;
const REFUSED: u8 = 0x03;
const RECOVER: u8 = 0x04;
const KIT: u8 = 0x05;
const STORED: u8 = 0x06;
const RELAYS: u8 = 0x07;
const PROOF_LENGTH: usize = 32;
const MAX_NAME: usize = 64;
const MAX_REQUEST: usize = 2 + PROOF_LENGTH + 1 + MAX_NAME;
const MAX_DEVICE_PROOF: usize = crate::device_proof::MAX_BYTES;
const MAX_REPLY: usize = 2 + 2 * (4 + MAX_DEVICE_PROOF) + 2 + relays::LIMIT;
const MAX_KIT_REPLY: usize = 2 + crate::recover::MAX_KIT;
const CODE_MODULUS: u64 = 1_000_000;

const NO_INVITE: u8 = 0x01;
const WRONG_SECRET: u8 = 0x02;
const REJECTED: u8 = 0x03;
const ENDED: u8 = 0x04;
const BAD_REQUEST: u8 = 0x05;
const NOT_ISSUED: u8 = 0x06;
const DEVICE_REVOKED: u8 = 0x07;

/// Why a device did not join a person.
///
/// The text of a reason holds nothing that the peer sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PairFailure {
    /// The root machine hosts no invite.
    NoInvite,
    /// A device showed a wrong secret. The invite is cancelled.
    WrongSecret,
    /// The person rejected the device.
    Rejected,
    /// The invite ended before the person answered.
    Ended,
    /// The request of the device is not well formed.
    BadRequest,
    /// The root machine could not issue the certificate.
    NotIssued,
    /// The device is on the revocation list of the person.
    DeviceRevoked,
    /// The root machine refused for a reason that this version does not know.
    UnknownRefusal,
    /// The invite was not used within its lifetime.
    Expired,
    /// This device already has a device proof.
    HasProof,
    /// This node has no device proof of its own, so it cannot host an invite.
    NoOwnProof,
    /// This node already hosts an invite.
    AlreadyHosting,
    /// The root machine was reached, and it does not accept the pairing protocol now.
    NotWaiting,
    /// The root machine was not reached.
    NoConnection,
    /// The peer closed the connection during the pairing.
    Closed,
    /// The peer sent no request in time.
    NoRequest,
    /// The root machine sent no answer in time.
    NoAnswer,
    /// The answer of the root machine is not well formed.
    BadAnswer,
    /// The root machine sent bytes that are not a device proof.
    NotAProof,
    /// The root machine sent a device proof that is not valid.
    NotValid,
    /// The proof of the root machine is for another node.
    RootForeign,
    /// The new proof is for another node.
    NewForeign,
    /// The new proof and the proof of the root machine name two persons.
    TwoPersons,
    /// The device proofs could not be checked.
    NotChecked,
    /// The new device did not confirm that it stored its proof.
    NotConfirmed,
    /// The new device stored its proof, and the root machine could not write it into the
    /// list of the devices.
    NotRecorded,
    /// The invite for a friend is an invite of the same person.
    SamePerson,
    /// A device with the limited role adds no friend.
    LimitedRole,
    /// Both persons confirmed, and this device could not store the friend.
    NotStored,
}

impl fmt::Display for PairFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoInvite => "no invite is hosted",
            Self::WrongSecret => "the secret of the invite is wrong; the invite is cancelled",
            Self::Rejected => "the person rejected the device",
            Self::Ended => "the invite ended before the person answered",
            Self::BadRequest => "the request is not well formed",
            Self::NotIssued => "the root machine could not issue the certificate",
            Self::DeviceRevoked => "the device is revoked",
            Self::UnknownRefusal => "a reason that this version does not know",
            Self::Expired => "the invite was not used in time",
            Self::HasProof => "this device already has a device proof",
            Self::NoOwnProof => "this node has no device proof of its own",
            Self::AlreadyHosting => "this node already hosts an invite",
            Self::NotWaiting => "the root machine does not wait for a device",
            Self::NoConnection => "no connection to the root machine",
            Self::Closed => "the peer closed the connection during the pairing",
            Self::NoRequest => "the peer sent no request in time",
            Self::NoAnswer => "the root machine sent no answer in time",
            Self::BadAnswer => "the answer of the root machine is not well formed",
            Self::NotAProof => "the root machine sent bytes that are not a device proof",
            Self::NotValid => "the root machine sent a device proof that is not valid",
            Self::RootForeign => "the proof of the root machine is for another node",
            Self::NewForeign => "the new proof is for another node",
            Self::TwoPersons => "the new proof and the proof of the root machine name two persons",
            Self::NotChecked => "the device proofs could not be checked",
            Self::NotConfirmed => "the new device did not confirm that it stored its proof",
            Self::NotRecorded => "the device could not be written into the list of the devices",
            Self::SamePerson => "the invite is an invite of the same person",
            Self::LimitedRole => "a device with the limited role adds no friend",
            Self::NotStored => "the friend could not be stored",
        })
    }
}

/// The machine that a text about a pairing is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairSide {
    /// The machine that made the invite and issues the certificate.
    Root,
    /// The new device that used the invite.
    Device,
    /// A device of one of two persons that become friends.
    Friend,
}

impl PairFailure {
    /// One or two plain sentences for the person at the machine `side`: what happened, and
    /// what it did to the invite and the device. The text names no command and no button.
    pub fn explain(self, side: PairSide) -> String {
        match side {
            PairSide::Root => self.for_root(),
            PairSide::Device => self.for_device(),
            PairSide::Friend => self.for_friend(),
        }
    }

    fn for_friend(self) -> String {
        match self {
            Self::WrongSecret => "The invite was not accepted: its secret is wrong. That invite is now cancelled. Nobody was added."
                .into(),
            Self::Expired => "Nobody used the invite in 10 minutes. Nobody was added.".into(),
            Self::Ended => "The invite ended before you both answered. Nobody was added.".into(),
            Self::Rejected => {
                "Your friend did not confirm the 6 digits. Nobody was added.".into()
            }
            Self::NoInvite | Self::NotWaiting => "The device of your friend does not wait for an invite. Somebody used the invite, or its time ended. Nobody was added."
                .into(),
            Self::NoConnection => "This device cannot reach the device of your friend. Check that it still shows the invite and that both devices are online. Nobody was added."
                .into(),
            Self::BadRequest => "This invite is not an invite for a friend, or the two devices have different versions of The Net. Nobody was added."
                .into(),
            Self::SamePerson => {
                "This invite is from one of your own devices. Nobody was added.".into()
            }
            Self::LimitedRole => "A device with the limited role cannot add a friend. Nobody was added."
                .into(),
            Self::NoOwnProof => {
                "This device has no device proof of its own, so it cannot add a friend.".into()
            }
            Self::AlreadyHosting => "This device already hosts an invite.".into(),
            Self::Closed | Self::NoRequest | Self::NoAnswer | Self::BadAnswer => "The device of your friend went away before you both answered. Nobody was added."
                .into(),
            Self::NotStored => "You both confirmed, but this device could not store the friend. Your friend may have you in the list now."
                .into(),
            other => format!("Nobody was added: {other}."),
        }
    }

    fn for_root(self) -> String {
        match self {
            Self::WrongSecret => "Someone used a wrong code. The invite is cancelled.".into(),
            Self::Expired => "No device used the invite in 10 minutes.".into(),
            Self::Ended => "The invite ended before you answered.".into(),
            Self::Rejected => "The device was not added.".into(),
            Self::NotIssued => {
                "The certificate could not be issued. The device was not added.".into()
            }
            Self::DeviceRevoked => "A revoked device used the invite. The device was not added. The invite is cancelled."
                .into(),
            Self::NoInvite => "The invite is not hosted any more.".into(),
            Self::AlreadyHosting => "This machine already hosts an invite.".into(),
            Self::NoOwnProof => {
                "This machine has no device proof of its own, so it cannot invite a device.".into()
            }
            Self::Closed | Self::NoRequest => "The new device went away before the pairing ended. The device was not added."
                .into(),
            Self::NotConfirmed => "The new device did not confirm that it stored its proof. The device was not added. If it did store the proof, it comes into the list of your devices when it next connects to this machine."
                .into(),
            Self::NotRecorded => "The new device stored its proof, but this machine could not write it into the list of your devices. The device comes into the list when it next connects to this machine."
                .into(),
            other => format!("The device was not added: {other}."),
        }
    }

    fn for_device(self) -> String {
        match self {
            Self::WrongSecret => "The root machine did not accept the invite: its secret is wrong. That invite is now cancelled."
                .into(),
            Self::Rejected => "The person on the root machine did not approve this device.".into(),
            Self::Ended => {
                "The invite ended before the person on the root machine answered.".into()
            }
            Self::NoInvite | Self::NotWaiting => "The root machine is not waiting for an invite. It may have been used or have expired."
                .into(),
            Self::NotIssued => "The root machine could not issue the certificate.".into(),
            Self::DeviceRevoked => {
                "This device is revoked, so it cannot join the person again.".into()
            }
            Self::BadRequest => "The root machine did not understand the request. Both machines need the same version of The Net."
                .into(),
            Self::UnknownRefusal => "The root machine refused for a reason that this version does not know. Both machines need the same version of The Net."
                .into(),
            Self::NoConnection => "The root machine cannot be reached. Check that it still waits for a device and that both machines are online."
                .into(),
            Self::HasProof => {
                "This device already has a device proof. Nothing was changed.".into()
            }
            Self::NoAnswer => "The root machine did not answer in time.".into(),
            Self::Closed | Self::BadAnswer => {
                "The root machine closed the connection before it gave an answer.".into()
            }
            Self::NotAProof
            | Self::NotValid
            | Self::RootForeign
            | Self::NewForeign
            | Self::TwoPersons
            | Self::NotChecked => format!(
                "The root machine sent a device proof that this device does not accept: {self}. \
                 Nothing was stored."
            ),
            other => format!("Pairing failed: {other}."),
        }
    }
}

fn refusal(code: u8) -> PairFailure {
    match code {
        NO_INVITE => PairFailure::NoInvite,
        WRONG_SECRET => PairFailure::WrongSecret,
        REJECTED => PairFailure::Rejected,
        ENDED => PairFailure::Ended,
        BAD_REQUEST => PairFailure::BadRequest,
        NOT_ISSUED => PairFailure::NotIssued,
        DEVICE_REVOKED => PairFailure::DeviceRevoked,
        other => friend::refused(other).unwrap_or(PairFailure::UnknownRefusal),
    }
}

/// The 6 digits that both machines show while a device joins a person.
///
/// The person compares them by eye. They are not a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairCode(u32);

impl PairCode {
    pub(crate) fn of(digest: &[u8; 32]) -> Self {
        let [a, b, c, d, e, f, g, h, ..] = *digest;
        Self((u64::from_be_bytes([a, b, c, d, e, f, g, h]) % CODE_MODULUS) as u32)
    }
}

impl fmt::Display for PairCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:06}", self.0)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Device = 0x01,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the byte is part of the wire format, and only tests build a proof for this role"
        )
    )]
    Issuer = 0x02,
    Recoverer = 0x03,
    Friend = 0x04,
}

pub(crate) fn session(secret: &[u8; SECRET_LENGTH], device: NodeId, helper: NodeId) -> [u8; 32] {
    hash(RECOVER_SESSION, &parties(secret, device, helper))
}

pub(crate) fn pair_proof(
    role: Role,
    secret: &[u8; SECRET_LENGTH],
    device: NodeId,
    issuer: NodeId,
) -> [u8; PROOF_LENGTH] {
    let mut input = Zeroizing::new(Vec::with_capacity(1 + SECRET_LENGTH + 64));
    input.push(role as u8);
    input.extend_from_slice(&parties(secret, device, issuer));
    hash(PAIR_PROOF, &input)
}

pub(crate) fn pair_code(secret: &[u8; SECRET_LENGTH], device: NodeId, issuer: NodeId) -> PairCode {
    let digest = hash(PAIR_CODE, &parties(secret, device, issuer));
    PairCode::of(&digest)
}

fn parties(secret: &[u8; SECRET_LENGTH], device: NodeId, issuer: NodeId) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_LENGTH + 64));
    bytes.extend_from_slice(secret);
    bytes.extend_from_slice(device.as_bytes());
    bytes.extend_from_slice(issuer.as_bytes());
    bytes
}

pub(crate) type Issuer =
    dyn Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync;
pub(crate) type Admit = dyn Fn(NodeId) -> Result<()> + Send + Sync;
pub(crate) type Record = dyn Fn(&DeviceProof) -> Result<()> + Send + Sync;
pub(crate) type KitMaker = dyn Fn(NodeId, [u8; 32]) -> Result<Vec<u8>> + Send + Sync;

type Asking<T> = mpsc::Sender<std::result::Result<T, PairFailure>>;
type Asked<T> = mpsc::Receiver<std::result::Result<T, PairFailure>>;

struct Hosted {
    id: u64,
    places: bool,
    secret: Zeroizing<[u8; SECRET_LENGTH]>,
    task: Task,
    expires: Instant,
}

enum Task {
    Pair(PairTask),
    Recover(RecoverTask),
    Friend(FriendTask),
}

struct PairTask {
    role: DeviceRole,
    admit: Arc<Admit>,
    issuer: Arc<Issuer>,
    record: Arc<Record>,
    own: Vec<u8>,
    person: PersonId,
    requests: Asking<PairRequest>,
}

struct RecoverTask {
    kit: Arc<KitMaker>,
    requests: Asking<RecoveryRequest>,
}

impl Task {
    fn fail(&self, reason: PairFailure) {
        match self {
            Self::Pair(task) => drop(task.requests.try_send(Err(reason))),
            Self::Recover(task) => drop(task.requests.try_send(Err(reason))),
            Self::Friend(task) => task.fail(reason),
        }
    }
}

#[derive(Default)]
struct Slot {
    last_id: u64,
    hosted: Option<Hosted>,
}

pub(crate) struct Pairing {
    endpoint: Endpoint,
    relays: Arc<Relays>,
    slot: Mutex<Slot>,
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pairing").finish_non_exhaustive()
    }
}

impl Pairing {
    pub(crate) fn new(endpoint: Endpoint, relays: Arc<Relays>) -> Self {
        Self {
            endpoint,
            relays,
            slot: Mutex::new(Slot::default()),
        }
    }

    pub(crate) fn host(
        self: &Arc<Self>,
        lifetime: Duration,
        own: &DeviceProof,
        role: DeviceRole,
        admit: Arc<Admit>,
        issuer: Arc<Issuer>,
        record: Arc<Record>,
    ) -> Result<Hosting> {
        let (requests, receiver) = mpsc::channel(1);
        let task = Task::Pair(PairTask {
            role,
            admit,
            issuer,
            record,
            own: own.to_canonical_bytes(),
            person: own.cert().person_id(),
            requests,
        });
        Ok(Hosting {
            held: self.hold(lifetime, task)?,
            requests: receiver,
        })
    }

    pub(crate) fn host_recovery(
        self: &Arc<Self>,
        lifetime: Duration,
        root_seq: u32,
        kit: Arc<KitMaker>,
    ) -> Result<RecoveryHosting> {
        let (requests, receiver) = mpsc::channel(1);
        let task = Task::Recover(RecoverTask { kit, requests });
        Ok(RecoveryHosting {
            held: self.hold(lifetime, task)?,
            requests: receiver,
            root_seq,
        })
    }

    fn invite(&self) -> Result<Invite> {
        let mut invite = Invite::generate(NodeId::new(self.endpoint.id()))?;
        if !self.relays.own_mode() {
            return Ok(invite);
        }
        if let Some((relay, address)) = self.relays.first_online() {
            invite = invite.with_relay(&relay, address);
        }
        if let Some(local) = local_part(routed(), &self.endpoint.bound_sockets()) {
            invite = invite.with_local(local);
        }
        match invite.names_a_place() {
            true => Ok(invite),
            false => Err(Error::OwnRelayUnreachable),
        }
    }

    fn hold(self: &Arc<Self>, lifetime: Duration, task: Task) -> Result<Held> {
        let invite = self.invite()?;
        let expires = Instant::now() + lifetime;

        let id = {
            let mut slot = self.slot();
            if slot.hosted.is_some() {
                return Err(Error::PairFailed(PairFailure::AlreadyHosting));
            }
            slot.last_id += 1;
            slot.hosted = Some(Hosted {
                id: slot.last_id,
                secret: Zeroizing::new(*invite.secret()),
                places: invite.names_a_place(),
                task,
                expires,
            });
            self.accept_pairing(true);
            slot.last_id
        };

        let pairing = self.clone();
        let timer = tokio::spawn(async move {
            tokio::time::sleep_until(expires).await;
            pairing.end(id);
        });
        Ok(Held {
            invite,
            expires,
            pairing: self.clone(),
            id,
            timer,
        })
    }

    pub(crate) fn clear(&self) {
        drop(self.take());
    }

    fn request_limit(&self) -> usize {
        match self.slot().hosted.as_ref().map(|hosted| &hosted.task) {
            Some(Task::Friend(_)) => friend::MAX_FRIEND_REQUEST,
            _ => MAX_REQUEST,
        }
    }

    fn take(&self) -> Option<Hosted> {
        let mut slot = self.slot();
        let hosted = slot.hosted.take();
        if hosted.is_some() {
            self.accept_pairing(false);
        }
        hosted
    }

    fn end(&self, id: u64) {
        let mut slot = self.slot();
        if slot.hosted.as_ref().is_some_and(|hosted| hosted.id == id) {
            slot.hosted = None;
            self.accept_pairing(false);
        }
    }

    fn slot(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn accept_pairing(&self, pairing: bool) {
        if self.endpoint.is_closed() {
            return;
        }
        let mut alpns = vec![hello::ALPN.to_vec()];
        if pairing {
            alpns.push(ALPN.to_vec());
        }
        self.endpoint.set_alpns(alpns);
    }
}

/// An invite that a node hosts, and the request of the device that uses it.
///
/// The invite ends after the first request with a proof of its secret, good or bad, or
/// after 10 minutes. Dropping this value also ends it.
#[derive(Debug)]
pub struct Hosting {
    held: Held,
    requests: Asked<PairRequest>,
}

#[derive(Debug)]
struct Held {
    invite: Invite,
    expires: Instant,
    pairing: Arc<Pairing>,
    id: u64,
    timer: JoinHandle<()>,
}

impl Held {
    async fn next<T>(&self, requests: &mut Asked<T>) -> std::result::Result<T, PairFailure> {
        match requests.recv().await {
            Some(request) => request,
            None if Instant::now() >= self.expires => Err(PairFailure::Expired),
            None => Err(PairFailure::NoInvite),
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.timer.abort();
        self.pairing.end(self.id);
    }
}

/// An invite that a device hosts to help a new machine recover the identity of its person,
/// and the request of the machine that uses it.
///
/// The invite ends after the first request with a proof of its secret, good or bad, or
/// after 10 minutes. Dropping this value also ends it.
#[derive(Debug)]
pub struct RecoveryHosting {
    held: Held,
    requests: Asked<RecoveryRequest>,
    root_seq: u32,
}

impl RecoveryHosting {
    /// The invite to show to the person. Its text is a plain secret.
    pub fn invite(&self) -> &Invite {
        &self.held.invite
    }

    /// The number of the root key that this device knows. A device that missed a rotation
    /// shows a lower number than the other devices of the person, and it must not help.
    pub fn root_seq(&self) -> u32 {
        self.root_seq
    }

    /// Waits for the machine that uses the invite. At most one request comes.
    ///
    /// When the invite ended and no request can come, the error says why, as
    /// [`Hosting::request`] does.
    pub async fn request(&mut self) -> std::result::Result<RecoveryRequest, PairFailure> {
        self.held.next(&mut self.requests).await
    }
}

/// A machine that proved the secret of a recovery invite and waits for the person.
///
/// Dropping the request rejects the machine.
#[derive(Debug)]
pub struct RecoveryRequest {
    peer: NodeId,
    code: PairCode,
    answer: oneshot::Sender<()>,
}

impl RecoveryRequest {
    /// The key of the machine that asks.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The 6 digits that the machine also shows.
    pub fn code(&self) -> PairCode {
        self.code
    }

    /// Gives the machine the key log, the revocation list, the rotation bundle and the
    /// share of this device. The node reports the result as an event.
    pub fn approve(self) {
        let _ = self.answer.send(());
    }

    /// Turns the machine away.
    pub fn reject(self) {}
}

impl Hosting {
    /// The invite to show to the person. Its text is a plain secret.
    pub fn invite(&self) -> &Invite {
        &self.held.invite
    }

    /// Waits for the device that uses the invite. At most one request comes.
    ///
    /// When the invite ended and no request can come, the error says why: a device showed
    /// a wrong secret, the invite was not used in time, or the node hosts it no more.
    pub async fn request(&mut self) -> std::result::Result<PairRequest, PairFailure> {
        self.held.next(&mut self.requests).await
    }
}

/// A device that proved the secret of an invite and waits for the person.
///
/// Dropping the request rejects the device.
#[derive(Debug)]
pub struct PairRequest {
    peer: NodeId,
    name: DeviceName,
    code: PairCode,
    answer: oneshot::Sender<DeviceName>,
}

impl PairRequest {
    /// The key of the device that gets the certificate.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The name that the device proposes.
    pub fn name(&self) -> &DeviceName {
        &self.name
    }

    /// The 6 digits that the device also shows.
    pub fn code(&self) -> PairCode {
        self.code
    }

    /// Lets the device join the person under `name`. The node then issues the certificate
    /// and reports the result as an event.
    pub fn approve(self, name: DeviceName) {
        let _ = self.answer.send(name);
    }

    /// Turns the device away.
    pub fn reject(self) {}
}

struct Request {
    proof: [u8; PROOF_LENGTH],
    name: DeviceName,
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Issued {
        root: Vec<u8>,
        new: Vec<u8>,
        relays: Option<Vec<u8>>,
    },
    Kit(Vec<u8>),
    Refused(u8),
}

enum Wanted {
    Pair(Request),
    Recover([u8; PROOF_LENGTH]),
    Friend(FriendWanted),
}

enum Done {
    Paired(DeviceName),
    Helped,
    Befriended,
}

fn parse_wanted(bytes: &[u8]) -> Option<Wanted> {
    match bytes {
        [VERSION, RECOVER, proof @ ..] => Some(Wanted::Recover(proof.try_into().ok()?)),
        [VERSION, friend::FRIEND, rest @ ..] => friend::parse_wanted(rest).map(Wanted::Friend),
        _ => parse_request(bytes).map(Wanted::Pair),
    }
}

fn encode_recover(proof: &[u8; PROOF_LENGTH]) -> Vec<u8> {
    let mut bytes = vec![VERSION, RECOVER];
    bytes.extend_from_slice(proof);
    bytes
}

struct Issued {
    name: DeviceName,
    relays: Option<Vec<u8>>,
    root: Vec<u8>,
    proof: DeviceProof,
    record: Arc<Record>,
}

fn encode_request(proof: &[u8; PROOF_LENGTH], name: &DeviceName) -> Vec<u8> {
    let length = name.length();
    let name = name.as_str().as_bytes();
    let mut bytes = Vec::with_capacity(2 + PROOF_LENGTH + 1 + name.len());
    bytes.extend_from_slice(&[VERSION, REQUEST]);
    bytes.extend_from_slice(proof);
    bytes.push(length);
    bytes.extend_from_slice(name);
    bytes
}

fn parse_request(bytes: &[u8]) -> Option<Request> {
    let [VERSION, REQUEST, rest @ ..] = bytes else {
        return None;
    };
    let (proof, rest) = rest.split_first_chunk::<PROOF_LENGTH>()?;
    let (length, name) = rest.split_first()?;
    if usize::from(*length) != name.len() {
        return None;
    }
    let name = String::from_utf8(name.to_vec()).ok()?;
    Some(Request {
        proof: *proof,
        name: DeviceName::try_from(name).ok()?,
    })
}

fn encode_reply(reply: &Reply) -> Option<Vec<u8>> {
    Some(match reply {
        Reply::Refused(code) => vec![VERSION, REFUSED, *code],
        Reply::Kit(kit) => [&[VERSION, KIT][..], kit].concat(),
        Reply::Issued { root, new, relays } => {
            let mut bytes = Vec::with_capacity(2 + 8 + root.len() + new.len());
            bytes.extend_from_slice(&[VERSION, ISSUED]);
            for proof in [root, new] {
                bytes.extend_from_slice(&u32::try_from(proof.len()).ok()?.to_be_bytes());
                bytes.extend_from_slice(proof);
            }
            if let Some(relays) = relays {
                bytes.extend_from_slice(&[VERSION, RELAYS]);
                bytes.extend_from_slice(relays);
            }
            bytes
        }
    })
}

fn parse_reply(bytes: &[u8]) -> Option<Reply> {
    match bytes {
        [VERSION, REFUSED, code] => Some(Reply::Refused(*code)),
        [VERSION, KIT, kit @ ..] => Some(Reply::Kit(kit.to_vec())),
        [VERSION, ISSUED, rest @ ..] => {
            let (root, rest) = field(rest)?;
            let (new, rest) = field(rest)?;
            let relays = match rest {
                [] => None,
                [VERSION, RELAYS, relays @ ..] if relays.len() <= relays::LIMIT => {
                    Some(relays.to_vec())
                }
                _ => return None,
            };
            Some(Reply::Issued {
                root: root.to_vec(),
                new: new.to_vec(),
                relays,
            })
        }
        _ => None,
    }
}

fn field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let length = u32::from_be_bytes(*length) as usize;
    if length > MAX_DEVICE_PROOF {
        return None;
    }
    rest.split_at_checked(length)
}

pub(crate) async fn serve(
    conn: Connection,
    pairing: Arc<Pairing>,
    events: broadcast::Sender<NetEvent>,
) {
    let peer = NodeId::new(conn.remote_id());
    let event = match exchange(&conn, peer, &pairing, &events).await {
        Ok(Done::Paired(name)) => Some(NetEvent::Paired { peer, name }),
        Ok(Done::Helped) => Some(NetEvent::RecoveryHelped { peer }),
        Ok(Done::Befriended) => None,
        Err(reason) => Some(NetEvent::PairFailed { peer, reason }),
    };
    let _ = tokio::time::timeout(PEER_TIMEOUT, conn.closed()).await;
    if let Some(event) = event {
        let _ = events.send(event);
    }
    conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
}

async fn exchange(
    conn: &Connection,
    peer: NodeId,
    pairing: &Pairing,
    events: &broadcast::Sender<NetEvent>,
) -> std::result::Result<Done, PairFailure> {
    let opening = async {
        let (send, mut recv) = conn.accept_bi().await.map_err(|_| PairFailure::Closed)?;
        let bytes = recv.read_to_end(pairing.request_limit()).await;
        Ok((send, bytes.ok().and_then(|bytes| parse_wanted(&bytes))))
    };
    let (mut send, request) = tokio::time::timeout(PEER_TIMEOUT, opening)
        .await
        .unwrap_or(Err(PairFailure::NoRequest))?;

    let outcome = match request {
        Some(request) => decide(peer, request, pairing, events).await,
        None => Err(BAD_REQUEST),
    };
    let (reply, issued) = match outcome {
        Ok(Given::Friend(meeting)) => return friend::host(conn, peer, send, *meeting).await,
        Ok(Given::Issued(issued)) => {
            let reply = Reply::Issued {
                root: issued.root,
                new: issued.proof.to_canonical_bytes(),
                relays: issued.relays,
            };
            (reply, Ok(Some((issued.name, issued.proof, issued.record))))
        }
        Ok(Given::Kit(kit)) => (Reply::Kit(kit), Ok(None)),
        Err(code) => (Reply::Refused(code), Err(refusal(code))),
    };
    let reply = encode_reply(&reply).ok_or(PairFailure::NotIssued)?;
    write(&mut send, &reply).await?;
    let Some((name, proof, record)) = issued? else {
        return Ok(Done::Helped);
    };
    confirmed(conn).await?;
    tokio::task::spawn_blocking(move || record(&proof))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(PairFailure::NotRecorded)?;
    Ok(Done::Paired(name))
}

async fn confirmed(conn: &Connection) -> std::result::Result<(), PairFailure> {
    let reading = async {
        let mut recv = conn.accept_uni().await.ok()?;
        recv.read_to_end(2).await.ok()
    };
    match tokio::time::timeout(PEER_TIMEOUT, reading).await {
        Ok(Some(bytes)) if bytes == [VERSION, STORED] => Ok(()),
        _ => Err(PairFailure::NotConfirmed),
    }
}

async fn confirm(conn: &Connection) {
    let sending = async {
        let mut send = conn.open_uni().await.ok()?;
        send.write_all(&[VERSION, STORED]).await.ok()?;
        send.finish().ok()?;
        send.stopped().await.ok()
    };
    let _ = tokio::time::timeout(PEER_TIMEOUT, sending).await;
}

enum Given {
    Issued(Box<Issued>),
    Kit(Vec<u8>),
    Friend(Box<friend::Meeting>),
}

async fn decide(
    peer: NodeId,
    wanted: Wanted,
    pairing: &Pairing,
    events: &broadcast::Sender<NetEvent>,
) -> std::result::Result<Given, u8> {
    let hosted = pairing.take().ok_or(NO_INVITE)?;
    if Instant::now() >= hosted.expires {
        return Err(ENDED);
    }
    let own = NodeId::new(pairing.endpoint.id());
    let (secret, expires) = (hosted.secret, hosted.expires);
    let places = hosted.places;
    let (role, shown) = match &wanted {
        Wanted::Pair(request) => (Role::Device, request.proof),
        Wanted::Recover(proof) => (Role::Recoverer, *proof),
        Wanted::Friend(wanted) => (Role::Friend, wanted.proof),
    };
    if !bool::from(pair_proof(role, &secret, peer, own).ct_eq(&shown)) {
        hosted.task.fail(PairFailure::WrongSecret);
        return Err(WRONG_SECRET);
    }
    match (wanted, hosted.task) {
        (Wanted::Pair(request), Task::Pair(task)) => {
            let mut issued = admitted(peer, own, request, &secret, expires, task, events).await?;
            if places {
                let known = pairing.relays.known();
                issued.relays =
                    Some(relays::encode(known.list(), known.records()).map_err(|_| NOT_ISSUED)?);
            }
            Ok(Given::Issued(Box::new(issued)))
        }
        (Wanted::Recover(_), Task::Recover(task)) => helped(peer, own, &secret, expires, task)
            .await
            .map(Given::Kit),
        (Wanted::Friend(wanted), Task::Friend(task)) => {
            friend::met(peer, own, wanted, &secret, expires, task)
                .await
                .map(|meeting| Given::Friend(Box::new(meeting)))
        }
        (_, task) => {
            task.fail(PairFailure::BadRequest);
            Err(BAD_REQUEST)
        }
    }
}

async fn helped(
    peer: NodeId,
    own: NodeId,
    secret: &[u8; SECRET_LENGTH],
    expires: Instant,
    task: RecoverTask,
) -> std::result::Result<Vec<u8>, u8> {
    let (answer, decision) = oneshot::channel();
    let request = RecoveryRequest {
        peer,
        code: pair_code(secret, peer, own),
        answer,
    };
    if task.requests.try_send(Ok(request)).is_err() {
        return Err(REJECTED);
    }
    match tokio::time::timeout_at(expires, decision).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(REJECTED),
        Err(_) => return Err(ENDED),
    }
    let (kit, session) = (task.kit, session(secret, peer, own));
    tokio::task::spawn_blocking(move || kit(peer, session))
        .await
        .unwrap_or(Err(Error::PairFailed(PairFailure::NotIssued)))
        .map_err(|_| NOT_ISSUED)
}

async fn admitted(
    peer: NodeId,
    own: NodeId,
    request: Request,
    secret: &[u8; SECRET_LENGTH],
    expires: Instant,
    hosted: PairTask,
    events: &broadcast::Sender<NetEvent>,
) -> std::result::Result<Issued, u8> {
    let admit = hosted.admit.clone();
    let admitted = tokio::task::spawn_blocking(move || admit(peer)).await;
    if let Some(code) = not_admitted(admitted.unwrap_or(Err(Error::RevocationNotChecked))) {
        let _ = hosted.requests.try_send(Err(refusal(code)));
        return Err(code);
    }

    let code = pair_code(secret, peer, own);
    let _ = events.send(NetEvent::PairRequested {
        peer,
        name: request.name.clone(),
        code,
    });
    let (answer, decision) = oneshot::channel();
    let asked = hosted.requests.try_send(Ok(PairRequest {
        peer,
        name: request.name,
        code,
        answer,
    }));
    if asked.is_err() {
        return Err(REJECTED);
    }
    let name = match tokio::time::timeout_at(expires, decision).await {
        Ok(Ok(name)) => name,
        Ok(Err(_)) => return Err(REJECTED),
        Err(_) => return Err(ENDED),
    };

    tokio::task::spawn_blocking(move || issue(hosted, peer, name))
        .await
        .unwrap_or(Err(NOT_ISSUED))
}

const OUTSIDE: (Ipv4Addr, u16) = (Ipv4Addr::new(192, 0, 2, 1), 9);

pub(crate) fn routed() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(OUTSIDE).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

pub(crate) fn local_part(routed: Option<IpAddr>, bound: &[SocketAddr]) -> Option<SocketAddrV4> {
    let IpAddr::V4(ip) = routed? else {
        return None;
    };
    if !ip.is_private() {
        return None;
    }
    let port = bound.iter().find_map(|socket| match socket {
        SocketAddr::V4(socket) if socket.port() != 0 => Some(socket.port()),
        _ => None,
    })?;
    Some(SocketAddrV4::new(ip, port))
}

fn not_admitted(admitted: Result<()>) -> Option<u8> {
    match admitted {
        Ok(()) => None,
        Err(Error::DeviceIsRevoked { .. }) => Some(DEVICE_REVOKED),
        Err(_) => Some(NOT_ISSUED),
    }
}

fn issue(hosted: PairTask, peer: NodeId, name: DeviceName) -> std::result::Result<Issued, u8> {
    let issued = (hosted.issuer)(peer, hosted.role.clone(), name.clone());
    let proof = issued.map_err(|error| not_admitted(Err(error)).unwrap_or(NOT_ISSUED))?;
    let cert = proof.cert();
    let as_asked = cert.node() == peer
        && cert.person_id() == hosted.person
        && *cert.role() == hosted.role
        && *cert.name() == name;
    if !as_asked || proof.verify().is_err() {
        return Err(NOT_ISSUED);
    }
    Ok(Issued {
        name,
        relays: None,
        root: hosted.own,
        proof,
        record: hosted.record,
    })
}

pub(crate) async fn join(
    endpoint: &Endpoint,
    relays: &Arc<Relays>,
    invite: &Invite,
    name: DeviceName,
    file: Option<PathBuf>,
    on_code: impl FnOnce(PairCode),
) -> Result<(DeviceProof, bool)> {
    let own = NodeId::new(endpoint.id());
    let root = invite.root();
    let conn = connect(endpoint, relays, root).await?;

    let outcome = ask(&conn, relays, invite, own, root, name, file, on_code).await;
    conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
    outcome
}

async fn connect(endpoint: &Endpoint, relays: &Relays, root: NodeId) -> Result<Connection> {
    let address = relays
        .dial_address(root)
        .await
        .map_err(|_| Error::PairFailed(PairFailure::NoConnection))?;
    let connecting = endpoint.connect(address, ALPN);
    match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(error)) if no_protocol(&error) => Err(Error::PairFailed(PairFailure::NotWaiting)),
        _ => Err(Error::PairFailed(PairFailure::NoConnection)),
    }
}

pub(crate) async fn fetch_kit(
    endpoint: &Endpoint,
    relays: &Relays,
    invite: &Invite,
    on_code: impl FnOnce(PairCode),
) -> Result<(Vec<u8>, [u8; 32])> {
    let own = NodeId::new(endpoint.id());
    let helper = invite.root();
    let conn = connect(endpoint, relays, helper).await?;

    let proof = pair_proof(Role::Recoverer, invite.secret(), own, helper);
    let request = encode_recover(&proof);
    let code = pair_code(invite.secret(), own, helper);
    let outcome = match answered(&conn, &request, MAX_KIT_REPLY, || on_code(code)).await {
        Ok(Reply::Kit(kit)) => Ok((kit, session(invite.secret(), own, helper))),
        Ok(Reply::Refused(code)) => Err(Error::PairRefused(refusal(code))),
        Ok(Reply::Issued { .. }) => Err(Error::PairFailed(PairFailure::BadAnswer)),
        Err(error) => Err(error),
    };
    conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
    outcome
}

async fn answered(
    conn: &Connection,
    request: &[u8],
    limit: usize,
    sent: impl FnOnce(),
) -> Result<Reply> {
    let opening = async {
        let (mut send, recv) = conn.open_bi().await.map_err(|_| PairFailure::Closed)?;
        write(&mut send, request).await?;
        Ok(recv)
    };
    let mut recv: RecvStream = tokio::time::timeout(PEER_TIMEOUT, opening)
        .await
        .unwrap_or(Err(PairFailure::Closed))
        .map_err(Error::PairFailed)?;

    sent();

    let reading = recv.read_to_end(limit);
    match tokio::time::timeout(LIFETIME + PEER_TIMEOUT, reading).await {
        Ok(Ok(bytes)) => parse_reply(&bytes).ok_or(Error::PairFailed(PairFailure::BadAnswer)),
        Ok(Err(_)) => Err(Error::PairFailed(PairFailure::BadAnswer)),
        Err(_) => Err(Error::PairFailed(PairFailure::NoAnswer)),
    }
}

fn no_protocol(error: &ConnectError) -> bool {
    let ConnectError::Connecting { source, .. } = error else {
        return false;
    };
    let ConnectingError::ConnectionError { source, .. } = source else {
        return false;
    };
    ConnectionFailure::of(source) == ConnectionFailure::NoProtocol
}

#[expect(
    clippy::too_many_arguments,
    reason = "one request of a join: the connection, the invite, the two node keys, the name, the file and the callback for the code are each an input of it"
)]
async fn ask(
    conn: &Connection,
    relays: &Arc<Relays>,
    invite: &Invite,
    own: NodeId,
    root: NodeId,
    name: DeviceName,
    file: Option<PathBuf>,
    on_code: impl FnOnce(PairCode),
) -> Result<(DeviceProof, bool)> {
    let named = invite.names_a_place();
    let proof = pair_proof(Role::Device, invite.secret(), own, root);
    let request = encode_request(&proof, &name);
    let code = pair_code(invite.secret(), own, root);
    match answered(conn, &request, MAX_REPLY, || on_code(code)).await? {
        Reply::Refused(code) => Err(Error::PairRefused(refusal(code))),
        Reply::Kit(_) => Err(Error::PairFailed(PairFailure::BadAnswer)),
        Reply::Issued {
            root: shown,
            new,
            relays: given,
        } => {
            let relays = relays.clone();
            let stored = tokio::task::spawn_blocking(move || {
                let proof = accept(&shown, &new, own, root).map_err(Error::PairFailed)?;
                if let Some(path) = file {
                    proof.install(&path, &own)?;
                }
                let without_list = named && !took_relays(&relays, given, proof.log());
                Ok((proof, without_list))
            })
            .await
            .unwrap_or(Err(Error::PairFailed(PairFailure::NotChecked)))?;
            confirm(conn).await;
            Ok(stored)
        }
    }
}

pub(crate) fn took_relays(
    relays: &Relays,
    given: Option<Vec<u8>>,
    log: &crate::rotation::KeyLog,
) -> bool {
    if let Some((list, records)) = given.and_then(|given| relays::decode(&given).ok()) {
        relays.take(list, records, log);
    }
    relays.known().is_usable()
}

fn accept(
    shown: &[u8],
    new: &[u8],
    own: NodeId,
    root: NodeId,
) -> std::result::Result<DeviceProof, PairFailure> {
    let shown = DeviceProof::from_canonical_bytes(shown).map_err(|_| PairFailure::NotAProof)?;
    let new = DeviceProof::from_canonical_bytes(new).map_err(|_| PairFailure::NotAProof)?;
    if shown.verify().is_err() || new.verify().is_err() {
        return Err(PairFailure::NotValid);
    }
    if shown.cert().node() != root {
        return Err(PairFailure::RootForeign);
    }
    if new.cert().node() != own {
        return Err(PairFailure::NewForeign);
    }
    if new.cert().person_id() != shown.cert().person_id() {
        return Err(PairFailure::TwoPersons);
    }
    Ok(new)
}

async fn write(send: &mut SendStream, bytes: &[u8]) -> std::result::Result<(), PairFailure> {
    let writing = async {
        send.write_all(bytes)
            .await
            .map_err(|_| PairFailure::Closed)?;
        send.finish().map_err(|_| PairFailure::Closed)
    };
    tokio::time::timeout(PEER_TIMEOUT, writing)
        .await
        .unwrap_or(Err(PairFailure::Closed))
}

pub(crate) mod friend;

use friend::{FriendTask, FriendWanted};

#[cfg(test)]
mod tests;
