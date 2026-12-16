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
}

impl PairFailure {
    /// One or two plain sentences for the person at the machine `side`: what happened, and
    /// what it did to the invite and the device. The text names no command and no button.
    pub fn explain(self, side: PairSide) -> String {
        match side {
            PairSide::Root => self.for_root(),
            PairSide::Device => self.for_device(),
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
        _ => PairFailure::UnknownRefusal,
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
    #[cfg_attr(not(test), expect(dead_code))]
    Issuer = 0x02,
    Recoverer = 0x03,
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
}

enum Done {
    Paired(DeviceName),
    Helped,
}

fn parse_wanted(bytes: &[u8]) -> Option<Wanted> {
    match bytes {
        [VERSION, RECOVER, proof @ ..] => Some(Wanted::Recover(proof.try_into().ok()?)),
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
    let name = name.as_str().as_bytes();
    let mut bytes = Vec::with_capacity(2 + PROOF_LENGTH + 1 + name.len());
    bytes.extend_from_slice(&[VERSION, REQUEST]);
    bytes.extend_from_slice(proof);
    bytes.push(name.len() as u8);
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

fn encode_reply(reply: &Reply) -> Vec<u8> {
    match reply {
        Reply::Refused(code) => vec![VERSION, REFUSED, *code],
        Reply::Kit(kit) => [&[VERSION, KIT][..], kit].concat(),
        Reply::Issued { root, new, relays } => {
            let mut bytes = Vec::with_capacity(2 + 8 + root.len() + new.len());
            bytes.extend_from_slice(&[VERSION, ISSUED]);
            for proof in [root, new] {
                bytes.extend_from_slice(&(proof.len() as u32).to_be_bytes());
                bytes.extend_from_slice(proof);
            }
            if let Some(relays) = relays {
                bytes.extend_from_slice(&[VERSION, RELAYS]);
                bytes.extend_from_slice(relays);
            }
            bytes
        }
    }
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
        Ok(Done::Paired(name)) => NetEvent::Paired { peer, name },
        Ok(Done::Helped) => NetEvent::RecoveryHelped { peer },
        Err(reason) => NetEvent::PairFailed { peer, reason },
    };
    let _ = tokio::time::timeout(PEER_TIMEOUT, conn.closed()).await;
    let _ = events.send(event);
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
        let bytes = recv.read_to_end(MAX_REQUEST).await;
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
    write(&mut send, &encode_reply(&reply)).await?;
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
                issued.relays = Some(relays::encode(known.list(), known.records()));
            }
            Ok(Given::Issued(Box::new(issued)))
        }
        (Wanted::Recover(_), Task::Recover(task)) => helped(peer, own, &secret, expires, task)
            .await
            .map(Given::Kit),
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

#[allow(clippy::too_many_arguments)]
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

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use iroh::SecretKey;

    use super::{
        ALPN, BAD_REQUEST, DEVICE_REVOKED, ENDED, MAX_DEVICE_PROOF, MAX_REPLY, NO_INVITE,
        NOT_ISSUED, PairCode, PairFailure, REJECTED, Reply, Role, WRONG_SECRET, encode_reply,
        encode_request, pair_code, pair_proof, parse_reply, parse_request, refusal,
    };
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_cert::{DeviceActions, DeviceCert, DeviceName, DeviceRole},
        device_proof::{DeviceProof, testing::proof_of},
        error::{Error, Result},
        event::{ConnectionFailure, Events, NetEvent},
        fs::testing::TempDir,
        id::NodeId,
        identity::Identity,
        invite::Invite,
        node::{Node, bind_local},
        person::{InceptionRecord, PersonId},
        root::RootKey,
        rotation::KeyLog,
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;
    const SECRET: [u8; 18] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11,
    ];
    const GOLDEN_PROOF: &str = "19977f7c11e4c87875b24aef120a2ac72bf38f8ca686c198740e4bc596cc8d1a";
    const GOLDEN_ISSUER_PROOF: &str =
        "7cb708cdff997b0be69f67b88dbea8a12ddc4c53540965920105931b6e280b25";
    const GOLDEN_CODE: &str = "120054";

    fn key(seed: u8) -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn name(text: &str) -> DeviceName {
        text.parse().unwrap()
    }

    fn person(seed: u8) -> PersonId {
        proof_of(seed, key(9)).log().person_id()
    }

    fn issued(person: u8, node: NodeId, role: DeviceRole, name: DeviceName) -> DeviceProof {
        let root = RootKey::from_seed([person; 32]);
        let next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        let cert = DeviceCert::issue(&root, &record, node, role, name, 1_765_000_000).unwrap();
        DeviceProof::new(record, cert)
    }

    fn issuer(
        person: u8,
        token: &Arc<()>,
    ) -> impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static
    {
        let token = token.clone();
        move |node, role, name| {
            let _held = &token;
            Ok(issued(person, node, role, name))
        }
    }

    fn any_device(_: NodeId) -> Result<()> {
        Ok(())
    }

    fn no_record(_: &DeviceProof) -> Result<()> {
        Ok(())
    }

    fn copy(hosting: &super::Hosting) -> Invite {
        Invite::with_secret(hosting.invite().root(), *hosting.invite().secret())
    }

    async fn node(directory: &LocalDirectory, person: Option<u8>) -> Node {
        let identity = Identity::generate();
        let proof = person.map(|seed| proof_of(seed, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    async fn pair() -> (Node, Node) {
        let directory = LocalDirectory::new();
        (
            node(&directory, Some(ALICE)).await,
            node(&directory, None).await,
        )
    }

    async fn pair_events(events: &mut Events, count: usize) -> Vec<NetEvent> {
        let mut seen = Vec::new();
        while seen.len() < count {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .expect("the node closed");
            if matches!(
                event,
                NetEvent::PairRequested { .. }
                    | NetEvent::Paired { .. }
                    | NetEvent::PairFailed { .. }
            ) {
                seen.push(event);
            }
        }
        seen
    }

    async fn released(token: &Arc<()>) {
        let waiting = async {
            while Arc::strong_count(token) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the issuer is still alive");
    }

    fn refused(error: &Error, code: u8) {
        assert!(
            matches!(error, Error::PairRefused(reason) if *reason == refusal(code)),
            "{error}"
        );
    }

    fn failed(error: &Error, wanted: PairFailure) {
        assert!(
            matches!(error, Error::PairFailed(reason) if *reason == wanted),
            "{error}"
        );
    }

    const REASONS: [PairFailure; 26] = [
        PairFailure::NoInvite,
        PairFailure::WrongSecret,
        PairFailure::Rejected,
        PairFailure::Ended,
        PairFailure::BadRequest,
        PairFailure::NotIssued,
        PairFailure::DeviceRevoked,
        PairFailure::UnknownRefusal,
        PairFailure::Expired,
        PairFailure::HasProof,
        PairFailure::NoOwnProof,
        PairFailure::AlreadyHosting,
        PairFailure::NotWaiting,
        PairFailure::NoConnection,
        PairFailure::Closed,
        PairFailure::NoRequest,
        PairFailure::NoAnswer,
        PairFailure::BadAnswer,
        PairFailure::NotAProof,
        PairFailure::NotValid,
        PairFailure::RootForeign,
        PairFailure::NewForeign,
        PairFailure::TwoPersons,
        PairFailure::NotChecked,
        PairFailure::NotConfirmed,
        PairFailure::NotRecorded,
    ];

    #[test]
    fn each_failure_has_whole_sentences_for_both_sides_without_a_command() {
        for reason in REASONS {
            for side in [super::PairSide::Root, super::PairSide::Device] {
                let text = reason.explain(side);

                assert!(text.ends_with('.'), "{text}");
                assert!(text.starts_with(char::is_uppercase), "{text}");
                assert!(!text.contains('`') && !text.contains("net pair"), "{text}");
                assert!(!text.contains("  "), "{text}");
            }
        }
    }

    #[test]
    fn the_root_machine_and_the_new_device_read_the_same_failure_in_their_own_words() {
        use super::PairSide::{Device, Root};

        assert_eq!(
            PairFailure::WrongSecret.explain(Root),
            "Someone used a wrong code. The invite is cancelled."
        );
        assert_eq!(
            PairFailure::WrongSecret.explain(Device),
            "The root machine did not accept the invite: its secret is wrong. \
             That invite is now cancelled."
        );
        assert_eq!(
            PairFailure::Rejected.explain(Root),
            "The device was not added."
        );
        assert_eq!(
            PairFailure::Rejected.explain(Device),
            "The person on the root machine did not approve this device."
        );
        assert_eq!(
            PairFailure::DeviceRevoked.explain(Device),
            "This device is revoked, so it cannot join the person again."
        );
        assert_eq!(
            PairFailure::Expired.explain(Root),
            "No device used the invite in 10 minutes."
        );
        assert_eq!(super::LIFETIME, Duration::from_secs(600));
        assert_eq!(Invite::LIFETIME, super::LIFETIME);
        for reason in [PairFailure::NoInvite, PairFailure::NotWaiting] {
            assert_eq!(
                reason.explain(Device),
                "The root machine is not waiting for an invite. It may have been used or have \
                 expired."
            );
        }
        for reason in [PairFailure::Closed, PairFailure::NoRequest] {
            assert_eq!(
                reason.explain(Root),
                "The new device went away before the pairing ended. The device was not added."
            );
        }
        assert_eq!(
            PairFailure::NotValid.explain(Device),
            "The root machine sent a device proof that this device does not accept: the root \
             machine sent a device proof that is not valid. Nothing was stored."
        );
        assert_eq!(
            PairFailure::BadRequest.explain(Root),
            "The device was not added: the request is not well formed."
        );
        assert_eq!(
            PairFailure::Expired.explain(Device),
            "Pairing failed: the invite was not used in time."
        );
    }

    #[test]
    fn the_golden_proof_and_code_are_fixed() {
        let (device, issuer) = (key(4), key(5));

        assert_eq!(
            hex(device.as_bytes()),
            "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c"
        );
        assert_eq!(
            hex(&pair_proof(Role::Device, &SECRET, device, issuer)),
            GOLDEN_PROOF
        );
        assert_eq!(
            hex(&pair_proof(Role::Issuer, &SECRET, device, issuer)),
            GOLDEN_ISSUER_PROOF
        );
        assert_eq!(pair_code(&SECRET, device, issuer).to_string(), GOLDEN_CODE);
        assert_eq!(
            hex(issuer.as_bytes()),
            "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1"
        );
    }

    #[test]
    fn a_proof_depends_on_the_role_the_secret_and_both_nodes() {
        let proof = pair_proof(Role::Device, &SECRET, key(4), key(5));
        let mut other = SECRET;
        other[17] ^= 1;

        assert_ne!(proof, pair_proof(Role::Issuer, &SECRET, key(4), key(5)));
        assert_ne!(proof, pair_proof(Role::Device, &other, key(4), key(5)));
        assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(5), key(4)));
        assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(6), key(5)));
        assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(4), key(6)));
    }

    #[test]
    fn a_code_depends_on_the_secret_and_both_nodes_and_is_not_the_proof() {
        let code = pair_code(&SECRET, key(4), key(5));
        let mut other = SECRET;
        other[0] ^= 1;

        assert_eq!(code, pair_code(&SECRET, key(4), key(5)));
        assert_ne!(code, pair_code(&other, key(4), key(5)));
        assert_ne!(code, pair_code(&SECRET, key(5), key(4)));
        assert_ne!(code, pair_code(&SECRET, key(6), key(5)));
        assert_ne!(code, pair_code(&SECRET, key(4), key(6)));
    }

    #[test]
    fn a_code_is_shown_as_6_digits_with_leading_zeros() {
        assert_eq!(PairCode(0).to_string(), "000000");
        assert_eq!(PairCode(42).to_string(), "000042");
        assert_eq!(PairCode(999_999).to_string(), "999999");
        for seed in 0..50u8 {
            let code = pair_code(&[seed; 18], key(4), key(5));
            assert!(code.0 < 1_000_000);
            assert_eq!(code.to_string().len(), 6);
        }
    }

    #[test]
    fn a_recovery_request_is_the_version_the_type_and_the_proof() {
        use super::{SECRET_LENGTH, Wanted, encode_recover, parse_wanted, session};

        let bytes = encode_recover(&[7; 32]);
        assert_eq!(bytes[..2], [0x01, 0x04]);
        assert_eq!(bytes[2..], [7; 32]);
        assert!(matches!(parse_wanted(&bytes), Some(Wanted::Recover(proof)) if proof == [7; 32]));
        assert!(parse_wanted(&bytes[..33]).is_none());
        assert!(parse_wanted(&[&bytes[..], &[0]].concat()).is_none());
        let pairing = encode_request(&[7; 32], &name("tablet"));
        assert!(matches!(parse_wanted(&pairing), Some(Wanted::Pair(_))));

        let (secret, device, helper) = ([3; SECRET_LENGTH], key(1), key(2));
        let recoverer = pair_proof(Role::Recoverer, &secret, device, helper);
        assert_ne!(recoverer, pair_proof(Role::Device, &secret, device, helper));
        assert_ne!(recoverer, pair_proof(Role::Issuer, &secret, device, helper));
        let bound = session(&secret, device, helper);
        assert_ne!(bound, session(&[4; SECRET_LENGTH], device, helper));
        assert_ne!(bound, session(&secret, helper, device));
        assert_ne!(bound, recoverer);
        assert_ne!(
            bound,
            super::hash(super::PAIR_CODE, &super::parties(&secret, device, helper))
        );
    }

    #[test]
    fn a_request_is_the_version_the_type_the_proof_and_the_name() {
        let bytes = encode_request(&[7; 32], &name("tablet"));

        assert_eq!(bytes[..2], [0x01, 0x01]);
        assert_eq!(bytes[2..34], [7; 32]);
        assert_eq!(bytes[34], 6);
        assert_eq!(bytes[35..], *b"tablet");
        let request = parse_request(&bytes).unwrap();
        assert_eq!(request.proof, [7; 32]);
        assert_eq!(request.name, name("tablet"));

        let empty = parse_request(&encode_request(&[7; 32], &name(""))).unwrap();
        assert_eq!(empty.name, name(""));
        let longest = "x".repeat(64);
        let bytes = encode_request(&[7; 32], &name(&longest));
        assert_eq!(bytes.len(), 99);
        assert_eq!(parse_request(&bytes).unwrap().name, name(&longest));
    }

    #[test]
    fn a_request_that_is_not_well_formed_does_not_parse() {
        let good = encode_request(&[7; 32], &name("tablet"));
        let with = |index: usize, byte: u8| {
            let mut bytes = good.clone();
            bytes[index] = byte;
            bytes
        };
        let control = [&good[..34], &[1, 0x1b][..]].concat();
        let not_utf8 = [&good[..34], &[1, 0xff][..]].concat();
        let too_long = [&good[..34], &[65][..], &[b'x'; 65][..]].concat();

        for bytes in [
            Vec::new(),
            good[..1].to_vec(),
            good[..34].to_vec(),
            good[..good.len() - 1].to_vec(),
            [&good[..], &[0][..]].concat(),
            with(0, 0x02),
            with(1, 0x02),
            with(34, 5),
            with(34, 7),
            control,
            not_utf8,
            too_long,
        ] {
            assert!(parse_request(&bytes).is_none(), "{bytes:?}");
        }
    }

    #[test]
    fn a_reply_survives_its_bytes() {
        let issued = Reply::Issued {
            root: vec![1, 2, 3],
            new: vec![4, 5],
            relays: None,
        };
        let largest = Reply::Issued {
            root: vec![9; MAX_DEVICE_PROOF],
            new: Vec::new(),
            relays: None,
        };

        assert_eq!(
            encode_reply(&issued),
            [0x01, 0x02, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 4, 5]
        );
        assert_eq!(encode_reply(&Reply::Refused(3)), [0x01, 0x03, 3]);
        assert_eq!(encode_reply(&Reply::Kit(vec![8, 9])), [0x01, 0x05, 8, 9]);
        let kit = Reply::Kit(vec![7; 40]);
        let with_relays = Reply::Issued {
            root: vec![1],
            new: vec![2],
            relays: Some(vec![0, 0, 0]),
        };
        assert_eq!(
            encode_reply(&with_relays),
            [
                0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x07, 0, 0, 0
            ]
        );
        let fullest = Reply::Issued {
            root: vec![9; MAX_DEVICE_PROOF],
            new: vec![9; MAX_DEVICE_PROOF],
            relays: Some(vec![5; super::relays::LIMIT]),
        };
        assert_eq!(encode_reply(&fullest).len(), MAX_REPLY);
        for reply in [
            issued,
            largest,
            kit,
            with_relays,
            fullest,
            Reply::Refused(0),
            Reply::Refused(255),
        ] {
            assert_eq!(parse_reply(&encode_reply(&reply)), Some(reply));
        }

        let too_many = [0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x07];
        let too_many = [&too_many[..], &vec![5; super::relays::LIMIT + 1]].concat();
        assert_eq!(parse_reply(&too_many), None);
        let other_message = [0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x08, 0];
        assert_eq!(parse_reply(&other_message), None);
        assert_eq!([super::STORED, super::RELAYS], [0x06, 0x07]);
    }

    #[test]
    fn a_reply_that_is_not_well_formed_does_not_parse() {
        let too_large = [
            &[0x01, 0x02][..],
            &(MAX_DEVICE_PROOF as u32 + 1).to_be_bytes(),
            &vec![0; MAX_DEVICE_PROOF + 1],
            &[0, 0, 0, 0],
        ]
        .concat();

        for bytes in [
            &[][..],
            &[0x01],
            &[0x01, 0x03],
            &[0x01, 0x03, 1, 0],
            &[0x02, 0x03, 1],
            &[0x01, 0x01, 1],
            &[0x01, 0x04, 1],
            &[0x01, 0x02],
            &[0x01, 0x02, 0, 0, 0, 1, 7],
            &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0],
            &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0, 2, 8],
            &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0, 1, 8, 0],
            &too_large,
        ] {
            assert_eq!(parse_reply(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn every_refusal_code_has_its_own_reason_and_text() {
        let reasons: Vec<PairFailure> = (0..=8u8).map(refusal).collect();

        assert_eq!(reasons[0], PairFailure::UnknownRefusal);
        assert_eq!(reasons[8], PairFailure::UnknownRefusal);
        assert_eq!(
            PairFailure::DeviceRevoked.to_string(),
            "the device is revoked"
        );
        assert_eq!(
            reasons[1..8],
            [
                PairFailure::NoInvite,
                PairFailure::WrongSecret,
                PairFailure::Rejected,
                PairFailure::Ended,
                PairFailure::BadRequest,
                PairFailure::NotIssued,
                PairFailure::DeviceRevoked,
            ]
        );
        assert_eq!(
            [
                NO_INVITE,
                WRONG_SECRET,
                REJECTED,
                ENDED,
                BAD_REQUEST,
                NOT_ISSUED,
                DEVICE_REVOKED
            ],
            [1, 2, 3, 4, 5, 6, 7]
        );
    }

    #[test]
    fn every_reason_has_its_own_text() {
        let all = [
            PairFailure::NoInvite,
            PairFailure::WrongSecret,
            PairFailure::Rejected,
            PairFailure::Ended,
            PairFailure::BadRequest,
            PairFailure::NotIssued,
            PairFailure::UnknownRefusal,
            PairFailure::Expired,
            PairFailure::HasProof,
            PairFailure::NoOwnProof,
            PairFailure::AlreadyHosting,
            PairFailure::NotWaiting,
            PairFailure::NoConnection,
            PairFailure::Closed,
            PairFailure::NoRequest,
            PairFailure::NoAnswer,
            PairFailure::BadAnswer,
            PairFailure::NotAProof,
            PairFailure::NotValid,
            PairFailure::RootForeign,
            PairFailure::NewForeign,
            PairFailure::TwoPersons,
            PairFailure::NotChecked,
            PairFailure::NotConfirmed,
            PairFailure::NotRecorded,
        ];
        let texts: Vec<String> = all.iter().map(ToString::to_string).collect();

        for text in &texts {
            assert!(text.len() > 10, "{text}");
            assert_eq!(
                texts.iter().filter(|other| *other == text).count(),
                1,
                "{text}"
            );
        }
        assert_eq!(
            PairFailure::WrongSecret.to_string(),
            "the secret of the invite is wrong; the invite is cancelled"
        );
        assert_eq!(
            Error::PairRefused(PairFailure::Rejected).to_string(),
            "the root machine refused: the person rejected the device"
        );
    }

    #[tokio::test]
    async fn a_new_device_joins_and_both_sides_see_one_code() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let limited = DeviceRole::Limited(DeviceActions::none());
        let mut hosting = root
            .host_invite(
                limited.clone(),
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);
        assert_eq!(hosting.invite().root(), root.id());
        let shown = Mutex::new(None);

        let joining = joiner.join(&invite, name("tablet"), |code| {
            *shown.lock().unwrap() = Some(code);
        });
        let approving = async {
            let request = hosting.request().await.unwrap();
            let seen = (request.peer(), request.name().clone(), request.code());
            request.approve(name("kitchen tablet"));
            seen
        };
        let (proof, (peer, proposed, code)) = tokio::join!(joining, approving);
        let proof = proof.unwrap();

        assert_eq!(peer, joiner.id());
        assert_eq!(proposed, name("tablet"));
        assert_eq!(shown.lock().unwrap().unwrap(), code);
        proof.verify().unwrap();
        assert_eq!(proof.cert().node(), joiner.id());
        assert_eq!(proof.cert().person_id(), person(ALICE));
        assert_eq!(
            proof.cert().person_id(),
            root.proof().unwrap().cert().person_id()
        );
        assert_eq!(*proof.cert().role(), limited);
        assert_eq!(*proof.cert().name(), name("kitchen tablet"));
        assert_eq!(
            pair_events(&mut events, 2).await,
            [
                NetEvent::PairRequested {
                    peer,
                    name: name("tablet"),
                    code,
                },
                NetEvent::Paired {
                    peer,
                    name: name("kitchen tablet"),
                },
            ]
        );
        assert_eq!(hosting.request().await.unwrap_err(), PairFailure::NoInvite);
        released(&token).await;
    }

    type Recorded = Arc<Mutex<Vec<DeviceProof>>>;

    fn recorder() -> (
        Recorded,
        impl Fn(&DeviceProof) -> Result<()> + Send + Sync + 'static,
    ) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let record = {
            let recorded = recorded.clone();
            move |proof: &DeviceProof| {
                recorded.lock().unwrap().push(proof.clone());
                Ok(())
            }
        };
        (recorded, record)
    }

    async fn node_with_proof_file(directory: &LocalDirectory, file: std::path::PathBuf) -> Node {
        Node::bind(NodeConfig {
            identity: Identity::generate(),
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: None,
            revocation: None,
            revocation_file: None,
            proof_file: Some(file),
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn the_device_stores_its_proof_and_confirms_before_the_root_machine_records_it() {
        let directory = LocalDirectory::new();
        let dir = TempDir::new("pair-stored");
        let file = dir.file("node.proof");
        let root = node(&directory, Some(ALICE)).await;
        let joiner = node_with_proof_file(&directory, file.clone()).await;
        let mut events = root.events();
        let token = Arc::new(());
        let stored_then = Arc::new(Mutex::new(Vec::new()));
        let record = {
            let (stored_then, file) = (stored_then.clone(), file.clone());
            move |proof: &DeviceProof| {
                let stored = DeviceProof::load(&file).ok();
                stored_then
                    .lock()
                    .unwrap()
                    .push(stored.as_ref() == Some(proof));
                Ok(())
            }
        };
        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        let proof = joined.unwrap();
        assert_eq!(DeviceProof::load(&file).unwrap(), proof);
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::Paired {
                peer: joiner.id(),
                name: name("tablet"),
            }
        );
        assert_eq!(*stored_then.lock().unwrap(), [true]);
    }

    #[tokio::test]
    async fn a_device_that_leaves_before_it_confirms_is_not_recorded() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let (recorded, record) = recorder();
        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
            .unwrap();
        let invite = copy(&hosting);
        let proof = pair_proof(Role::Device, invite.secret(), joiner.id(), root.id());

        let leaving = async {
            let conn = joiner
                .endpoint()
                .connect(root.id().endpoint_id(), ALPN)
                .await
                .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&encode_request(&proof, &name("tablet")))
                .await
                .unwrap();
            send.finish().unwrap();
            let reply = recv.read_to_end(MAX_REPLY).await.unwrap();
            conn.close(0u32.into(), b"gone");
            reply
        };
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (reply, ()) = tokio::join!(leaving, approving);

        assert!(matches!(
            parse_reply(&reply),
            Some(Reply::Issued { relays: None, .. })
        ));
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::NotConfirmed,
            }
        );
        assert!(recorded.lock().unwrap().is_empty());
        released(&token).await;
    }

    #[tokio::test]
    async fn a_device_that_cannot_store_its_proof_does_not_confirm_and_is_not_recorded() {
        let directory = LocalDirectory::new();
        let dir = TempDir::new("pair-not-stored");
        let file = dir.file("missing").join("node.proof");
        let root = node(&directory, Some(ALICE)).await;
        let joiner = node_with_proof_file(&directory, file.clone()).await;
        let mut events = root.events();
        let token = Arc::new(());
        let (recorded, record) = recorder();
        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        let error = joined.unwrap_err();
        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
        assert!(!file.exists());
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::NotConfirmed,
            }
        );
        assert!(recorded.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_confirmed_device_that_cannot_be_recorded_is_reported_as_not_recorded() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), |_| {
                Err(Error::DevicesFull)
            })
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        joined.unwrap();
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::NotRecorded,
            }
        );
    }

    #[test]
    fn the_messages_have_fixed_limits() {
        assert_eq!(super::MAX_REQUEST, 99);
        assert_eq!(super::relays::LIMIT, 9963);
        assert_eq!(
            super::MAX_REPLY,
            2 + 4 + 128 * 1024 + 4 + 128 * 1024 + 2 + 9963
        );
    }

    #[tokio::test]
    async fn the_debug_text_of_a_hosted_invite_holds_no_secret() {
        let (root, _joiner) = pair().await;
        let token = Arc::new(());
        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let text = hosting.invite().to_text().replace('-', "");

        let debug = format!("{hosting:?}");

        assert!(debug.contains("Pairing"), "{debug}");
        assert!(debug.contains(&root.id().to_string()), "{debug}");
        assert!(!debug.contains(&text[60..80]), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[tokio::test]
    async fn an_old_invite_that_is_dropped_does_not_end_a_new_one() {
        let (root, joiner) = pair().await;
        let token = Arc::new(());
        let old = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let mut guess = *old.invite().secret();
        guess[0] ^= 1;
        let wrong = Invite::with_secret(root.id(), guess);
        joiner
            .join(&wrong, name("tablet"), |_| {})
            .await
            .unwrap_err();

        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);
        drop(old);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);
        joined.unwrap();
    }

    #[tokio::test]
    async fn a_rejected_device_gets_no_proof() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let rejecting = async { hosting.request().await.unwrap().reject() };
        let (joined, ()) = tokio::join!(joining, rejecting);

        refused(&joined.unwrap_err(), REJECTED);
        let seen = pair_events(&mut events, 2).await;
        assert!(
            matches!(seen[0], NetEvent::PairRequested { .. }),
            "{seen:?}"
        );
        assert_eq!(
            seen[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::Rejected,
            }
        );
        released(&token).await;
    }

    #[tokio::test]
    async fn a_dropped_request_rejects_the_device() {
        let (root, joiner) = pair().await;
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let dropping = async { drop(hosting.request().await.unwrap()) };
        let (joined, ()) = tokio::join!(joining, dropping);

        refused(&joined.unwrap_err(), REJECTED);
        released(&token).await;
    }

    #[tokio::test]
    async fn a_wrong_secret_cancels_the_invite_also_for_the_right_secret() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);
        let mut guess = *hosting.invite().secret();
        guess[0] ^= 1;
        let wrong = Invite::with_secret(root.id(), guess);

        let error = joiner
            .join(&wrong, name("tablet"), |_| {})
            .await
            .unwrap_err();

        refused(&error, WRONG_SECRET);
        assert_eq!(
            pair_events(&mut events, 1).await,
            [NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::WrongSecret,
            }]
        );
        assert_eq!(
            hosting.request().await.unwrap_err(),
            PairFailure::WrongSecret
        );
        released(&token).await;

        let started = Instant::now();
        let error = joiner
            .join(&invite, name("tablet"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::NotWaiting);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn an_invite_is_good_for_one_device() {
        let directory = LocalDirectory::new();
        let root = node(&directory, Some(ALICE)).await;
        let (first, second) = (node(&directory, None).await, node(&directory, None).await);
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);

        let joining = first.join(&invite, name("first"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("first")) };
        let (joined, ()) = tokio::join!(joining, approving);
        joined.unwrap();

        let error = second
            .join(&invite, name("second"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::NotWaiting);
        released(&token).await;
    }

    #[tokio::test]
    async fn an_invite_past_its_lifetime_is_not_accepted() {
        let (root, joiner) = pair().await;
        let token = Arc::new(());
        let mut hosting = root
            .host_invite_for(
                Duration::from_millis(100),
                DeviceRole::Full,
                issuer(ALICE, &token),
            )
            .unwrap();
        let invite = copy(&hosting);

        assert_eq!(hosting.request().await.unwrap_err(), PairFailure::Expired);
        released(&token).await;
        let error = joiner
            .join(&invite, name("tablet"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::NotWaiting);
    }

    #[tokio::test]
    async fn an_invite_that_ends_while_the_person_thinks_is_refused() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite_for(
                Duration::from_millis(500),
                DeviceRole::Full,
                issuer(ALICE, &token),
            )
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let thinking = async {
            let request = hosting.request().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            request.approve(name("tablet"));
        };
        let (joined, ()) = tokio::join!(joining, thinking);

        refused(&joined.unwrap_err(), ENDED);
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::Ended,
            }
        );
        released(&token).await;
    }

    #[tokio::test]
    async fn a_device_with_a_proof_does_not_join_and_does_not_dial() {
        let directory = LocalDirectory::new();
        let owned = node(&directory, Some(BOB)).await;
        let nowhere = Invite::generate(key(9)).unwrap();
        let started = Instant::now();

        let error = owned
            .join(&nowhere, name("tablet"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::HasProof);
        assert_eq!(
            error.to_string(),
            "pairing failed: this device already has a device proof"
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[tokio::test]
    async fn a_node_without_a_proof_cannot_host_and_a_node_hosts_one_invite() {
        let (root, plain) = pair().await;
        let token = Arc::new(());

        let error = plain
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap_err();
        failed(&error, PairFailure::NoOwnProof);
        assert_eq!(Arc::strong_count(&token), 1);

        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let error = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap_err();
        failed(&error, PairFailure::AlreadyHosting);
        assert_eq!(Arc::strong_count(&token), 2);

        drop(hosting);
        assert_eq!(Arc::strong_count(&token), 1);
        root.host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn a_root_machine_that_is_not_reached_is_not_called_one_that_does_not_wait() {
        let (_, joiner) = pair().await;
        let invite = Invite::generate(key(77)).unwrap();

        let error = joiner
            .join(&invite, name("tablet"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::NoConnection);
    }

    #[tokio::test]
    async fn the_pairing_protocol_is_refused_when_no_invite_is_hosted() {
        let (root, joiner) = pair().await;
        let token = Arc::new(());
        let invite = Invite::generate(root.id()).unwrap();
        let started = Instant::now();

        let error = joiner
            .join(&invite, name("tablet"), |_| {})
            .await
            .unwrap_err();

        failed(&error, PairFailure::NotWaiting);
        assert!(started.elapsed() < Duration::from_secs(5));
        let mut events = root.events();
        let refused = loop {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .expect("the node closed");
            if let NetEvent::ConnectionFailed { failure, reason } = event {
                break (failure, reason);
            }
        };
        assert_eq!(refused.0, ConnectionFailure::NoProtocol);
        assert!(refused.1.contains("error 120"), "{}", refused.1);

        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        joiner
            .endpoint()
            .connect(root.id().endpoint_id(), ALPN)
            .await
            .unwrap();
        drop(hosting);
        assert!(
            joiner
                .endpoint()
                .connect(root.id().endpoint_id(), ALPN)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_hello_works_while_a_node_hosts_an_invite_and_after() {
        let directory = LocalDirectory::new();
        let root = node(&directory, Some(ALICE)).await;
        let device = node(&directory, Some(ALICE)).await;
        let token = Arc::new(());

        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        device.dial(root.id()).await.unwrap().ping().await.unwrap();
        drop(hosting);
        device.dial(root.id()).await.unwrap().ping().await.unwrap();
    }

    #[tokio::test]
    async fn a_connection_without_a_good_request_does_not_cancel_the_invite() {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);

        for junk in [&b"hello"[..], &[0x01, 0x01, 7, 7], &[]] {
            let conn = joiner
                .endpoint()
                .connect(root.id().endpoint_id(), ALPN)
                .await
                .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(junk).await.unwrap();
            send.finish().unwrap();
            let reply = recv.read_to_end(64).await.unwrap();
            assert_eq!(parse_reply(&reply), Some(Reply::Refused(BAD_REQUEST)));
        }
        assert_eq!(
            pair_events(&mut events, 3).await[2],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::BadRequest,
            }
        );

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);
        joined.unwrap();
    }

    #[tokio::test]
    async fn the_issuer_is_dropped_when_the_invite_ends_in_any_way() {
        let (root, _joiner) = pair().await;
        let token = Arc::new(());

        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        assert_eq!(Arc::strong_count(&token), 2);
        drop(hosting);
        assert_eq!(Arc::strong_count(&token), 1);

        let hosting = root
            .host_invite_for(
                Duration::from_millis(50),
                DeviceRole::Full,
                issuer(ALICE, &token),
            )
            .unwrap();
        released(&token).await;
        drop(hosting);

        let hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                issuer(ALICE, &token),
                no_record,
            )
            .unwrap();
        root.close().await;
        assert_eq!(Arc::strong_count(&token), 1);
        drop(hosting);
    }

    async fn turned_away(admit: impl Fn(NodeId) -> Result<()> + Send + Sync + 'static, code: u8) {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let token = Arc::new(());
        let mut hosting = root
            .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token), no_record)
            .unwrap();
        let invite = copy(&hosting);

        let error = joiner
            .join(&invite, name("tablet"), |_| {})
            .await
            .unwrap_err();

        refused(&error, code);
        assert_eq!(hosting.request().await.unwrap_err(), refusal(code));
        released(&token).await;
        let peer = joiner.id();
        root.close().await;
        let mut seen = Vec::new();
        while let Some(event) = events.next().await {
            if matches!(
                event,
                NetEvent::PairRequested { .. }
                    | NetEvent::Paired { .. }
                    | NetEvent::PairFailed { .. }
            ) {
                seen.push(event);
            }
        }
        assert_eq!(
            seen,
            [NetEvent::PairFailed {
                peer,
                reason: refusal(code)
            }]
        );
    }

    #[tokio::test]
    async fn a_revoked_device_is_refused_before_the_person_is_asked() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();

        turned_away(
            move |node| {
                seen.lock().unwrap().push(node);
                Err(Error::DeviceIsRevoked { node })
            },
            DEVICE_REVOKED,
        )
        .await;

        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_check_that_fails_refuses_the_device_before_the_person_is_asked() {
        turned_away(|_| Err(Error::RevocationListFull), NOT_ISSUED).await;
    }

    #[tokio::test]
    async fn the_check_gets_the_key_of_the_device_that_joins() {
        let (root, joiner) = pair().await;
        let token = Arc::new(());
        let expected = joiner.id();
        let admit = move |node| {
            if node == expected {
                Ok(())
            } else {
                Err(Error::DeviceIsRevoked { node })
            }
        };
        let mut hosting = root
            .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token), no_record)
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        joined.unwrap();
    }

    #[tokio::test]
    async fn an_issuer_that_finds_the_device_revoked_refuses_it_as_revoked() {
        let (root, joiner) = pair().await;
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                any_device,
                |node, _, _| Err(Error::DeviceIsRevoked { node }),
                no_record,
            )
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        refused(&joined.unwrap_err(), DEVICE_REVOKED);
    }

    async fn misissued(
        wrong: impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static,
    ) {
        let (root, joiner) = pair().await;
        let mut events = root.events();
        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, wrong, no_record)
            .unwrap();
        let invite = copy(&hosting);

        let joining = joiner.join(&invite, name("tablet"), |_| {});
        let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
        let (joined, ()) = tokio::join!(joining, approving);

        refused(&joined.unwrap_err(), NOT_ISSUED);
        assert_eq!(
            pair_events(&mut events, 2).await[1],
            NetEvent::PairFailed {
                peer: joiner.id(),
                reason: PairFailure::NotIssued,
            }
        );
    }

    #[tokio::test]
    async fn a_proof_that_the_issuer_did_not_make_as_asked_is_not_sent() {
        let limited = || DeviceRole::Limited(DeviceActions::none());

        misissued(|_, role, name| Ok(issued(ALICE, key(9), role, name))).await;
        misissued(|node, role, name| Ok(issued(BOB, node, role, name))).await;
        misissued(move |node, _, name| Ok(issued(ALICE, node, limited(), name))).await;
        misissued(|node, role, _| Ok(issued(ALICE, node, role, "other".parse().unwrap()))).await;
        misissued(|_, _, _| Err(Error::NotCurrentRoot)).await;
        misissued(|_, _, _| panic!("the issuer broke")).await;
    }

    async fn fake_root(
        directory: &LocalDirectory,
        reply: impl FnOnce(NodeId, NodeId) -> Vec<u8> + Send + 'static,
    ) -> Invite {
        let endpoint = bind_local(SecretKey::generate(), directory, None)
            .await
            .unwrap();
        endpoint.set_alpns(vec![ALPN.to_vec()]);
        let id = NodeId::new(endpoint.id());
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            recv.read_to_end(128).await.unwrap();
            let peer = NodeId::new(conn.remote_id());
            send.write_all(&reply(id, peer)).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
        Invite::generate(id).unwrap()
    }

    async fn answered(
        reply: impl FnOnce(NodeId, NodeId) -> Vec<u8> + Send + 'static,
    ) -> Result<DeviceProof> {
        let directory = LocalDirectory::new();
        let joiner = node(&directory, None).await;
        let invite = fake_root(&directory, reply).await;

        let joined = joiner.join(&invite, name("tablet"), |_| {}).await;

        if let Ok(proof) = &joined {
            assert_eq!(proof.cert().node(), joiner.id());
        }
        joined
    }

    fn issued_reply(root: &DeviceProof, new: &DeviceProof) -> Vec<u8> {
        encode_reply(&Reply::Issued {
            root: root.to_canonical_bytes(),
            new: new.to_canonical_bytes(),
            relays: None,
        })
    }

    fn tablet(person: u8, node: NodeId) -> DeviceProof {
        issued(person, node, DeviceRole::Full, name("tablet"))
    }

    #[tokio::test]
    async fn the_joiner_accepts_two_good_proofs_of_one_person() {
        let proof =
            answered(|root, peer| issued_reply(&proof_of(ALICE, root), &tablet(ALICE, peer)))
                .await
                .unwrap();

        assert_eq!(proof.cert().person_id(), person(ALICE));
    }

    #[tokio::test]
    async fn the_joiner_refuses_proofs_that_do_not_fit() {
        let other_person =
            answered(|root, peer| issued_reply(&proof_of(ALICE, root), &tablet(BOB, peer)));
        let other_device =
            answered(|root, _| issued_reply(&proof_of(ALICE, root), &tablet(ALICE, key(9))));
        let other_root =
            answered(|_, peer| issued_reply(&proof_of(ALICE, key(9)), &tablet(ALICE, peer)));
        let tampered = answered(|root, peer| {
            let mut bytes = issued_reply(&proof_of(ALICE, root), &tablet(ALICE, peer));
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            bytes
        });
        let garbage = answered(|_, _| {
            encode_reply(&Reply::Issued {
                root: vec![1, 2, 3],
                new: vec![4, 5, 6],
                relays: None,
            })
        });

        failed(&other_person.await.unwrap_err(), PairFailure::TwoPersons);
        failed(&other_device.await.unwrap_err(), PairFailure::NewForeign);
        failed(&other_root.await.unwrap_err(), PairFailure::RootForeign);
        failed(&tampered.await.unwrap_err(), PairFailure::NotValid);
        failed(&garbage.await.unwrap_err(), PairFailure::NotAProof);
    }

    #[tokio::test]
    async fn the_joiner_reports_a_refusal_and_a_reply_that_is_not_well_formed() {
        refused(
            &answered(|_, _| vec![0x01, 0x03, NO_INVITE])
                .await
                .unwrap_err(),
            NO_INVITE,
        );
        refused(
            &answered(|_, _| vec![0x01, 0x03, 0x77]).await.unwrap_err(),
            0x77,
        );
        failed(
            &answered(|_, _| vec![0x02, 0x03, 1]).await.unwrap_err(),
            PairFailure::BadAnswer,
        );
        failed(
            &answered(|_, _| Vec::new()).await.unwrap_err(),
            PairFailure::BadAnswer,
        );
    }
}
