use std::{
    fmt,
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
    domain::{PAIR_CODE, PAIR_PROOF, hash},
    error::{Error, Result},
    event::{ConnectionFailure, NetEvent},
    hello,
    id::NodeId,
    invite::{Invite, SECRET_LENGTH},
    node::CONNECT_TIMEOUT,
    person::PersonId,
    ping::PEER_TIMEOUT,
};

pub(crate) const ALPN: &[u8] = b"thenet/pair/0";
pub(crate) const LIFETIME: Duration = Duration::from_secs(600);

const VERSION: u8 = 0x01;
const REQUEST: u8 = 0x01;
const ISSUED: u8 = 0x02;
const REFUSED: u8 = 0x03;
const PROOF_LENGTH: usize = 32;
const MAX_NAME: usize = 64;
const MAX_REQUEST: usize = 2 + PROOF_LENGTH + 1 + MAX_NAME;
const MAX_DEVICE_PROOF: usize = crate::device_proof::MAX_BYTES;
const MAX_REPLY: usize = 2 + 2 * (4 + MAX_DEVICE_PROOF);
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
        })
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

struct Hosted {
    id: u64,
    secret: Zeroizing<[u8; SECRET_LENGTH]>,
    role: DeviceRole,
    admit: Arc<Admit>,
    issuer: Arc<Issuer>,
    own: Vec<u8>,
    person: PersonId,
    requests: mpsc::Sender<std::result::Result<PairRequest, PairFailure>>,
    expires: Instant,
}

#[derive(Default)]
struct Slot {
    last_id: u64,
    hosted: Option<Hosted>,
}

pub(crate) struct Pairing {
    endpoint: Endpoint,
    slot: Mutex<Slot>,
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pairing").finish_non_exhaustive()
    }
}

impl Pairing {
    pub(crate) fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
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
    ) -> Result<Hosting> {
        let invite = Invite::generate(NodeId::new(self.endpoint.id()))?;
        let (requests, receiver) = mpsc::channel(1);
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
                role,
                admit,
                issuer,
                own: own.to_canonical_bytes(),
                person: own.cert().person_id(),
                requests,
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
        Ok(Hosting {
            invite,
            requests: receiver,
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
    invite: Invite,
    requests: mpsc::Receiver<std::result::Result<PairRequest, PairFailure>>,
    expires: Instant,
    pairing: Arc<Pairing>,
    id: u64,
    timer: JoinHandle<()>,
}

impl Hosting {
    /// The invite to show to the person. Its text is a plain secret.
    pub fn invite(&self) -> &Invite {
        &self.invite
    }

    /// Waits for the device that uses the invite. At most one request comes.
    ///
    /// When the invite ended and no request can come, the error says why: a device showed
    /// a wrong secret, the invite was not used in time, or the node hosts it no more.
    pub async fn request(&mut self) -> std::result::Result<PairRequest, PairFailure> {
        match self.requests.recv().await {
            Some(request) => request,
            None if Instant::now() >= self.expires => Err(PairFailure::Expired),
            None => Err(PairFailure::NoInvite),
        }
    }
}

impl Drop for Hosting {
    fn drop(&mut self) {
        self.timer.abort();
        self.pairing.end(self.id);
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
    Issued { root: Vec<u8>, new: Vec<u8> },
    Refused(u8),
}

struct Issued {
    name: DeviceName,
    root: Vec<u8>,
    new: Vec<u8>,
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
        Reply::Issued { root, new } => {
            let mut bytes = Vec::with_capacity(2 + 8 + root.len() + new.len());
            bytes.extend_from_slice(&[VERSION, ISSUED]);
            for proof in [root, new] {
                bytes.extend_from_slice(&(proof.len() as u32).to_be_bytes());
                bytes.extend_from_slice(proof);
            }
            bytes
        }
    }
}

fn parse_reply(bytes: &[u8]) -> Option<Reply> {
    match bytes {
        [VERSION, REFUSED, code] => Some(Reply::Refused(*code)),
        [VERSION, ISSUED, rest @ ..] => {
            let (root, rest) = field(rest)?;
            let (new, rest) = field(rest)?;
            rest.is_empty().then(|| Reply::Issued {
                root: root.to_vec(),
                new: new.to_vec(),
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
        Ok(name) => NetEvent::Paired { peer, name },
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
) -> std::result::Result<DeviceName, PairFailure> {
    let opening = async {
        let (send, mut recv) = conn.accept_bi().await.map_err(|_| PairFailure::Closed)?;
        let bytes = recv.read_to_end(MAX_REQUEST).await;
        Ok((send, bytes.ok().and_then(|bytes| parse_request(&bytes))))
    };
    let (mut send, request) = tokio::time::timeout(PEER_TIMEOUT, opening)
        .await
        .unwrap_or(Err(PairFailure::NoRequest))?;

    let outcome = match request {
        Some(request) => decide(peer, request, pairing, events).await,
        None => Err(BAD_REQUEST),
    };
    let (reply, outcome) = match outcome {
        Ok(Issued { name, root, new }) => (Reply::Issued { root, new }, Ok(name)),
        Err(code) => (Reply::Refused(code), Err(refusal(code))),
    };
    write(&mut send, &encode_reply(&reply)).await?;
    outcome
}

async fn decide(
    peer: NodeId,
    request: Request,
    pairing: &Pairing,
    events: &broadcast::Sender<NetEvent>,
) -> std::result::Result<Issued, u8> {
    let hosted = pairing.take().ok_or(NO_INVITE)?;
    if Instant::now() >= hosted.expires {
        return Err(ENDED);
    }
    let own = NodeId::new(pairing.endpoint.id());
    let expected = pair_proof(Role::Device, &hosted.secret, peer, own);
    if !bool::from(expected.ct_eq(&request.proof)) {
        let _ = hosted.requests.try_send(Err(PairFailure::WrongSecret));
        return Err(WRONG_SECRET);
    }

    let admit = hosted.admit.clone();
    let admitted = tokio::task::spawn_blocking(move || admit(peer)).await;
    if let Some(code) = not_admitted(admitted.unwrap_or(Err(Error::RevocationNotChecked))) {
        let _ = hosted.requests.try_send(Err(refusal(code)));
        return Err(code);
    }

    let code = pair_code(&hosted.secret, peer, own);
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
    let name = match tokio::time::timeout_at(hosted.expires, decision).await {
        Ok(Ok(name)) => name,
        Ok(Err(_)) => return Err(REJECTED),
        Err(_) => return Err(ENDED),
    };

    tokio::task::spawn_blocking(move || issue(hosted, peer, name))
        .await
        .unwrap_or(Err(NOT_ISSUED))
}

fn not_admitted(admitted: Result<()>) -> Option<u8> {
    match admitted {
        Ok(()) => None,
        Err(Error::DeviceIsRevoked { .. }) => Some(DEVICE_REVOKED),
        Err(_) => Some(NOT_ISSUED),
    }
}

fn issue(hosted: Hosted, peer: NodeId, name: DeviceName) -> std::result::Result<Issued, u8> {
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
        root: hosted.own,
        new: proof.to_canonical_bytes(),
    })
}

pub(crate) async fn join(
    endpoint: &Endpoint,
    invite: &Invite,
    name: DeviceName,
    on_code: impl FnOnce(PairCode),
) -> Result<DeviceProof> {
    let own = NodeId::new(endpoint.id());
    let root = invite.root();
    let connecting = endpoint.connect(root.endpoint_id(), ALPN);
    let conn = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(error)) if no_protocol(&error) => {
            return Err(Error::PairFailed(PairFailure::NotWaiting));
        }
        _ => return Err(Error::PairFailed(PairFailure::NoConnection)),
    };

    let outcome = ask(&conn, invite, own, root, name, on_code).await;
    conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
    outcome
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

async fn ask(
    conn: &Connection,
    invite: &Invite,
    own: NodeId,
    root: NodeId,
    name: DeviceName,
    on_code: impl FnOnce(PairCode),
) -> Result<DeviceProof> {
    let proof = pair_proof(Role::Device, invite.secret(), own, root);
    let request = encode_request(&proof, &name);
    let opening = async {
        let (mut send, recv) = conn.open_bi().await.map_err(|_| PairFailure::Closed)?;
        write(&mut send, &request).await?;
        Ok(recv)
    };
    let mut recv: RecvStream = tokio::time::timeout(PEER_TIMEOUT, opening)
        .await
        .unwrap_or(Err(PairFailure::Closed))
        .map_err(Error::PairFailed)?;

    on_code(pair_code(invite.secret(), own, root));

    let reading = recv.read_to_end(MAX_REPLY);
    let reply = match tokio::time::timeout(LIFETIME + PEER_TIMEOUT, reading).await {
        Ok(Ok(bytes)) => parse_reply(&bytes).ok_or(Error::PairFailed(PairFailure::BadAnswer))?,
        Ok(Err(_)) => return Err(Error::PairFailed(PairFailure::BadAnswer)),
        Err(_) => return Err(Error::PairFailed(PairFailure::NoAnswer)),
    };
    match reply {
        Reply::Refused(code) => Err(Error::PairRefused(refusal(code))),
        Reply::Issued { root: shown, new } => {
            tokio::task::spawn_blocking(move || accept(&shown, &new, own, root))
                .await
                .unwrap_or(Err(PairFailure::NotChecked))
                .map_err(Error::PairFailed)
        }
    }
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
        ALPN, BAD_REQUEST, DEVICE_REVOKED, ENDED, MAX_DEVICE_PROOF, NO_INVITE, NOT_ISSUED,
        PairCode, PairFailure, REJECTED, Reply, Role, WRONG_SECRET, encode_reply, encode_request,
        pair_code, pair_proof, parse_reply, parse_request, refusal,
    };
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_cert::{DeviceActions, DeviceCert, DeviceName, DeviceRole},
        device_proof::{DeviceProof, testing::proof_of},
        error::{Error, Result},
        event::{ConnectionFailure, Events, NetEvent},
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
        };
        let largest = Reply::Issued {
            root: vec![9; MAX_DEVICE_PROOF],
            new: Vec::new(),
        };

        assert_eq!(
            encode_reply(&issued),
            [0x01, 0x02, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 4, 5]
        );
        assert_eq!(encode_reply(&Reply::Refused(3)), [0x01, 0x03, 3]);
        for reply in [issued, largest, Reply::Refused(0), Reply::Refused(255)] {
            assert_eq!(parse_reply(&encode_reply(&reply)), Some(reply));
        }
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
            .host_invite(limited.clone(), any_device, issuer(ALICE, &token))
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

    #[test]
    fn the_messages_have_fixed_limits() {
        assert_eq!(super::MAX_REQUEST, 99);
        assert_eq!(super::MAX_REPLY, 2 + 4 + 128 * 1024 + 4 + 128 * 1024);
    }

    #[tokio::test]
    async fn the_debug_text_of_a_hosted_invite_holds_no_secret() {
        let (root, _joiner) = pair().await;
        let token = Arc::new(());
        let hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
            .unwrap();
        let mut guess = *old.invite().secret();
        guess[0] ^= 1;
        let wrong = Invite::with_secret(root.id(), guess);
        joiner
            .join(&wrong, name("tablet"), |_| {})
            .await
            .unwrap_err();

        let mut hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
            .unwrap_err();
        failed(&error, PairFailure::NoOwnProof);
        assert_eq!(Arc::strong_count(&token), 1);

        let hosting = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
            .unwrap();
        let error = root
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
            .unwrap_err();
        failed(&error, PairFailure::AlreadyHosting);
        assert_eq!(Arc::strong_count(&token), 2);

        drop(hosting);
        assert_eq!(Arc::strong_count(&token), 1);
        root.host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token))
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
            .host_invite(DeviceRole::Full, any_device, |node, _, _| {
                Err(Error::DeviceIsRevoked { node })
            })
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
            .host_invite(DeviceRole::Full, any_device, wrong)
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
