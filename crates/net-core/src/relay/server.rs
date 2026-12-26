//! The relay of a person: `iroh-relay` in this process, open only to the devices of the
//! person and to the guest of a live invite.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use iroh::EndpointId;
use iroh_relay::server::{
    Access, AccessControl, CertConfig, ClientRateLimit, ClientRequest, ConnectionId, Limits,
    QuicConfig, RelayConfig, RelayService, Server, ServerConfig, TlsConfig,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::ResolvesServerCert,
    sign::CertifiedKey,
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};
use zeroize::Zeroizing;

use super::{
    RelayKey, RelaySecret,
    control::desk::Desk,
    guests::{self, Guest},
    publish::{PortMapping, Publisher, machine_v6},
    reach::{RelayReach, RelayStatus, Served, SharedStatus, running_file},
    tls::{self, Trusted},
};
use crate::{
    error::{Error, Result},
    id::NodeId,
    invite::Invite,
    locations::Locations,
    node::Node,
    root_store::RootStore,
    running::Marker,
};

const PKCS8_HEAD: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const NOT_A_DEVICE: &str = "this relay serves only the devices of its person";
const NAME: &str = "relay";

#[cfg(not(test))]
const LOOK: Duration = Duration::from_millis(250);
#[cfg(test)]
const LOOK: Duration = Duration::from_millis(40);
#[cfg(not(test))]
const MEMBERS_EVERY: Duration = Duration::from_secs(2);
#[cfg(test)]
const MEMBERS_EVERY: Duration = Duration::from_millis(80);
#[cfg(not(test))]
const RELOAD_GAP: Duration = Duration::from_secs(1);
#[cfg(test)]
const RELOAD_GAP: Duration = Duration::from_millis(20);

/// How many bytes a relay reads from one client in a second: 4 MiB.
pub const CLIENT_BYTES_PER_SECOND: u32 = 4 * 1024 * 1024;
/// How many bytes a relay reads from one client in one burst: 8 MiB.
pub const CLIENT_BURST_BYTES: u32 = 8 * 1024 * 1024;
/// How many invites a relay holds a guest token for at one time.
pub const MAX_GUESTS: usize = 16;
/// The number of node keys that a shared relay serves at one time.
pub const MAX_CLIENTS: usize = 256;
/// The bytes in a second that a shared relay reads from one client.
pub const SHARED_CLIENT_BYTES_PER_SECOND: u32 = 128 * 1024;
/// The bytes that a shared relay reads from one client in one burst.
pub const SHARED_CLIENT_BURST_BYTES: u32 = 256 * 1024;
const FULL: &str = "the relay serves as many devices as it can";
const ASK_AT_ONCE: usize = 8;
const PROBE: Duration = Duration::from_secs(3);

pub(crate) fn settle(answers: Served, given_v6: bool) -> Option<Served> {
    match (answers.v4, answers.v6, given_v6) {
        (true, true, _) => Some(Served::BOTH),
        (_, true, true) => Some(Served {
            v4: false,
            v6: true,
        }),
        _ => None,
    }
}

/// What a relay needs to start.
#[derive(Debug)]
pub struct RelayServerConfig {
    /// The key of the relay. The TLS certificate of the relay is made on it.
    pub secret: RelaySecret,
    /// The address that the relay listens on. The default is each IPv4 address of the
    /// machine. With the default, the relay listens on each IPv6 address too when an IPv6
    /// address is in use: [`RelayServerConfig::addresses`] holds one, or it is empty and
    /// the machine has a public IPv6 address. A system that does not serve both families
    /// on one port then serves the family of the addresses that the person gave, and the
    /// status says so with a [`RelayNote`](crate::RelayNote).
    pub bind: IpAddr,
    /// The port for TCP and for UDP. TLS runs on the TCP port, and QUIC address discovery
    /// on the UDP port with the same number. With 0, the system picks a free TCP port and
    /// a free UDP port, which then differ.
    pub port: u16,
    /// How the relay learns which node keys it serves.
    pub admission: Admission,
    /// The paths of this machine. With them the relay signs its address record and stores
    /// it next to the node key, writes its status there, and takes from there the guest
    /// token of an invite of another process and the report of a device that reached the
    /// relay from outside. Without them, only [`RelayServer::admit_guest`] brings a guest,
    /// and the relay signs and writes nothing.
    pub locations: Option<Locations>,
    /// The addresses that the person gave for this relay, at most 4. With them the relay
    /// asks no router. The relay adds the local address of the machine unless one of them
    /// is a local address. Without them the relay finds its addresses: a public address of
    /// the machine, or else a port on the router, and the local address of the machine.
    pub addresses: Vec<SocketAddr>,
    /// How the relay gets a port on the router. [`RelayServerConfig::new`] sets
    /// [`PortMapping::Off`]: the relay asks a router only when the caller says so.
    pub mapping: PortMapping,
    pub(crate) confirmed_for: Duration,
    pub(crate) places: usize,
}

impl RelayServerConfig {
    /// The port that a relay uses for TCP and UDP when the person gives none.
    pub const DEFAULT_PORT: u16 = 7842;

    /// A configuration with the default address and the default port.
    pub fn new(secret: RelaySecret, store: RootStore) -> Self {
        Self {
            secret,
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: Self::DEFAULT_PORT,
            admission: Admission::Registry(store),
            locations: None,
            addresses: Vec::new(),
            mapping: PortMapping::Off,
            confirmed_for: RelayReach::CONFIRMED_FOR,
            places: MAX_CLIENTS,
        }
    }

    /// A configuration for a relay on a machine without the root keys, with the default
    /// address and the default port. The relay serves the node keys of the lists that
    /// [`Locations::import_relay_pack`] stored, and it signs its address record with the
    /// key log of those lists.
    pub fn relay_only(secret: RelaySecret, locations: Locations) -> Self {
        Self {
            secret,
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: Self::DEFAULT_PORT,
            admission: Admission::Lists(locations.clone()),
            locations: Some(locations),
            addresses: Vec::new(),
            mapping: PortMapping::Off,
            confirmed_for: RelayReach::CONFIRMED_FOR,
            places: MAX_CLIENTS,
        }
    }

    /// A configuration for a shared relay, with the default address and the default port.
    /// The relay serves each node key, of each person, as [`Admission::Open`] says. It
    /// needs no root keys and no list, only its own key.
    pub fn shared(secret: RelaySecret, locations: Locations) -> Self {
        Self {
            secret,
            bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: Self::DEFAULT_PORT,
            admission: Admission::Open,
            locations: Some(locations),
            addresses: Vec::new(),
            mapping: PortMapping::Off,
            confirmed_for: RelayReach::CONFIRMED_FOR,
            places: MAX_CLIENTS,
        }
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn certified(secret: &RelaySecret) -> Result<rustls::ServerConfig> {
    let failed = |error: &dyn std::fmt::Display| Error::RelayStart(error.to_string());
    let mut pkcs8 = Zeroizing::new(PKCS8_HEAD.to_vec());
    pkcs8.extend_from_slice(secret.0.as_bytes());
    let key = PrivatePkcs8KeyDer::from(pkcs8.to_vec());
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ED25519)
        .map_err(|error| failed(&error))?;
    let cert: CertificateDer<'static> = rcgen::CertificateParams::new(vec![NAME.to_string()])
        .and_then(|params| params.self_signed(&pair))
        .map_err(|error| failed(&error))?
        .der()
        .clone();
    let provider = iroh::tls::default_provider();
    let signer = provider
        .key_provider
        .load_private_key(PrivateKeyDer::from(key))
        .map_err(|error| failed(&error))?;
    let certified = CertifiedKey::new(vec![cert], signer);
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| failed(&error))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(certified)))))
}

#[derive(Debug)]
struct Held {
    guest: Guest,
    key: Option<EndpointId>,
}

#[derive(Debug, Default)]
struct State {
    held: Vec<Held>,
    guests: HashSet<EndpointId>,
    connected: HashMap<EndpointId, usize>,
    reloaded: Option<Instant>,
    #[cfg(test)]
    refused: Vec<EndpointId>,
}

/// How a relay learns which node keys it serves.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Admission {
    /// The relay is on the machine with the root keys. It reads the registry and the
    /// revocation list of the root directory.
    Registry(RootStore),
    /// The relay is on a machine without the root keys. It reads the admitted list and
    /// the revocation list next to the node key. They come from a pack: the person brings
    /// it as a file, or a device of the admitted list sends it. Such a relay opens one
    /// endpoint on the relay key for that, and for the guest of an invite. The endpoint is
    /// reachable only through the relay itself.
    Lists(Locations),
    /// The relay is shared: it serves each node key, of each person, and it reads no
    /// list. It serves at most [`MAX_CLIENTS`] node keys at one time and reads at most
    /// [`SHARED_CLIENT_BYTES_PER_SECOND`] from each. Its endpoint on the relay key answers
    /// the announcement of an invite and stores nothing. It takes no pack and no report.
    Open,
}

#[derive(Debug)]
pub(crate) struct Door {
    own: EndpointId,
    admission: Admission,
    places: usize,
    members: RwLock<HashSet<EndpointId>>,
    state: Mutex<State>,
}

fn members_of(admission: &Admission) -> Result<HashSet<EndpointId>> {
    let store = match admission {
        Admission::Open => return Ok(HashSet::new()),
        Admission::Registry(store) => store,
        Admission::Lists(locations) => {
            let lists = locations.relay_lists()?.ok_or(Error::NoRelayLists)?;
            return Ok(lists
                .members()
                .into_iter()
                .map(NodeId::endpoint_id)
                .collect());
        }
    };
    let revoked = store.revocation_list()?;
    Ok(store
        .devices()?
        .iter()
        .map(|device| device.node())
        .filter(|node| revoked.as_ref().is_none_or(|list| !list.contains(node)))
        .map(NodeId::endpoint_id)
        .collect())
}

impl Door {
    pub(crate) fn is_open(&self) -> bool {
        matches!(self.admission, Admission::Open)
    }

    pub(crate) fn shared_status(&self) -> SharedStatus {
        let connected = self.state.lock().map_or(0, |state| {
            state
                .connected
                .keys()
                .filter(|key| **key != self.own)
                .count()
        });
        SharedStatus {
            connected,
            places: self.places,
        }
    }

    fn has_a_place_for(&self, id: &EndpointId) -> bool {
        if !self.is_open() || *id == self.own {
            return true;
        }
        self.state.lock().is_ok_and(|state| {
            let others = state.connected.keys().filter(|key| **key != self.own);
            state.connected.contains_key(id) || others.count() < self.places
        })
    }

    pub(crate) fn is_member(&self, id: &EndpointId) -> bool {
        *id == self.own
            || self.is_open()
            || self
                .members
                .read()
                .is_ok_and(|members| members.contains(id))
    }

    pub(crate) async fn reload(&self) {
        let admission = self.admission.clone();
        let read = tokio::task::spawn_blocking(move || members_of(&admission)).await;
        if let (Ok(Ok(read)), Ok(mut members)) = (read, self.members.write()) {
            *members = read;
        }
    }

    pub(crate) fn may_reload(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let due = state.reloaded.is_none_or(|at| at.elapsed() >= RELOAD_GAP);
        if due {
            state.reloaded = Some(Instant::now());
        }
        due
    }

    pub(crate) fn admit(&self, guest: Guest) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state
            .held
            .iter()
            .any(|held| held.guest.digest == guest.digest)
        {
            return true;
        }
        if state.held.len() >= MAX_GUESTS {
            return false;
        }
        state.held.push(Held { guest, key: None });
        true
    }

    fn admits_guest(&self, id: EndpointId, token: Option<String>) -> bool {
        let Some(token) = token.map(Zeroizing::new) else {
            return false;
        };
        let shown = Guest::of(&token, 0).digest;
        let now = guests::now();
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let found = state
            .held
            .iter_mut()
            .find(|held| held.guest.until > now && bool::from(held.guest.digest.ct_eq(&shown)));
        let admitted = match found {
            Some(held) if held.key.is_none_or(|key| key == id) => {
                held.key = Some(id);
                true
            }
            _ => false,
        };
        if admitted {
            state.guests.insert(id);
        }
        admitted
    }

    fn connected(&self, id: EndpointId) {
        if let Ok(mut state) = self.state.lock() {
            *state.connected.entry(id).or_default() += 1;
        }
    }

    fn to_cut(&self) -> Vec<EndpointId> {
        let now = guests::now();
        let Ok(mut state) = self.state.lock() else {
            return Vec::new();
        };
        state.held.retain(|held| held.guest.until > now);
        let live = !state.held.is_empty();
        let stays = |id: &EndpointId, state: &State| {
            self.is_member(id) || (live && state.guests.contains(id))
        };
        let cut: Vec<EndpointId> = state
            .connected
            .keys()
            .filter(|id| !stays(id, &state))
            .copied()
            .collect();
        if !live {
            state.guests.clear();
        }
        cut
    }
}

#[derive(Debug, Clone)]
struct Entrance(Arc<Door>);

impl AccessControl for Entrance {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let (door, id) = (&self.0, request.endpoint_id());
        if !door.has_a_place_for(&id) {
            #[cfg(test)]
            door.state.lock().unwrap().refused.push(id);
            return Access::Deny {
                reason: Some(FULL.to_string()),
            };
        }
        if !door.is_member(&id) && door.may_reload() {
            door.reload().await;
        }
        if door.is_member(&id) || door.admits_guest(id, request.auth_token()) {
            door.connected(id);
            return Access::Allow;
        }
        #[cfg(test)]
        door.state.lock().unwrap().refused.push(id);
        Access::Deny {
            reason: Some(NOT_A_DEVICE.to_string()),
        }
    }

    fn on_disconnect(&self, endpoint_id: EndpointId, _connection_id: ConnectionId) {
        if let Ok(mut state) = self.0.state.lock() {
            let left = state.connected.get_mut(&endpoint_id).map(|count| {
                *count = count.saturating_sub(1);
                *count
            });
            if left == Some(0) {
                state.connected.remove(&endpoint_id);
            }
        }
    }
}

async fn keep(door: Arc<Door>, service: RelayService, guests_file: Option<PathBuf>) {
    let mut members_at = Instant::now();
    loop {
        tokio::time::sleep(LOOK).await;
        if let Some(base) = guests_file.clone() {
            let taking = door.clone();
            let _ = tokio::task::spawn_blocking(move || {
                guests::take_with(&base, guests::now(), |guest| taking.admit(guest));
            })
            .await;
        }
        if members_at.elapsed() >= MEMBERS_EVERY {
            members_at = Instant::now();
            door.reload().await;
        }
        for id in door.to_cut() {
            service.clients().disconnect(id, None);
        }
    }
}

/// A running relay of a person.
///
/// It serves TLS 1.3 with a self-signed certificate on the relay key, on the TCP port, and
/// QUIC address discovery on the UDP port. Its plain HTTP port is bound to the loopback
/// address, and it has no metrics port. It makes no connection of its own and no DNS query.
///
/// The relay admits a node key only if the registry of the root directory holds it and the
/// revocation list does not. It reads both every 2 seconds, and once more when an unknown
/// key connects, at most one time in a second. It disconnects a device at the first look
/// that finds it revoked.
///
/// A new device has no place in the registry. The relay admits one unknown key for each
/// guest token that it holds, while the invite of the token is live. A second key with the
/// same token is refused. When the last live invite ends, the relay disconnects each guest
/// that the registry does not hold by then.
///
/// The relay reads at most [`CLIENT_BYTES_PER_SECOND`] from one client. It does not limit
/// the number of connections of admitted keys, the rate of new connections, or the sum of
/// the traffic.
#[derive(Debug)]
pub struct RelayServer {
    server: Server,
    key: RelayKey,
    tls: SocketAddr,
    quic: SocketAddr,
    door: Arc<Door>,
    desk: Option<Desk>,
    keeping: JoinHandle<()>,
    publishing: JoinHandle<()>,
    stop: oneshot::Sender<()>,
    status: watch::Receiver<RelayStatus>,
    running: Option<Marker>,
    #[cfg(test)]
    passes: Arc<std::sync::atomic::AtomicU64>,
}

impl RelayServer {
    /// Starts the relay. A port that is in use, and each other failure to start, is an
    /// [`Error::RelayStart`].
    #[expect(
        clippy::too_many_lines,
        reason = "one start of a relay: the door, the listener of each address family and the publisher are built in order from one configuration"
    )]
    pub async fn spawn(config: RelayServerConfig) -> Result<Self> {
        let key = config.secret.public();
        let tls_config = certified(&config.secret)?;
        let admission = config.admission.clone();
        let by_lists = matches!(admission, Admission::Lists(_));
        let members = tokio::task::spawn_blocking(move || members_of(&admission))
            .await
            .map_err(|error| Error::RelayStart(error.to_string()))??;
        let desk_locations = match &config.admission {
            Admission::Lists(locations) => Some(locations.clone()),
            Admission::Open => config.locations.clone(),
            Admission::Registry(_) => None,
        };
        let open = matches!(config.admission, Admission::Open);
        let own = iroh::SecretKey::from_bytes(config.secret.0.as_bytes()).public();
        let door = Arc::new(Door {
            own,
            admission: config.admission,
            places: config.places,
            members: RwLock::new(members),
            state: Mutex::new(State::default()),
        });

        let limits = || {
            let mut limits = Limits::default();
            let (rate, burst) = match open {
                true => (SHARED_CLIENT_BYTES_PER_SECOND, SHARED_CLIENT_BURST_BYTES),
                false => (CLIENT_BYTES_PER_SECOND, CLIENT_BURST_BYTES),
            };
            if let Some(rate) = NonZeroU32::new(rate) {
                let mut limit = ClientRateLimit::new(rate);
                limit.max_burst_bytes = NonZeroU32::new(burst);
                limits.client_rx = Some(limit);
            }
            limits
        };
        let port = config.port;
        let start = |bind: IpAddr| {
            let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
            relay.tls = Some(TlsConfig::new(
                (bind, port),
                CertConfig::Manual {
                    server_config: tls_config.clone(),
                },
            ));
            relay.access = Arc::new(Entrance(door.clone()));
            relay.limits = limits();
            let mut server = ServerConfig::default();
            server.relay = Some(relay);
            server.quic = Some(QuicConfig::new((bind, port)));
            server.metrics_addr = None;
            async move {
                Server::spawn(server)
                    .await
                    .map_err(|error| Error::RelayStart(error.to_string()))
            }
        };
        let missing = || Error::RelayStart("the relay has no address".to_string());
        let given_v6 = config.addresses.iter().any(SocketAddr::is_ipv6);
        let found_v6 = || async {
            let looked = tokio::task::spawn_blocking(machine_v6).await;
            looked.ok().flatten().is_some()
        };
        let both = config.bind == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            && (given_v6 || (config.addresses.is_empty() && found_v6().await));
        let (server, served) = match both {
            false => (start(config.bind).await?, Served::BOTH),
            true => match start(IpAddr::V6(Ipv6Addr::UNSPECIFIED)).await {
                Err(_) => (start(config.bind).await?, Served::V4),
                Ok(server) => {
                    let at = server.https_addr().ok_or_else(missing)?.port();
                    let answers = tokio::task::spawn_blocking(move || {
                        let answers = |ip: IpAddr| {
                            tls::answers_to(SocketAddr::new(ip, at), Trusted::One(key), PROBE)
                        };
                        Served {
                            v4: answers(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                            v6: answers(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                        }
                    })
                    .await
                    .map_err(|error| Error::RelayStart(error.to_string()))?;
                    match settle(answers, given_v6) {
                        Some(served) => (server, served),
                        None => {
                            let _ = server.shutdown().await;
                            (start(config.bind).await?, Served::V4)
                        }
                    }
                }
            },
        };
        let tls = server.https_addr().ok_or_else(missing)?;
        let quic = server.quic_addr().ok_or_else(missing)?;
        let service = server.relay_service().ok_or_else(missing)?.clone();
        let base = config.locations.as_ref().map(Locations::guests_file);
        let keeping = tokio::spawn(keep(door.clone(), service, base.clone()));
        let running = match base {
            Some(base) => {
                let placed =
                    tokio::task::spawn_blocking(move || Marker::place(&running_file(&base)));
                placed.await.ok().and_then(|placed| placed.ok())
            }
            None => None,
        };
        let desk = match desk_locations {
            Some(locations) => {
                let served = match both {
                    true => served,
                    false => Served::V4,
                };
                let at = match config.bind {
                    bind if bind.is_unspecified() && served.v4 => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    bind if bind.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                    bind => bind,
                };
                let at = SocketAddr::new(at, tls.port());
                Some(Desk::open(&config.secret, at, door.clone(), locations).await?)
            }
            None => None,
        };
        let (mut publisher, status) = Publisher::new(
            config.secret,
            config.locations,
            config.addresses,
            config.mapping,
            (tls.port(), quic.port()),
            (by_lists, served, config.confirmed_for),
        );
        if door.is_open() {
            publisher.door = Some(door.clone());
        }
        publisher.first().await;
        #[cfg(test)]
        let passes = publisher.passes.clone();
        let (stop, stopped) = oneshot::channel();
        let publishing = tokio::spawn(publisher.run(stopped));
        Ok(Self {
            server,
            key,
            tls,
            quic,
            door,
            desk,
            keeping,
            publishing,
            stop,
            status,
            running,
            #[cfg(test)]
            passes,
        })
    }

    /// The key of the relay.
    pub fn key(&self) -> RelayKey {
        self.key
    }

    /// The TCP port that the relay serves TLS on.
    pub fn port(&self) -> u16 {
        self.tls.port()
    }

    /// The UDP port that the relay serves QUIC address discovery on.
    pub fn quic_port(&self) -> u16 {
        self.quic.port()
    }

    /// Lets the device that holds `invite` use the relay as a guest until the invite ends.
    ///
    /// This is the way for a process that runs the relay and the node in one. Another
    /// process on the machine uses [`Node::announce_invite`](crate::Node::announce_invite).
    /// Returns `false` if the relay already holds [`MAX_GUESTS`] live invites.
    pub fn admit_guest(&self, invite: &Invite) -> bool {
        let until = guests::now() + Invite::LIFETIME.as_secs();
        self.door.admit(Guest::of(&invite.guest_token(), until))
    }

    #[cfg(test)]
    pub(crate) fn passes(&self) -> u64 {
        self.passes.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// What the relay says about itself now: its addresses and its reach from outside.
    pub fn status(&self) -> RelayStatus {
        self.status.borrow().clone()
    }

    /// Waits until the status is another one than `seen`, and returns it. Returns `None`
    /// when the relay stops.
    pub async fn status_after(&self, seen: &RelayStatus) -> Option<RelayStatus> {
        let mut status = self.status.clone();
        let next = status.wait_for(|status| status != seen).await.ok()?;
        Some(next.clone())
    }

    /// Asks the devices of the person to report how they reach this relay, and returns
    /// what the relay knows after that.
    ///
    /// `node` dials each device of the registry that is not revoked, at most 8 at one
    /// time, and holds each connection until a report came or `limit` passed. A device
    /// reports by itself on each connection: it does so only if it uses an outside address
    /// of this relay and is itself on another network. So a device at home says nothing,
    /// and the result stays [`RelayReach::NotTested`].
    pub async fn ask_devices(&self, node: &Node, limit: Duration) -> RelayReach {
        let members: Vec<NodeId> = match self.door.members.read() {
            Ok(members) => members.iter().copied().map(NodeId::new).collect(),
            Err(_) => Vec::new(),
        };
        let confirmed = |status: &RelayStatus| matches!(status.reach, RelayReach::Confirmed { .. });
        let asking = async {
            let mut open = Vec::new();
            for group in members.chunks(ASK_AT_ONCE) {
                let mut dials = n0_future::FuturesUnordered::new();
                for id in group.iter().filter(|id| **id != node.id()) {
                    dials.push(node.dial(*id));
                }
                while let Some(dialed) = n0_future::StreamExt::next(&mut dials).await {
                    open.extend(dialed.ok());
                }
            }
            let mut status = self.status.clone();
            let _ = status.wait_for(confirmed).await;
            drop(open);
        };
        let _ = tokio::time::timeout(limit, asking).await;
        self.status().reach
    }

    /// Stops the relay and disconnects its clients. It also asks the router to close the
    /// ports that it opened for the relay, and waits at most 3 seconds for that.
    pub async fn shutdown(self) {
        self.keeping.abort();
        if let Some(desk) = self.desk {
            desk.close().await;
        }
        let _ = self.stop.send(());
        let _ = self.publishing.await;
        let _ = self.server.shutdown().await;
        drop(self.running);
    }

    #[cfg(test)]
    pub(crate) fn admit_until(&self, invite: &Invite, until: u64) -> bool {
        self.door.admit(Guest::of(&invite.guest_token(), until))
    }

    #[cfg(test)]
    pub(crate) fn refused(&self, node: NodeId) -> bool {
        let state = self.door.state.lock().unwrap();
        state.refused.contains(&node.endpoint_id())
    }

    #[cfg(test)]
    pub(crate) fn guest_ends(&self) -> Vec<u64> {
        let state = self.door.state.lock().unwrap();
        state.held.iter().map(|held| held.guest.until).collect()
    }

    #[cfg(test)]
    pub(crate) fn plain_http(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    #[cfg(test)]
    pub(crate) fn serves(&self, node: NodeId) -> bool {
        let state = self.door.state.lock().unwrap();
        state.connected.contains_key(&node.endpoint_id())
    }
}
