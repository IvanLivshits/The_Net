//! The relay of a person: `iroh-relay` in this process, open only to the devices of the
//! person and to the guest of a live invite.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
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
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::{
    RelayKey, RelaySecret,
    guests::{self, Guest},
};
use crate::{
    error::{Error, Result},
    id::NodeId,
    invite::Invite,
    root_store::RootStore,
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

/// What a relay needs to start.
#[derive(Debug)]
pub struct RelayServerConfig {
    /// The key of the relay. The TLS certificate of the relay is made on it.
    pub secret: RelaySecret,
    /// The address that the relay listens on. The default is each IPv4 address of the
    /// machine.
    pub bind: IpAddr,
    /// The port for TCP and for UDP. TLS runs on the TCP port, and QUIC address discovery
    /// on the UDP port with the same number. With 0, the system picks a free TCP port and
    /// a free UDP port, which then differ.
    pub port: u16,
    /// The root directory of the person. The relay admits each device of its registry
    /// that the revocation list does not hold.
    pub store: RootStore,
    /// The base name of the files that bring the guest token of an invite from another
    /// process on this machine. Without it, only [`RelayServer::admit_guest`] brings one.
    pub guests_file: Option<PathBuf>,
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
            store,
            guests_file: None,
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

fn tls(secret: &RelaySecret) -> Result<rustls::ServerConfig> {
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

#[derive(Debug)]
struct Door {
    store: RootStore,
    members: RwLock<HashSet<EndpointId>>,
    state: Mutex<State>,
}

fn members_of(store: &RootStore) -> Result<HashSet<EndpointId>> {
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
    fn is_member(&self, id: &EndpointId) -> bool {
        self.members
            .read()
            .is_ok_and(|members| members.contains(id))
    }

    async fn reload(&self) {
        let store = self.store.clone();
        let read = tokio::task::spawn_blocking(move || members_of(&store)).await;
        if let (Ok(Ok(read)), Ok(mut members)) = (read, self.members.write()) {
            *members = read;
        }
    }

    fn may_reload(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let due = state.reloaded.is_none_or(|at| at.elapsed() >= RELOAD_GAP);
        if due {
            state.reloaded = Some(Instant::now());
        }
        due
    }

    fn admit(&self, guest: Guest) -> bool {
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
    keeping: JoinHandle<()>,
}

impl RelayServer {
    /// Starts the relay. A port that is in use, and each other failure to start, is an
    /// [`Error::RelayStart`].
    pub async fn spawn(config: RelayServerConfig) -> Result<Self> {
        let key = config.secret.public();
        let tls_config = tls(&config.secret)?;
        let store = config.store.clone();
        let members = tokio::task::spawn_blocking(move || members_of(&store))
            .await
            .map_err(|error| Error::RelayStart(error.to_string()))??;
        let door = Arc::new(Door {
            store: config.store,
            members: RwLock::new(members),
            state: Mutex::new(State::default()),
        });

        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(TlsConfig::new(
            (config.bind, config.port),
            CertConfig::Manual {
                server_config: tls_config,
            },
        ));
        relay.access = Arc::new(Entrance(door.clone()));
        let mut limits = Limits::default();
        if let Some(rate) = NonZeroU32::new(CLIENT_BYTES_PER_SECOND) {
            let mut limit = ClientRateLimit::new(rate);
            limit.max_burst_bytes = NonZeroU32::new(CLIENT_BURST_BYTES);
            limits.client_rx = Some(limit);
        }
        relay.limits = limits;
        let mut server = ServerConfig::default();
        server.relay = Some(relay);
        server.quic = Some(QuicConfig::new((config.bind, config.port)));
        server.metrics_addr = None;

        let server = Server::spawn(server)
            .await
            .map_err(|error| Error::RelayStart(error.to_string()))?;
        let missing = || Error::RelayStart("the relay has no address".to_string());
        let tls = server.https_addr().ok_or_else(missing)?;
        let quic = server.quic_addr().ok_or_else(missing)?;
        let service = server.relay_service().ok_or_else(missing)?.clone();
        let keeping = tokio::spawn(keep(door.clone(), service, config.guests_file));
        Ok(Self {
            server,
            key,
            tls,
            quic,
            door,
            keeping,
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

    /// Stops the relay and disconnects its clients.
    pub async fn shutdown(self) {
        self.keeping.abort();
        let _ = self.server.shutdown().await;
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
    pub(crate) fn plain_http(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    #[cfg(test)]
    pub(crate) fn serves(&self, node: NodeId) -> bool {
        let state = self.door.state.lock().unwrap();
        state.connected.contains_key(&node.endpoint_id())
    }
}
