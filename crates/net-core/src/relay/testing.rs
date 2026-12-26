use std::sync::Arc;

use rustls::{
    ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::ResolvesServerCert,
    sign::CertifiedKey,
};

use super::{RelayKey, RelaySecret};

const PKCS8_HEAD: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub(crate) fn provider() -> Arc<CryptoProvider> {
    iroh::tls::default_provider()
}

pub(crate) fn secret(seed: u8) -> RelaySecret {
    RelaySecret::from_seed([seed; 32])
}

pub(crate) fn relay_key(seed: u8) -> RelayKey {
    secret(seed).public()
}

pub(crate) fn ed25519_key(seed: u8) -> PrivateKeyDer<'static> {
    let mut pkcs8 = PKCS8_HEAD.to_vec();
    pkcs8.extend_from_slice(&[seed; 32]);
    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(pkcs8))
}

pub(crate) fn ed25519_cert(seed: u8) -> CertificateDer<'static> {
    #[expect(
        clippy::unreachable,
        reason = "the helper of the line above builds a PKCS#8 key and no other kind"
    )]
    let PrivateKeyDer::Pkcs8(der) = ed25519_key(seed) else {
        unreachable!()
    };
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&der, &rcgen::PKCS_ED25519).unwrap();
    assert_eq!(pair.public_key_raw(), relay_key(seed).as_bytes());
    self_signed(&pair)
}

pub(crate) fn self_signed(pair: &rcgen::KeyPair) -> CertificateDer<'static> {
    rcgen::CertificateParams::new(vec!["relay".to_string()])
        .unwrap()
        .self_signed(pair)
        .unwrap()
        .der()
        .clone()
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub(crate) fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> ServerConfig {
    let provider = provider();
    let signer = provider.key_provider.load_private_key(key).unwrap();
    let certified = CertifiedKey::new(vec![cert], signer);
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(certified))))
}

pub(crate) fn relay_tls(seed: u8) -> ServerConfig {
    server_config(
        ed25519_cert(seed),
        ed25519_key(seed),
        &[&rustls::version::TLS13],
    )
}

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use iroh::EndpointId;
use iroh_relay::server::{
    Access, AccessControl, CertConfig, ClientRequest, RelayConfig, Server,
    ServerConfig as RelayServerConfig, TlsConfig,
};

use super::AddressRecord;
use crate::id::NodeId;

const FIRST_PORT: u32 = 20_000;
const PORTS: u32 = 10_000;
const STRIDE: u32 = 257;

fn both_free(port: u16) -> bool {
    let v4 = std::net::Ipv4Addr::LOCALHOST;
    std::net::TcpListener::bind((v4, port)).is_ok() && std::net::UdpSocket::bind((v4, port)).is_ok()
}

pub(crate) fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let offset = (std::process::id() % PORTS) * STRIDE;
    loop {
        let step = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let port = u16::try_from(FIRST_PORT + (offset + step) % PORTS).unwrap();
        if both_free(port) {
            return port;
        }
    }
}

#[derive(Debug, Default)]
struct Door {
    members: Vec<EndpointId>,
    token: Option<String>,
    guest: Option<EndpointId>,
}

#[derive(Debug, Default, Clone)]
struct Visitors(
    Arc<Mutex<Vec<EndpointId>>>,
    Arc<Mutex<Option<Door>>>,
    Arc<Mutex<Vec<EndpointId>>>,
);

impl AccessControl for Visitors {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let id = request.endpoint_id();
        let mut door = self.1.lock().unwrap();
        let admitted = match door.as_mut() {
            None => true,
            Some(door) if door.members.contains(&id) => true,
            Some(door) => {
                let shown = request.auth_token();
                let right = door.token.is_some() && shown == door.token;
                let free = door.guest.is_none_or(|guest| guest == id);
                if right && free {
                    door.guest = Some(id);
                }
                right && free
            }
        };
        match admitted {
            true => {
                self.0.lock().unwrap().push(id);
                Access::Allow
            }
            false => {
                self.2.lock().unwrap().push(id);
                Access::Deny { reason: None }
            }
        }
    }
}

pub(crate) struct TestRelay {
    server: Option<Server>,
    pub(crate) seed: u8,
    pub(crate) address: SocketAddr,
    visitors: Visitors,
}

impl TestRelay {
    pub(crate) async fn spawn(seed: u8) -> Self {
        Self::spawn_with(seed, relay_tls(seed)).await
    }

    pub(crate) async fn spawn_with(seed: u8, server_config: ServerConfig) -> Self {
        let visitors = Visitors::default();
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.tls = Some(TlsConfig::new(
            (Ipv4Addr::LOCALHOST, 0),
            CertConfig::Manual { server_config },
        ));
        relay.access = Arc::new(visitors.clone());
        let mut config = RelayServerConfig::default();
        config.relay = Some(relay);
        let server = Server::spawn(config).await.unwrap();
        let port = server.https_addr().unwrap().port();
        Self {
            server: Some(server),
            seed,
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            visitors,
        }
    }

    pub(crate) fn key(&self) -> RelayKey {
        relay_key(self.seed)
    }

    pub(crate) fn record(&self, seq: u64) -> AddressRecord {
        self.record_at(seq, &[self.address])
    }

    pub(crate) fn record_at(&self, seq: u64, addresses: &[SocketAddr]) -> AddressRecord {
        AddressRecord::sign(&secret(self.seed), seq, addresses).unwrap()
    }

    pub(crate) fn saw(&self, node: NodeId) -> bool {
        self.visits(node) > 0
    }

    pub(crate) fn visits(&self, node: NodeId) -> usize {
        let visitors = self.visitors.0.lock().unwrap();
        visitors
            .iter()
            .filter(|seen| **seen == node.endpoint_id())
            .count()
    }

    pub(crate) fn admit_only(&self, members: &[NodeId], token: Option<&str>) {
        *self.visitors.1.lock().unwrap() = Some(Door {
            members: members.iter().map(|node| node.endpoint_id()).collect(),
            token: token.map(str::to_string),
            guest: None,
        });
    }

    pub(crate) fn guest(&self) -> Option<EndpointId> {
        let door = self.visitors.1.lock().unwrap();
        door.as_ref().and_then(|door| door.guest)
    }

    pub(crate) fn refused(&self, node: NodeId) -> bool {
        let refused = self.visitors.2.lock().unwrap();
        refused.contains(&node.endpoint_id())
    }

    pub(crate) fn visitors(&self) -> usize {
        self.visitors.0.lock().unwrap().len()
    }

    pub(crate) async fn stop(&mut self) {
        if let Some(server) = self.server.take() {
            let _ = server.shutdown().await;
        }
    }
}

pub(crate) struct Forwarder {
    pub(crate) address: SocketAddr,
    stopped: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
    sent: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
}

fn pump(mut from: TcpStream, mut to: TcpStream, passed: Arc<AtomicU64>) {
    let mut buffer = [0u8; 16 * 1024];
    while let Ok(read) = from.read(&mut buffer) {
        if read == 0 || to.write_all(&buffer[..read]).is_err() {
            break;
        }
        passed.fetch_add(read as u64, Ordering::SeqCst);
    }
    let _ = to.shutdown(Shutdown::Both);
    let _ = from.shutdown(Shutdown::Both);
}

impl Forwarder {
    pub(crate) fn to(target: SocketAddr) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let streams: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let paused = Arc::new(AtomicBool::new(false));
        let (flag, kept, pausing) = (stopped.clone(), streams.clone(), paused.clone());
        let (sent, received): (Arc<AtomicU64>, Arc<AtomicU64>) = Default::default();
        let (up, down) = (sent.clone(), received.clone());
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(incoming) = incoming else { break };
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                if pausing.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(outgoing) = TcpStream::connect_timeout(&target, Duration::from_secs(2))
                else {
                    continue;
                };
                let (Ok(a), Ok(b)) = (incoming.try_clone(), outgoing.try_clone()) else {
                    continue;
                };
                kept.lock()
                    .unwrap()
                    .extend([incoming.try_clone().unwrap(), outgoing.try_clone().unwrap()]);
                let (up, down) = (up.clone(), down.clone());
                std::thread::spawn(move || pump(incoming, outgoing, up));
                std::thread::spawn(move || pump(b, a, down));
            }
        });
        Self {
            address,
            stopped,
            paused,
            streams,
            sent,
            received,
        }
    }

    pub(crate) fn bytes(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::SeqCst),
            self.received.load(Ordering::SeqCst),
        )
    }

    pub(crate) fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        for stream in self.streams.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    pub(crate) fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_secs(1));
        for stream in self.streams.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop();
    }
}
