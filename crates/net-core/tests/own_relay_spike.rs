#![expect(
    clippy::unwrap_used,
    reason = "a file of tests and their helpers: a failed step must stop the test at once, and the setting that allows this in tests does not cover a helper outside a test function"
)]

use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr, Watcher,
    address_lookup::MemoryLookup,
    endpoint::{BeforeConnectOutcome, Connection, EndpointHooks, presets},
};
use iroh_relay::{
    server::{
        Access, AccessControl, CertConfig, ClientRequest, RelayConfig as RelayServerConfig, Server,
        ServerConfig, TlsConfig, testing::self_signed_tls_certs_and_config,
    },
    tls::CaTlsConfig,
};

const ALPN: &[u8] = b"the-net/spike/own-relay";
const LIMIT: Duration = Duration::from_secs(20);

#[derive(Debug)]
struct OnlyDevices(BTreeSet<EndpointId>);

impl AccessControl for OnlyDevices {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if self.0.contains(&request.endpoint_id()) {
            Access::Allow
        } else {
            Access::Deny {
                reason: Some("not a device of this person".to_string()),
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
struct Visitors(Arc<Mutex<Vec<EndpointId>>>);

impl AccessControl for Visitors {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        self.0.lock().unwrap().push(request.endpoint_id());
        Access::Allow
    }
}

#[derive(Debug)]
struct OnlyRelays(Vec<RelayUrl>);

impl EndpointHooks for OnlyRelays {
    async fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        _alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        if remote_addr.relay_urls().all(|url| self.0.contains(url)) {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }
}

struct OwnRelay {
    _server: Server,
    url: RelayUrl,
    trust: CaTlsConfig,
}

async fn relay_with_tls(devices: &[EndpointId]) -> OwnRelay {
    let (certs, server_config) = self_signed_tls_certs_and_config();
    let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.tls = Some(TlsConfig::new(
        (Ipv4Addr::LOCALHOST, 0),
        CertConfig::Manual { server_config },
    ));
    relay.access = Arc::new(OnlyDevices(devices.iter().copied().collect()));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.unwrap();
    let url = format!("https://{}", server.https_addr().unwrap())
        .parse()
        .unwrap();
    OwnRelay {
        _server: server,
        url,
        trust: CaTlsConfig::custom_roots(certs),
    }
}

async fn foreign_relay() -> (OwnRelay, Visitors) {
    let visitors = Visitors::default();
    let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.access = Arc::new(visitors.clone());
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.unwrap();
    let url = format!("http://{}", server.http_addr().unwrap())
        .parse()
        .unwrap();
    let relay = OwnRelay {
        _server: server,
        url,
        trust: CaTlsConfig::embedded(),
    };
    (relay, visitors)
}

async fn seen(visitors: &Visitors, id: EndpointId, limit: Duration) -> bool {
    let wait = async {
        while !visitors.0.lock().unwrap().contains(&id) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(limit, wait).await.is_ok()
}

async fn relay_without_tls(devices: &[EndpointId]) -> OwnRelay {
    let mut relay = RelayServerConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.access = Arc::new(OnlyDevices(devices.iter().copied().collect()));
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.unwrap();
    let url = format!("http://{}", server.http_addr().unwrap())
        .parse()
        .unwrap();
    OwnRelay {
        _server: server,
        url,
        trust: CaTlsConfig::embedded(),
    }
}

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

async fn node(secret: SecretKey, url: &RelayUrl, trust: CaTlsConfig) -> Endpoint {
    let relays = RelayMap::from(RelayConfig::new(url.clone(), None));
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(relays))
        .ca_tls_config(trust)
        .clear_ip_transports()
        .bind()
        .await
        .unwrap()
}

async fn echo_once(listener: Endpoint) {
    let incoming = listener.accept().await.unwrap();
    let conn = incoming.await.unwrap();
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    let text = recv.read_to_end(64).await.unwrap();
    send.write_all(&text).await.unwrap();
    send.finish().unwrap();
    conn.closed().await;
}

fn selected(conn: &Connection) -> Option<TransportAddr> {
    conn.paths()
        .iter()
        .find(|path| path.is_selected())
        .map(|path| path.remote_addr().clone())
}

async fn talk(relay: OwnRelay) {
    let first = node(key(1), &relay.url, relay.trust.clone()).await;
    let second = node(key(2), &relay.url, relay.trust.clone()).await;
    tokio::time::timeout(LIMIT, first.online()).await.unwrap();
    tokio::time::timeout(LIMIT, second.online()).await.unwrap();

    let second_id = second.id();
    let server = tokio::spawn(echo_once(second));

    let addr = EndpointAddr::new(second_id).with_relay_url(relay.url.clone());
    let conn = tokio::time::timeout(LIMIT, first.connect(addr, ALPN))
        .await
        .unwrap()
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"through my own relay").await.unwrap();
    send.finish().unwrap();
    let answer = tokio::time::timeout(LIMIT, recv.read_to_end(64))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(answer, b"through my own relay");
    assert_eq!(conn.remote_id(), second_id);
    assert_eq!(
        selected(&conn),
        Some(TransportAddr::Relay(relay.url.clone()))
    );

    conn.close(0u32.into(), b"done");
    first.close().await;
    server.await.unwrap();
}

async fn refusal(endpoint: &Endpoint) -> (bool, Option<String>, Option<String>) {
    let mut status = endpoint.home_relay_status();
    let wait = async {
        loop {
            let now = status.get();
            if now
                .iter()
                .any(|relay| relay.is_connected() || relay.last_error().is_some())
            {
                return now;
            }
            if status.updated().await.is_err() {
                return Vec::new();
            }
        }
    };
    let now = tokio::time::timeout(LIMIT, wait).await.unwrap();
    let relay = now.first().unwrap();
    (
        relay.is_connected(),
        relay.auth_denied_reason().map(str::to_string),
        relay.last_error().map(|error| format!("{error:#}")),
    )
}

async fn stays_offline(endpoint: &Endpoint) -> usize {
    let online = tokio::time::timeout(Duration::from_secs(8), endpoint.online()).await;
    assert!(online.is_err());
    endpoint.home_relay_status().get().len()
}

#[tokio::test]
async fn two_nodes_talk_through_a_relay_with_a_self_signed_certificate() {
    let relay = relay_with_tls(&[key(1).public(), key(2).public()]).await;
    talk(relay).await;
}

#[tokio::test]
async fn two_nodes_talk_through_a_relay_without_tls() {
    let relay = relay_without_tls(&[key(1).public(), key(2).public()]).await;
    talk(relay).await;
}

#[tokio::test]
async fn the_relay_refuses_a_node_that_is_not_on_its_list() {
    let relay = relay_with_tls(&[key(1).public(), key(2).public()]).await;
    let stranger = node(key(3), &relay.url, relay.trust.clone()).await;

    let (connected, denied, error) = refusal(&stranger).await;

    assert!(!connected);
    assert_eq!(denied.as_deref(), Some("not a device of this person"));
    assert!(error.is_some());
}

#[tokio::test]
async fn a_node_does_not_use_a_relay_whose_certificate_it_does_not_trust() {
    let relay = relay_with_tls(&[key(1).public()]).await;
    let public_roots = node(key(1), &relay.url, CaTlsConfig::embedded()).await;

    assert_eq!(stays_offline(&public_roots).await, 0);
}

#[tokio::test]
async fn a_node_does_not_use_a_relay_with_the_certificate_of_another_relay() {
    let relay = relay_with_tls(&[key(1).public()]).await;
    let other = relay_with_tls(&[key(1).public()]).await;
    let wrong_pin = node(key(1), &relay.url, other.trust.clone()).await;

    assert_eq!(stays_offline(&wrong_pin).await, 0);
}

#[tokio::test]
async fn a_node_dials_a_relay_outside_its_list_when_an_address_lookup_names_it() {
    let own = relay_with_tls(&[key(1).public()]).await;
    let (foreign, visitors) = foreign_relay().await;
    let lookup = MemoryLookup::new();
    lookup
        .add_endpoint_info(EndpointAddr::new(key(2).public()).with_relay_url(foreign.url.clone()));
    let relays = RelayMap::from(RelayConfig::new(own.url.clone(), None));
    let node = Endpoint::builder(presets::Minimal)
        .secret_key(key(1))
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(relays))
        .ca_tls_config(own.trust.clone())
        .address_lookup(lookup)
        .clear_ip_transports()
        .bind()
        .await
        .unwrap();
    tokio::time::timeout(LIMIT, node.online()).await.unwrap();

    let dial = tokio::spawn({
        let node = node.clone();
        async move { node.connect(key(2).public(), ALPN).await }
    });

    assert!(seen(&visitors, key(1).public(), LIMIT).await);
    dial.abort();
    node.close().await;
}

#[tokio::test]
async fn a_hook_stops_a_dial_to_an_address_with_a_relay_outside_the_list() {
    let own = relay_with_tls(&[key(1).public()]).await;
    let (foreign, visitors) = foreign_relay().await;
    let relays = RelayMap::from(RelayConfig::new(own.url.clone(), None));
    let node = Endpoint::builder(presets::Minimal)
        .secret_key(key(1))
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(relays))
        .ca_tls_config(own.trust.clone())
        .hooks(OnlyRelays(vec![own.url.clone()]))
        .clear_ip_transports()
        .bind()
        .await
        .unwrap();
    tokio::time::timeout(LIMIT, node.online()).await.unwrap();

    let addr = EndpointAddr::new(key(2).public()).with_relay_url(foreign.url.clone());
    let dial = node.connect(addr, ALPN).await;

    assert!(dial.is_err());
    assert!(!seen(&visitors, key(1).public(), Duration::from_secs(2)).await);
    node.close().await;
}
