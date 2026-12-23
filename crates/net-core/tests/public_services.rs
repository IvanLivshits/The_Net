#![expect(
    clippy::unwrap_used,
    reason = "a file of tests and their helpers: a failed step must stop the test at once, and the setting that allows this in tests does not cover a helper outside a test function"
)]

use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use iroh_relay::server::{Access, AccessControl, ClientRequest, RelayConfig, Server, ServerConfig};
use net_core::{Discovery, Identity, Locations, NetEvent, Node, PublicServices, RelayAddr};

#[derive(Debug, Default, Clone)]
struct Visitors(Arc<Mutex<usize>>);

impl AccessControl for Visitors {
    async fn on_connect(&self, _request: &ClientRequest) -> Access {
        *self.0.lock().unwrap() += 1;
        Access::Allow
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("thenet-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn relay() -> (Server, RelayAddr, Visitors) {
    let visitors = Visitors::default();
    let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
    relay.access = Arc::new(visitors.clone());
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.unwrap();
    let addr = format!("http://{}", server.http_addr().unwrap())
        .parse()
        .unwrap();
    (server, addr, visitors)
}

async fn started(locations: &Locations, relay: RelayAddr) -> Node {
    let discovery = Discovery::Public { relay: Some(relay) };
    let config = locations
        .node_config(Identity::generate(), discovery)
        .unwrap();
    Node::bind(config).await.unwrap()
}

#[tokio::test]
async fn a_node_does_not_connect_to_its_relay_while_the_public_services_are_off() {
    let dir = TempDir::new("services-off-relay");
    let locations = Locations {
        key_file: dir.0.join("node.key"),
        root_dir: dir.0.join("root"),
    };
    let (_server, addr, visitors) = relay().await;

    for choice in [None, Some(PublicServices::Off)] {
        if let Some(choice) = choice {
            locations.set_public_services(choice).unwrap();
        }
        let node = started(&locations, addr.clone()).await;
        let mut events = node.events();

        assert_eq!(events.next().await, Some(NetEvent::PublicServicesOff));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(*visitors.0.lock().unwrap(), 0);

        node.close().await;
    }
}
