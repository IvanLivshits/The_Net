use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use iroh::{
    SecretKey,
    dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData},
};
use n0_future::boxed::BoxFuture;

use crate::{
    DeviceRole, Discovery, Error, Identity, Locations, NetEvent, Node, NodeId, PublicServices,
    fs::testing::TempDir, hello::ALPN, node::off_builder,
};

#[derive(Debug, Clone, Default)]
pub(crate) struct Counting(Arc<AtomicUsize>);

impl Counting {
    pub(crate) fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn one_more(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Resolver for Counting {
    fn lookup_ipv4(&self, _host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        self.one_more();
        let none: BoxIter<Ipv4Addr> = Box::new(std::iter::empty());
        Box::pin(std::future::ready(Ok(none)))
    }

    fn lookup_ipv6(&self, _host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        self.one_more();
        let none: BoxIter<Ipv6Addr> = Box::new(std::iter::empty());
        Box::pin(std::future::ready(Ok(none)))
    }

    fn lookup_txt(&self, _host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        self.one_more();
        let none: BoxIter<TxtRecordData> = Box::new(std::iter::empty());
        Box::pin(std::future::ready(Ok(none)))
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(self.clone())
    }
}

fn locations(dir: &TempDir) -> Locations {
    Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("root"),
    }
}

fn stranger() -> NodeId {
    NodeId::new(SecretKey::from_bytes(&[9; 32]).public())
}

async fn off_node(dir: &TempDir) -> Node {
    let config = locations(dir)
        .node_config(Identity::generate(), Discovery::default())
        .unwrap();
    Node::bind(config).await.unwrap()
}

#[test]
fn the_public_discovery_is_off_until_the_person_turns_it_on() {
    let dir = TempDir::new("off-until-on");
    let locations = locations(&dir);
    let relay = || Discovery::Public {
        relay: Some("https://relay.example".parse().unwrap()),
    };
    let discovery = |asked: Discovery| {
        locations
            .node_config(Identity::generate(), asked)
            .unwrap()
            .discovery
    };

    assert_eq!(locations.public_services().unwrap(), None);
    assert!(matches!(discovery(Discovery::default()), Discovery::Off));
    assert!(matches!(discovery(relay()), Discovery::Off));

    locations.set_public_services(PublicServices::Off).unwrap();
    assert!(matches!(discovery(Discovery::default()), Discovery::Off));
    assert!(matches!(discovery(relay()), Discovery::Off));

    locations.set_public_services(PublicServices::On).unwrap();
    assert!(matches!(
        discovery(Discovery::default()),
        Discovery::Public { relay: None }
    ));
    assert!(matches!(
        discovery(relay()),
        Discovery::Public { relay: Some(relay) } if relay.to_string() == "https://relay.example/"
    ));

    locations.set_public_services(PublicServices::Off).unwrap();
    assert!(matches!(discovery(Discovery::default()), Discovery::Off));
}

#[test]
fn another_discovery_does_not_read_the_choice() {
    let dir = TempDir::new("off-other-discovery");
    let locations = locations(&dir);
    std::fs::write(locations.services_file(), "broken").unwrap();

    let local = locations.node_config(Identity::generate(), Discovery::Local(Default::default()));
    let off = locations.node_config(Identity::generate(), Discovery::Off);

    assert!(matches!(local.unwrap().discovery, Discovery::Local(_)));
    assert!(matches!(off.unwrap().discovery, Discovery::Off));
}

#[test]
fn a_damaged_choice_stops_the_public_discovery() {
    let dir = TempDir::new("off-damaged");
    let locations = locations(&dir);
    std::fs::write(locations.services_file(), "public: on\n").unwrap();

    let error = locations
        .node_config(Identity::generate(), Discovery::default())
        .unwrap_err();

    assert!(matches!(error, Error::ServicesFile { path } if path == locations.services_file()));
}

#[tokio::test]
async fn a_node_that_is_off_says_so_and_has_no_relay_and_no_lookup() {
    let dir = TempDir::new("off-node");
    let node = off_node(&dir).await;
    let mut events = node.events();

    assert_eq!(events.next().await, Some(NetEvent::PublicServicesOff));
    assert_eq!(node.endpoint().addr().relay_urls().count(), 0);
    assert!(node.endpoint().address_lookup().unwrap().is_empty());

    node.close().await;
}

#[tokio::test]
async fn a_node_that_is_off_refuses_to_dial_at_once() {
    let dir = TempDir::new("off-dial");
    let node = off_node(&dir).await;

    let dial = tokio::time::timeout(Duration::from_secs(1), node.dial(stranger())).await;

    assert!(matches!(dial, Ok(Err(Error::PublicServicesOff))));
    node.close().await;
}

#[tokio::test]
async fn a_node_that_is_off_makes_no_invite() {
    let dir = TempDir::new("off-invite");
    let node = off_node(&dir).await;

    let pairing = node.host_invite(
        DeviceRole::Full,
        |_| Ok(()),
        |_, _, _| Err(Error::PublicServicesOff),
        |_| Ok(()),
    );
    let recovery = node.host_recovery();

    assert!(matches!(pairing, Err(Error::PublicServicesOff)));
    assert!(matches!(recovery, Err(Error::PublicServicesOff)));
    node.close().await;
}

#[tokio::test]
async fn the_endpoint_of_a_node_that_is_off_asks_no_name_server() {
    let dns = Counting::default();
    let endpoint = off_builder(SecretKey::from_bytes(&[1; 32]), None)
        .unwrap()
        .dns_resolver(DnsResolver::custom(dns.clone()))
        .bind()
        .await
        .unwrap();

    let dial = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(stranger().endpoint_id(), ALPN),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    assert!(matches!(dial, Ok(Err(_))));
    assert_eq!(endpoint.addr().relay_urls().count(), 0);
    assert!(endpoint.address_lookup().unwrap().is_empty());
    assert_eq!(dns.count(), 0);
    endpoint.close().await;
}

#[tokio::test]
async fn the_counting_name_server_counts_when_a_lookup_service_is_on() {
    let dns = Counting::default();
    let endpoint = off_builder(SecretKey::from_bytes(&[1; 32]), None)
        .unwrap()
        .address_lookup(iroh::address_lookup::DnsAddressLookup::n0_dns())
        .dns_resolver(DnsResolver::custom(dns.clone()))
        .bind()
        .await
        .unwrap();

    let dial = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(stranger().endpoint_id(), ALPN),
    )
    .await;

    assert!(!matches!(dial, Ok(Ok(_))));
    assert!(dns.count() > 0, "{}", dns.count());
    endpoint.close().await;
}
