use std::{net::SocketAddr, path::PathBuf, time::Duration};

use iroh::{EndpointAddr, dns::DnsResolver};

use super::{
    AddressRecord, OwnRelayState, OwnRelays, RelayList,
    net::{InvitePlaces, Relays},
    testing::{Forwarder, TestRelay, relay_key, relay_tls, secret},
};
use crate::{
    bundle::RotationBundle,
    config::{Discovery, LocalDirectory, NodeConfig},
    device_cert::DeviceRole,
    device_proof::DeviceProof,
    error::Error,
    event::{Events, NetEvent},
    fs::testing::TempDir,
    hello::{ALPN, greet},
    identity::Identity,
    node::Node,
    off_tests::Counting,
    passphrase::Passphrase,
    root_store::RootStore,
    service::RELAYS,
    sync::relays::encode,
};

pub(super) const TIME: u64 = 1_770_000_000;
pub(super) const LIMIT: Duration = Duration::from_secs(20);

pub(super) fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

pub(super) struct World {
    pub(super) dir: TempDir,
    pub(super) store: RootStore,
}

pub(super) struct Device {
    pub(super) key_file: PathBuf,
    pub(super) proof: DeviceProof,
}

impl World {
    pub(super) fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let store = RootStore::cheap(&dir.file("root"));
        store.init(&pass()).unwrap();
        Self { dir, store }
    }

    pub(super) fn device(&self, name: &str) -> Device {
        let key_file = self.dir.file(&format!("{name}.key"));
        let node = Identity::load_or_create(&key_file).unwrap().id();
        let proof = self
            .store
            .issue_device(
                node,
                DeviceRole::Full,
                name.parse().unwrap(),
                TIME,
                Some(&pass()),
            )
            .unwrap();
        Device { key_file, proof }
    }

    pub(super) fn list(&self, seeds: &[u8]) -> RelayList {
        let keys: Vec<_> = seeds.iter().map(|seed| relay_key(*seed)).collect();
        self.store.set_relays(&keys, Some(&pass())).unwrap()
    }

    pub(super) fn known(&self, list: &RelayList, records: &[AddressRecord]) -> OwnRelays {
        let mut known = OwnRelays::default();
        known
            .take_list(list.clone(), &self.store.key_log().unwrap())
            .unwrap();
        for record in records {
            known.take_record(record.clone()).unwrap();
        }
        known
    }

    pub(super) fn files(&self, name: &str) -> (PathBuf, PathBuf) {
        (
            self.dir.file(&format!("{name}.relays")),
            self.dir.file(&format!("{name}.addresses")),
        )
    }
}

impl Device {
    pub(super) fn config(&self, discovery: Discovery, relays: OwnRelays) -> NodeConfig {
        NodeConfig {
            identity: Identity::load_or_create(&self.key_file).unwrap(),
            discovery,
            port: None,
            proof: Some(self.proof.clone()),
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays,
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
            friends_dir: None,
            devices_file: None,
        }
    }

    pub(super) async fn relay_only(&self, relays: OwnRelays) -> Node {
        let adjust = Box::new(|builder: iroh::endpoint::Builder| builder.clear_ip_transports());
        Node::bind_adjusted(self.config(Discovery::OwnRelays, relays), adjust)
            .await
            .unwrap()
    }

    pub(super) async fn on_own_relays(&self, relays: OwnRelays) -> Node {
        Node::bind(self.config(Discovery::OwnRelays, relays))
            .await
            .unwrap()
    }
}

pub(super) async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let waiting = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if tokio::time::timeout(LIMIT, waiting).await.is_err() {
        panic!("not in time: {what}");
    }
}

pub(super) async fn online(node: &Node) {
    until("the node is online through its relay", || {
        node.own_relay_state() == Some(OwnRelayState::Online)
    })
    .await;
}

pub(super) async fn event(events: &mut Events, wanted: impl Fn(&NetEvent) -> bool) -> NetEvent {
    let waiting = async {
        loop {
            let event = events.next().await.unwrap();
            if wanted(&event) {
                return event;
            }
        }
    };
    tokio::time::timeout(LIMIT, waiting)
        .await
        .expect("the event did not come in time")
}

pub(super) fn dead_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn two_devices_of_one_person_talk_through_their_own_relay() {
    let world = World::new("net-talk");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let first = laptop.on_own_relays(known.clone()).await;
    let second = phone.on_own_relays(known.clone()).await;
    let mut events = first.events();

    let said = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelayOnline { .. })
    })
    .await;
    assert_eq!(
        said,
        NetEvent::OwnRelayOnline {
            relays: vec![relay.key()]
        }
    );
    online(&second).await;

    let mut conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();

    assert_eq!(conn.peer().node(), second.id());
    assert!(relay.saw(first.id()) && relay.saw(second.id()));
    assert_eq!(first.own_relays(), known);
    assert_eq!(first.own_relay_state(), Some(OwnRelayState::Online));
    let probes = first.probe(&[second.id()], LIMIT).await;
    assert!(
        matches!(probes[0].status(), crate::probe::ProbeStatus::Online { .. }),
        "{:?}",
        probes[0]
    );
}

#[tokio::test]
async fn a_node_on_own_relays_with_no_relay_that_answers_says_so_and_dials_nothing() {
    let world = World::new("net-unreachable");
    let mut relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    relay.stop().await;
    let laptop = world.device("laptop");
    let phone = world.device("phone").proof.cert().node();
    let node = laptop.on_own_relays(known).await;
    let mut events = node.events();

    event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelayUnreachable)
    })
    .await;

    assert_eq!(node.own_relay_state(), Some(OwnRelayState::Unreachable));
    let error = node.dial(phone).await.unwrap_err();
    assert!(matches!(error, Error::OwnRelayUnreachable), "{error}");
    assert!(
        OwnRelayState::Unreachable
            .explain()
            .contains("cannot reach your own relay")
    );
    assert_ne!(
        OwnRelayState::Online.explain(),
        OwnRelayState::Unreachable.explain()
    );
}

#[tokio::test]
async fn a_relay_that_stops_answering_is_reported() {
    let world = World::new("net-stops");
    let relay = TestRelay::spawn(7).await;
    let door = Forwarder::to(relay.address);
    let list = world.list(&[7]);
    let through_door = world.known(&list, &[relay.record_at(1, &[door.address])]);
    let node = world.device("laptop").on_own_relays(through_door).await;
    let mut events = node.events();
    online(&node).await;

    door.stop();
    event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelayUnreachable)
    })
    .await;
    assert_eq!(node.own_relay_state(), Some(OwnRelayState::Unreachable));
}

#[tokio::test]
async fn a_host_at_a_listed_address_with_another_key_is_never_used() {
    let world = World::new("net-other-key");
    let impostor = TestRelay::spawn_with(7, relay_tls(8)).await;
    let known = world.known(&world.list(&[7]), &[impostor.record(1)]);
    let node = world.device("laptop").on_own_relays(known).await;
    let mut events = node.events();

    event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelayUnreachable)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert_eq!(node.own_relay_state(), Some(OwnRelayState::Unreachable));
    assert_eq!(impostor.visitors(), 0);
    assert!(node.endpoint().addr().relay_urls().next().is_none());
}

#[tokio::test]
async fn the_first_address_that_answers_is_used_when_another_one_is_dead() {
    let world = World::new("net-two-addresses");
    let relay = TestRelay::spawn(7).await;
    let record = relay.record_at(1, &[dead_address(), relay.address]);
    let known = world.known(&world.list(&[7]), &[record]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let first = laptop.on_own_relays(known.clone()).await;
    let second = phone.on_own_relays(known).await;
    online(&first).await;
    online(&second).await;

    let mut conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();

    let used: Vec<String> = first
        .endpoint()
        .addr()
        .relay_urls()
        .map(ToString::to_string)
        .collect();
    assert_eq!(used, [format!("https://{}/", relay.address)]);
    assert_eq!(relay.visits(first.id()), 1);
}

#[tokio::test]
async fn a_dial_never_names_a_relay_that_the_node_does_not_use() {
    let world = World::new("net-foreign");
    let relay = TestRelay::spawn(7).await;
    let foreign = TestRelay::spawn(9).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let node = laptop.on_own_relays(known).await;
    online(&node).await;
    let peer = phone.proof.cert().node();

    let foreign_url: iroh::RelayUrl = format!("https://{}", foreign.address).parse().unwrap();
    let named = EndpointAddr::new(peer.endpoint_id()).with_relay_url(foreign_url);
    let refused = node.endpoint().connect(named, ALPN).await.unwrap_err();
    assert!(
        format!("{refused:?}").contains("rejected locally"),
        "{refused:?}"
    );

    let other = Identity::load_or_create(&phone.key_file).unwrap();
    let only_foreign = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .secret_key(other.into_secret())
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(iroh::RelayMode::Custom(
            [iroh::RelayConfig::new(
                format!("https://{}", foreign.address).parse().unwrap(),
                None,
            )]
            .into_iter()
            .collect(),
        ))
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .unwrap();
    tokio::time::timeout(LIMIT, only_foreign.online())
        .await
        .unwrap();
    assert!(foreign.saw(peer));

    let dialed = tokio::time::timeout(Duration::from_secs(4), node.connect(peer)).await;
    assert!(!matches!(dialed, Ok(Ok(_))));
    assert!(!foreign.saw(node.id()));
    assert_eq!(foreign.visitors(), 1);
}

pub(super) async fn send_relays(from: &Node, to: &Node, bytes: &[u8]) {
    let conn = from.connect(to.id()).await.unwrap();
    greet(&conn, from.hello()).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[RELAYS]).await.unwrap();
    send.write_all(bytes).await.unwrap();
    send.finish().unwrap();
    let _ = tokio::time::timeout(LIMIT, recv.read_to_end(64 * 1024)).await;
}

pub(super) fn local(device: &Device, directory: &LocalDirectory, relays: OwnRelays) -> NodeConfig {
    device.config(Discovery::Local(directory.clone()), relays)
}

#[tokio::test]
async fn a_device_takes_a_newer_list_and_newer_records_from_a_device_of_its_person() {
    let world = World::new("net-sync");
    let directory = LocalDirectory::new();
    let (laptop, phone, tablet) = (
        world.device("laptop"),
        world.device("phone"),
        world.device("tablet"),
    );
    let list = world.list(&[7, 9]);
    let record = AddressRecord::sign(&secret(7), 3, &["203.0.113.7:443".parse().unwrap()]).unwrap();
    let known = world.known(&list, std::slice::from_ref(&record));

    let files = world.files("phone");
    let mut config = local(&phone, &directory, OwnRelays::default());
    config.relays_files = Some(files.clone());
    let second = Node::bind(config).await.unwrap();
    let third = Node::bind(local(&tablet, &directory, OwnRelays::default()))
        .await
        .unwrap();
    let first = Node::bind(local(&laptop, &directory, known.clone()))
        .await
        .unwrap();
    let mut events = second.events();
    let _keep = second.dial(third.id()).await.unwrap();

    let _conn = first.dial(second.id()).await.unwrap();

    let updated = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelaysUpdated { .. })
    })
    .await;
    assert_eq!(
        updated,
        NetEvent::OwnRelaysUpdated {
            from: Some(first.id())
        }
    );
    assert_eq!(second.own_relays(), known);
    assert_eq!(second.own_relay_state(), None);
    let log = world.store.key_log().unwrap();
    until("the list is in its file", || {
        OwnRelays::load(&files.0, &files.1, &log).is_ok_and(|stored| stored == known)
    })
    .await;
    until("the list went on to the third device", || {
        third.own_relays() == known
    })
    .await;

    let newer = AddressRecord::sign(&secret(7), 4, &["198.51.100.7:443".parse().unwrap()]).unwrap();
    send_relays(
        &third,
        &second,
        &encode(None, std::slice::from_ref(&newer)).unwrap(),
    )
    .await;
    until("the newer record reached the first device", || {
        first.own_relays().records().contains(&newer)
    })
    .await;
}

#[tokio::test]
async fn a_device_refuses_what_its_person_did_not_sign_and_what_is_not_newer() {
    let world = World::new("net-sync-refused");
    let directory = LocalDirectory::new();
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let old = world.list(&[7, 9]);
    let list = world.list(&[7]);
    let record = AddressRecord::sign(&secret(7), 3, &["203.0.113.7:443".parse().unwrap()]).unwrap();
    let known = world.known(&list, std::slice::from_ref(&record));
    let node = Node::bind(local(&laptop, &directory, known.clone()))
        .await
        .unwrap();
    let peer = Node::bind(local(&phone, &directory, OwnRelays::default()))
        .await
        .unwrap();
    let mut events = node.events();
    let at = |address: &str| -> SocketAddr { address.parse().unwrap() };

    let unlisted = AddressRecord::sign(&secret(9), 9, &[at("203.0.113.9:443")]).unwrap();
    let older = AddressRecord::sign(&secret(7), 2, &[at("198.51.100.7:443")]).unwrap();
    let same = AddressRecord::sign(&secret(7), 3, &[at("198.51.100.7:443")]).unwrap();
    for quiet in [
        encode(Some(&old), &[]).unwrap(),
        encode(None, &[unlisted]).unwrap(),
        encode(None, &[older]).unwrap(),
        encode(None, &[same]).unwrap(),
    ] {
        send_relays(&peer, &node, &quiet).await;
    }

    let stranger = World::new("net-sync-stranger");
    let foreign = stranger.list(&[7]);
    send_relays(&peer, &node, &encode(Some(&foreign), &[]).unwrap()).await;
    let failed = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelaySyncFailed { .. })
    })
    .await;
    assert_eq!(
        failed,
        NetEvent::OwnRelaySyncFailed {
            peer: peer.id(),
            reason: super::net::ANOTHER_PERSON
        }
    );

    let mut forged = AddressRecord::sign(&secret(7), 9, &[at("198.51.100.7:443")])
        .unwrap()
        .to_canonical_bytes();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let forged = AddressRecord::from_canonical_bytes(&forged).unwrap();
    send_relays(&peer, &node, &encode(None, &[forged]).unwrap()).await;
    let failed = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelaySyncFailed { .. })
    })
    .await;
    assert!(matches!(
        failed,
        NetEvent::OwnRelaySyncFailed { reason, .. } if reason == super::net::RECORD_NOT_VALID
    ));

    send_relays(&peer, &node, b"junk").await;
    let failed = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelaySyncFailed { .. })
    })
    .await;
    assert!(matches!(
        failed,
        NetEvent::OwnRelaySyncFailed { reason, .. } if reason == crate::sync::relays::MALFORMED
    ));

    assert_eq!(node.own_relays(), known);
}

pub(super) fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

pub(super) fn rotated(device: &Device, bundle: &RotationBundle) -> Device {
    Device {
        key_file: device.key_file.clone(),
        proof: bundle.proof_for(device.proof.cert().node()).unwrap(),
    }
}

#[tokio::test]
async fn a_list_of_an_old_root_key_is_refused_after_a_rotation_also_with_a_higher_version() {
    let world = World::new("net-sync-old-root");
    let directory = LocalDirectory::new();
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    world.list(&[7]);
    let stolen_dir = world.dir.file("stolen-root");
    copy_dir(&world.dir.file("root"), &stolen_dir);
    let own = laptop.proof.cert().node();
    world.store.rotate(own, TIME + 1, &pass()).unwrap();
    let bundle = world.store.rotation_bundle().unwrap().unwrap();
    let new = world.store.relay_list().unwrap().unwrap();
    let by_old_key = RootStore::cheap(&stolen_dir)
        .set_relays(&[relay_key(7), relay_key(9)], Some(&pass()))
        .unwrap();
    assert_eq!((new.root_seq(), new.version()), (1, 1));
    assert_eq!((by_old_key.root_seq(), by_old_key.version()), (0, 2));

    let known = world.known(&new, &[]);
    let node = Node::bind(local(&rotated(&laptop, &bundle), &directory, known.clone()))
        .await
        .unwrap();
    let peer = Node::bind(local(
        &rotated(&phone, &bundle),
        &directory,
        OwnRelays::default(),
    ))
    .await
    .unwrap();

    send_relays(&peer, &node, &encode(Some(&by_old_key), &[]).unwrap()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(node.own_relays(), known);
    assert!(!node.own_relays().list().unwrap().contains(&relay_key(9)));
}

#[tokio::test]
async fn a_relay_that_leaves_the_list_is_dropped_by_each_running_device() {
    let world = World::new("net-removed");
    let (kept, removed) = (TestRelay::spawn(7).await, TestRelay::spawn(9).await);
    let list = world.list(&[7, 9]);
    let known = world.known(&list, &[kept.record(1), removed.record(1)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let files = world.files("laptop");
    known.store(&files.0, &files.1).unwrap();
    let mut config = laptop.config(Discovery::OwnRelays, known.clone());
    config.relays_files = Some(files.clone());
    let first = Node::bind(config).await.unwrap();
    let second = phone.on_own_relays(known).await;
    let both = |node: &Node| node.relays().online().len() == 2;
    until("both relays are in use", || both(&first) && both(&second)).await;
    let url_of_removed = format!("https://{}/", removed.address);
    let uses_removed = |node: &Node| {
        node.endpoint()
            .addr()
            .relay_urls()
            .any(|url| url.to_string() == url_of_removed)
    };
    let mut conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
    assert_eq!(first.relays().trusted().len(), 2);

    let shorter = world.list(&[7]);
    world
        .known(&shorter, &[kept.record(1)])
        .store(&files.0, &files.1)
        .unwrap();

    for node in [&first, &second] {
        until("the device dropped the relay", || {
            let held = node.own_relays();
            held.list() == Some(&shorter)
                && held.records() == [kept.record(1)]
                && node.relays().online() == [kept.key()]
                && node.relays().trusted() == [kept.key()]
                && !uses_removed(node)
        })
        .await;
    }
    let files_hold = OwnRelays::load(&files.0, &files.1, &world.store.key_log().unwrap()).unwrap();
    assert_eq!(files_hold.records(), [kept.record(1)]);

    send_relays(
        &second,
        &first,
        &encode(None, &[removed.record(9)]).unwrap(),
    )
    .await;
    send_relays(
        &first,
        &second,
        &encode(None, &[removed.record(9)]).unwrap(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for node in [&first, &second] {
        assert_eq!(node.own_relays().records(), [kept.record(1)]);
        assert_eq!(node.relays().online(), [kept.key()]);
        assert!(!uses_removed(node));
    }
    assert!(!crate::relay::tls::answers(
        removed.address,
        kept.key(),
        Duration::from_secs(2)
    ));

    let mut again = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    again.ping().await.unwrap();
}

#[tokio::test]
async fn a_device_behind_a_rotation_catches_up_and_keeps_its_relay() {
    let world = World::new("net-rotation");
    let relay = TestRelay::spawn(7).await;
    let old = world.list(&[7]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let behind = phone
        .on_own_relays(world.known(&old, &[relay.record(1)]))
        .await;
    online(&behind).await;

    let own = laptop.proof.cert().node();
    world.store.rotate(own, TIME + 1, &pass()).unwrap();
    let bundle = world.store.rotation_bundle().unwrap().unwrap();
    let new = world.store.relay_list().unwrap().unwrap();
    assert_eq!((old.root_seq(), new.root_seq()), (0, 1));
    assert_eq!(old.version(), new.version());
    let mut config = rotated(&laptop, &bundle)
        .config(Discovery::OwnRelays, world.known(&new, &[relay.record(1)]));
    config.bundle = Some(bundle);
    let ahead = Node::bind(config).await.unwrap();
    online(&ahead).await;

    let mut conn = {
        let dialing = async {
            loop {
                if let Ok(conn) = ahead.dial(behind.id()).await {
                    break conn;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(LIMIT, dialing).await.unwrap()
    };
    conn.ping().await.unwrap();

    until(
        "the device behind took the list of the new root key",
        || behind.own_relays().list() == Some(&new),
    )
    .await;
    assert_eq!(behind.own_relays().records(), [relay.record(1)]);
    assert_eq!(behind.own_relay_state(), Some(OwnRelayState::Online));
    assert_eq!(behind.relays().online(), [relay.key()]);
    assert_eq!(behind.proof().unwrap().log().root_seq(), 1);
    assert_eq!(relay.visits(behind.id()), 1);
}

#[tokio::test]
async fn a_node_on_own_relays_makes_no_dns_query() {
    let world = World::new("net-no-dns");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let (one, two) = (Counting::default(), Counting::default());
    let with = |resolver: &Counting| -> crate::node::Adjust {
        let resolver = DnsResolver::custom(resolver.clone());
        Box::new(move |builder| builder.dns_resolver(resolver))
    };
    let first = Node::bind_adjusted(
        laptop.config(Discovery::OwnRelays, known.clone()),
        with(&one),
    )
    .await
    .unwrap();
    let second = Node::bind_adjusted(phone.config(Discovery::OwnRelays, known), with(&two))
        .await
        .unwrap();
    online(&first).await;
    online(&second).await;

    let mut conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
    let stranger = Identity::generate().id();
    let missing = tokio::time::timeout(Duration::from_secs(3), first.connect(stranger)).await;
    assert!(!matches!(missing, Ok(Ok(_))));
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!((one.count(), two.count()), (0, 0));
    assert!(relay.saw(first.id()) && relay.saw(second.id()));
}

#[tokio::test]
async fn the_probe_of_an_address_does_not_register_the_node_at_the_relay() {
    let relay = TestRelay::spawn(7).await;
    let (address, key) = (relay.address, relay.key());

    let answered = tokio::task::spawn_blocking(move || {
        crate::relay::tls::answers(address, key, Duration::from_secs(5))
    })
    .await
    .unwrap();

    assert!(answered);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.visitors(), 0);
}

#[tokio::test]
async fn a_running_node_takes_the_list_and_the_records_that_appear_in_its_files() {
    let world = World::new("net-files");
    let directory = LocalDirectory::new();
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let files = world.files("laptop");
    let mut config = local(&laptop, &directory, OwnRelays::default());
    config.relays_files = Some(files.clone());
    let node = Node::bind(config).await.unwrap();
    let peer = Node::bind(local(&phone, &directory, OwnRelays::default()))
        .await
        .unwrap();
    let _conn = node.dial(peer.id()).await.unwrap();
    let mut events = node.events();
    let record = AddressRecord::sign(&secret(7), 1, &["203.0.113.7:443".parse().unwrap()]).unwrap();
    let known = world.known(&world.list(&[7]), std::slice::from_ref(&record));

    known.store(&files.0, &files.1).unwrap();

    let updated = event(&mut events, |event| {
        matches!(event, NetEvent::OwnRelaysUpdated { .. })
    })
    .await;
    assert_eq!(updated, NetEvent::OwnRelaysUpdated { from: None });
    assert_eq!(node.own_relays(), known);
    until("the peer got them", || peer.own_relays() == known).await;

    std::fs::write(&files.0, b"junk").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(node.own_relays(), known);
}

fn stamp(path: &std::path::Path) -> (std::time::SystemTime, u64) {
    let file = std::fs::metadata(path).unwrap();
    (file.modified().unwrap(), file.len())
}

#[tokio::test]
async fn a_record_that_lies_in_the_files_when_a_peer_brings_a_list_goes_to_that_peer_too() {
    let world = World::new("net-files-exchange");
    let directory = LocalDirectory::new();
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let (first_list, second_list) = (world.list(&[7]), world.list(&[7, 9]));
    let record = |version, address: &str| {
        AddressRecord::sign(&secret(7), version, &[address.parse().unwrap()]).unwrap()
    };
    let (old, new) = (record(1, "203.0.113.7:443"), record(2, "198.51.100.7:443"));
    let known = world.known(&first_list, std::slice::from_ref(&old));
    let log = world.store.key_log().unwrap();
    let holds = |files: &(PathBuf, PathBuf), wanted: &OwnRelays| {
        OwnRelays::load(&files.0, &files.1, &log).is_ok_and(|stored| stored == *wanted)
    };

    let files = world.files("laptop");
    known.store(&files.0, &files.1).unwrap();
    let mut config = local(&laptop, &directory, OwnRelays::default());
    config.relays_files = Some(files.clone());
    let node = Node::bind(config).await.unwrap();
    let mut events = node.events();
    let updated = |event: &NetEvent| matches!(event, NetEvent::OwnRelaysUpdated { .. });
    assert_eq!(
        event(&mut events, updated).await,
        NetEvent::OwnRelaysUpdated { from: None }
    );
    assert_eq!(node.own_relays(), known);
    let peer_files = world.files("phone");
    let mut config = local(&phone, &directory, OwnRelays::default());
    config.relays_files = Some(peer_files.clone());
    let peer = Node::bind(config).await.unwrap();
    let _conn = node.dial(peer.id()).await.unwrap();
    until("the peer holds and stored what the node holds", || {
        peer.own_relays() == known && holds(&peer_files, &known)
    })
    .await;

    let before = stamp(&files.1);
    let unseen = world.files("unseen");
    world
        .known(&first_list, std::slice::from_ref(&new))
        .store(&unseen.0, &unseen.1)
        .unwrap();
    std::fs::File::options()
        .write(true)
        .open(&unseen.1)
        .unwrap()
        .set_modified(before.0)
        .unwrap();
    std::fs::rename(&unseen.1, &files.1).unwrap();
    assert_eq!(stamp(&files.1), before);

    world
        .known(&second_list, std::slice::from_ref(&old))
        .store(&peer_files.0, &peer_files.1)
        .unwrap();

    let all = world.known(&second_list, std::slice::from_ref(&new));
    until("the peer got the record of the files of the node", || {
        peer.own_relays() == all
    })
    .await;
    until("the node got the list of the peer", || {
        node.own_relays() == all
    })
    .await;
    assert_eq!(
        event(&mut events, updated).await,
        NetEvent::OwnRelaysUpdated { from: None }
    );
    assert_eq!(
        event(&mut events, updated).await,
        NetEvent::OwnRelaysUpdated {
            from: Some(peer.id())
        }
    );
}

#[test]
fn a_take_says_where_the_change_came_from_and_a_take_of_the_same_offers_nothing() {
    let world = World::new("net-take-sources");
    let log = world.store.key_log().unwrap();
    let (first_list, second_list) = (world.list(&[7]), world.list(&[7, 9]));
    let record = |version| {
        AddressRecord::sign(&secret(7), version, &["203.0.113.7:443".parse().unwrap()]).unwrap()
    };
    let files = world.files("laptop");
    let relays = Relays::new(
        OwnRelays::default(),
        Some(files.clone()),
        false,
        InvitePlaces::default(),
    );
    let (sender, other) = (Identity::generate().id(), Identity::generate().id());

    world
        .known(&first_list, &[])
        .store(&files.0, &files.1)
        .unwrap();
    let from_files = relays.take(None, Vec::new(), &log);
    assert!(from_files.from_files && !from_files.from_sent);
    assert_eq!(from_files.sources(Some(sender)), [None]);
    assert!(from_files.offered_to(sender, Some(sender)));
    assert!(from_files.offered_to(other, Some(sender)));

    let same = relays.take(Some(first_list.clone()), Vec::new(), &log);
    assert!(!same.changed());
    assert_eq!(same.sources(Some(sender)), []);
    assert!(!same.offered_to(sender, Some(sender)));
    assert!(!same.offered_to(other, Some(sender)));

    let from_sent = relays.take(None, vec![record(1)], &log);
    assert!(!from_sent.from_files && from_sent.from_sent);
    assert_eq!(from_sent.sources(Some(sender)), [Some(sender)]);
    assert!(!from_sent.offered_to(sender, Some(sender)));
    assert!(from_sent.offered_to(other, Some(sender)));

    world
        .known(&second_list, &[record(1)])
        .store(&files.0, &files.1)
        .unwrap();
    let from_both = relays.take(None, vec![record(2)], &log);
    assert!(from_both.from_files && from_both.from_sent);
    assert_eq!(from_both.sources(Some(sender)), [None, Some(sender)]);
    assert!(from_both.offered_to(sender, Some(sender)));
    assert_eq!(from_both.sources(None), [None]);
    assert_eq!(relays.known(), world.known(&second_list, &[record(2)]));
}

fn route(conn: &crate::connection::Connection) -> Option<crate::event::Route> {
    conn.route()
}

#[tokio::test]
async fn a_device_that_moves_to_the_other_address_of_its_relay_keeps_talking() {
    let world = World::new("net-move");
    let relay = TestRelay::spawn(7).await;
    let (one, two) = (Forwarder::to(relay.address), Forwarder::to(relay.address));
    two.pause();
    let record = relay.record_at(1, &[one.address, two.address]);
    let known = world.known(&world.list(&[7]), &[record]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let first = laptop.relay_only(known.clone()).await;
    let second = phone
        .relay_only(world.known(
            &world.store.relay_list().unwrap().unwrap(),
            &[relay.record_at(1, &[relay.address])],
        ))
        .await;
    online(&first).await;
    online(&second).await;
    let used = |node: &Node| -> Vec<String> {
        node.endpoint()
            .addr()
            .relay_urls()
            .map(ToString::to_string)
            .collect()
    };
    until("the first device uses the first address", || {
        used(&first) == [format!("https://{}/", one.address)]
    })
    .await;

    let mut conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
    assert!(matches!(route(&conn), Some(crate::event::Route::Relay(_))));

    let mut events = first.events();
    two.resume();
    one.pause();
    until("the first device uses the second address", || {
        used(&first) == [format!("https://{}/", two.address)]
    })
    .await;

    let closed = event(&mut events, |event| {
        matches!(event, NetEvent::Disconnected { .. })
    })
    .await;
    assert!(
        matches!(closed, NetEvent::Disconnected { peer, .. } if peer == second.id()),
        "{closed:?}"
    );
    assert!(conn.ping().await.is_err());
    let mut again = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    again.ping().await.unwrap();
    assert!(matches!(route(&again), Some(crate::event::Route::Relay(_))));
    let mut back = tokio::time::timeout(LIMIT, second.dial(first.id()))
        .await
        .unwrap()
        .unwrap();
    back.ping().await.unwrap();
}

#[test]
fn a_device_with_a_list_and_a_record_runs_on_own_relays_whatever_the_public_choice_is() {
    use crate::{Locations, PublicServices, relay::testing::secret as relay_secret};

    let dir = TempDir::new("net-mode");
    let locations = Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("root"),
    };
    let store = RootStore::cheap(&locations.root_dir);
    store.init(&pass()).unwrap();
    let own = Identity::load_or_create(&locations.key_file).unwrap().id();
    store
        .own_device(
            own,
            &locations.proof_file(),
            "desk".parse().unwrap(),
            TIME,
            Some(&pass()),
        )
        .unwrap();
    let discovery = |asked: Discovery| {
        let identity = Identity::load_or_create(&locations.key_file).unwrap();
        locations
            .node_config(identity, asked)
            .map(|config| config.discovery)
    };
    let public = || Discovery::Public { relay: None };
    assert!(matches!(discovery(public()), Ok(Discovery::Off)));

    store.set_relays(&[relay_key(7)], Some(&pass())).unwrap();
    assert!(locations.seed_relays(&store, own).unwrap());
    assert!(matches!(discovery(public()), Ok(Discovery::Off)));
    locations.set_public_services(PublicServices::On).unwrap();
    assert!(matches!(discovery(public()), Ok(Discovery::Public { .. })));

    let record =
        AddressRecord::sign(&relay_secret(7), 1, &["203.0.113.7:443".parse().unwrap()]).unwrap();
    assert_eq!(locations.keep_records(&[record]).unwrap(), 1);
    for choice in [PublicServices::On, PublicServices::Off] {
        locations.set_public_services(choice).unwrap();
        assert!(matches!(discovery(public()), Ok(Discovery::OwnRelays)));
        let named = Discovery::Public {
            relay: Some("https://relay.example".parse().unwrap()),
        };
        assert!(matches!(discovery(named), Ok(Discovery::OwnRelays)));
    }
    assert!(matches!(discovery(Discovery::Off), Ok(Discovery::Off)));
    let local = discovery(Discovery::Local(LocalDirectory::new()));
    assert!(matches!(local, Ok(Discovery::Local(_))));
    std::fs::write(locations.services_file(), "broken").unwrap();
    assert!(matches!(discovery(public()), Ok(Discovery::OwnRelays)));

    std::fs::write(locations.relays_file(), b"junk").unwrap();
    assert!(matches!(
        discovery(public()),
        Err(Error::InvalidRelayFile { path, .. }) if path == locations.relays_file()
    ));
}

#[tokio::test]
async fn a_node_does_not_start_with_a_list_that_its_key_log_does_not_sign() {
    let world = World::new("net-foreign-list");
    let stranger = World::new("net-foreign-list-stranger");
    let foreign = stranger.known(&stranger.list(&[7]), &[]);
    let laptop = world.device("laptop");

    let own_mode = Node::bind(laptop.config(Discovery::OwnRelays, foreign.clone())).await;
    let local = Node::bind(local(&laptop, &LocalDirectory::new(), foreign)).await;

    assert!(matches!(
        own_mode,
        Err(Error::RelayListPersonMismatch { .. })
    ));
    assert!(matches!(local, Err(Error::RelayListPersonMismatch { .. })));
}

#[test]
fn the_relay_of_a_machine_signs_a_newer_record_for_each_new_set_of_addresses() {
    use crate::{Locations, relay::testing::secret as relay_secret};

    let dir = TempDir::new("relays-sign-record");
    let locations = Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("root"),
    };
    let store = RootStore::cheap(&locations.root_dir);
    store.init(&pass()).unwrap();
    let own = Identity::load_or_create(&locations.key_file).unwrap().id();
    let home: Vec<SocketAddr> = vec!["203.0.113.7:7842".parse().unwrap()];
    assert!(matches!(
        locations.sign_relay_record(&relay_secret(7), &home, 100),
        Err(Error::ProofMissing { .. })
    ));
    store
        .own_device(
            own,
            &locations.proof_file(),
            "desk".parse().unwrap(),
            TIME,
            Some(&pass()),
        )
        .unwrap();
    store.set_relays(&[relay_key(7)], Some(&pass())).unwrap();
    assert!(locations.seed_relays(&store, own).unwrap());
    assert!(matches!(
        locations.sign_relay_record(&relay_secret(8), &home, 100),
        Err(Error::RelayNotListed { .. })
    ));
    assert!(!locations.guests_file().exists());
    assert_eq!(locations.guests_file(), dir.file("node.guest"));
    assert_eq!(locations.running_file(), dir.file("node.running"));

    let first = locations
        .sign_relay_record(&relay_secret(7), &home, 100)
        .unwrap()
        .unwrap();
    assert_eq!((first.seq(), first.addresses()), (100, home.as_slice()));
    first.verify().unwrap();
    assert_eq!(
        locations.own_relays().unwrap().records(),
        std::slice::from_ref(&first)
    );
    assert_eq!(
        locations
            .sign_relay_record(&relay_secret(7), &home, 500)
            .unwrap(),
        None
    );
    assert_eq!(locations.own_relays().unwrap().records(), [first]);

    let moved: Vec<SocketAddr> = vec!["203.0.113.8:443".parse().unwrap()];
    let behind_the_clock = locations
        .sign_relay_record(&relay_secret(7), &moved, 50)
        .unwrap()
        .unwrap();
    assert_eq!(behind_the_clock.seq(), 101);
    let later = locations
        .sign_relay_record(&relay_secret(7), &home, 900)
        .unwrap()
        .unwrap();
    assert_eq!(later.seq(), 900);
    assert_eq!(locations.own_relays().unwrap().records(), [later]);

    let many: Vec<SocketAddr> = (1..=5)
        .map(|port| SocketAddr::from(([203, 0, 113, 7], port)))
        .collect();
    assert!(matches!(
        locations.sign_relay_record(&relay_secret(7), &many, 1000),
        Err(Error::InvalidRelayRecord(_))
    ));
}
