use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::{
    AddressRecord, OwnRelayState, OwnRelays, SharedRelay, control,
    guests::{Guest, now},
    join_tests::{copy, hosted, join, new_device, relay_only},
    net_tests::{Device, LIMIT, TIME, World, online, pass, until},
    reach::SharedStatus,
    server::{RelayServer, RelayServerConfig, SHARED_CLIENT_BYTES_PER_SECOND},
    testing::{Forwarder, free_port, secret},
};
use crate::{
    config::Discovery, error::Error, event::Route, friend::FriendPing, identity::Identity,
    invite::Invite, locations::Locations, node::Node, person::PersonId, root_store::RootStore,
};

pub(crate) fn machine(world: &World, name: &str) -> Locations {
    let locations = Locations {
        key_file: world.dir.file(&format!("{name}.key")),
        root_dir: world.dir.file(&format!("{name}-has-no-root")),
    };
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(secret(7).0.as_bytes());
    crate::fs::create(&locations.relay_key_file(), &bytes).unwrap();
    locations
}

pub(crate) async fn shared_at(machine: &Locations, port: u16, places: usize) -> RelayServer {
    let mut config = RelayServerConfig::shared(secret(7), machine.clone());
    config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.port = port;
    config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    config.places = places;
    RelayServer::spawn(config).await.unwrap()
}

pub(crate) async fn through_the_relay(world: &World, device: &Device, known: &OwnRelays) -> Node {
    let mut config = device.config(Discovery::OwnRelays, known.clone());
    config.shared_relay = Some(secret(7).public());
    let name = device.proof.cert().name().to_string();
    config.friends_dir = Some(world.dir.file(&format!("{name}.friends")));
    config.devices_file = Some(world.dir.file(&format!("{name}.devices")));
    let node = Node::bind_adjusted(config, relay_only()).await.unwrap();
    online(&node).await;
    node
}

async fn reaches(from: &Node, to: &Node) -> bool {
    let dialing = async {
        let mut conn = from.dial(to.id()).await.ok()?;
        conn.ping().await.ok()
    };
    tokio::time::timeout(LIMIT, dialing)
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn reach_again(what: &str, from: &Node, to: &Node) {
    let again = async {
        while !reaches(from, to).await {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(LIMIT * 3, again)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

pub(crate) async fn befriend_through_the_relay(host: &Node, guest: &Node) -> (PersonId, PersonId) {
    let mut hosting = host.host_friend_invite().unwrap();
    host.announce_invite(hosting.invite()).await.unwrap();
    let invite = copy(hosting.invite());
    assert!(invite.relay().is_some());
    let both = async { tokio::join!(hosting.request(), guest.join_friend(&invite)) };
    let (at_host, at_guest) = tokio::time::timeout(LIMIT, both).await.unwrap();
    let (at_host, at_guest) = (at_host.unwrap(), at_guest.unwrap());
    assert_eq!(at_host.code(), at_guest.code());
    let (of_guest, of_host) = (at_host.person(), at_guest.person());
    let approving = async {
        tokio::join!(
            at_host.approve("Guest".parse().unwrap()),
            at_guest.approve("Host".parse().unwrap())
        )
    };
    let (taken, given) = tokio::time::timeout(LIMIT, approving).await.unwrap();
    taken.unwrap();
    given.unwrap();
    (of_guest, of_host)
}

pub(crate) async fn answers(node: &Node, friend: PersonId) -> bool {
    let ping = tokio::time::timeout(LIMIT, node.ping_friend(friend, LIMIT)).await;
    matches!(ping, Ok(Ok(FriendPing::Answered { .. })))
}

#[tokio::test]
async fn the_devices_of_the_owner_go_on_with_no_step_when_their_relay_starts_again_as_a_shared_relay()
 {
    let owner = World::new("shared-owner");
    let list = owner.list(&[7]);
    let vps = machine(&owner, "vps");
    let port = free_port();
    let pack = owner.store.relay_pack(Some(&pass())).unwrap();
    let (laptop, phone) = (owner.device("laptop"), owner.device("phone"));
    let pack_with_devices = owner.store.relay_pack(Some(&pass())).unwrap();
    vps.import_relay_pack(&pack, now()).unwrap();
    vps.import_relay_pack(&pack_with_devices, now()).unwrap();
    let mut config = RelayServerConfig::relay_only(secret(7), vps.clone());
    config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.port = port;
    config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    let own_relay = RelayServer::spawn(config).await.unwrap();
    let record = vps.own_relay_record().unwrap().unwrap();
    let known = owner.known(&list, std::slice::from_ref(&record));
    let first = through_the_relay(&owner, &laptop, &known).await;
    let second = through_the_relay(&owner, &phone, &known).await;
    assert!(reaches(&first, &second).await);

    own_relay.shutdown().await;
    let shared = shared_at(&vps, port, 16).await;

    assert_eq!(vps.own_relay_record().unwrap().unwrap(), record);
    reach_again(
        "the devices of the owner did not reach each other on the shared relay",
        &first,
        &second,
    )
    .await;

    let mut hosting = hosted(&first, &owner.dir.file("root"));
    first.announce_invite(hosting.invite()).await.unwrap();
    let invite = copy(hosting.invite());
    assert!(invite.relay().is_some());
    let config = new_device(&owner, "tablet", std::slice::from_ref(&invite));
    let tablet = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let proof = join(&mut hosting, &tablet, &invite).await.unwrap();
    assert_eq!(proof.cert().node(), tablet.id());
    until("the new device did not get the relay list", || {
        tablet.own_relays().list().is_some()
    })
    .await;

    let other = World::new("shared-other");
    let planted = other.known(&other.list(&[7]), std::slice::from_ref(&record));
    let desk = other.device("desk");
    let friend = through_the_relay(&other, &desk, &planted).await;
    let (of_friend, of_owner) = befriend_through_the_relay(&first, &friend).await;
    assert!(answers(&first, of_friend).await);
    assert!(answers(&friend, of_owner).await);
    until(
        "the second device of the owner did not get the friend",
        || second.friends().len() == 1,
    )
    .await;
    assert!(answers(&second, of_friend).await);

    shared.shutdown().await;
}

#[tokio::test]
async fn a_shared_relay_needs_only_its_key_and_keeps_its_record_until_its_address_changes() {
    let world = World::new("shared-record");
    let vps = machine(&world, "vps");
    let port = free_port();

    let first = shared_at(&vps, port, 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    first.shutdown().await;
    let again = shared_at(&vps, port, 16).await;
    let kept = vps.own_relay_record().unwrap().unwrap();
    again.shutdown().await;
    let other_port = free_port();
    let moved = shared_at(&vps, other_port, 16).await;
    let newer = vps.own_relay_record().unwrap().unwrap();
    moved.shutdown().await;

    assert_eq!(record.relay(), secret(7).public());
    assert_eq!(
        record.addresses(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );
    assert_eq!(kept, record);
    assert!(newer.seq() > record.seq());
    assert_eq!(
        newer.addresses(),
        [SocketAddr::from((Ipv4Addr::LOCALHOST, other_port))]
    );
    assert!(vps.relay_lists().unwrap().is_none());
    assert!(!vps.proof_file().exists() && !vps.key_file.exists());
}

#[tokio::test]
async fn a_shared_relay_serves_devices_of_two_persons_up_to_its_places_and_no_key_more() {
    let (ann, ben) = (World::new("shared-ann"), World::new("shared-ben"));
    let vps = machine(&ann, "vps");
    let shared = shared_at(&vps, free_port(), 2).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let of_ann = ann.known(&ann.list(&[7]), std::slice::from_ref(&record));
    let of_ben = ben.known(&ben.list(&[7]), std::slice::from_ref(&record));
    let first = through_the_relay(&ann, &ann.device("desk"), &of_ann).await;
    let second = through_the_relay(&ben, &ben.device("desk"), &of_ben).await;
    until("the relay did not serve the two devices", || {
        shared.serves(first.id()) && shared.serves(second.id())
    })
    .await;
    let full = Some(SharedStatus {
        connected: 2,
        places: 2,
    });
    until("the status did not count the two node keys", || {
        shared.status().shared == full
    })
    .await;
    assert_eq!(vps.relay_status().unwrap().unwrap().shared, full);

    let phone = ben.device("phone");
    let config = phone.config(Discovery::OwnRelays, of_ben.clone());
    let third = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay did not refuse the third key", || {
        shared.refused(third.id())
    })
    .await;
    assert!(!shared.serves(third.id()));

    first.close().await;
    until("the third key got no place after a device left", || {
        shared.serves(third.id())
    })
    .await;
    assert!(shared.serves(second.id()));
    shared.shutdown().await;
}

#[tokio::test]
async fn the_endpoint_of_a_shared_relay_answers_an_invite_and_takes_no_pack_and_no_report() {
    let world = World::new("shared-desk");
    let vps = machine(&world, "vps");
    let port = free_port();
    let shared = shared_at(&vps, port, 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let known = world.known(&world.list(&[7]), std::slice::from_ref(&record));
    let node = through_the_relay(&world, &world.device("desk"), &known).await;
    let pack = world.store.relay_pack(Some(&pass())).unwrap();
    let report = crate::sync::reach::Report {
        relay: secret(7).public(),
        record: record.seq(),
        address: SocketAddr::from(([203, 0, 113, 7], port)),
    };
    let tell = async |kind: u8, payload: Vec<u8>| {
        let id = iroh::PublicKey::from_bytes(shared.key().as_bytes()).unwrap();
        let url = format!("https://127.0.0.1:{port}").parse().unwrap();
        let desk = iroh::EndpointAddr::new(id).with_relay_url(url);
        control::tell(node.endpoint(), desk, kind, &payload, LIMIT).await
    };

    let guest = Guest::of("token", now() + 60).to_bytes().to_vec();
    assert_eq!(tell(control::GUEST, guest).await, Some(control::TAKEN));
    assert_eq!(
        tell(control::GUEST, vec![1, 2, 3]).await,
        Some(control::REFUSED)
    );
    assert_eq!(
        tell(control::PACK, pack.to_bytes()).await,
        Some(control::REFUSED)
    );
    assert_eq!(
        tell(control::REACH, report.to_bytes()).await,
        Some(control::REFUSED)
    );

    assert!(shared.guest_ends().is_empty());
    assert!(vps.relay_lists().unwrap().is_none());
    shared.shutdown().await;
}

fn hex(record: &AddressRecord) -> String {
    data_encoding::HEXLOWER.encode(&record.to_canonical_bytes())
}

#[test]
fn the_three_values_of_a_build_must_fit_each_other() {
    let at: SocketAddr = "203.0.113.7:7842".parse().unwrap();
    let record = AddressRecord::sign(&secret(7), 3, &[at]).unwrap();
    let key = secret(7).public().to_string();
    let other = AddressRecord::sign(&secret(8), 3, &[at]).unwrap();
    let mut damaged = hex(&record);
    damaged.replace_range(80..82, if &damaged[80..82] == "00" { "01" } else { "00" });
    let refused = |key: &str, address: &str, record: &str| {
        let error = SharedRelay::from_build(key, address, record).unwrap_err();
        assert!(matches!(error, Error::InvalidSharedRelay(_)), "{error}");
        error.to_string()
    };

    let relay = SharedRelay::from_build(&key, "203.0.113.7:7842\n", &hex(&record)).unwrap();

    assert_eq!((relay.key(), relay.record()), (secret(7).public(), &record));
    assert!(refused("tnr_no", "203.0.113.7:7842", &hex(&record)).contains("not a relay key"));
    assert!(refused(&key, "203.0.113.7", &hex(&record)).contains("not an address"));
    assert!(refused(&key, "203.0.113.8:7842", &hex(&record)).contains("does not name"));
    assert!(refused(&key, "203.0.113.7:7842", &hex(&other)).contains("another relay key"));
    assert!(refused(&key, "203.0.113.7:7842", &damaged).contains("not a valid address record"));
    assert!(refused(&key, "203.0.113.7:7842", "xyz").contains("not hexadecimal"));
}

#[test]
fn only_an_invite_that_names_the_key_of_the_shared_relay_is_an_invite_of_that_relay() {
    let at: SocketAddr = "203.0.113.7:7842".parse().unwrap();
    let elsewhere: SocketAddr = "198.51.100.9:7842".parse().unwrap();
    let record = AddressRecord::sign(&secret(7), 3, &[at]).unwrap();
    let key = secret(7).public().to_string();
    let relay = SharedRelay::from_build(&key, "203.0.113.7:7842", &hex(&record)).unwrap();
    let root = Identity::generate().id();
    let invite = || Invite::generate(root).unwrap();

    assert!(relay.is_named_by(&invite().with_relay(&secret(7).public(), at)));
    assert!(relay.is_named_by(&invite().with_relay(&secret(7).public(), elsewhere)));
    assert!(!relay.is_named_by(&invite().with_relay(&secret(8).public(), at)));
    assert!(!relay.is_named_by(&invite().with_local("192.168.1.7:7842".parse().unwrap())));
    assert!(!relay.is_named_by(&invite()));
}

#[test]
fn a_machine_with_root_keys_or_a_device_proof_cannot_run_a_shared_relay() {
    let world = World::new("shared-own-machine");
    let vps = machine(&world, "vps");
    let bare = RootStore::new(&vps.root_dir);
    assert!(vps.check_for_shared_relay(&bare).is_ok());

    let with_root = vps.check_for_shared_relay(&world.store).unwrap_err();
    std::fs::write(vps.proof_file(), b"x").unwrap();
    let with_proof = vps.check_for_shared_relay(&bare).unwrap_err();

    for error in [with_root, with_proof] {
        assert!(
            matches!(error, Error::SharedRelayNeedsOwnMachine),
            "{error}"
        );
        assert!(error.to_string().contains("a machine of its own"));
    }
}

#[test]
fn a_person_who_takes_the_shared_relay_gets_one_signed_list_and_a_node_on_that_relay() {
    let world = World::new("shared-plant");
    let locations = Locations {
        key_file: world.dir.file("node.key"),
        root_dir: world.dir.file("root"),
    };
    let node = Identity::load_or_create(&locations.key_file).unwrap().id();
    let name = "desk".parse().unwrap();
    world
        .store
        .own_device(node, &locations.proof_file(), name, TIME, Some(&pass()))
        .unwrap();
    let at: SocketAddr = "203.0.113.7:7842".parse().unwrap();
    let record = AddressRecord::sign(&secret(7), 3, &[at]).unwrap();
    let relay = SharedRelay::from_build(
        &secret(7).public().to_string(),
        "203.0.113.7:7842",
        &hex(&record),
    )
    .unwrap();
    let before = locations.own_relays().unwrap();

    locations
        .use_shared_relay(&world.store, &relay, node, Some(&pass()))
        .unwrap();
    locations
        .use_shared_relay(&world.store, &relay, node, None)
        .unwrap();

    let held = locations.own_relays().unwrap();
    assert!(!relay.is_used_by(&before) && relay.is_used_by(&held));
    assert_eq!(held.list().unwrap().version(), 1);
    assert_eq!(held.list().unwrap().keys(), [relay.key()]);
    assert_eq!(held.records(), [record]);
    let identity = Identity::load_or_create(&locations.key_file).unwrap();
    let config = locations
        .node_config(identity, Discovery::Public { relay: None })
        .unwrap();
    assert!(matches!(config.discovery, Discovery::OwnRelays));
}

async fn rings(calls: &mut crate::call::Calls) -> crate::call::Call {
    let request = tokio::time::timeout(LIMIT, calls.next()).await.unwrap();
    request.unwrap().accept().await.unwrap()
}

#[tokio::test]
async fn two_persons_on_one_shared_relay_become_friends_ping_and_call_on_a_direct_path() {
    let (ann, ben) = (World::new("shared-two-ann"), World::new("shared-two-ben"));
    let vps = machine(&ann, "vps");
    let shared = shared_at(&vps, free_port(), 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let start = async |world: &World| {
        let known = world.known(&world.list(&[7]), std::slice::from_ref(&record));
        let device = world.device("desk");
        let mut config = device.config(Discovery::OwnRelays, known);
        config.shared_relay = Some(shared.key());
        config.friends_dir = Some(world.dir.file("friends"));
        let node = Node::bind(config).await.unwrap();
        online(&node).await;
        node
    };
    let (first, second) = (start(&ann).await, start(&ben).await);

    let (of_ben, of_ann) = befriend_through_the_relay(&first, &second).await;

    assert_eq!(first.own_relay_state(), Some(OwnRelayState::SharedOnline));
    assert!(answers(&first, of_ben).await && answers(&second, of_ann).await);
    let mut calls = second.calls();
    let both = async { tokio::join!(first.call(of_ben), rings(&mut calls)) };
    let (made, mut taken) = tokio::time::timeout(LIMIT, both).await.unwrap();
    let made = made.unwrap().unwrap();
    made.sender().send(b"frame").unwrap();
    let heard = tokio::time::timeout(LIMIT, taken.recv()).await.unwrap();
    assert_eq!(heard, Some((0, b"frame".to_vec())));
    until("the call found no direct path", || {
        matches!(made.route(), Some(Route::Direct(_)))
    })
    .await;
    shared.shutdown().await;
}

#[tokio::test]
async fn a_call_with_no_direct_path_goes_through_the_shared_relay_far_below_its_limit() {
    const FRAME: [u8; 40] = [7; 40];
    const SECONDS: u64 = 4;
    let (ann, ben) = (World::new("shared-load-ann"), World::new("shared-load-ben"));
    let vps = machine(&ann, "vps");
    let shared = shared_at(&vps, free_port(), 16).await;
    let relay_at = SocketAddr::from((Ipv4Addr::LOCALHOST, shared.port()));
    let (door_of_ann, door_of_ben) = (Forwarder::to(relay_at), Forwarder::to(relay_at));
    let start = async |world: &World, door: &Forwarder| {
        let record = AddressRecord::sign(&secret(7), 1, &[door.address]).unwrap();
        let known = world.known(&world.list(&[7]), &[record]);
        through_the_relay(world, &world.device("desk"), &known).await
    };
    let first = start(&ann, &door_of_ann).await;
    let second = start(&ben, &door_of_ben).await;
    let (of_ben, _) = befriend_through_the_relay(&first, &second).await;
    let mut calls = second.calls();
    let both = async { tokio::join!(first.call(of_ben), rings(&mut calls)) };
    let (made, mut taken) = tokio::time::timeout(LIMIT, both).await.unwrap();
    let mut made = made.unwrap().unwrap();
    let (to_ben, to_ann) = (made.sender(), taken.sender());

    let (sent_before, received_before) = door_of_ann.bytes();
    let started = std::time::Instant::now();
    let speaking = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(10));
        for _ in 0..SECONDS * 100 {
            tick.tick().await;
            to_ben.send(&FRAME).unwrap();
            to_ann.send(&FRAME).unwrap();
        }
    };
    let hearing = async |call: &mut crate::call::Call| {
        let mut heard = 0u64;
        while heard < SECONDS * 95 {
            match tokio::time::timeout(LIMIT, call.recv()).await {
                Ok(Some((_, frame))) if frame == FRAME => heard += 1,
                other => panic!("the sound stopped after {heard} frames: {other:?}"),
            }
        }
        heard
    };
    let (_, at_ann, at_ben) = tokio::join!(speaking, hearing(&mut made), hearing(&mut taken));
    let seconds = started.elapsed().as_secs_f64();
    let (sent, received) = door_of_ann.bytes();

    let up = (sent - sent_before) as f64 / seconds;
    let down = (received - received_before) as f64 / seconds;
    eprintln!(
        "one call through the relay: one side sends {up:.0} bytes in a second to the relay and gets {down:.0}; the limit for one node key is {SHARED_CLIENT_BYTES_PER_SECOND}"
    );
    assert!(at_ann >= SECONDS * 95 && at_ben >= SECONDS * 95);
    assert!(matches!(made.route(), Some(Route::Relay(_))));
    assert!(
        up > 4000.0 && up < f64::from(SHARED_CLIENT_BYTES_PER_SECOND) / 4.0,
        "{up}"
    );
    shared.shutdown().await;
}

#[test]
fn no_sentence_of_a_node_on_the_shared_relay_says_that_the_relay_is_its_own() {
    let shared = [
        OwnRelayState::SharedOnline.explain(),
        OwnRelayState::SharedUnreachable.explain(),
        SharedRelay::NOTICE,
        SharedRelay::NOT_USED,
        SharedRelay::NO_PUBLIC_RELAY,
    ];
    let both = [
        OwnRelayState::Unreachable.explain().to_string(),
        Error::OwnRelayUnreachable.to_string(),
        crate::invite::Invite::LOCAL_ONLY.to_string(),
        OwnRelays::NOT_TAKEN.to_string(),
    ];

    for sentence in shared {
        assert!(
            sentence.contains("the relay of The Net project"),
            "{sentence}"
        );
        assert!(!sentence.contains("own relay"), "{sentence}");
    }
    for sentence in both {
        assert!(!sentence.contains("your own relay"), "{sentence}");
        assert!(!sentence.contains("your relay"), "{sentence}");
    }
    assert_eq!(
        OwnRelayState::Online.explain(),
        "This device is online through your own relay."
    );
}

#[tokio::test]
async fn the_root_machine_brings_its_lists_to_a_relay_only_if_the_relay_is_not_the_shared_one() {
    let world = World::new("shared-no-pack");
    let vps = machine(&world, "vps");
    let shared = shared_at(&vps, free_port(), 16).await;
    let record = vps.own_relay_record().unwrap().unwrap();
    let known = world.known(&world.list(&[7]), std::slice::from_ref(&record));
    let (desk, laptop) = (world.device("desk"), world.device("laptop"));
    world.store.relay_pack(Some(&pass())).unwrap();
    let on_the_root_machine = |device: &Device, shared_relay| {
        let mut config = device.config(Discovery::OwnRelays, known.clone());
        config.registry_dir = Some(world.dir.file("root"));
        config.shared_relay = shared_relay;
        Node::bind_adjusted(config, relay_only())
    };
    let refused = |event: &crate::event::NetEvent| {
        matches!(event, crate::event::NetEvent::RelayRefusedLists { .. })
    };

    let unaware = on_the_root_machine(&desk, None).await.unwrap();
    let mut events = unaware.events();
    let started = std::time::Instant::now();
    super::net_tests::event(&mut events, refused).await;
    let took = started.elapsed();
    unaware.close().await;

    let aware = on_the_root_machine(&laptop, Some(shared.key()))
        .await
        .unwrap();
    let mut events = aware.events();
    online(&aware).await;
    let nothing = tokio::time::timeout(took * 3, async {
        while let Some(event) = events.next().await {
            if refused(&event) {
                return;
            }
        }
    })
    .await;

    assert!(
        nothing.is_err(),
        "the node brought a pack to the shared relay"
    );
    shared.shutdown().await;
}
