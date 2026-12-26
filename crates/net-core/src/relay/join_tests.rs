use std::{
    cell::Cell,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::Path,
    time::Duration,
};

use super::{
    AddressRecord, OwnRelayState, OwnRelays,
    net::InvitePlaces,
    net_tests::{Device, LIMIT, TIME, World, online, pass, until},
    testing::{TestRelay, relay_key, secret},
};
use crate::{
    config::{Discovery, NodeConfig},
    device_cert::DeviceRole,
    device_proof::DeviceProof,
    error::Error,
    event::NetEvent,
    identity::Identity,
    invite::{Invite, pin_of},
    node::{Adjust, Node},
    pair::{Hosting, PairFailure},
    root_store::RootStore,
};

pub(super) fn relay_only() -> Adjust {
    Box::new(|builder| builder.clear_ip_transports())
}

pub(super) fn hosted(node: &Node, root: &Path) -> Hosting {
    let root = root.to_path_buf();
    node.host_invite(
        DeviceRole::Full,
        |_| Ok(()),
        move |node, role, name| {
            RootStore::cheap(&root).issue_device(node, role, name, TIME, Some(&pass()))
        },
        |_| Ok(()),
    )
    .unwrap()
}

pub(super) fn new_device(world: &World, name: &str, invites: &[Invite]) -> NodeConfig {
    NodeConfig {
        identity: Identity::load_or_create(&world.dir.file(&format!("{name}.key"))).unwrap(),
        discovery: Discovery::OwnRelays,
        port: None,
        proof: None,
        revocation: None,
        revocation_file: None,
        proof_file: Some(world.dir.file(&format!("{name}.proof"))),
        bundle: None,
        bundle_file: None,
        share_file: None,
        pending_shares: None,
        registry_dir: None,
        relays: OwnRelays::default(),
        relays_files: Some(world.files(name)),
        places: InvitePlaces::of(invites),
        running_file: None,
        own_relay: None,
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    }
}

pub(super) async fn join(
    hosting: &mut Hosting,
    new: &Node,
    invite: &Invite,
) -> crate::error::Result<DeviceProof> {
    let shown = Cell::new(None);
    let joining = new.join(invite, "tablet".parse().unwrap(), |code| {
        shown.set(Some(code))
    });
    let approving = async {
        let request = hosting.request().await?;
        let code = request.code();
        request.approve("tablet".parse().unwrap());
        Ok::<_, PairFailure>(code)
    };
    let (joined, code) = tokio::join!(joining, approving);
    if let (Ok(_), Ok(code)) = (&joined, code) {
        assert_eq!(shown.get(), Some(code));
    }
    joined
}

pub(super) fn copy(invite: &Invite) -> Invite {
    Invite::parse(&invite.to_text()).unwrap()
}

#[tokio::test]
async fn a_new_device_joins_through_the_relay_of_the_invite_and_gets_the_list() {
    let world = World::new("join-relay");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(4)]);
    let laptop = world.device("laptop");
    let host = Node::bind_adjusted(
        laptop.config(Discovery::OwnRelays, known.clone()),
        relay_only(),
    )
    .await
    .unwrap();
    online(&host).await;

    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    assert_eq!(invite.relay(), Some((pin_of(&relay.key()), relay.address)));
    assert_eq!(invite.local(), None);
    assert!(!invite.is_local_only());
    relay.admit_only(&[host.id()], Some(invite.guest_token().as_str()));

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let own = new.id();
    assert_eq!(new.own_relay_state(), Some(OwnRelayState::Unreachable));

    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert_eq!(proof.cert().node(), own);
    assert_eq!(relay.guest(), Some(own.endpoint_id()));
    assert!(relay.saw(own) && !relay.refused(own));
    assert_eq!(new.own_relays(), known);
    let files = world.files("tablet");
    let stored = OwnRelays::load(&files.0, &files.1, proof.log()).unwrap();
    assert_eq!(stored, known);
    assert!(stored.is_usable());
    assert_eq!(
        DeviceProof::load(&world.dir.file("tablet.proof")).unwrap(),
        proof
    );
    new.close().await;

    relay.admit_only(&[host.id(), own], None);
    let tablet = Device {
        key_file: world.dir.file("tablet.key"),
        proof,
    };
    let paired = Node::bind_adjusted(tablet.config(Discovery::OwnRelays, stored), relay_only())
        .await
        .unwrap();
    online(&paired).await;
    let mut conn = tokio::time::timeout(LIMIT, paired.dial(host.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
}

#[tokio::test]
async fn a_relay_admits_one_guest_and_only_with_the_token_of_the_invite() {
    let world = World::new("join-token");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let host = Node::bind_adjusted(
        world.device("laptop").config(Discovery::OwnRelays, known),
        relay_only(),
    )
    .await
    .unwrap();
    online(&host).await;
    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    relay.admit_only(&[host.id()], Some(invite.guest_token().as_str()));

    let other = Invite::with_secret(invite.root(), [3; 18]).with_relay(&relay.key(), relay.address);
    let config = new_device(&world, "thief", std::slice::from_ref(&other));
    let thief = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay refused the node without the token", || {
        relay.refused(thief.id())
    })
    .await;
    assert_eq!(relay.guest(), None);
    thief.close().await;

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay admitted the guest", || {
        relay.guest() == Some(new.id().endpoint_id())
    })
    .await;

    let config = new_device(&world, "second", std::slice::from_ref(&invite));
    let second = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay refused a second key with the same token", || {
        relay.refused(second.id())
    })
    .await;
    assert!(!relay.saw(second.id()));

    join(&mut hosting, &new, &invite).await.unwrap();
}

#[tokio::test]
async fn a_new_device_does_not_trust_a_relay_with_another_key_at_the_address_of_the_invite() {
    let world = World::new("join-impostor");
    let impostor = TestRelay::spawn(8).await;
    let host = world.device("laptop").proof.cert().node();
    let invite = Invite::generate(host)
        .unwrap()
        .with_relay(&relay_key(7), impostor.address);
    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();

    let failed = new.join(&invite, "tablet".parse().unwrap(), |_| {}).await;

    assert!(matches!(
        failed,
        Err(Error::PairFailed(PairFailure::NoConnection))
    ));
    assert_eq!(impostor.visitors(), 0);
    assert_eq!(new.own_relay_state(), Some(OwnRelayState::Unreachable));
}

fn loopback(node: &Node) -> SocketAddrV4 {
    let port = node
        .endpoint()
        .bound_sockets()
        .into_iter()
        .find_map(|socket| match socket {
            SocketAddr::V4(socket) => Some(socket.port()),
            SocketAddr::V6(_) => None,
        })
        .unwrap();
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

#[tokio::test]
async fn a_new_device_joins_over_the_local_address_while_the_relay_is_down() {
    let world = World::new("join-local");
    let mut relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let host = world.device("laptop").on_own_relays(known.clone()).await;
    online(&host).await;
    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite()).with_local(loopback(&host));
    assert!(invite.relay().is_some());
    relay.stop().await;

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind(config).await.unwrap();
    let started = std::time::Instant::now();

    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert!(started.elapsed() < Duration::from_secs(8));
    assert_eq!(proof.cert().node(), new.id());
    assert_eq!(relay.visits(new.id()), 0);
    assert_eq!(new.own_relays(), known);
    assert_eq!(new.own_relay_state(), Some(OwnRelayState::Unreachable));
}

#[tokio::test]
async fn an_invite_with_only_a_local_address_is_enough_to_join() {
    let world = World::new("join-local-only");
    let mut relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let host = world.device("laptop").on_own_relays(known).await;
    online(&host).await;
    let mut hosting = hosted(&host, &world.dir.file("root"));
    let shown = hosting.invite();
    let invite = Invite::with_secret(shown.root(), *shown.secret()).with_local(loopback(&host));
    assert!(invite.is_local_only());
    assert!(Invite::LOCAL_ONLY.contains("same local network"));
    relay.stop().await;

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind(config).await.unwrap();

    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert_eq!(proof.cert().node(), new.id());
}

#[tokio::test]
async fn a_host_whose_relay_is_down_gives_an_invite_only_with_a_local_address() {
    let world = World::new("join-host-down");
    let mut relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    relay.stop().await;
    let laptop = world.device("laptop");
    let host = laptop.on_own_relays(known.clone()).await;
    until("the host knows that its relay is down", || {
        host.own_relay_state() == Some(OwnRelayState::Unreachable)
    })
    .await;
    let expected = crate::pair::local_part(crate::pair::routed(), &host.endpoint().bound_sockets());

    let hosting = host.host_invite(
        DeviceRole::Full,
        |_| Ok(()),
        |_, _, _| Err(Error::OwnRelayUnreachable),
        |_| Ok(()),
    );

    match (expected, hosting) {
        (Some(local), Ok(hosting)) => {
            assert!(hosting.invite().is_local_only());
            assert_eq!(hosting.invite().local(), Some(local));
            assert!(local.ip().is_private());
        }
        (None, Err(Error::OwnRelayUnreachable)) => {}
        (expected, hosting) => panic!("{expected:?} {:?}", hosting.map(|_| ())),
    }
    host.close().await;

    let blind = Node::bind_adjusted(laptop.config(Discovery::OwnRelays, known), relay_only())
        .await
        .unwrap();
    until(
        "the node without sockets knows that its relay is down",
        || blind.own_relay_state() == Some(OwnRelayState::Unreachable),
    )
    .await;
    assert!(matches!(
        blind.host_recovery().map(|_| ()),
        Err(Error::OwnRelayUnreachable)
    ));
}

#[tokio::test]
async fn a_new_machine_gets_the_recovery_kit_of_a_helper_through_its_relay() {
    let world = World::new("join-recover");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(2)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let first = Node::bind_adjusted(
        laptop.config(Discovery::OwnRelays, known.clone()),
        relay_only(),
    )
    .await
    .unwrap();
    let second = Node::bind_adjusted(phone.config(Discovery::OwnRelays, known), relay_only())
        .await
        .unwrap();
    online(&first).await;
    online(&second).await;
    let (mut one, mut two) = (
        first.host_recovery().unwrap(),
        second.host_recovery().unwrap(),
    );
    let invites = [copy(one.invite()), copy(two.invite())];
    relay.admit_only(
        &[first.id(), second.id()],
        Some(invites[0].guest_token().as_str()),
    );

    let config = new_device(&world, "new", &invites);
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();

    for (hosting, invite) in [(&mut one, &invites[0]), (&mut two, &invites[1])] {
        let asking = new.recover(invite, |_| {});
        let approving = async { hosting.request().await.unwrap().approve() };
        let (kit, ()) = tokio::join!(asking, approving);
        let kit = kit.unwrap();
        assert_eq!(kit.helper(), invite.root());
        assert_eq!(kit.records, [relay.record(2)]);
        assert!(kit.relays.is_some());
    }
    assert_eq!(relay.visits(new.id()), 1);
    assert_eq!(relay.guest(), Some(new.id().endpoint_id()));
}

#[test]
fn the_local_address_of_an_invite_is_the_private_address_of_the_default_route() {
    use std::net::IpAddr;

    use crate::pair::local_part;

    let ip = |text: &str| -> Option<IpAddr> { Some(text.parse().unwrap()) };
    let bound: Vec<SocketAddr> = vec![
        "[::]:40001".parse().unwrap(),
        "0.0.0.0:40000".parse().unwrap(),
    ];
    let at = |text: &str| -> Option<SocketAddrV4> { Some(text.parse().unwrap()) };

    assert_eq!(
        local_part(ip("192.168.1.5"), &bound),
        at("192.168.1.5:40000")
    );
    assert_eq!(local_part(ip("10.8.0.2"), &bound), at("10.8.0.2:40000"));
    assert_eq!(local_part(ip("172.17.0.1"), &bound), at("172.17.0.1:40000"));
    for not_private in [
        "203.0.113.9",
        "127.0.0.1",
        "169.254.3.4",
        "100.64.0.7",
        "fd00::1",
    ] {
        assert_eq!(local_part(ip(not_private), &bound), None, "{not_private}");
    }
    assert_eq!(local_part(None, &bound), None);
    assert_eq!(local_part(ip("192.168.1.5"), &bound[..1]), None);
    assert_eq!(local_part(ip("192.168.1.5"), &[]), None);
}

#[test]
fn the_config_of_a_new_device_follows_the_places_of_its_invites() {
    use crate::Locations;

    let world = World::new("join-config");
    let locations = Locations {
        key_file: world.dir.file("new.key"),
        root_dir: world.dir.file("new-root"),
    };
    let host = world.device("laptop").proof.cert().node();
    let discovery = |invites: &[Invite]| {
        let identity = Identity::load_or_create(&locations.key_file).unwrap();
        let config = locations
            .node_config_for_join(identity, Discovery::Public { relay: None }, invites)
            .unwrap();
        (config.discovery, config.places.is_empty())
    };
    let plain = || Invite::generate(host).unwrap();
    let local: SocketAddrV4 = "192.168.1.5:40000".parse().unwrap();

    assert!(matches!(discovery(&[]), (Discovery::Off, true)));
    assert!(matches!(discovery(&[plain()]), (Discovery::Off, true)));
    assert!(matches!(
        discovery(&[plain().with_local(local)]),
        (Discovery::OwnRelays, false)
    ));
    let through_relay = plain().with_relay(&relay_key(7), "203.0.113.7:443".parse().unwrap());
    assert!(matches!(
        discovery(&[plain(), through_relay]),
        (Discovery::OwnRelays, false)
    ));

    locations
        .set_public_services(crate::PublicServices::On)
        .unwrap();
    assert!(matches!(
        discovery(&[plain()]),
        (Discovery::Public { .. }, true)
    ));
    assert!(matches!(
        discovery(&[plain().with_local(local)]),
        (Discovery::OwnRelays, false)
    ));
    let places = InvitePlaces::of(&[plain().with_local(local)]);
    let debug = format!("{places:?}");
    assert!(debug.contains(&host.to_string()) || debug.contains("roots"));
    assert!(!debug.contains(plain().guest_token().as_str()));
}

#[tokio::test]
async fn a_pairing_that_brings_no_relay_list_says_so_with_an_event() {
    let world = World::new("join-no-list");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let host = Node::bind_adjusted(
        world.device("laptop").config(Discovery::OwnRelays, known),
        relay_only(),
    )
    .await
    .unwrap();
    online(&host).await;
    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    host.relays().forget();

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let mut events = new.events();

    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert_eq!(proof.cert().node(), new.id());
    assert!(!new.own_relays().is_usable());
    let told = super::net_tests::event(&mut events, |event| {
        matches!(event, NetEvent::RelayListNotTaken { .. })
    })
    .await;
    assert_eq!(told, NetEvent::RelayListNotTaken { peer: host.id() });
    assert!(OwnRelays::NOT_TAKEN.contains("did not get the relay list"));
    assert!(!world.files("tablet").0.exists());
}

#[tokio::test]
async fn a_pairing_that_brings_the_relay_list_raises_no_such_event() {
    let world = World::new("join-with-list");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let host = Node::bind_adjusted(
        world.device("laptop").config(Discovery::OwnRelays, known),
        relay_only(),
    )
    .await
    .unwrap();
    online(&host).await;
    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let mut events = new.events();

    join(&mut hosting, &new, &invite).await.unwrap();
    new.close().await;

    while let Some(event) = events.next().await {
        assert!(
            !matches!(event, NetEvent::RelayListNotTaken { .. }),
            "{event:?}"
        );
    }
}

#[test]
fn the_relay_part_takes_255_records_and_refuses_one_more() {
    use crate::sync::relays::{TOO_LARGE, encode};

    let record =
        AddressRecord::sign(&secret(7), 1, &["203.0.113.7:7842".parse().unwrap()]).unwrap();
    let most = vec![record.clone(); 255];
    let above = vec![record; 256];

    assert_eq!(encode(None, &most).unwrap()[..3], [0, 0, 255]);
    assert_eq!(encode(None, &above), Err(TOO_LARGE));
}

#[test]
fn a_damaged_relay_part_of_the_answer_leaves_the_device_without_a_list() {
    use crate::{pair::took_relays, relay::net::Relays, sync::relays::encode};

    let world = World::new("join-damaged-part");
    let list = world.list(&[7]);
    let record =
        AddressRecord::sign(&secret(7), 1, &["203.0.113.7:7842".parse().unwrap()]).unwrap();
    let log = world.store.key_log().unwrap();
    let good = encode(Some(&list), std::slice::from_ref(&record)).unwrap();
    let fresh = || {
        Relays::new(
            OwnRelays::default(),
            None,
            (true, None),
            InvitePlaces::default(),
        )
    };

    assert!(took_relays(&fresh(), Some(good.clone()), &log));
    assert!(!took_relays(&fresh(), None, &log));
    assert!(!took_relays(&fresh(), Some(Vec::new()), &log));
    assert!(!took_relays(
        &fresh(),
        Some(good[..good.len() - 1].to_vec()),
        &log
    ));
    let mut flipped = good.clone();
    flipped[40] ^= 1;
    assert!(!took_relays(&fresh(), Some(flipped), &log));
    assert!(!took_relays(
        &fresh(),
        Some(encode(Some(&list), &[]).unwrap()),
        &log
    ));
    assert!(!took_relays(
        &fresh(),
        Some(encode(None, &[record]).unwrap()),
        &log
    ));

    let other = World::new("join-damaged-other");
    let foreign = encode(Some(&other.list(&[7])), &[]).unwrap();
    assert!(!took_relays(&fresh(), Some(foreign), &log));
}

fn with_marker(mut config: NodeConfig, world: &World) -> NodeConfig {
    config.running_file = Some(world.dir.file("laptop.running"));
    config
}

async fn next_pause(events: &mut crate::event::Events) -> NetEvent {
    super::net_tests::event(events, |event| {
        matches!(event, NetEvent::NodePaused | NetEvent::NodeResumed)
    })
    .await
}

#[tokio::test]
async fn a_node_is_paused_while_a_later_process_with_its_key_runs_and_says_so() {
    let world = World::new("pause-events");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let config = || with_marker(laptop.config(Discovery::OwnRelays, known.clone()), &world);
    let first = Node::bind_adjusted(config(), relay_only()).await.unwrap();
    let mut events = first.events();
    online(&first).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!first.is_paused());
    let unknown = phone.proof.cert().node();
    let offline = first.probe(&[unknown], Duration::from_secs(2)).await;
    assert!(matches!(
        offline[0].status(),
        crate::ProbeStatus::Offline(_)
    ));

    let second = Node::bind_adjusted(config(), relay_only()).await.unwrap();
    assert_eq!(next_pause(&mut events).await, NetEvent::NodePaused);
    assert!(first.is_paused() && !second.is_paused());
    super::net_tests::until("the paused node left its relay", || {
        first.own_relay_state() == Some(crate::OwnRelayState::Unreachable)
    })
    .await;
    online(&second).await;
    assert_eq!(
        first.own_relay_state(),
        Some(crate::OwnRelayState::Unreachable)
    );
    assert!(Node::PAUSED.starts_with("Another command of The Net is using this device."));

    let paused = first.probe(&[unknown], Duration::from_secs(2)).await;
    assert_eq!(*paused[0].status(), crate::ProbeStatus::Paused);
    assert!(paused[0].status().explain().starts_with("Not checked"));
    let by_second = second.probe(&[unknown], Duration::from_secs(2)).await;
    assert!(matches!(
        by_second[0].status(),
        crate::ProbeStatus::Offline(_)
    ));

    second.close().await;
    assert_eq!(next_pause(&mut events).await, NetEvent::NodeResumed);
    assert!(!first.is_paused());
    online(&first).await;
    let files: Vec<_> = std::fs::read_dir(world.dir.file("x").parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("laptop.running"))
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    first.close().await;
    assert!(
        !std::fs::read_dir(world.dir.file("x").parent().unwrap())
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("laptop.running")
            })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_node_has_left_no_marker_when_its_close_returns() {
    let world = World::new("pause-closed");
    let directory = crate::config::LocalDirectory::new();
    let laptop = world.device("laptop");
    let config = super::net_tests::local(&laptop, &directory, OwnRelays::default());
    let node = Node::bind(with_marker(config, &world)).await.unwrap();
    let markers = || {
        std::fs::read_dir(world.dir.file("laptop.running").parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains(".running."))
            .count()
    };
    assert_eq!(markers(), 1);

    node.close().await;

    assert_eq!(markers(), 0);
}

#[tokio::test]
async fn a_node_without_a_marker_file_is_never_paused() {
    let world = World::new("pause-none");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let laptop = world.device("laptop");
    let first = laptop.relay_only(known.clone()).await;
    let _second = laptop.relay_only(known).await;

    tokio::time::sleep(Duration::from_millis(400)).await;

    assert!(!first.is_paused());
}

#[tokio::test]
async fn an_invite_of_a_second_process_works_for_its_whole_life_beside_a_paused_node() {
    let world = World::new("pause-invite");
    let relay = TestRelay::spawn(7).await;
    let known = world.known(&world.list(&[7]), &[relay.record(1)]);
    let laptop = world.device("laptop");
    let config = || with_marker(laptop.config(Discovery::OwnRelays, known.clone()), &world);
    let serving = Node::bind_adjusted(config(), relay_only()).await.unwrap();
    let mut events = serving.events();
    online(&serving).await;

    let inviting = Node::bind_adjusted(config(), relay_only()).await.unwrap();
    online(&inviting).await;
    assert_eq!(next_pause(&mut events).await, NetEvent::NodePaused);
    let life = Duration::from_secs(6);
    let root = world.dir.file("root");
    let mut hosting = inviting
        .host_invite_for(life, DeviceRole::Full, move |node, role, name| {
            RootStore::cheap(&root).issue_device(node, role, name, TIME, Some(&pass()))
        })
        .unwrap();
    let invite = copy(hosting.invite());
    super::net_tests::until("both nodes of the key are connected to the relay", || {
        relay.visits(serving.id()) == 2
    })
    .await;
    let visits = relay.visits(serving.id());

    tokio::time::sleep(life - Duration::from_millis(1500)).await;
    assert!(serving.is_paused());
    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert_eq!(proof.cert().node(), new.id());
    assert_eq!(relay.visits(serving.id()), visits);
    drop(hosting);
    inviting.close().await;
    assert_eq!(next_pause(&mut events).await, NetEvent::NodeResumed);

    let tablet = Device {
        key_file: world.dir.file("tablet.key"),
        proof,
    };
    new.close().await;
    let paired = tablet.relay_only(new_relays(&world)).await;
    online(&paired).await;
    let mut conn = tokio::time::timeout(LIMIT, paired.dial(serving.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
}

fn new_relays(world: &World) -> OwnRelays {
    let files = world.files("tablet");
    let log = world.store.key_log().unwrap();
    OwnRelays::load(&files.0, &files.1, &log).unwrap()
}
