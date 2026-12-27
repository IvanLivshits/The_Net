use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    time::{Duration, Instant},
};

use iroh::Watcher;

use super::{
    AddressRecord, OwnRelayState, OwnRelays,
    admitted::RelayPack,
    control,
    guests::{Guest, now},
    join_tests::{copy, hosted, join, new_device, relay_only},
    net_tests::{
        Device, LIMIT, TIME, World, copy_dir, event, online, pass, rotated, send_relays, until,
    },
    publish::PortMapping,
    reach::{AddressSource, RelayReach, RelayStatus},
    server::{Admission, RelayServer, RelayServerConfig},
    testing::{TestRelay, free_port, relay_key, secret},
};
use crate::{
    config::Discovery,
    error::Error,
    event::{NetEvent, Route},
    id::NodeId,
    invite::Invite,
    locations::Locations,
    node::Node,
    pair::PairFailure,
    root_store::RootStore,
    sync::relays::encode,
};

async fn serve(world: &World, locations: Option<Locations>) -> RelayServer {
    RelayServer::spawn(RelayServerConfig {
        secret: secret(7),
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: free_port(),
        admission: Admission::Registry(world.store.clone()),
        locations,
        addresses: Vec::new(),
        mapping: PortMapping::Off,
        confirmed_for: RelayReach::CONFIRMED_FOR,
        places: super::server::MAX_CLIENTS,
    })
    .await
    .unwrap()
}

fn address(server: &RelayServer) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, server.port()))
}

fn known(world: &World, server: &RelayServer) -> OwnRelays {
    let record = AddressRecord::sign(&secret(7), 1, &[address(server)]).unwrap();
    world.known(&world.list(&[7]), &[record])
}

fn guest_invite(server: &RelayServer, root: NodeId, seed: u8) -> Invite {
    Invite::with_secret(root, [seed; 18]).with_relay(&server.key(), address(server))
}

async fn ping(from: &Node, to: &Node) -> crate::error::Result<()> {
    let mut conn = tokio::time::timeout(LIMIT, from.dial(to.id()))
        .await
        .map_err(|_| Error::OwnRelayUnreachable)??;
    conn.ping().await?;
    Ok(())
}

#[tokio::test]
async fn the_relay_serves_tls_on_its_key_with_one_port_number_and_plain_http_on_loopback() {
    let world = World::new("server-ports");
    let server = serve(&world, None).await;

    assert_eq!(server.key(), secret(7).public());
    assert_eq!(server.port(), server.quic_port());
    assert!(server.plain_http().unwrap().ip().is_loopback());
    let (at, own) = (address(&server), server.key());
    let answers = move |key| {
        tokio::task::spawn_blocking(move || super::tls::answers(at, key, Duration::from_secs(5)))
    };
    assert!(answers(own).await.unwrap());
    assert!(!answers(secret(8).public()).await.unwrap());
    assert_eq!(RelayServerConfig::DEFAULT_PORT, 7842);
    let default = RelayServerConfig::new(secret(7), world.store.clone());
    assert_eq!(
        (default.bind, default.port),
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 7842)
    );

    let busy = RelayServer::spawn(RelayServerConfig {
        secret: secret(7),
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: server.port(),
        admission: Admission::Registry(world.store.clone()),
        locations: None,
        addresses: Vec::new(),
        mapping: PortMapping::Off,
        confirmed_for: RelayReach::CONFIRMED_FOR,
        places: super::server::MAX_CLIENTS,
    })
    .await;
    assert!(matches!(busy, Err(Error::RelayStart(_))), "{busy:?}");
    server.shutdown().await;
}

#[tokio::test]
async fn the_relay_admits_the_devices_of_the_registry_and_refuses_each_other_key() {
    let world = World::new("server-admit");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let server = serve(&world, None).await;
    let known = known(&world, &server);
    let laptop = laptop.relay_only(known.clone()).await;
    let phone = phone.relay_only(known).await;
    online(&laptop).await;
    online(&phone).await;

    ping(&laptop, &phone).await.unwrap();
    assert!(server.serves(laptop.id()) && server.serves(phone.id()));

    let invite = guest_invite(&server, laptop.id(), 3);
    let config = new_device(&world, "stranger", std::slice::from_ref(&invite));
    let stranger = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until(
        "the relay refused the key that is not in the registry",
        || server.refused(stranger.id()),
    )
    .await;
    let failed = stranger.join(&invite, "x".parse().unwrap(), |_| {}).await;
    assert!(matches!(
        failed,
        Err(Error::PairFailed(PairFailure::NoConnection))
    ));
    assert!(!server.serves(stranger.id()));
    assert!(!server.refused(laptop.id()) && !server.refused(phone.id()));
    server.shutdown().await;
}

#[tokio::test]
async fn a_device_that_is_issued_while_the_relay_runs_is_admitted_at_once() {
    let world = World::new("server-new-member");
    let laptop = world.device("laptop");
    let server = serve(&world, None).await;
    let known = known(&world, &server);
    let laptop = laptop.relay_only(known.clone()).await;
    online(&laptop).await;

    let phone = world.device("phone").relay_only(known).await;
    online(&phone).await;

    ping(&phone, &laptop).await.unwrap();
    assert!(server.serves(phone.id()) && !server.refused(phone.id()));
    server.shutdown().await;
}

#[tokio::test]
async fn a_revoked_device_is_disconnected_and_does_not_come_back() {
    let world = World::new("server-revoke");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let server = serve(&world, None).await;
    let known = known(&world, &server);
    let laptop = laptop.relay_only(known.clone()).await;
    let phone = phone.relay_only(known).await;
    online(&laptop).await;
    online(&phone).await;
    ping(&laptop, &phone).await.unwrap();

    let revoked_at = Instant::now();
    world
        .store
        .revoke(phone.id(), laptop.id(), Some(&pass()))
        .unwrap();
    until("the relay disconnected the revoked device", || {
        !server.serves(phone.id())
    })
    .await;
    assert!(revoked_at.elapsed() < Duration::from_secs(10));

    until("the relay refused the revoked device", || {
        server.refused(phone.id())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!server.serves(phone.id()));
    assert!(server.serves(laptop.id()));
    server.shutdown().await;
}

#[tokio::test]
async fn a_guest_token_admits_one_key_until_its_invite_ends() {
    let world = World::new("server-guest");
    let laptop = world.device("laptop");
    let server = serve(&world, None).await;
    let root = laptop.proof.cert().node();
    let invite = guest_invite(&server, root, 3);
    let other = guest_invite(&server, root, 4);
    assert!(server.admit_until(&invite, now() + 3));

    let wrong = new_device(&world, "wrong", std::slice::from_ref(&other));
    let wrong = Node::bind_adjusted(wrong, relay_only()).await.unwrap();
    until("the relay refused a token that it does not hold", || {
        server.refused(wrong.id())
    })
    .await;

    let config = new_device(&world, "guest", std::slice::from_ref(&invite));
    let guest = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay admitted the guest", || server.serves(guest.id())).await;
    assert!(!server.refused(guest.id()));

    let config = new_device(&world, "second", std::slice::from_ref(&invite));
    let second = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay refused a second key with the token", || {
        server.refused(second.id())
    })
    .await;
    assert!(!server.serves(second.id()));

    until(
        "the relay disconnected the guest when the invite ended",
        || !server.serves(guest.id()),
    )
    .await;
    until("the relay refuses the guest after the invite", || {
        server.refused(guest.id())
    })
    .await;
    server.shutdown().await;
}

#[tokio::test]
async fn a_guest_stays_while_a_second_invite_of_the_same_relay_is_live() {
    let world = World::new("server-two-invites");
    let laptop = world.device("laptop");
    let server = serve(&world, None).await;
    let root = laptop.proof.cert().node();
    let invites = [
        guest_invite(&server, root, 3),
        guest_invite(&server, root, 4),
    ];
    let started = now();
    assert!(server.admit_until(&invites[0], started + 2));
    assert!(server.admit_until(&invites[1], started + 5));

    let config = new_device(&world, "guest", &invites);
    let guest = Node::bind_adjusted(config, relay_only()).await.unwrap();
    until("the relay admitted the guest", || server.serves(guest.id())).await;

    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert!(now() > started + 2 && server.serves(guest.id()));

    until(
        "the relay disconnected the guest after the last invite",
        || !server.serves(guest.id()),
    )
    .await;
    assert!(now() >= started + 5);
    server.shutdown().await;
}

#[tokio::test]
async fn a_relay_holds_a_limited_number_of_invites() {
    let world = World::new("server-many-invites");
    let server = serve(&world, None).await;
    let root = world.device("laptop").proof.cert().node();

    for seed in 0..super::server::MAX_GUESTS as u8 {
        assert!(server.admit_until(&guest_invite(&server, root, seed), now() + 60));
    }

    assert!(!server.admit_until(&guest_invite(&server, root, 200), now() + 60));
    assert!(server.admit_until(&guest_invite(&server, root, 0), now() + 60));
    assert!(server.admit_guest(&guest_invite(&server, root, 1)));
    server.shutdown().await;
}

#[tokio::test]
async fn two_devices_pair_through_the_relay_and_then_talk() {
    let world = World::new("server-pair");
    let base = world.dir.file("laptop.guest");
    let locations = Locations {
        key_file: world.dir.file("laptop.key"),
        root_dir: world.dir.file("root"),
    };
    let laptop = world.device("laptop");
    let server = serve(&world, Some(locations)).await;
    let known = known(&world, &server);
    let mut config = laptop.config(Discovery::OwnRelays, known.clone());
    config.own_relay = Some((server.key(), base));
    let host = Node::bind_adjusted(config, relay_only()).await.unwrap();
    online(&host).await;

    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    assert_eq!(invite.relay().map(|relay| relay.1), Some(address(&server)));
    host.announce_invite(hosting.invite()).await.unwrap();

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert!(!server.refused(new.id()));
    assert_eq!(new.own_relays(), known);
    new.close().await;
    let tablet = Device {
        key_file: world.dir.file("tablet.key"),
        proof,
    };
    let paired = tablet.relay_only(known).await;
    online(&paired).await;
    ping(&paired, &host).await.unwrap();
    ping(&host, &paired).await.unwrap();
    assert!(server.serves(paired.id()));
    let left: Vec<String> = std::fs::read_dir(world.dir.file("x").parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("laptop.guest"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    server.shutdown().await;
}

#[tokio::test]
async fn an_invite_is_not_announced_when_no_relay_process_takes_it() {
    let world = World::new("server-no-process");
    let laptop = world.device("laptop");
    let server = serve(&world, None).await;
    let known = known(&world, &server);
    let mut config = laptop.config(Discovery::OwnRelays, known.clone());
    config.own_relay = Some((server.key(), world.dir.file("laptop.guest")));
    let host = Node::bind_adjusted(config, relay_only()).await.unwrap();
    online(&host).await;
    let hosting = hosted(&host, &world.dir.file("root"));

    let refused = host.announce_invite(hosting.invite()).await;

    assert!(matches!(refused, Err(Error::RelayNotRunning)));
    let other_relay =
        Invite::with_secret(host.id(), [9; 18]).with_relay(&secret(8).public(), address(&server));
    host.announce_invite(&other_relay).await.unwrap();
    host.announce_invite(&Invite::with_secret(host.id(), [9; 18]))
        .await
        .unwrap();
    let plain = world.device("phone").relay_only(known).await;
    plain.announce_invite(hosting.invite()).await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn a_node_learns_its_udp_address_from_the_relay_and_finds_a_direct_path() {
    let world = World::new("server-qad");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let server = serve(&world, None).await;
    let known = known(&world, &server);
    let laptop = laptop.on_own_relays(known.clone()).await;
    let phone = phone.on_own_relays(known).await;
    online(&laptop).await;
    online(&phone).await;

    for node in [&laptop, &phone] {
        let mut report = node.endpoint().net_report();
        until("the relay answered the address discovery over UDP", || {
            report.get().is_some_and(|report| report.udp_v4)
        })
        .await;
    }

    let mut events = laptop.events();
    let mut conn = tokio::time::timeout(LIMIT, laptop.dial(phone.id()))
        .await
        .unwrap()
        .unwrap();
    conn.ping().await.unwrap();
    event(&mut events, |event| {
        matches!(
            event,
            NetEvent::RouteOpened {
                route: Route::Direct(_),
                ..
            }
        )
    })
    .await;
    server.shutdown().await;

    let old = World::new("server-no-qad");
    let relay = TestRelay::spawn(7).await;
    let known = old.known(&old.list(&[7]), &[relay.record(1)]);
    let without = old.device("laptop").on_own_relays(known).await;
    online(&without).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let report = without.endpoint().net_report().get();
    assert!(!report.is_some_and(|report| report.udp_v4));
    assert_eq!(without.own_relay_state(), Some(OwnRelayState::Online));
}

type Outside = Option<std::net::SocketAddrV4>;

struct Router {
    tcp: tokio::sync::watch::Sender<Outside>,
    udp: tokio::sync::watch::Sender<Outside>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<(&'static str, u16)>>>,
}

fn fake_router(tcp: Outside, udp: Outside, routed: Option<&str>) -> (Router, PortMapping) {
    let (tcp, tcp_seen) = tokio::sync::watch::channel(tcp);
    let (udp, udp_seen) = tokio::sync::watch::channel(udp);
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let fake = super::publish::FakeRouter {
        tcp: tcp_seen,
        udp: udp_seen,
        asked: asked.clone(),
        routed: routed.map(|ip| ip.parse().unwrap()),
        v6: None,
    };
    (Router { tcp, udp, asked }, PortMapping::Fake(fake))
}

fn machine(world: &World, name: &str) -> (Locations, Device) {
    let locations = Locations {
        key_file: world.dir.file(&format!("{name}.key")),
        root_dir: world.dir.file("root"),
    };
    let own = crate::Identity::load_or_create(&locations.key_file)
        .unwrap()
        .id();
    world
        .store
        .own_device(
            own,
            &locations.proof_file(),
            name.parse().unwrap(),
            super::net_tests::TIME,
            Some(&pass()),
        )
        .unwrap();
    world.list(&[7]);
    assert!(locations.seed_relays(&world.store, own).unwrap());
    let device = Device {
        key_file: locations.key_file.clone(),
        proof: crate::DeviceProof::load(&locations.proof_file()).unwrap(),
    };
    (locations, device)
}

async fn publishing(
    world: &World,
    locations: &Locations,
    addresses: &[SocketAddr],
    mapping: PortMapping,
    port: u16,
) -> RelayServer {
    RelayServer::spawn(RelayServerConfig {
        secret: secret(7),
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        admission: Admission::Registry(world.store.clone()),
        locations: Some(locations.clone()),
        addresses: addresses.to_vec(),
        mapping,
        confirmed_for: RelayReach::CONFIRMED_FOR,
        places: super::server::MAX_CLIENTS,
    })
    .await
    .unwrap()
}

fn record_of(locations: &Locations) -> AddressRecord {
    let relays = locations.own_relays().unwrap();
    relays
        .records()
        .iter()
        .find(|record| record.relay() == secret(7).public())
        .unwrap()
        .clone()
}

async fn status_with(
    server: &RelayServer,
    what: &str,
    wanted: impl Fn(&RelayStatus) -> bool,
) -> RelayStatus {
    until(what, || wanted(&server.status())).await;
    server.status()
}

async fn tell(from: &Node, to: &Node, report: crate::sync::reach::Report) -> Option<u8> {
    let _conn = tokio::time::timeout(LIMIT, from.dial(to.id()))
        .await
        .unwrap()
        .unwrap();
    from.tell_reach(to.id(), report).await
}

async fn looked(server: &RelayServer) {
    let from = server.passes();
    until(
        "the relay looked at its addresses and its files one full time",
        || server.passes() >= from + 2,
    )
    .await;
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[tokio::test]
async fn the_relay_maps_both_ports_and_signs_a_new_record_when_the_router_changes() {
    let world = World::new("server-mapping");
    let (locations, _) = machine(&world, "laptop");
    let port = free_port();
    let outside: Outside = Some("203.0.113.7:40001".parse().unwrap());
    let (router, mapping) = fake_router(outside, outside, Some("192.168.1.139"));
    assert_eq!(locations.relay_status().unwrap(), None);

    let server = publishing(&world, &locations, &[], mapping, port).await;

    assert_eq!(
        *router.asked.lock().unwrap(),
        [("tcp", port), ("udp", server.quic_port())]
    );
    let local = SocketAddr::from(([192, 168, 1, 139], port));
    let first = server.status();
    assert_eq!(first.addresses, [at("203.0.113.7:40001"), local]);
    assert_eq!(
        first.reach,
        RelayReach::NotTested {
            source: AddressSource::Router
        }
    );
    assert!(first.direct_hint && first.running);
    assert_eq!((first.key, first.port), (secret(7).public(), port));
    let signed = record_of(&locations);
    assert_eq!(signed.addresses(), first.addresses);
    signed.verify().unwrap();
    assert_eq!(locations.relay_status().unwrap(), Some(first.clone()));

    router
        .tcp
        .send_replace(Some("203.0.113.8:40002".parse().unwrap()));
    let moved = status_with(
        &server,
        "the relay took the new outside address",
        |status| status.addresses.first() == Some(&at("203.0.113.8:40002")),
    )
    .await;
    assert_eq!(moved.addresses, [at("203.0.113.8:40002"), local]);
    assert!(!moved.direct_hint);
    let again = record_of(&locations);
    assert_eq!(again.addresses(), moved.addresses);
    assert!(again.seq() > signed.seq());
    assert_eq!(server.status_after(&first).await, Some(moved.clone()));

    router.tcp.send_replace(None);
    let inside = status_with(&server, "the relay lost its port on the router", |status| {
        status.reach == RelayReach::NotReachable
    })
    .await;
    assert_eq!(inside.addresses, [local]);
    assert!(inside.direct_hint);
    let alone = record_of(&locations);
    assert_eq!(alone.addresses(), [local]);
    assert!(alone.seq() > again.seq());

    for not_outside in ["100.64.0.5:40001", "192.168.0.1:40001"] {
        router.tcp.send_replace(Some(not_outside.parse().unwrap()));
        looked(&server).await;
        assert_eq!(server.status(), inside, "{not_outside}");
        assert_eq!(record_of(&locations), alone);
    }

    router.udp.send_replace(None);
    router.tcp.send_replace(outside);
    let back = status_with(&server, "the router opened the port again", |status| {
        status.reach != RelayReach::NotReachable
    })
    .await;
    assert!(!back.direct_hint);
    assert_eq!(locations.relay_status().unwrap(), Some(back));

    server.shutdown().await;
    let after = locations.relay_status().unwrap().unwrap();
    assert!(!after.running);
    assert_eq!(after.addresses, [at("203.0.113.7:40001"), local]);
}

#[tokio::test]
async fn the_addresses_of_the_person_are_used_as_given_and_no_router_is_asked() {
    let world = World::new("server-given");
    let (locations, _) = machine(&world, "laptop");
    let port = free_port();
    let outside: Outside = Some("203.0.113.7:40001".parse().unwrap());
    let (router, mapping) = fake_router(outside, outside, Some("192.168.1.139"));
    let given = [at("198.51.100.1:443")];

    let server = publishing(&world, &locations, &given, mapping, port).await;

    assert!(router.asked.lock().unwrap().is_empty());
    let status = server.status();
    let local = SocketAddr::from(([192, 168, 1, 139], port));
    assert_eq!(status.addresses, [given[0], local]);
    assert_eq!(
        status.reach,
        RelayReach::NotTested {
            source: AddressSource::Person
        }
    );
    assert!(status.direct_hint);
    assert_eq!(record_of(&locations).addresses(), status.addresses);
    server.shutdown().await;

    let (_, mapping) = fake_router(None, None, Some("192.168.1.139"));
    let own_local = [at("198.51.100.1:443"), at("10.0.0.5:7000")];
    let server = publishing(&world, &locations, &own_local, mapping, free_port()).await;
    assert_eq!(server.status().addresses, own_local);
    server.shutdown().await;

    let (_, mapping) = fake_router(None, None, Some("203.0.113.9"));
    let port = free_port();
    let server = publishing(&world, &locations, &[], mapping, port).await;
    let status = server.status();
    assert_eq!(
        status.addresses,
        [SocketAddr::from(([203, 0, 113, 9], port))]
    );
    assert_eq!(
        status.reach,
        RelayReach::NotTested {
            source: AddressSource::Interface
        }
    );
    server.shutdown().await;

    let (_, mapping) = fake_router(None, None, None);
    let server = publishing(&world, &locations, &[], mapping, free_port()).await;
    let status = server.status();
    assert!(status.addresses.is_empty());
    assert_eq!(status.reach, RelayReach::NotReachable);
    server.shutdown().await;
}

#[tokio::test]
async fn a_device_uses_the_local_address_and_its_report_from_outside_confirms_the_relay() {
    for outside_first in [true, false] {
        let world = World::new(&format!("server-confirm-{outside_first}"));
        let (locations, laptop) = machine(&world, "laptop");
        let phone = world.device("phone");
        let port = free_port();
        let (outside, local) = (
            at("203.0.113.7:40001"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        );
        let given = match outside_first {
            true => [outside, local],
            false => [local, outside],
        };
        let (_, mapping) = fake_router(None, None, None);
        let server = publishing(&world, &locations, &given, mapping, port).await;
        let record = record_of(&locations);
        assert_eq!(record.addresses(), given);

        let known = locations.own_relays().unwrap();
        let mut config = laptop.config(Discovery::OwnRelays, known.clone());
        config.own_relay = Some((server.key(), locations.guests_file()));
        let laptop = Node::bind_adjusted(config, relay_only()).await.unwrap();
        let phone = phone.relay_only(known).await;
        online(&laptop).await;
        online(&phone).await;
        ping(&phone, &laptop).await.unwrap();
        let _conn = tokio::time::timeout(LIMIT, phone.dial(laptop.id()))
            .await
            .unwrap()
            .unwrap();

        let not_tested = RelayReach::NotTested {
            source: AddressSource::Person,
        };
        let asked = server
            .ask_devices(&laptop, Duration::from_millis(600))
            .await;
        assert_eq!(asked, not_tested);

        let report = |relay, record, address| crate::sync::reach::Report {
            relay,
            record,
            address,
        };
        let own = secret(7).public();
        for refused in [
            report(secret(8).public(), record.seq(), outside),
            report(own, record.seq() + 1, outside),
            report(own, record.seq(), at("203.0.113.9:40001")),
            report(own, record.seq(), local),
        ] {
            assert_eq!(tell(&phone, &laptop, refused).await, Some(0));
        }
        assert_eq!(
            tell(&laptop, &phone, report(own, record.seq(), outside)).await,
            Some(0)
        );
        looked(&server).await;
        assert_eq!(server.status().reach, not_tested);

        let told = tell(&phone, &laptop, report(own, record.seq(), outside)).await;
        assert_eq!(told, Some(1));
        let confirmed = status_with(&server, "the relay took the report", |status| {
            matches!(status.reach, RelayReach::Confirmed { .. })
        })
        .await;
        #[expect(
            clippy::unreachable,
            reason = "the wait of the line above ends only when the reach is confirmed"
        )]
        let RelayReach::Confirmed { by, at } = confirmed.reach else {
            unreachable!()
        };
        assert_eq!(by, phone.id());
        assert!(at >= now() - 5 && at <= now());
        assert_eq!(locations.relay_status().unwrap(), Some(confirmed));
        assert_eq!(
            server.ask_devices(&laptop, Duration::from_secs(5)).await,
            RelayReach::Confirmed { by, at }
        );
        server.shutdown().await;
    }
}

#[tokio::test]
async fn a_confirmation_ends_when_the_outside_address_changes() {
    let world = World::new("server-confirm-reset");
    let (locations, _) = machine(&world, "laptop");
    let phone = world.device("phone").proof.cert().node();
    let outside: Outside = Some("203.0.113.7:40001".parse().unwrap());
    let (router, mapping) = fake_router(outside, outside, Some("192.168.1.139"));
    let server = publishing(&world, &locations, &[], mapping, free_port()).await;
    let seen = |address: &str, record| super::reach::Seen {
        relay: secret(7).public(),
        address: at(address),
        record,
        by: phone,
        at: now(),
    };
    let base = locations.guests_file();
    let seq = record_of(&locations).seq();

    for stale in [
        seen("203.0.113.7:40001", seq + 1),
        seen("203.0.113.8:40001", seq),
        seen("192.168.1.139:40001", seq),
    ] {
        stale.store(&base).unwrap();
        until("the relay read the report and removed its file", || {
            !super::reach::seen_file(&base).exists()
        })
        .await;
        looked(&server).await;
        assert!(matches!(
            server.status().reach,
            RelayReach::NotTested { .. }
        ));
    }

    seen("203.0.113.7:40001", seq).store(&base).unwrap();
    status_with(
        &server,
        "the relay is confirmed",
        |status| matches!(status.reach, RelayReach::Confirmed { by, .. } if by == phone),
    )
    .await;

    router
        .tcp
        .send_replace(Some("203.0.113.8:40001".parse().unwrap()));
    let moved = status_with(&server, "the confirmation ended", |status| {
        !matches!(status.reach, RelayReach::Confirmed { .. })
    })
    .await;
    assert_eq!(
        moved.reach,
        RelayReach::NotTested {
            source: AddressSource::Router
        }
    );
    server.shutdown().await;
}

fn relay_machine(world: &World) -> Locations {
    let locations = Locations {
        key_file: world.dir.file("vps.key"),
        root_dir: world.dir.file("vps-has-no-root"),
    };
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(secret(7).0.as_bytes());
    crate::fs::create(&locations.relay_key_file(), &bytes).unwrap();
    locations
}

fn bring_the_pack(world: &World, relay: &Locations) {
    let pack = world.store.relay_pack(Some(&pass())).unwrap();
    relay.import_relay_pack(&pack, now()).unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one life of a relay without root keys: a pack, two devices, a revocation and a newer pack, each on the state of the step before"
)]
async fn a_relay_without_the_root_keys_serves_the_admitted_devices_and_learns_changes_by_file() {
    let world = World::new("server-lists");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let list = world.list(&[7]);
    let relay = relay_machine(&world);
    let port = free_port();
    let config = || {
        let mut config = RelayServerConfig::relay_only(secret(7), relay.clone());
        config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
        config.port = port;
        config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
        config
    };

    let no_lists = RelayServer::spawn(config()).await.unwrap_err();
    assert!(matches!(no_lists, Error::NoRelayLists), "{no_lists}");

    bring_the_pack(&world, &relay);
    let server = RelayServer::spawn(config()).await.unwrap();
    assert!(!relay.proof_file().exists());
    assert!(!relay.key_file.exists());
    let status = server.status();
    let lists = status.lists.unwrap();
    assert_eq!(
        (lists.devices, lists.revoked, lists.revoked_version),
        (2, 0, 0)
    );
    assert_eq!(
        status.reach,
        RelayReach::NotTested {
            source: AddressSource::Person
        }
    );
    assert!(
        status
            .reach
            .explain()
            .contains("a device of yours confirms them")
    );
    assert_eq!(lists.relays_version, 1);
    assert_eq!(
        status.addresses,
        [SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );
    assert_eq!(
        relay.own_relay_record().unwrap().unwrap().addresses(),
        status.addresses
    );
    assert_eq!(relay.relay_status().unwrap(), Some(status));

    let book = OwnRelays::load(
        &relay.relays_file(),
        &relay.addresses_file(),
        &world.store.key_log().unwrap(),
    )
    .unwrap();
    let [record] = book.records() else {
        panic!("{:?}", book.records());
    };
    record.verify().unwrap();
    let known = world.known(&list, std::slice::from_ref(record));

    let laptop = laptop.relay_only(known.clone()).await;
    let phone = phone.relay_only(known.clone()).await;
    online(&laptop).await;
    online(&phone).await;
    ping(&phone, &laptop).await.unwrap();

    let tablet = world.device("tablet").relay_only(known).await;
    until(
        "the relay refused a device that its list does not hold",
        || server.refused(tablet.id()),
    )
    .await;
    assert!(!server.serves(tablet.id()));

    bring_the_pack(&world, &relay);
    until("the relay serves the device of the newer list", || {
        server.serves(tablet.id())
    })
    .await;
    online(&tablet).await;
    ping(&tablet, &laptop).await.unwrap();
    let lists = status_with(&server, "the status shows the newer list", |status| {
        status.lists.is_some_and(|lists| lists.devices == 3)
    })
    .await
    .lists
    .unwrap();
    assert_eq!(lists.admitted_version, 2);

    world
        .store
        .revoke(phone.id(), laptop.id(), Some(&pass()))
        .unwrap();
    looked(&server).await;
    assert!(server.serves(phone.id()));
    ping(&phone, &laptop).await.unwrap();

    let brought_at = Instant::now();
    bring_the_pack(&world, &relay);
    until("the relay cut off the revoked device", || {
        !server.serves(phone.id())
    })
    .await;
    assert!(brought_at.elapsed() < Duration::from_secs(10));
    let lists = status_with(&server, "the status shows the revocation list", |status| {
        status.lists.is_some_and(|lists| lists.revoked == 1)
    })
    .await
    .lists
    .unwrap();
    assert_eq!((lists.devices, lists.revoked_version), (2, 1));
    assert!(server.serves(laptop.id()) && server.serves(tablet.id()));
    server.shutdown().await;
}

struct FarRelay {
    server: RelayServer,
    machine: Locations,
    known: OwnRelays,
}

async fn far_relay(world: &World) -> FarRelay {
    far_relay_with(world, &[], RelayReach::CONFIRMED_FOR).await
}

async fn far_relay_with(
    world: &World,
    outside: &[SocketAddr],
    confirmed_for: Duration,
) -> FarRelay {
    let list = world.list(&[7]);
    let machine = relay_machine(world);
    let port = free_port();
    bring_the_pack(world, &machine);
    let mut config = RelayServerConfig::relay_only(secret(7), machine.clone());
    config.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.port = port;
    config.addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    config.addresses.extend_from_slice(outside);
    config.confirmed_for = confirmed_for;
    let server = RelayServer::spawn(config).await.unwrap();
    let record = machine.own_relay_record().unwrap().unwrap();
    let known = world.known(&list, &[record]);
    FarRelay {
        server,
        machine,
        known,
    }
}

#[tokio::test]
async fn a_new_device_pairs_through_a_relay_without_the_root_keys() {
    let world = World::new("server-far-pair");
    let laptop = world.device("laptop");
    let far = far_relay(&world).await;
    let host = Node::bind_adjusted(
        laptop.config(Discovery::OwnRelays, far.known.clone()),
        relay_only(),
    )
    .await
    .unwrap();
    online(&host).await;

    let mut hosting = hosted(&host, &world.dir.file("root"));
    let invite = copy(hosting.invite());
    assert_eq!(
        invite.relay().map(|(_, address)| address),
        Some(address(&far.server))
    );
    host.announce_invite(hosting.invite()).await.unwrap();
    assert!(!far.machine.proof_file().exists() && !far.machine.key_file.exists());

    let config = new_device(&world, "tablet", std::slice::from_ref(&invite));
    let new = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let proof = join(&mut hosting, &new, &invite).await.unwrap();

    assert_eq!(proof.cert().node(), new.id());
    assert!(!far.server.refused(new.id()));
    assert_eq!(far.server.guest_ends().len(), 1);

    let desk = |node: &Node| {
        let id = iroh::PublicKey::from_bytes(far.server.key().as_bytes()).unwrap();
        let url = format!("https://{}", address(&far.server)).parse().unwrap();
        let address = iroh::EndpointAddr::new(id).with_relay_url(url);
        (node.endpoint().clone(), address)
    };
    let tell = async |node: &Node, kind: u8, payload: Vec<u8>| {
        let (endpoint, address) = desk(node);
        control::tell(&endpoint, address, kind, &payload, LIMIT).await
    };
    let guest = |seed: u8, until: u64| Guest::of(&format!("token {seed}"), until).to_bytes();

    let by_the_guest = tell(&new, control::GUEST, guest(1, now() + 60).to_vec()).await;
    assert_eq!(by_the_guest, None);
    assert_eq!(far.server.guest_ends().len(), 1);

    let far_end = now() + 24 * 60 * 60;
    let long = tell(&host, control::GUEST, guest(2, far_end).to_vec()).await;
    assert_eq!(long, Some(control::TAKEN));
    let ends = far.server.guest_ends();
    assert_eq!(ends.len(), 2);
    assert!(
        ends.iter()
            .all(|end| *end <= now() + Invite::LIFETIME.as_secs())
    );

    for (kind, payload) in [
        (control::GUEST, vec![1, 2, 3]),
        (control::GUEST, Vec::new()),
        (0x7f, guest(3, now() + 60).to_vec()),
        (control::PACK, b"TNRP".to_vec()),
    ] {
        assert_eq!(tell(&host, kind, payload).await, Some(control::REFUSED));
    }
    assert_eq!(far.server.guest_ends().len(), 2);

    for seed in 10..(8 + super::server::MAX_GUESTS as u8) {
        let taken = tell(&host, control::GUEST, guest(seed, now() + 60).to_vec()).await;
        assert_eq!(taken, Some(control::TAKEN), "{seed}");
    }
    let one_more = hosted(&host, &world.dir.file("root"));
    let full = host.announce_invite(one_more.invite()).await.unwrap_err();
    assert!(matches!(full, Error::RelayRefusedInvite), "{full}");

    far.server.shutdown().await;
    let silent = host.announce_invite(one_more.invite()).await;
    assert!(
        matches!(silent, Err(Error::OwnRelayUnreachable) | Ok(())),
        "{silent:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one sequence of lists on one far relay: the old pack is tried after the newer lists, so the steps cannot be separate tests"
)]
async fn the_root_machine_brings_newer_lists_to_a_far_relay_and_an_old_pack_changes_nothing() {
    let world = World::new("server-far-lists");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let far = far_relay(&world).await;
    let first = world.store.relay_pack(Some(&pass())).unwrap();
    let mut config = laptop.config(Discovery::OwnRelays, far.known.clone());
    config.registry_dir = Some(world.dir.file("root"));
    let host = Node::bind_adjusted(config, relay_only()).await.unwrap();
    let mut events = host.events();
    online(&host).await;
    let phone_node = phone.relay_only(far.known.clone()).await;
    online(&phone_node).await;
    let held = event(&mut events, |event| {
        matches!(event, NetEvent::RelayTookLists { .. })
    })
    .await;
    assert_eq!(
        held,
        NetEvent::RelayTookLists {
            relay: far.server.key(),
            admitted: 1,
            revoked: 0
        }
    );

    let tablet = world.device("tablet").relay_only(far.known.clone()).await;
    until("the far relay serves the new device with no file", || {
        far.server.serves(tablet.id())
    })
    .await;
    let second = world.store.relay_pack(None).unwrap();

    world
        .store
        .revoke(phone_node.id(), host.id(), Some(&pass()))
        .unwrap();
    until(
        "the far relay cut off the revoked device with no file",
        || !far.server.serves(phone_node.id()),
    )
    .await;
    let third = world.store.relay_pack(None).unwrap();
    let lists = || far.machine.relay_lists().unwrap().unwrap();
    until("the far relay holds the third lists", || {
        lists().admitted().version() == 3
    })
    .await;
    assert_eq!(lists().revoked().unwrap().version(), 1);

    let id = iroh::PublicKey::from_bytes(far.server.key().as_bytes()).unwrap();
    let url = format!("https://{}", address(&far.server)).parse().unwrap();
    let desk = iroh::EndpointAddr::new(id).with_relay_url(url);
    let no_list = RelayPack {
        revoked: None,
        ..third.clone()
    };
    let other_list = {
        let other = World::new("server-far-lists-other");
        other.device("laptop");
        other.list(&[7]);
        other.store.relay_pack(Some(&pass())).unwrap()
    };
    for (old, reason) in [
        (&first, "older lists"),
        (&second, "an older admitted list"),
        (&no_list, "no revocation list"),
        (&other_list, "another person"),
    ] {
        let by_net = control::tell(
            tablet.endpoint(),
            desk.clone(),
            control::PACK,
            &old.to_bytes(),
            LIMIT,
        )
        .await;
        assert_eq!(by_net, Some(control::REFUSED), "{reason}");
        let by_file = far.machine.import_relay_pack(old, now()).unwrap_err();
        assert!(
            matches!(
                by_file,
                Error::AdmittedListNotNewer { .. }
                    | Error::RevocationListNotNewer { .. }
                    | Error::RelayTrustMismatch(_)
            ),
            "{reason}: {by_file}"
        );
        assert!(lists().holds(&third), "{reason}");
    }
    let same = control::tell(
        tablet.endpoint(),
        desk,
        control::PACK,
        &third.to_bytes(),
        LIMIT,
    )
    .await;
    assert_eq!(same, Some(control::TAKEN));

    looked(&far.server).await;
    assert!(!far.server.serves(phone_node.id()));
    let again = phone.relay_only(far.known.clone()).await;
    until("the far relay refused the revoked device again", || {
        far.server.refused(again.id())
    })
    .await;
    assert!(far.server.serves(tablet.id()) && far.server.serves(host.id()));
    far.server.shutdown().await;
}

fn list_file(world: &World, name: &str, list: &super::RelayList, store: &RootStore) -> PathBuf {
    let mut known = OwnRelays::default();
    known
        .take_list(list.clone(), &store.key_log().unwrap())
        .unwrap();
    let (file, records) = world.files(name);
    known.store(&file, &records).unwrap();
    file
}

async fn tell_pack(from: &Node, desk: &iroh::EndpointAddr, pack: &RelayPack) -> Option<u8> {
    control::tell(
        from.endpoint(),
        desk.clone(),
        control::PACK,
        &pack.to_bytes(),
        LIMIT,
    )
    .await
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "each kind of older list is tried by a file and by the network against the same device and the same relay"
)]
async fn no_older_list_moves_a_device_or_a_far_relay_backward_by_a_file_or_by_the_network() {
    let world = World::new("server-rollback");
    let (laptop, phone) = (world.device("laptop"), world.device("phone"));
    let far = far_relay(&world).await;
    let record = far.machine.own_relay_record().unwrap().unwrap();
    let first_list = world.store.relay_list().unwrap().unwrap();
    let first_pack = world.store.relay_pack(Some(&pass())).unwrap();

    world.device("tablet");
    let list = world.list(&[7, 9]);
    let pack = world.store.relay_pack(Some(&pass())).unwrap();
    far.machine.import_relay_pack(&pack, now()).unwrap();
    let lists = || far.machine.relay_lists().unwrap().unwrap();
    assert_eq!((first_list.version(), list.version()), (1, 2));
    assert_eq!(lists().relays_version(), 2);
    assert!(lists().holds(&pack) && !lists().holds(&first_pack));

    let desk = Locations {
        key_file: phone.key_file.clone(),
        root_dir: world.dir.file("phone-has-no-root"),
    };
    phone.proof.save(&desk.proof_file()).unwrap();
    let known = desk
        .import_relays(&list_file(&world, "second", &list, &world.store), &[])
        .unwrap();
    assert_eq!(known.list(), Some(&list));
    let mut known = known;
    known.take_record(record.clone()).unwrap();
    let node = phone.relay_only(known.clone()).await;
    let peer = laptop.relay_only(known.clone()).await;
    online(&node).await;
    online(&peer).await;

    let old_file = list_file(&world, "first", &first_list, &world.store);
    let by_file = desk.import_relays(&old_file, &[]).unwrap_err();
    assert!(
        matches!(by_file, Error::RelayListNotNewer { .. }),
        "{by_file}"
    );
    assert_eq!(desk.own_relays().unwrap().list(), Some(&list));
    send_relays(&peer, &node, &encode(Some(&first_list), &[]).unwrap()).await;
    assert_eq!(node.own_relays(), known);

    let id = iroh::PublicKey::from_bytes(far.server.key().as_bytes()).unwrap();
    let url = format!("https://{}", address(&far.server)).parse().unwrap();
    let control_desk = iroh::EndpointAddr::new(id).with_relay_url(url);
    assert_eq!(
        tell_pack(&peer, &control_desk, &first_pack).await,
        Some(control::REFUSED)
    );
    let by_file = far
        .machine
        .import_relay_pack(&first_pack, now())
        .unwrap_err();
    assert!(
        matches!(by_file, Error::AdmittedListNotNewer { .. }),
        "{by_file}"
    );
    assert!(lists().holds(&pack));
    node.close().await;
    peer.close().await;

    let stolen_dir = world.dir.file("stolen-root");
    copy_dir(&world.dir.file("root"), &stolen_dir);
    let own = laptop.proof.cert().node();
    world.store.rotate(own, TIME + 1, &pass()).unwrap();
    let bundle = world.store.rotation_bundle().unwrap().unwrap();
    let new_list = world.store.relay_list().unwrap().unwrap();
    let new_pack = world.store.relay_pack(Some(&pass())).unwrap();
    far.machine.import_relay_pack(&new_pack, now()).unwrap();
    assert!(lists().holds(&new_pack));

    let stolen = RootStore::cheap(&stolen_dir);
    let by_old_key = stolen
        .set_relays(&[relay_key(7), relay_key(9), relay_key(11)], Some(&pass()))
        .unwrap();
    let mut pack_by_old_key = stolen.relay_pack(None).unwrap();
    for name in ["added", "another"] {
        stolen
            .issue_device(
                crate::identity::Identity::generate().id(),
                crate::device_cert::DeviceRole::Full,
                name.parse().unwrap(),
                TIME + 2,
                Some(&pass()),
            )
            .unwrap();
        pack_by_old_key = stolen.relay_pack(Some(&pass())).unwrap();
    }
    assert_eq!((new_list.root_seq(), new_list.version()), (1, 2));
    assert_eq!((by_old_key.root_seq(), by_old_key.version()), (0, 3));
    assert!(pack_by_old_key.admitted().version() > new_pack.admitted().version());

    let (phone, laptop) = (rotated(&phone, &bundle), rotated(&laptop, &bundle));
    std::fs::remove_file(desk.proof_file()).unwrap();
    phone.proof.save(&desk.proof_file()).unwrap();
    let known = world.known(&new_list, std::slice::from_ref(&record));
    known
        .store(&desk.relays_file(), &desk.addresses_file())
        .unwrap();
    let node = phone.relay_only(known.clone()).await;
    let peer = laptop.relay_only(known.clone()).await;
    online(&node).await;
    online(&peer).await;

    let stolen_file = list_file(&world, "stolen", &by_old_key, &stolen);
    let by_file = desk.import_relays(&stolen_file, &[]).unwrap_err();
    assert!(
        matches!(
            by_file,
            Error::OutdatedRootSeq {
                found: 0,
                current: 1
            }
        ),
        "{by_file}"
    );
    assert_eq!(desk.own_relays().unwrap(), known);
    send_relays(&peer, &node, &encode(Some(&by_old_key), &[]).unwrap()).await;
    assert_eq!(node.own_relays(), known);
    assert!(!node.own_relays().list().unwrap().contains(&relay_key(11)));

    assert_eq!(
        tell_pack(&peer, &control_desk, &pack_by_old_key).await,
        Some(control::REFUSED)
    );
    let by_file = far
        .machine
        .import_relay_pack(&pack_by_old_key, now())
        .unwrap_err();
    assert!(matches!(by_file, Error::RelayTrustMismatch(_)), "{by_file}");
    assert!(lists().holds(&new_pack));
    assert_eq!(lists().relays_version(), 2);

    node.close().await;
    peer.close().await;
    far.server.shutdown().await;
}

const SHORT: Duration = Duration::from_millis(1500);

#[tokio::test]
async fn a_confirmation_ends_after_its_time_and_a_restart_takes_no_old_report() {
    let world = World::new("server-confirm-time");
    let (locations, _) = machine(&world, "laptop");
    let phone = world.device("phone").proof.cert().node();
    let port = free_port();
    let given = [
        at("203.0.113.7:40001"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
    ];
    let start = || {
        RelayServer::spawn(RelayServerConfig {
            secret: secret(7),
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            admission: Admission::Registry(world.store.clone()),
            locations: Some(locations.clone()),
            addresses: given.to_vec(),
            mapping: PortMapping::Off,
            confirmed_for: SHORT,
            places: super::server::MAX_CLIENTS,
        })
    };
    let base = locations.guests_file();
    let seen = |at: u64| super::reach::Seen {
        relay: secret(7).public(),
        address: given[0],
        record: record_of(&locations).seq(),
        by: phone,
        at,
    };
    let confirmed = |status: &RelayStatus| matches!(status.reach, RelayReach::Confirmed { by, .. } if by == phone);
    let not_tested = RelayReach::NotTested {
        source: AddressSource::Person,
    };

    let server = start().await.unwrap();
    seen(now()).store(&base).unwrap();
    status_with(&server, "the relay is confirmed", confirmed).await;
    let confirmed_at = Instant::now();
    let ended = status_with(&server, "the confirmation ended after its time", |status| {
        !confirmed(status)
    })
    .await;
    assert!(confirmed_at.elapsed() >= SHORT - Duration::from_millis(200));
    assert_eq!(ended.reach, not_tested);
    assert_eq!(locations.relay_status().unwrap().unwrap().reach, not_tested);

    seen(now()).store(&base).unwrap();
    status_with(&server, "a new report confirms the relay again", confirmed).await;
    server.shutdown().await;
    assert!(confirmed(&locations.relay_status().unwrap().unwrap()));

    seen(now() - 10).store(&base).unwrap();
    let server = start().await.unwrap();
    assert_eq!(server.status().reach, not_tested);
    until("the relay removed the report from before its start", || {
        !super::reach::seen_file(&base).exists()
    })
    .await;
    looked(&server).await;
    assert_eq!(server.status().reach, not_tested);
    assert_eq!(locations.relay_status().unwrap().unwrap().reach, not_tested);

    seen(now()).store(&base).unwrap();
    status_with(
        &server,
        "a report after the start confirms the relay",
        confirmed,
    )
    .await;
    server.shutdown().await;
}

#[tokio::test]
async fn a_relay_without_the_root_keys_is_confirmed_by_a_report_on_its_control_endpoint() {
    let world = World::new("server-far-reach");
    let laptop = world.device("laptop");
    let outside = at("203.0.113.7:40001");
    let far = far_relay_with(&world, &[outside], SHORT).await;
    let host = laptop.relay_only(far.known.clone()).await;
    online(&host).await;
    let not_tested = RelayReach::NotTested {
        source: AddressSource::Person,
    };
    assert_eq!(far.server.status().reach, not_tested);
    assert!(
        far.server
            .status()
            .reach
            .explain()
            .contains("a device of yours confirms them when it connects")
    );

    let id = iroh::PublicKey::from_bytes(far.server.key().as_bytes()).unwrap();
    let url = format!("https://{}", address(&far.server)).parse().unwrap();
    let desk = iroh::EndpointAddr::new(id).with_relay_url(url);
    let seq = far.machine.own_relay_record().unwrap().unwrap().seq();
    let report = |relay, record, address| {
        let report = crate::sync::reach::Report {
            relay,
            record,
            address,
        };
        let desk = desk.clone();
        let endpoint = host.endpoint().clone();
        async move { control::tell(&endpoint, desk, control::REACH, &report.to_bytes(), LIMIT).await }
    };
    let own = far.server.key();

    for (relay, record, address) in [
        (secret(8).public(), seq, outside),
        (own, seq + 1, outside),
        (own, seq, at("203.0.113.8:40001")),
        (own, seq, address(&far.server)),
    ] {
        assert_eq!(report(relay, record, address).await, Some(control::REFUSED));
    }
    let damaged = control::tell(
        host.endpoint(),
        desk.clone(),
        control::REACH,
        &[1, 2],
        LIMIT,
    );
    assert_eq!(damaged.await, Some(control::REFUSED));
    looked(&far.server).await;
    assert_eq!(far.server.status().reach, not_tested);

    assert_eq!(report(own, seq, outside).await, Some(control::TAKEN));
    let confirmed = status_with(
        &far.server,
        "the far relay is confirmed",
        |status| matches!(status.reach, RelayReach::Confirmed { by, .. } if by == host.id()),
    )
    .await;
    assert!(confirmed.lists.is_some());
    assert_eq!(
        far.machine.relay_status().unwrap().unwrap().reach,
        confirmed.reach
    );
    assert!(!far.machine.proof_file().exists() && !far.machine.key_file.exists());

    let ended = status_with(
        &far.server,
        "the confirmation of the far relay ended",
        |status| !matches!(status.reach, RelayReach::Confirmed { .. }),
    )
    .await;
    assert_eq!(ended.reach, not_tested);
    far.server.shutdown().await;
}

fn has_ipv6_loopback(test: &str) -> bool {
    use std::io::Write;

    let tcp = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
    let udp = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_ok();
    if !(tcp && udp) {
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: this machine has no IPv6 loopback address (::1)"
        );
    }
    tcp && udp
}

fn has_ipv6_beyond_loopback(test: &str) -> bool {
    use std::io::Write;

    let routed = UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.connect("[2001:db8::1]:9"))
        .is_ok();
    if !routed {
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}, only the address discovery over UDP on IPv6: \
             this machine has no IPv6 address except ::1, and iroh then sends no IPv6 probe"
        );
    }
    routed
}

#[test]
fn the_ports_of_the_tests_differ_and_are_outside_the_range_that_the_system_gives() {
    let ports: std::collections::BTreeSet<u16> = (0..200).map(|_| free_port()).collect();

    assert_eq!(ports.len(), 200);
    assert!(ports.iter().all(|port| (20_000..30_000).contains(port)));
}

fn free_port_of_both_families() -> u16 {
    loop {
        let port = free_port();
        let v6 = std::net::Ipv6Addr::LOCALHOST;
        if TcpListener::bind((v6, port)).is_ok() && UdpSocket::bind((v6, port)).is_ok() {
            return port;
        }
    }
}

#[tokio::test]
async fn a_relay_with_an_ipv6_address_serves_both_families_and_a_device_dials_ipv6() {
    let test = "a_relay_with_an_ipv6_address_serves_both_families_and_a_device_dials_ipv6";
    if !has_ipv6_loopback(test) {
        return;
    }
    let world = World::new("server-ipv6");
    let (locations, laptop) = machine(&world, "laptop");
    let phone = world.device("phone");
    let port = free_port_of_both_families();
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let dead = super::net_tests::dead_address();
    let mut config = RelayServerConfig::new(secret(7), world.store.clone());
    config.port = port;
    config.locations = Some(locations.clone());
    config.addresses = vec![dead, v6];
    let server = RelayServer::spawn(config).await.unwrap();

    let key = server.key();
    let answers = tokio::task::spawn_blocking(move || {
        let answers = |address| super::tls::answers(address, key, Duration::from_secs(3));
        (answers(v6), answers(v4))
    });
    let (on_v6, on_v4) = answers.await.unwrap();
    assert!(on_v6);
    assert_eq!(on_v4, cfg!(not(windows)));
    assert_eq!((server.port(), server.quic_port()), (port, port));
    let status = server.status();
    let (published, notes) = match on_v4 {
        true => (vec![dead, v6], Vec::new()),
        false => (vec![v6], vec![super::reach::RelayNote::Ipv4NotServed]),
    };
    assert_eq!(status.addresses, published);
    assert_eq!(status.notes, notes);
    assert_eq!(
        status.reach,
        RelayReach::NotTested {
            source: AddressSource::Person
        }
    );
    assert!(!status.reach.explain().contains("router"));
    assert_eq!(record_of(&locations).addresses(), published);

    let known = locations.own_relays().unwrap();
    let probes_v6 = has_ipv6_beyond_loopback(test);
    let laptop = laptop.on_own_relays(known.clone()).await;
    let phone = phone.on_own_relays(known).await;
    online(&laptop).await;
    online(&phone).await;
    for node in [&laptop, &phone] {
        assert_eq!(node.relays().in_use(), [(key, v6)]);
        if !probes_v6 {
            continue;
        }
        let mut report = node.endpoint().net_report();
        until(
            "the relay answered the address discovery over UDP on IPv6",
            || report.get().is_some_and(|report| report.udp_v6),
        )
        .await;
    }
    ping(&phone, &laptop).await.unwrap();
    for node in [&laptop, &phone] {
        let names = node.relays().names();
        assert!(
            names.answered() > 0,
            "the node did not use the name of the address"
        );
        assert_eq!(
            names.refused(),
            0,
            "the node asked for a name that is not its own"
        );
    }
    server.shutdown().await;
}

#[test]
fn the_relay_keeps_the_family_that_the_person_gave_when_the_system_serves_only_one() {
    use super::{reach::Served, server::settle};

    let only_v6 = Served {
        v4: false,
        v6: true,
    };
    let none = Served {
        v4: false,
        v6: false,
    };
    for given_v6 in [true, false] {
        assert_eq!(settle(Served::BOTH, given_v6), Some(Served::BOTH));
        assert_eq!(settle(Served::V4, given_v6), None);
        assert_eq!(settle(none, given_v6), None);
    }
    assert_eq!(settle(only_v6, true), Some(only_v6));
    assert_eq!(settle(only_v6, false), None);
}
