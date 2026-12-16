use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    time::{Duration, Instant},
};

use iroh::Watcher;

use super::{
    AddressRecord, OwnRelayState, OwnRelays,
    guests::now,
    join_tests::{copy, hosted, join, new_device, relay_only},
    net_tests::{Device, LIMIT, World, event, online, pass, until},
    server::{RelayServer, RelayServerConfig},
    testing::{TestRelay, secret},
};
use crate::{
    config::Discovery,
    error::Error,
    event::{NetEvent, Route},
    id::NodeId,
    invite::Invite,
    node::Node,
    pair::PairFailure,
};

fn free_port() -> u16 {
    loop {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

async fn serve(world: &World, guests_file: Option<PathBuf>) -> RelayServer {
    RelayServer::spawn(RelayServerConfig {
        secret: secret(7),
        bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: free_port(),
        store: world.store.clone(),
        guests_file,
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
        store: world.store.clone(),
        guests_file: None,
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
    assert!(revoked_at.elapsed() < Duration::from_secs(3));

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
    let laptop = world.device("laptop");
    let server = serve(&world, Some(base.clone())).await;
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
