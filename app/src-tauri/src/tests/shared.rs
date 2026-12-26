use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};

use net_core::{
    Discovery, Identity, OwnRelayState, RelaySecret, RelayServer, RelayServerConfig, SharedRelay,
};

use super::{
    Check, NOW, TempDir,
    calls::{befriended, tones_cross_between},
    finish, named,
    pairing::Machine,
    secret,
};
use crate::session::{AppEvent, NodeState};

fn free_port() -> u16 {
    loop {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

struct Relay {
    server: RelayServer,
    shared: SharedRelay,
    _dir: TempDir,
}

async fn shared_relay(name: &str) -> Relay {
    let dir = TempDir::new(name);
    let locations = dir.locations();
    let secret = RelaySecret::load_or_create(&locations.relay_key_file()).unwrap();
    let port = free_port();
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut config = RelayServerConfig::shared(secret, locations.clone());
    config.bind = Ipv4Addr::LOCALHOST.into();
    config.port = port;
    config.addresses = vec![address];
    let server = RelayServer::spawn(config).await.unwrap();
    let record = locations.own_relay_record().unwrap().unwrap();
    let hex: String = record
        .to_canonical_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let shared =
        SharedRelay::from_build(&server.key().to_string(), &address.to_string(), &hex).unwrap();
    Relay {
        server,
        shared,
        _dir: dir,
    }
}

async fn planted_on(name: &str, relay: &Relay) -> Machine {
    let discovery = Discovery::Public { relay: None };
    let mut machine = Machine::of_a_build(name, discovery, Some(relay.shared.clone()));
    let store = machine.dir.small();
    let (planting, phrase) = named(&store);
    assert_eq!(planting.check(secret(&phrase)), Ok(Check::Matches));
    let draft = planting.take_checked().unwrap();
    finish(
        &store,
        &machine.locations(),
        draft,
        Some(&relay.shared),
        NOW,
    )
    .unwrap();
    machine.session.start().await;
    let online = OwnRelayState::SharedOnline.explain();
    machine
        .event(|event| {
            matches!(event, AppEvent::Node { state: NodeState::OwnRelay, message }
                if message.as_deref() == Some(online))
        })
        .await;
    machine
}

#[test]
fn the_shared_relay_of_this_build_is_absent_or_its_three_values_fit() {
    let given = [
        option_env!("NET_SHARED_RELAY_KEY"),
        option_env!("NET_SHARED_RELAY_ADDRESS"),
        option_env!("NET_SHARED_RELAY_RECORD"),
    ];
    let count = given.iter().flatten().count();

    assert!(count == 0 || count == 3, "{given:?}");
    assert_eq!(crate::shared_relay().is_some(), count == 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_who_plants_with_the_built_in_relay_starts_on_it_and_reads_what_it_sees() {
    let relay = shared_relay("shared-plant-relay").await;

    let machine = planted_on("shared-plant", &relay).await;

    let held = machine.locations().own_relays().unwrap();
    assert_eq!(held.list().unwrap().keys(), [relay.shared.key()]);
    assert_eq!(held.records(), [relay.shared.record().clone()]);
    let services = machine.session.services().await.unwrap();
    assert_eq!(services.shared, Some(SharedRelay::NOTICE));
    assert_eq!(services.choice, "unset");
    relay.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_without_a_shared_relay_plants_as_before_and_says_nothing_of_one() {
    let machine = Machine::of_a_build("shared-none", Discovery::Public { relay: None }, None);
    let store = machine.dir.small();
    let (planting, phrase) = named(&store);
    assert_eq!(planting.check(secret(&phrase)), Ok(Check::Matches));

    finish(
        &store,
        &machine.locations(),
        planting.take_checked().unwrap(),
        None,
        NOW,
    )
    .unwrap();

    assert!(machine.locations().own_relays().unwrap().list().is_none());
    assert_eq!(machine.session.services().await.unwrap().shared, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_that_is_not_on_the_shared_relay_reads_that_it_does_not_reach_friends_who_are()
{
    let relay = shared_relay("shared-old-relay").await;
    let discovery = Discovery::Public { relay: None };
    let machine = Machine::of_a_build("shared-old", discovery, Some(relay.shared.clone()));
    let before = machine.session.services().await.unwrap();

    let mut machine = machine.rooted().await;

    assert_eq!(before.shared, Some(SharedRelay::NOTICE));
    machine
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::NoRelay,
                    ..
                }
            )
        })
        .await;
    let services = machine.session.services().await.unwrap();
    assert_eq!(services.shared, Some(SharedRelay::NOT_USED));
    assert!(machine.locations().own_relays().unwrap().list().is_none());
    relay.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_that_finishes_its_device_with_the_built_in_relay_starts_on_it() {
    let relay = shared_relay("shared-finish-relay").await;
    let discovery = Discovery::Public { relay: None };
    let mut machine = Machine::of_a_build("shared-finish", discovery, Some(relay.shared.clone()));
    machine
        .dir
        .small()
        .init(&net_core::Passphrase::new(super::PASSPHRASE.into()))
        .unwrap();

    machine
        .session
        .device_finish(secret(super::PASSPHRASE), "desk".into())
        .await
        .unwrap();

    let online = OwnRelayState::SharedOnline.explain();
    machine
        .event(|event| {
            matches!(event, AppEvent::Node { state: NodeState::OwnRelay, message }
                if message.as_deref() == Some(online))
        })
        .await;
    let node = Identity::load_or_create(&machine.locations().key_file).unwrap();
    assert_eq!(machine.node(), node.id());
    relay.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_persons_who_planted_with_the_built_in_relay_become_friends_and_the_tones_cross_a_call()
{
    let relay = shared_relay("shared-call-relay").await;
    let alice = planted_on("shared-call-alice", &relay).await;
    let bob = planted_on("shared-call-bob", &relay).await;

    let pair = befriended(alice, bob).await;

    tones_cross_between(pair, None, 48_000).await;
    relay.server.shutdown().await;
}
