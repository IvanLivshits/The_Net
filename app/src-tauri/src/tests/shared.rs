use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};

use std::time::Duration;

use net_core::{
    Discovery, Identity, Invite, LocalDirectory, OwnRelayState, PublicServices, RelaySecret,
    RelayServer, RelayServerConfig, SharedRelay,
};
use tokio::time::timeout;

use super::{
    Check, NOW, TempDir,
    calls::{befriended, tones_cross_between},
    finish, named,
    pairing::Machine,
    secret,
};
use crate::session::{AppEvent, JoinPlace, NodeState, sentence};

fn free_port() -> u16 {
    loop {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

pub(super) struct Relay {
    pub(super) server: RelayServer,
    pub(super) shared: SharedRelay,
    _dir: TempDir,
}

pub(super) async fn shared_relay(name: &str) -> Relay {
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
async fn an_identity_planted_on_a_build_with_the_shared_relay_is_online_through_it_with_no_choice_for_public_services()
 {
    let relay = shared_relay("shared-no-choice-relay").await;
    let discovery = Discovery::Public { relay: None };
    let fresh = Machine::of_a_build(
        "shared-no-choice-before",
        discovery,
        Some(relay.shared.clone()),
    );
    let before = fresh.session.services().await.unwrap();

    let machine = planted_on("shared-no-choice", &relay).await;

    assert_eq!(before.shared, Some(SharedRelay::NOTICE));
    assert!(!before.uses_shared);
    assert_eq!(before.notice.without, PublicServices::notice().without);
    assert!(!machine.locations().services_file().exists());
    let services = machine.session.services().await.unwrap();
    assert_eq!(services.choice, "unset");
    assert!(services.uses_shared);
    assert_eq!(services.notice.without, SharedRelay::NO_PUBLIC_RELAY);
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
    assert!(!services.uses_shared);
    assert_eq!(services.notice.without, PublicServices::notice().without);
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

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_joins_through_the_shared_relay_with_the_choice_for_public_services_never_made()
 {
    let relay = shared_relay("shared-join-relay").await;
    let mut desk = planted_on("shared-join-desk", &relay).await;
    let discovery = Discovery::Public { relay: None };
    let tablet = Machine::of_a_build("shared-join-tablet", discovery, Some(relay.shared.clone()));
    let invite = desk.invite().await;
    assert_eq!(
        tablet.session.join_place(&invite),
        Ok(JoinPlace {
            shared: Some(SharedRelay::NOTICE)
        })
    );

    let joining = tablet.join("tablet", &invite);
    desk.request().await;
    desk.session.invite_answer(true, "tablet".into()).unwrap();
    joining.await.unwrap().unwrap();

    assert_eq!(tablet.session.services().await.unwrap().choice, "unset");
    assert!(!tablet.locations().services_file().exists());
    let held = tablet.locations().own_relays().unwrap();
    assert_eq!(held.list().unwrap().keys(), [relay.shared.key()]);
    let answers = async {
        loop {
            let probed = desk.session.devices_probe().await.unwrap();
            if probed.devices.iter().any(|device| device.online) {
                return probed;
            }
        }
    };
    let probed = timeout(Duration::from_secs(30), answers)
        .await
        .expect("the root machine did not reach the new device through the relay");
    assert_eq!(probed.devices.len(), 1);
    relay.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_invite_that_names_the_relay_of_the_build_gets_its_notice() {
    let relay = shared_relay("shared-place-relay").await;
    let desk = planted_on("shared-place-desk", &relay).await;
    let directory = LocalDirectory::new();
    let home = Machine::root("shared-place-home", &directory).await;
    let (of_relay, of_home) = (desk.invite().await, home.invite().await);
    let other = Machine::new("shared-place-other", &directory);
    let discovery = Discovery::Public { relay: None };
    let tablet = Machine::of_a_build("shared-place-tablet", discovery, Some(relay.shared.clone()));

    assert_eq!(
        tablet.session.join_place(&of_relay).unwrap().shared,
        Some(SharedRelay::NOTICE)
    );
    assert_eq!(tablet.session.join_place(&of_home).unwrap().shared, None);
    assert_eq!(other.session.join_place(&of_relay).unwrap().shared, None);
    assert_eq!(
        tablet.session.join_place("hello"),
        Err(sentence(&Invite::parse("hello").unwrap_err().to_string()))
    );
    relay.server.shutdown().await;
}
