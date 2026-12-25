use super::Node;
use crate::{
    config::Discovery,
    device_proof::testing::proof_of,
    event::NetEvent,
    identity::Identity,
    relay::{
        OwnRelays,
        net_tests::{Device, LIMIT, World, event, online, until},
        testing::{Forwarder, TestRelay},
    },
};

const BOB: u8 = 5;

async fn start(world: &World, device: &Device, name: &str, relays: OwnRelays) -> Node {
    let mut config = device.config(Discovery::OwnRelays, relays);
    config.friends_dir = Some(world.dir.file(&format!("{name}.friends")));
    config.devices_file = Some(world.dir.file(&format!("{name}.devices")));
    Node::bind(config).await.unwrap()
}

fn knows(node: &Node, other: &Node) -> bool {
    node.registry.devices().nodes().contains(&other.id())
}

#[tokio::test]
async fn the_round_of_a_node_that_starts_waits_until_its_own_relay_answers() {
    let world = World::new("spread-own-relay");
    let relay = TestRelay::spawn(7).await;
    let door = Forwarder::to(relay.address);
    let known = world.known(&world.list(&[7]), &[relay.record_at(1, &[door.address])]);
    let (phone, laptop) = (world.device("phone"), world.device("laptop"));
    let first = start(&world, &phone, "phone", known.clone()).await;
    let second = start(&world, &laptop, "laptop", known.clone()).await;
    online(&first).await;
    online(&second).await;
    let conn = tokio::time::timeout(LIMIT, first.dial(second.id()))
        .await
        .unwrap()
        .unwrap();
    until("the two devices did not write each other down", || {
        knows(&first, &second) && knows(&second, &first)
    })
    .await;
    drop(conn);
    second.close().await;
    let bob = proof_of(BOB, Identity::generate().id());
    let secret = first.endpoint.secret_key().clone();
    first
        .syncer
        .befriend(&secret, &bob, "Bob".parse().unwrap())
        .unwrap();
    until("the dials of the phone did not end", || {
        first
            .syncer
            .spreading
            .load(std::sync::atomic::Ordering::SeqCst)
            == 0
    })
    .await;
    until("the phone did not write its devices", || {
        std::fs::read(world.dir.file("phone.devices")).is_ok_and(|bytes| bytes.len() == 43)
    })
    .await;
    first.close().await;

    door.pause();
    let first = start(&world, &phone, "phone", known.clone()).await;
    let second = start(&world, &laptop, "laptop", known).await;
    let (mut at_first, mut at_second) = (first.events(), second.events());
    for events in [&mut at_first, &mut at_second] {
        event(events, |event| {
            matches!(event, NetEvent::OwnRelayUnreachable)
        })
        .await;
    }
    assert_eq!(first.friends().len(), 1);
    assert!(second.friends().is_empty());

    door.resume();

    until(
        "the friend did not reach the laptop after the relay answered",
        || second.friends().len() == 1,
    )
    .await;
}
