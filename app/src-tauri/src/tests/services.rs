use std::fs;

use net_core::{
    AddressRecord, Discovery, LocalDirectory, NetEvent, OwnRelayState, Passphrase, PublicServices,
    RelaySecret,
};

use super::{PASSPHRASE, names, pairing::Machine, secret};
use crate::{
    bridge::services_of,
    session::{AppEvent, NodeState, message_for, message_of, state_of},
};

const OFF: &str = "The public relays and the lookup service are off for this device.";

fn public(name: &str) -> Machine {
    Machine::with(name, Discovery::Public { relay: None })
}

async fn states_until(machine: &mut Machine, last: NodeState) -> Vec<NodeState> {
    let mut states = Vec::new();
    while states.last() != Some(&last) {
        if let AppEvent::Node { state, .. } = machine.event(|_| true).await {
            states.push(state);
        }
    }
    states
}

#[tokio::test(flavor = "multi_thread")]
async fn the_choice_crosses_the_bridge_with_the_sentences_of_the_core() {
    let bare = public("services-bare");
    let notice = PublicServices::notice();

    let unset = bare.session.services().await.unwrap();

    assert_eq!(unset.choice, "unset");
    assert_eq!(unset.line, PublicServices::explain(None));
    assert_eq!(unset.notice.operator, notice.operator);
    assert_eq!(unset.notice.sees, notice.sees);
    assert_eq!(unset.notice.cannot_see, notice.cannot_see);
    assert_eq!(unset.notice.without, notice.without);
    assert!(names(&bare.dir.0).is_empty());

    let off = bare.session.services_set(false).await.unwrap();
    assert_eq!(off.choice, "off");
    assert_eq!(off.line, PublicServices::explain(Some(PublicServices::Off)));
    assert_eq!(bare.session.services().await.unwrap(), off);
    assert_eq!(names(&bare.dir.0), ["node.services"]);

    let on = bare.session.services_set(true).await.unwrap();
    assert_eq!(on.choice, "on");
    assert_eq!(on.line, PublicServices::explain(Some(PublicServices::On)));
    assert_eq!(bare.session.services().await.unwrap(), on);
    assert_eq!(
        fs::read_to_string(bare.locations().services_file()).unwrap(),
        "thenet-services v1\npublic: on\n"
    );
    assert_eq!(names(&bare.dir.0), ["node.services"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_whose_person_did_not_answer_runs_with_no_relay_and_makes_no_invite() {
    let mut desk = public("services-desk").rooted().await;

    assert_eq!(
        states_until(&mut desk, NodeState::NoRelay).await,
        [NodeState::Stopped, NodeState::Starting, NodeState::NoRelay]
    );
    assert_eq!(desk.session.services().await.unwrap().choice, "unset");
    assert_eq!(
        desk.session
            .invite_start(secret(PASSPHRASE), "full")
            .await
            .unwrap_err(),
        OFF
    );
    assert_eq!(
        desk.session
            .invite_start(secret("a wrong passphrase"), "full")
            .await
            .unwrap_err(),
        OFF
    );

    let off = desk.session.services_set(false).await.unwrap();

    assert_eq!(off.choice, "off");
    assert_eq!(
        states_until(&mut desk, NodeState::NoRelay).await,
        [NodeState::Stopped, NodeState::Starting, NodeState::NoRelay]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_with_no_relay_does_not_join_and_keeps_nothing() {
    let directory = LocalDirectory::new();
    let desk = Machine::root("services-join-desk", &directory).await;
    let invite = desk.invite().await;

    for choice in [None, Some(false)] {
        let mut tablet = public("services-join-tablet");
        if let Some(on) = choice {
            tablet.session.services_set(on).await.unwrap();
        }

        let joined = tablet.join("tablet", &invite).await.unwrap();

        assert_eq!(joined.unwrap_err(), OFF);
        let left: Vec<String> = names(&tablet.dir.0)
            .into_iter()
            .filter(|name| name != "node.key" && name != "node.services")
            .collect();
        assert!(left.is_empty(), "{left:?}");
        while let Ok(event) = tablet.events.try_recv() {
            assert!(
                !matches!(
                    event,
                    AppEvent::Node {
                        state: NodeState::Starting,
                        ..
                    }
                ),
                "the node started"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_choice_is_an_error_and_the_node_does_not_start() {
    let mut desk = public("services-damaged").rooted().await;
    states_until(&mut desk, NodeState::NoRelay).await;
    desk.session.stop().await;
    fs::write(desk.locations().services_file(), "public: on\n").unwrap();

    let read = desk.session.services().await.unwrap_err();
    let set = desk.session.services_set(true).await.unwrap_err();
    desk.session.start().await;

    assert!(read.contains("node.services"), "{read}");
    assert_eq!(set, read);
    let failed = desk
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::Failed,
                    ..
                }
            )
        })
        .await;
    let AppEvent::Node {
        message: Some(message),
        ..
    } = failed
    else {
        panic!("a failed node gave no message");
    };
    assert!(message.contains("node.services"), "{message}");
    assert_eq!(
        fs::read_to_string(desk.locations().services_file()).unwrap(),
        "public: on\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_local_machine_does_not_read_the_choice() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("services-local", &directory).await;

    assert_eq!(
        states_until(&mut desk, NodeState::Local).await,
        [NodeState::Stopped, NodeState::Starting, NodeState::Local]
    );
    assert!(
        desk.session
            .invite_start(secret(PASSPHRASE), "full")
            .await
            .is_ok()
    );
}

#[test]
fn the_choice_and_the_state_cross_the_bridge_as_plain_words() {
    let json = serde_json::to_value(services_of(Some(PublicServices::On))).unwrap();

    assert_eq!(json["choice"], "on");
    assert_eq!(json["line"], "This device uses the public relays.");
    assert!(json["notice"]["operator"].as_str().unwrap().contains("n0"));
    assert_eq!(json["notice"]["sees"].as_array().unwrap().len(), 5);
    assert_eq!(json["notice"]["cannot_see"].as_array().unwrap().len(), 3);
    assert!(json["notice"]["without"].is_string());
    assert_eq!(services_of(None).choice, "unset");
    assert_eq!(services_of(Some(PublicServices::Off)).choice, "off");
    assert_eq!(
        serde_json::to_string(&AppEvent::Node {
            state: NodeState::NoRelay,
            message: None
        })
        .unwrap(),
        r#"{"kind":"node","state":"norelay","message":null}"#
    );
}

#[test]
fn the_states_of_own_relays_cross_the_bridge_with_the_sentences_of_the_core() {
    let relay = RelaySecret::generate().unwrap().public();
    let online = state_of(&NetEvent::OwnRelayOnline {
        relays: vec![relay],
    });
    let down = state_of(&NetEvent::OwnRelayUnreachable);

    assert_eq!(online, Some(NodeState::OwnRelay));
    assert_eq!(down, Some(NodeState::OwnRelayDown));
    assert_eq!(
        message_of(NodeState::OwnRelay).as_deref(),
        Some(OwnRelayState::Online.explain())
    );
    assert_eq!(
        message_of(NodeState::OwnRelayDown).as_deref(),
        Some(OwnRelayState::Unreachable.explain())
    );
    assert_eq!(
        message_of(NodeState::NoRelay).as_deref(),
        Some(PublicServices::explain(Some(PublicServices::Off)))
    );
    assert_eq!(message_of(NodeState::Online), None);
    assert_eq!(
        message_for(NodeState::NoRelay, true).as_deref(),
        Some(net_core::OwnRelays::NOT_TAKEN)
    );
    assert_eq!(
        message_for(NodeState::NoRelay, false),
        message_of(NodeState::NoRelay)
    );
    for state in [
        NodeState::Online,
        NodeState::OwnRelay,
        NodeState::OwnRelayDown,
    ] {
        assert_eq!(message_for(state, true), message_of(state));
    }
    assert_eq!(
        serde_json::to_value(NodeState::OwnRelay).unwrap(),
        "ownrelay"
    );
    assert_eq!(
        serde_json::to_value(NodeState::OwnRelayDown).unwrap(),
        "ownrelaydown"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_with_own_relays_runs_on_them_without_the_public_relays() {
    let mut desk = public("services-own-relay").rooted().await;
    states_until(&mut desk, NodeState::NoRelay).await;
    desk.session.stop().await;

    let relay = RelaySecret::generate().unwrap();
    let (store, locations) = (desk.dir.small(), desk.locations());
    store
        .set_relays(&[relay.public()], Some(&Passphrase::new(PASSPHRASE.into())))
        .unwrap();
    assert!(locations.seed_relays(&store, desk.node()).unwrap());
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let record = AddressRecord::sign(&relay, 1, &[closed]).unwrap();
    assert_eq!(locations.keep_records(&[record]).unwrap(), 1);

    desk.session.start().await;
    let down = desk
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::OwnRelayDown | NodeState::NoRelay,
                    ..
                }
            )
        })
        .await;

    assert_eq!(
        down,
        AppEvent::Node {
            state: NodeState::OwnRelayDown,
            message: Some(OwnRelayState::Unreachable.explain().to_string()),
        }
    );
    assert_eq!(desk.session.services().await.unwrap().choice, "unset");
    desk.session.stop().await;
}
