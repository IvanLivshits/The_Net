use std::sync::Arc;

use net_core::{DeviceProof, Discovery, LocalDirectory, Passphrase, RevocationList};

use super::{
    PASSPHRASE, a_running_node_that_met_a_device_holds, names, only_the_key_is_left,
    pairing::Machine, secret,
};
use crate::{
    bridge::IdentityState,
    session::{AppEvent, NodeState, Session},
};

pub(super) async fn paired(desk: &mut Machine, name: &str, directory: &LocalDirectory) -> Machine {
    let device = Machine::new(&format!("devices-{name}"), directory);
    let invite = desk.invite().await;
    let joining = device.join(name, &invite);
    let (asked, _) = desk.request().await;
    desk.session.invite_answer(true, asked).unwrap();
    desk.event(|event| matches!(event, AppEvent::Paired { .. }))
        .await;
    joining.await.unwrap().unwrap();
    device
}

fn listed(state: &IdentityState) -> Vec<String> {
    match state {
        IdentityState::Present { devices, .. } => {
            devices.iter().map(|device| device.name.clone()).collect()
        }
        other => panic!("no identity: {other:?}"),
    }
}

async fn removed(machine: &mut Machine) {
    machine
        .event(|event| {
            matches!(
                event,
                AppEvent::Node {
                    state: NodeState::Removed,
                    ..
                }
            )
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_probe_tells_which_device_answers_and_which_does_not() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-probe-desk", &directory).await;
    let tablet = paired(&mut desk, "tablet", &directory).await;
    let phone = paired(&mut desk, "phone", &directory).await;
    assert_eq!(
        listed(&desk.session.identity().await),
        ["desk", "tablet", "phone"]
    );
    phone.session.stop().await;

    let probed = desk.session.devices_probe().await.unwrap();

    assert!(probed.at > 1_700_000_000);
    assert_eq!(probed.devices.len(), 2);
    let (first, second) = (&probed.devices[0], &probed.devices[1]);
    assert_eq!(first.node, tablet.node().to_string());
    assert!(first.online && first.ms.is_some());
    assert_eq!(first.route, Some("direct"));
    assert!(first.text.starts_with("Online, direct, "), "{}", first.text);
    assert_eq!(second.node, phone.node().to_string());
    assert!(!second.online && second.ms.is_none() && second.route.is_none());
    assert_eq!(second.text, "Did not answer.");
    assert_eq!(
        serde_json::to_value(second).unwrap(),
        serde_json::json!({
            "node": phone.node().to_string(),
            "online": false,
            "route": null,
            "ms": null,
            "text": "Did not answer.",
        })
    );

    assert_eq!(
        tablet.session.devices_probe().await,
        Err("This device does not hold the list of your devices.".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_with_a_wrong_name_or_passphrase_changes_nothing() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-wrong-desk", &directory).await;
    let tablet = paired(&mut desk, "tablet", &directory).await;
    let (store, own, device) = (desk.dir.small(), desk.node(), tablet.node());
    let before = names(&desk.dir.0.join("root"));
    let remove = |device: String, name: &str, passphrase: &str| {
        let (session, name, passphrase) = (
            Arc::clone(&desk.session),
            name.to_string(),
            secret(passphrase),
        );
        async move { session.device_remove(device, name, passphrase).await }
    };

    assert_eq!(
        remove(device.to_string(), "tablett", PASSPHRASE).await,
        Err("The name does not match the name of the device.".to_string())
    );
    assert_eq!(
        remove(device.to_string(), "tablet", "a wrong passphrase").await,
        Err("The passphrase does not open the root key.".to_string())
    );
    assert_eq!(
        remove(own.to_string(), "desk", PASSPHRASE).await,
        Err("This is the device that you use now. It cannot remove itself.".to_string())
    );
    assert_eq!(
        remove("not a key".to_string(), "tablet", PASSPHRASE).await,
        Err("This device is not in the list of your devices.".to_string())
    );

    assert_eq!(store.revocation_list().unwrap(), None);
    assert_eq!(names(&desk.dir.0.join("root")), before);
    assert!(!desk.locations().revocation_file().exists());
    assert_eq!(listed(&desk.session.identity().await), ["desk", "tablet"]);
    let probed = desk.session.devices_probe().await.unwrap();
    assert!(probed.devices[0].online);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_is_refused_learns_it_and_can_reset() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-remove-desk", &directory).await;
    let mut tablet = paired(&mut desk, "tablet", &directory).await;
    let phone = paired(&mut desk, "phone", &directory).await;
    let old = tablet.node();

    let state = desk
        .session
        .device_remove(old.to_string(), "tablet".into(), secret(PASSPHRASE))
        .await
        .unwrap();

    assert_eq!(listed(&state), ["desk", "phone"]);
    let list = desk.dir.small().revocation_list().unwrap().unwrap();
    assert_eq!(list.nodes(), [old]);
    assert_eq!(
        RevocationList::load(&desk.locations().revocation_file()).unwrap(),
        list
    );
    removed(&mut tablet).await;
    assert_eq!(
        RevocationList::load(&tablet.locations().revocation_file()).unwrap(),
        list
    );
    let probed = desk.session.devices_probe().await.unwrap();
    assert_eq!(probed.devices.len(), 1);
    assert_eq!(probed.devices[0].node, phone.node().to_string());
    assert!(probed.devices[0].online);

    let again = Session::new(
        tablet.dir.locations(),
        tablet.dir.small(),
        Discovery::Local(directory.clone()),
    );
    let (sender, mut events) = tokio::sync::mpsc::unbounded_channel();
    again.listen(Arc::new(move |event| {
        let _ = sender.send(event);
    }));
    again.start().await;
    let mut last = None;
    while let Ok(event) = events.try_recv() {
        last = Some(event);
    }
    assert_eq!(
        last,
        Some(AppEvent::Node {
            state: NodeState::Removed,
            message: None
        })
    );

    assert_eq!(tablet.session.device_reset().await, Ok(IdentityState::None));
    only_the_key_is_left(&tablet.dir.0).await;
    assert_ne!(tablet.node(), old);
    assert_eq!(tablet.session.identity().await, IdentityState::None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_that_was_away_learns_it_when_it_dials_an_own_device() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-away-desk", &directory).await;
    let mut tablet = paired(&mut desk, "tablet", &directory).await;
    let tablet_node = tablet.node();
    tablet.session.stop().await;

    desk.session
        .device_remove(tablet_node.to_string(), "tablet".into(), secret(PASSPHRASE))
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!tablet.locations().revocation_file().exists());

    let config = {
        let locations = tablet.locations();
        let identity = net_core::Identity::load_or_create(&locations.key_file).unwrap();
        locations
            .node_config(identity, Discovery::Local(directory.clone()))
            .unwrap()
    };
    let node = net_core::Node::bind(config).await.unwrap();
    let mut events = node.events();
    let error = node.dial(desk.node()).await.unwrap_err();

    assert!(matches!(error, net_core::Error::RejectedByPeer), "{error}");
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), events.next()).await {
            Ok(Some(net_core::NetEvent::ThisDeviceRevoked { version })) => {
                assert_eq!(version, 1);
                break;
            }
            Ok(Some(_)) => {}
            other => panic!("the device did not learn of its removal: {other:?}"),
        }
    }
    assert!(tablet.locations().revocation_file().exists());
    tablet.session.start().await;
    removed(&mut tablet).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_that_already_learned_it_gets_the_refusal_when_it_dials_an_own_device() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-learned-desk", &directory).await;
    let tablet = paired(&mut desk, "tablet", &directory).await;
    let tablet_node = tablet.node();
    tablet.session.stop().await;
    desk.session
        .device_remove(tablet_node.to_string(), "tablet".into(), secret(PASSPHRASE))
        .await
        .unwrap();
    let config = {
        let locations = tablet.locations();
        let identity = net_core::Identity::load_or_create(&locations.key_file).unwrap();
        locations
            .node_config(identity, Discovery::Local(directory.clone()))
            .unwrap()
    };
    let node = net_core::Node::bind(config).await.unwrap();
    let mut events = node.events();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), events.next()).await {
            Ok(Some(net_core::NetEvent::ThisDeviceRevoked { .. })) => break,
            Ok(Some(_)) => {}
            other => panic!("the start of the node did not bring the removal: {other:?}"),
        }
    }

    let error = node.dial(desk.node()).await.unwrap_err();

    assert!(matches!(error, net_core::Error::RejectedByPeer), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_healthy_device_resets_to_a_first_run_and_the_root_machine_does_not() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-reset-desk", &directory).await;
    let tablet = paired(&mut desk, "tablet", &directory).await;
    let old = tablet.node();
    let held = ["node.devices", "node.key", "node.proof"];
    a_running_node_that_met_a_device_holds(&tablet.dir.0, &held).await;

    assert_eq!(tablet.session.device_reset().await, Ok(IdentityState::None));

    only_the_key_is_left(&tablet.dir.0).await;
    assert_ne!(tablet.node(), old);
    assert!(DeviceProof::load(&tablet.locations().proof_file()).is_err());

    let before = (names(&desk.dir.0), desk.node());
    assert_eq!(
        desk.session.device_reset().await,
        Err("This machine holds the root keys, so it is not reset here.".to_string())
    );
    assert_eq!((names(&desk.dir.0), desk.node()), before);
    assert_eq!(listed(&desk.session.identity().await), ["desk", "tablet"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_start_brings_the_files_of_the_root_machine_up_to_date() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("devices-catch-up-desk", &directory).await;
    let tablet = paired(&mut desk, "tablet", &directory).await;
    desk.session.stop().await;
    let list = desk
        .dir
        .small()
        .revoke(
            tablet.node(),
            desk.node(),
            Some(&Passphrase::new(PASSPHRASE.into())),
        )
        .unwrap();
    assert!(!desk.locations().revocation_file().exists());

    desk.session.start().await;

    assert_eq!(
        RevocationList::load(&desk.locations().revocation_file()).unwrap(),
        list
    );
    assert_eq!(listed(&desk.session.identity().await), ["desk"]);
}
