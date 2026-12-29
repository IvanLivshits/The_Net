use net_core::{Discovery, OwnRelayState};
use serde_json::{Value, json};
use tauri::{
    WebviewWindow, WebviewWindowBuilder,
    ipc::{CallbackFn, InvokeBody},
    test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder},
    webview::InvokeRequest,
};
use tokio::task::spawn_blocking;

use super::{PASSPHRASE, pairing::Machine, shared::shared_relay};
use crate::{
    handler,
    plant::Planting,
    session::{AppEvent, NodeState},
};

const WINDOW_STACK: usize = 1024 * 1024;
const HALF_OF_IT: usize = 512 * 1024;

fn window(machine: &Machine) -> WebviewWindow<MockRuntime> {
    let app = mock_builder()
        .manage(Planting::default())
        .manage(machine.session.clone())
        .invoke_handler(handler())
        .build(tauri::generate_context!(test = true))
        .unwrap();
    WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap()
}

async fn sent_on(
    stack: usize,
    window: &WebviewWindow<MockRuntime>,
    command: &str,
    arguments: Value,
) -> Result<Value, Value> {
    let origin = if cfg!(windows) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    };
    let request = InvokeRequest {
        cmd: command.to_string(),
        callback: CallbackFn(0),
        error: CallbackFn(1),
        url: origin.parse().unwrap(),
        body: InvokeBody::Json(arguments),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    };
    let window = window.clone();
    let thread = std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || get_ipc_response(&window, request))
        .unwrap();
    spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap()
        .map(|body| body.deserialize().unwrap())
}

async fn planted_through_the_window(stack: usize, name: &str) {
    let relay = shared_relay(&format!("{name}-relay")).await;
    let discovery = Discovery::Public { relay: None };
    let mut machine = Machine::of_a_build(name, discovery, Some(relay.shared.clone()));
    let window = window(&machine);
    let passphrases = json!({ "passphrase": PASSPHRASE, "repeat": PASSPHRASE });

    sent_on(stack, &window, "plant_start", passphrases)
        .await
        .unwrap();
    sent_on(stack, &window, "plant_name", json!({ "name": "desk" }))
        .await
        .unwrap();
    let words = sent_on(stack, &window, "plant_phrase", json!({}))
        .await
        .unwrap();
    let words: Vec<String> = serde_json::from_value(words).unwrap();
    let check = sent_on(
        stack,
        &window,
        "plant_check",
        json!({ "typed": words.join(" ") }),
    )
    .await
    .unwrap();
    let planted = sent_on(stack, &window, "plant_finish", json!({}))
        .await
        .unwrap();

    assert_eq!(check, json!({ "kind": "matches" }));
    assert_eq!(planted["state"], "present");
    let held = machine.locations().own_relays().unwrap();
    assert_eq!(held.list().unwrap().keys(), [relay.shared.key()]);
    let online = OwnRelayState::SharedOnline.explain();
    machine
        .event(|event| {
            matches!(event, AppEvent::Node { state: NodeState::OwnRelay, message }
                if message.as_deref() == Some(online))
        })
        .await;
    machine.session.stop().await;
    relay.server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_plants_through_the_commands_of_the_window_on_a_stack_of_one_mebibyte() {
    planted_through_the_window(WINDOW_STACK, "window-plant").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_plant_fits_in_half_of_the_stack_of_a_window() {
    planted_through_the_window(HALF_OF_IT, "window-plant-half").await;
}
