use std::sync::Arc;

use net_core::{CallTrouble, MicrophoneNotice, SoundFallback};
use serde_json::{Value, json};
use tauri::{
    Manager, PhysicalPosition, WebviewWindow, WebviewWindowBuilder,
    ipc::{CallbackFn, InvokeBody},
    test::{INVOKE_KEY, MockRuntime, get_ipc_response, mock_builder},
    webview::InvokeRequest,
};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::{
    calls::{ended, friends, rings, talks, view},
    pairing::Machine,
};
use crate::{
    call_window::{LABEL, MAIN, corner},
    handler,
    plant::Planting,
    session::{CallTold, CallView, CallWindow, call_window},
};

const COMMANDS: &str = include_str!("../../build.rs");
const OF_THE_SMALL_WINDOW: [&str; 5] = [
    "call_answer",
    "call_hang_up",
    "call_mute",
    "call_watch",
    "main_show",
];

fn incoming() -> CallView {
    CallView::Incoming {
        person: "tnp_a".into(),
        name: Some("Alice".into()),
    }
}

fn talking(microphone: Option<&'static str>, devices: Option<&'static str>) -> CallView {
    CallView::Talking {
        person: "tnp_a".into(),
        name: Some("Alice".into()),
        since: 0,
        muted: false,
        line: "Good connection, direct",
        trouble: None,
        delay: None,
        microphone,
        devices,
    }
}

fn height(view: &CallView) -> u32 {
    call_window(view, false, false).unwrap().height
}

#[test]
fn the_small_window_is_asked_for_only_while_a_call_rings_in_or_goes_on_and_the_main_one_is_away() {
    let person = || "tnp_a".to_string();
    let shown = [incoming(), talking(None, None)];
    let hidden = [
        CallView::None,
        CallView::Calling { person: person() },
        CallView::Ended {
            person: person(),
            text: "The call ended.".into(),
        },
    ];

    for view in &shown {
        assert!(call_window(view, false, false).is_some(), "{view:?}");
        assert_eq!(call_window(view, true, true), None, "{view:?}");
    }
    for view in &hidden {
        assert_eq!(call_window(view, false, true), None, "{view:?}");
        assert_eq!(call_window(view, true, true), None, "{view:?}");
    }
}

#[test]
fn the_small_window_grows_for_each_sentence_that_it_shows() {
    let silent = MicrophoneNotice::Silent.explain();
    let failed = MicrophoneNotice::Failed.explain();
    let fallback = SoundFallback::Microphone.explain();
    let plain = height(&talking(None, None));

    assert!(height(&talking(Some(silent), None)) > plain);
    assert!(height(&talking(Some(failed), None)) > height(&talking(Some(silent), None)));
    assert!(height(&talking(None, Some(fallback))) > plain);
    assert!(
        height(&talking(Some(silent), Some(fallback))) > height(&talking(None, Some(fallback)))
    );
    assert!(height(&incoming()) > plain);
    let trouble = CallView::Talking {
        person: "tnp_a".into(),
        name: None,
        since: 0,
        muted: false,
        line: "Direct connection",
        trouble: Some(CallTrouble::Loses.explain()),
        delay: None,
        microphone: None,
        devices: None,
    };
    assert!(height(&trouble) > plain);
    let with_numbers = call_window(&talking(None, None), false, true)
        .unwrap()
        .height;
    assert!(with_numbers >= plain + 150, "{with_numbers}");
}

#[test]
fn the_small_window_appears_near_the_lower_right_corner_of_the_work_area() {
    let area = (PhysicalPosition::new(1920, 0), (2560, 1400));

    let place = corner(area, 1.0, 148);
    let doubled = corner(area, 2.0, 148);

    assert_eq!(
        place,
        PhysicalPosition::new(1920 + 2560 - 360 - 24, 1400 - 148 - 24)
    );
    assert_eq!(
        doubled,
        PhysicalPosition::new(1920 + 2560 - 720 - 48, 1400 - 296 - 48)
    );
}

fn asks(machine: &Machine) -> UnboundedReceiver<Option<CallWindow>> {
    let (asked, asks) = unbounded_channel();
    machine.session.window_hook(Arc::new(move |window| {
        let _ = asked.send(window);
    }));
    asks
}

#[tokio::test]
async fn the_small_window_shows_and_hides_with_the_call_and_with_the_focus_of_the_main_window() {
    let mut pair = friends("small-window").await;
    let mut asks = asks(&pair.bob);
    let ringing = Some(CallWindow {
        height: height(&incoming()),
    });
    let going_on = Some(CallWindow {
        height: height(&talking(None, None)),
    });

    pair.bob.session.main_focus(false);
    rings(&mut pair).await;
    assert_eq!(asks.recv().await, Some(ringing));

    pair.bob.session.main_focus(true);
    assert_eq!(asks.recv().await, Some(None));
    pair.bob.session.main_focus(false);
    assert_eq!(asks.recv().await, Some(ringing));

    pair.bob.session.call_answer(true);
    assert_eq!(asks.recv().await, Some(going_on));

    pair.bob.session.call_hang_up();
    assert_eq!(asks.recv().await, Some(None));
    ended(&mut pair.bob).await;
    pair.bob.session.call_dismiss();
    pair.bob.session.main_focus(true);
    pair.bob.session.main_focus(false);
    assert!(asks.try_recv().is_err());
}

#[tokio::test]
async fn nothing_asks_for_the_small_window_while_the_main_one_is_in_focus() {
    let mut pair = friends("small-window-focus").await;
    let mut asks = asks(&pair.bob);

    talks(&mut pair).await;
    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;

    assert!(asks.try_recv().is_err());
}

#[tokio::test]
async fn the_two_windows_get_one_state_of_the_call_with_the_name_and_the_mute() {
    let mut pair = friends("small-window-state").await;
    let (told, mut watched) = unbounded_channel();
    pair.bob.session.call_watch(Arc::new(move |message| {
        if let CallTold::Call { call } = message {
            let _ = told.send(call);
        }
    }));
    assert_eq!(watched.recv().await, Some(CallView::None));

    rings(&mut pair).await;
    let ringing = watched.recv().await.unwrap();
    assert_eq!(ringing, pair.bob.session.call_view());
    assert!(matches!(&ringing, CallView::Incoming { name: Some(name), .. } if name == "Alice"));

    pair.bob.session.call_answer(true);
    let main = view(&mut pair.bob, |call| {
        matches!(call, CallView::Talking { .. })
    })
    .await;
    assert_eq!(watched.recv().await, Some(main.clone()));
    assert!(matches!(
        &main,
        CallView::Talking { name: Some(name), muted: false, since, .. } if name == "Alice" && *since > 0
    ));

    pair.bob.session.call_mute(true);
    let muted = |call: &CallView| matches!(call, CallView::Talking { muted: true, .. });
    let main = view(&mut pair.bob, muted).await;
    let small = loop {
        let call = watched.recv().await.unwrap();
        if muted(&call) {
            break call;
        }
    };
    assert_eq!(small, main);
    assert_eq!(pair.bob.session.call_view(), main);

    pair.bob.session.call_mute(false);
    view(&mut pair.bob, |call| {
        matches!(call, CallView::Talking { muted: false, .. })
    })
    .await;
}

#[tokio::test]
async fn a_muted_call_shows_no_sentence_about_the_microphone() {
    let mut pair = friends("small-window-muted").await;
    pair.bob.sound.has_no_microphone();
    rings(&mut pair).await;
    pair.bob.session.call_answer(true);
    let failed = Some(MicrophoneNotice::Failed.explain());
    view(
        &mut pair.bob,
        |call| matches!(call, CallView::Talking { microphone, .. } if *microphone == failed),
    )
    .await;

    pair.bob.session.call_mute(true);

    let muted = view(&mut pair.bob, |call| {
        matches!(call, CallView::Talking { muted: true, .. })
    })
    .await;
    assert!(matches!(
        muted,
        CallView::Talking {
            microphone: None,
            ..
        }
    ));
}

fn windows(machine: &Machine) -> (WebviewWindow<MockRuntime>, WebviewWindow<MockRuntime>) {
    let app = mock_builder()
        .manage(Planting::default())
        .manage(machine.session.clone())
        .invoke_handler(handler())
        .build(tauri::generate_context!(test = true))
        .unwrap();
    let window = |label: &str| {
        WebviewWindowBuilder::new(&app, label, Default::default())
            .build()
            .unwrap()
    };
    (window(MAIN), window(LABEL))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_makes_the_small_window_beside_the_main_one_and_keeps_it_hidden() {
    let machine = Machine::new("small-window-made", &net_core::LocalDirectory::new());
    let app = mock_builder()
        .manage(machine.session.clone())
        .build(tauri::generate_context!(test = true))
        .unwrap();
    WebviewWindowBuilder::new(&app, MAIN, Default::default())
        .build()
        .unwrap();

    crate::call_window::open(app.handle(), &machine.session).unwrap();

    assert!(app.get_webview_window(LABEL).is_some());
    assert_eq!(app.webview_windows().len(), 2);
}

fn sent(window: &WebviewWindow<MockRuntime>, command: &str, arguments: Value) -> Result<(), Value> {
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
    get_ipc_response(window, request).map(|_| ())
}

fn commands() -> Vec<String> {
    let open = ".commands(&[";
    let from = COMMANDS.find(open).unwrap() + open.len();
    let to = from + COMMANDS[from..].find(']').unwrap();
    COMMANDS[from..to]
        .split(',')
        .map(|name| name.trim().trim_matches('"').to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bridge_refuses_the_small_window_each_command_outside_its_list() {
    let machine = Machine::new("small-window-refused", &net_core::LocalDirectory::new());
    let (main, small) = windows(&machine);
    let outside: Vec<String> = commands()
        .into_iter()
        .filter(|name| !OF_THE_SMALL_WINDOW.contains(&name.as_str()))
        .collect();
    assert_eq!(outside.len() + OF_THE_SMALL_WINDOW.len(), commands().len());

    for command in &outside {
        let refused = sent(&small, command, json!({})).unwrap_err();
        let text = refused.to_string();
        assert!(text.contains("not allowed"), "{command}: {text}");
    }
    assert_eq!(
        sent(&small, "call_answer", json!({ "accept": false })),
        Ok(())
    );
    assert_eq!(sent(&small, "call_mute", json!({ "muted": true })), Ok(()));
    assert_eq!(sent(&small, "call_hang_up", json!({})), Ok(()));
    assert_eq!(sent(&small, "main_show", json!({})), Ok(()));
    for command in ["call_watch", "main_show"] {
        let refused = sent(&main, command, json!({})).unwrap_err();
        assert!(refused.to_string().contains("not allowed"), "{command}");
    }
    assert_eq!(sent(&main, "name_hint", json!({})), Ok(()));
}
