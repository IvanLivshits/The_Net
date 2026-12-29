use std::sync::Arc;

use net_core::{CallNumbers, LocalDirectory};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::{
    calls::{Pair, ended, friends, talks, view},
    pairing::Machine,
};
use crate::{
    bridge::IdentityState,
    session::{AppEvent, CallTold, CallView, CallWindow, NumbersView, Session},
};

fn watched(machine: &Machine) -> UnboundedReceiver<CallTold> {
    let (told, watched) = unbounded_channel();
    machine.session.call_watch(Arc::new(move |message| {
        let _ = told.send(message);
    }));
    watched
}

fn delay_of(call: &CallView) -> Option<String> {
    match call {
        CallView::Talking { delay, .. } => delay.clone(),
        _ => None,
    }
}

async fn numbers(watched: &mut UnboundedReceiver<CallTold>) -> Option<NumbersView> {
    loop {
        if let CallTold::Numbers { numbers } = watched.recv().await.unwrap() {
            return numbers;
        }
    }
}

async fn a_second_that_played_sound(machine: &Machine) {
    let mut seconds = watched(machine);
    while machine
        .session
        .numbers_text()
        .unwrap()
        .contains("Frames: 0 played")
    {
        assert!(numbers(&mut seconds).await.is_some());
    }
}

async fn a_second_with_a_delay(machine: &mut Machine) -> String {
    let call = view(machine, |call| delay_of(call).is_some()).await;
    delay_of(&call).unwrap()
}

#[tokio::test]
async fn with_the_numbers_off_no_number_reaches_the_main_window_or_the_small_one() {
    let mut pair = friends("numbers-off").await;
    let mut small = watched(&pair.bob);
    pair.alice.session.numbers_set(true).await.unwrap();
    let mut other_side = watched(&pair.alice);
    talks(&mut pair).await;

    for _ in 0..3 {
        assert!(numbers(&mut other_side).await.is_some());
        let call = pair.bob.session.call_view();
        assert!(
            matches!(&call, CallView::Talking { line, trouble: None, delay: None, .. }
                if line.starts_with("Good connection")),
            "{call:?}"
        );
    }
    while let Ok(event) = pair.bob.events.try_recv() {
        if let AppEvent::Call { call } = event {
            assert_eq!(delay_of(&call), None);
        }
    }
    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;

    while let Ok(message) = small.try_recv() {
        match message {
            CallTold::Call { call } => assert_eq!(delay_of(&call), None),
            CallTold::Numbers { numbers } => panic!("the small window got {numbers:?}"),
        }
    }
    let view = pair.bob.session.sound_view().await.unwrap();
    assert!(!view.numbers);
    assert_eq!(view.numbers_label, "Show the numbers of a call");
    assert_eq!(view.copy_label, "Copy the numbers of the last call");
}

#[tokio::test]
async fn with_the_numbers_on_both_windows_get_them_and_the_small_one_grows_for_them() {
    let mut pair = friends("numbers-on").await;
    assert!(pair.bob.session.numbers_set(true).await.unwrap().numbers);
    let mut small = watched(&pair.bob);
    let (asked, mut asks) = unbounded_channel();
    pair.bob.session.window_hook(Arc::new(move |window| {
        let _ = asked.send(window);
    }));
    pair.bob.session.main_focus(false);
    talks(&mut pair).await;

    let delay = a_second_with_a_delay(&mut pair.bob).await;
    assert!(delay.ends_with(" ms there and back"), "{delay}");
    let shown = numbers(&mut small).await.unwrap();
    assert_eq!(shown.label, "There and back, now");
    assert!(!shown.graph.is_empty() && shown.graph.len() <= 60);
    assert!(
        shown
            .graph_text
            .starts_with("There and back in the last minute: ")
    );
    let labels: Vec<&str> = shown.values.iter().map(|value| value.label).collect();
    assert_eq!(labels, ["Sound lost", "Sound waits", "Mouth to ear"]);
    let mut tallest = 0;
    while let Ok(window) = asks.try_recv() {
        tallest = tallest.max(window.map_or(0, |CallWindow { height }| height));
    }
    assert!(tallest >= 300, "{tallest}");

    pair.bob.session.numbers_set(false).await.unwrap();

    while numbers(&mut small).await.is_some() {}
    view(&mut pair.bob, |call| {
        matches!(call, CallView::Talking { delay: None, .. })
    })
    .await;
    let lower = loop {
        if let Some(CallWindow { height }) = asks.recv().await.unwrap() {
            break height;
        }
    };
    assert!(lower < tallest, "{lower} and {tallest}");
}

#[tokio::test]
async fn the_choice_to_show_the_numbers_is_stored_on_this_device() {
    let machine = Machine::new("numbers-stored", &LocalDirectory::new());

    machine.session.numbers_set(true).await.unwrap();

    let next = Session::new(
        machine.dir.locations(),
        machine.dir.small(),
        net_core::Discovery::Local(LocalDirectory::new()),
    );
    next.set_sound(Arc::new(machine.sound.clone()), None);
    assert!(next.sound_view().await.unwrap().numbers);
    assert!(!next.numbers_set(false).await.unwrap().numbers);
    assert!(!machine.session.sound_view().await.unwrap().numbers);
}

async fn who(machine: &Machine) -> Vec<String> {
    let IdentityState::Present {
        person,
        node,
        name,
        devices,
        ..
    } = machine.session.identity().await
    else {
        panic!("no identity");
    };
    let mut known = vec![person, machine.dir.0.display().to_string()];
    known.extend(node);
    known.extend(name);
    known.extend(
        devices
            .into_iter()
            .flat_map(|device| [device.node, device.name]),
    );
    known
}

fn holds_nothing_of(text: &str, pair_knows: &[String]) {
    for secret in pair_knows {
        assert!(!text.contains(secret.as_str()), "{secret} is in:\n{text}");
    }
    for word in [
        "Alice",
        "Bob",
        "tnp_",
        "127.0.0.1",
        "::1",
        "localhost",
        "http",
        "relay.",
    ] {
        assert!(!text.contains(word), "{word} is in:\n{text}");
    }
    let longest_run = text
        .split(|letter: char| !letter.is_ascii_alphanumeric())
        .map(str::len)
        .max()
        .unwrap();
    assert!(
        longest_run < 16,
        "a run of {longest_run} letters in:\n{text}"
    );
    let starts = [
        "The Net ",
        "Call: ",
        "Path: ",
        "There and back: ",
        "Sound lost: ",
        "Sound waits: ",
        "Mouth to ear, an estimate: ",
        "Frames: ",
        "Silence: ",
        "Sent: ",
        "Largest lateness: ",
        "The network was slow for ",
    ];
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), starts.len());
    for (line, start) in lines.iter().zip(starts) {
        assert!(line.starts_with(start), "{line}");
    }
}

async fn known_to(pair: &Pair) -> Vec<String> {
    let mut known = who(&pair.alice).await;
    known.extend(who(&pair.bob).await);
    known.extend([pair.alice_id.clone(), pair.bob_id.clone()]);
    known
}

#[tokio::test]
async fn the_text_of_the_numbers_is_of_the_call_that_goes_on_or_of_the_last_one_and_names_nobody() {
    let mut pair = friends("numbers-text").await;
    let known = known_to(&pair).await;
    assert_eq!(
        pair.bob.session.numbers_text(),
        Err(CallNumbers::NO_CALL.to_string())
    );
    for machine in [&pair.bob, &pair.alice] {
        machine.session.numbers_set(true).await.unwrap();
    }
    talks(&mut pair).await;
    for machine in [&pair.bob, &pair.alice] {
        a_second_that_played_sound(machine).await;
    }

    let going_on = pair.bob.session.numbers_text().unwrap();
    holds_nothing_of(&going_on, &known);
    let first = format!(
        "The Net {}, {} {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    assert!(going_on.starts_with(&first), "{going_on}");
    assert!(going_on.contains("\nPath: direct\n"), "{going_on}");

    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;
    ended(&mut pair.alice).await;

    for machine in [&pair.bob, &pair.alice] {
        let last = machine.session.numbers_text().unwrap();
        holds_nothing_of(&last, &known);
        assert!(!last.contains("Frames: 0 played"), "{last}");
    }
    eprintln!("{}", pair.bob.session.numbers_text().unwrap());
}
