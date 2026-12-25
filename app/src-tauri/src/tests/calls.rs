use std::sync::Arc;

use net_core::{CallEnd, Error, LocalDirectory};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use super::{
    friends::{added, met},
    pairing::Machine,
};
use crate::session::{AppEvent, CallView, sentence};

struct Pair {
    alice: Machine,
    bob: Machine,
    alice_id: String,
    bob_id: String,
}

async fn friends(name: &str) -> Pair {
    let directory = LocalDirectory::new();
    let mut alice = Machine::root(&format!("{name}-alice"), &directory).await;
    let bob = Machine::root(&format!("{name}-bob"), &directory).await;
    met(&mut alice, &bob).await;
    let (at_alice, at_bob) = tokio::join!(
        alice.session.friend_answer(true, "Bob".into()),
        bob.session.friend_answer(true, "Alice".into())
    );
    Pair {
        bob_id: added(at_alice).person,
        alice_id: added(at_bob).person,
        alice,
        bob,
    }
}

async fn view(machine: &mut Machine, wanted: impl Fn(&CallView) -> bool) -> CallView {
    let event = machine
        .event(|event| matches!(event, AppEvent::Call { call } if wanted(call)))
        .await;
    match event {
        AppEvent::Call { call } => call,
        other => panic!("not a call: {other:?}"),
    }
}

async fn ended(machine: &mut Machine) -> String {
    match view(machine, |call| matches!(call, CallView::Ended { .. })).await {
        CallView::Ended { text, .. } => text,
        other => panic!("the call did not end: {other:?}"),
    }
}

#[tokio::test]
async fn a_call_starts_from_a_thread_that_is_outside_the_runtime() {
    let mut pair = friends("call-thread").await;
    let session = Arc::clone(&pair.alice.session);
    let bob = pair.bob_id.clone();

    let started = std::thread::spawn(move || session.call_start(bob))
        .join()
        .unwrap();

    assert_eq!(started, Ok(()));
    let incoming = CallView::Incoming {
        person: pair.alice_id.clone(),
    };
    assert_eq!(view(&mut pair.bob, |_| true).await, incoming);
}

async fn rings(pair: &mut Pair) {
    pair.alice.session.call_start(pair.bob_id.clone()).unwrap();
    let calling = CallView::Calling {
        person: pair.bob_id.clone(),
    };
    assert_eq!(view(&mut pair.alice, |_| true).await, calling);
    let incoming = CallView::Incoming {
        person: pair.alice_id.clone(),
    };
    assert_eq!(view(&mut pair.bob, |_| true).await, incoming);
}

async fn talks(pair: &mut Pair) {
    rings(pair).await;
    pair.bob.session.call_answer(true);
    for machine in [&mut pair.alice, &mut pair.bob] {
        view(machine, |call| matches!(call, CallView::Talking { .. })).await;
    }
}

fn heard(machine: &Machine) -> UnboundedReceiver<(u32, Vec<u8>)> {
    let (sender, frames) = unbounded_channel();
    machine.session.call_frames(Arc::new(move |seq, frame| {
        let _ = sender.send((seq, frame));
    }));
    frames
}

fn takes_no_frame(machine: &Machine) {
    assert_eq!(
        machine.session.call_send(b"sound"),
        Err(sentence(&Error::CallEnded.to_string()))
    );
}

#[tokio::test]
async fn a_call_by_the_commands_carries_frames_only_between_the_accept_and_the_end() {
    let mut pair = friends("call-commands").await;
    let (mut at_alice, mut at_bob) = (heard(&pair.alice), heard(&pair.bob));

    rings(&mut pair).await;
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);

    pair.bob.session.call_answer(true);
    for (machine, person) in [
        (&mut pair.alice, &pair.bob_id),
        (&mut pair.bob, &pair.alice_id),
    ] {
        let talking = view(machine, |call| matches!(call, CallView::Talking { .. })).await;
        assert!(
            matches!(&talking, CallView::Talking { person: with, route: Some("direct"), .. } if with == person),
            "{talking:?}"
        );
    }
    pair.alice.session.call_send(b"from alice").unwrap();
    pair.bob.session.call_send(b"from bob").unwrap();
    assert_eq!(at_bob.recv().await, Some((0, b"from alice".to_vec())));
    assert_eq!(at_alice.recv().await, Some((0, b"from bob".to_vec())));
    assert_eq!(
        pair.alice.session.call_start(pair.bob_id.clone()),
        Err(sentence(&Error::InACall.to_string()))
    );

    pair.alice.session.call_hang_up();

    assert_eq!(ended(&mut pair.alice).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::PeerHungUp.explain());
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
    pair.alice.session.call_dismiss();
    assert_eq!(pair.alice.session.call_view(), CallView::None);
}

#[tokio::test]
async fn a_declined_call_ends_on_the_caller_with_the_sentence_of_the_core_and_takes_no_frame() {
    let mut pair = friends("call-declined").await;
    rings(&mut pair).await;

    pair.bob.session.call_answer(false);

    assert_eq!(ended(&mut pair.alice).await, CallEnd::Declined.explain());
    assert_eq!(view(&mut pair.bob, |_| true).await, CallView::None);
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
}

#[tokio::test]
async fn a_caller_that_stops_before_the_answer_ends_the_ringing_and_no_side_takes_a_frame() {
    let mut pair = friends("call-stopped").await;
    rings(&mut pair).await;

    pair.alice.session.call_hang_up();

    assert_eq!(ended(&mut pair.alice).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::Cancelled.explain());
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
    pair.bob.session.call_answer(true);
    assert!(matches!(
        pair.bob.session.call_view(),
        CallView::Ended { .. }
    ));
}

#[tokio::test]
async fn the_side_that_did_not_hang_up_can_hang_up_too() {
    let mut pair = friends("call-callee-ends").await;
    talks(&mut pair).await;

    pair.bob.session.call_hang_up();

    assert_eq!(ended(&mut pair.bob).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.alice).await, CallEnd::PeerHungUp.explain());
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
}

#[tokio::test]
async fn a_node_that_stops_during_a_call_hangs_up_and_the_call_ends_on_both_sides() {
    let mut pair = friends("call-node-stops").await;
    talks(&mut pair).await;

    pair.alice.session.stop().await;

    assert_eq!(ended(&mut pair.alice).await, CallEnd::Lost.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::PeerHungUp.explain());
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
}

#[tokio::test]
async fn a_friend_that_is_removed_during_a_call_ends_the_call_on_both_sides() {
    let mut pair = friends("call-friend-removed").await;
    talks(&mut pair).await;

    pair.bob
        .session
        .friend_remove(pair.alice_id.clone())
        .await
        .unwrap();

    assert_eq!(ended(&mut pair.bob).await, CallEnd::NotAFriend.explain());
    assert_eq!(ended(&mut pair.alice).await, CallEnd::Lost.explain());
    takes_no_frame(&pair.alice);
    takes_no_frame(&pair.bob);
}
