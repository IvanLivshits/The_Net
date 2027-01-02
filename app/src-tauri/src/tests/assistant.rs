use net_core::{AssistantAction, AssistantAnswer, Error, Intent, LocalDirectory, PersonId};

use super::{
    PASSPHRASE,
    calls::{Pair, befriended, ended, friends, rings, talks, view},
    pairing::Machine,
    secret,
};
use crate::session::{AppEvent, CallView, Turn, sentence};

fn person(text: &str) -> PersonId {
    text.parse().unwrap()
}

async fn answer(machine: &Machine, words: &str) -> String {
    let talk = machine.session.assistant_say(words.to_string()).await;
    let turn = talk.turns.last().unwrap();
    assert_eq!(turn.said, words.trim());
    turn.answer.clone()
}

async fn stop(pair: Pair) {
    pair.alice.session.stop().await;
    pair.bob.session.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_words_pings_the_friend_and_starts_the_call_when_the_friend_answers() {
    let mut pair = friends("assistant-call").await;

    let said = answer(&pair.alice, "позвони Бобу").await;

    assert_eq!(said, "Bob answered the ping. The call starts.");
    let pinged = pair.alice.session.friends().unwrap()[0].last.clone();
    assert!(pinged.is_some_and(|ping| ping.answered));
    let incoming = CallView::Incoming {
        person: pair.alice_id.clone(),
        name: Some("Alice".into()),
    };
    assert_eq!(
        view(&mut pair.bob, |call| matches!(
            call,
            CallView::Incoming { .. }
        ))
        .await,
        incoming
    );
    pair.bob.session.call_answer(true);
    for machine in [&mut pair.alice, &mut pair.bob] {
        view(machine, |call| matches!(call, CallView::Talking { .. })).await;
    }
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_friend_that_does_not_answer_the_ping_is_not_called_and_the_answer_says_so() {
    let mut pair = friends("assistant-silent").await;
    pair.bob
        .session
        .friend_remove(pair.alice_id.clone())
        .await
        .unwrap();
    pair.bob.event(|event| *event == AppEvent::Friends).await;

    assert_eq!(answer(&pair.alice, "ping Bob").await, "Bob: No answer.");
    assert_eq!(
        answer(&pair.alice, "call Bob").await,
        "Bob did not answer the ping, so I did not call."
    );

    assert_eq!(pair.alice.session.call_view(), CallView::None);
    assert_eq!(pair.bob.session.call_view(), CallView::None);
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ping_in_words_gives_the_result_of_the_button_in_a_sentence() {
    let pair = friends("assistant-ping").await;

    let said = answer(&pair.alice, "Ping bob").await;

    let pinged = pair.alice.session.friends().unwrap()[0]
        .last
        .clone()
        .unwrap();
    assert!(pinged.answered);
    assert_eq!(said, format!("Bob: {}.", pinged.text));
    assert_eq!(pair.alice.session.call_view(), CallView::None);
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn during_a_call_a_call_in_words_is_refused_and_hang_up_ends_the_call() {
    let mut pair = friends("assistant-talking").await;
    talks(&mut pair).await;

    assert_eq!(
        answer(&pair.alice, "call Bob").await,
        "This device is in another call. End that call before you start a new one."
    );
    assert!(matches!(
        pair.alice.session.call_view(),
        CallView::Talking { .. }
    ));
    assert_eq!(
        answer(&pair.alice, "повесь трубку").await,
        "The call is ended."
    );

    ended(&mut pair.alice).await;
    ended(&mut pair.bob).await;
    pair.alice.session.call_dismiss();
    assert_eq!(answer(&pair.alice, "hang up").await, "No call goes on now.");
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hang_up_cancels_a_call_that_rings_out_and_does_not_decline_a_call_that_rings_in() {
    let mut pair = friends("assistant-ringing").await;
    rings(&mut pair).await;

    assert_eq!(
        answer(&pair.bob, "hang up").await,
        "A friend is calling you. Answer or decline on the call bar: I do not do that."
    );
    assert!(matches!(
        pair.bob.session.call_view(),
        CallView::Incoming { .. }
    ));
    assert_eq!(
        answer(&pair.bob, "call Alice").await,
        "This device is in another call. End that call before you start a new one."
    );
    assert_eq!(answer(&pair.alice, "hang up").await, "The call is ended.");

    ended(&mut pair.alice).await;
    view(&mut pair.bob, |call| {
        !matches!(call, CallView::Incoming { .. })
    })
    .await;
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_intent_outside_the_list_of_the_bridge_is_refused_whatever_made_it() {
    let pair = friends("assistant-list").await;
    let bob = person(&pair.bob_id);
    let stranger: PersonId = pair.alice_id.parse().unwrap();
    let refused = AssistantAnswer::NotAllowed;

    assert_eq!(
        pair.alice
            .session
            .assistant_run(Intent::Call(stranger))
            .await,
        refused
    );
    assert_eq!(
        pair.alice
            .session
            .assistant_run(Intent::Ping(stranger))
            .await,
        refused
    );
    pair.alice
        .session
        .set_assistant_actions(&[AssistantAction::Ping, AssistantAction::Help]);
    assert_eq!(
        pair.alice.session.assistant_run(Intent::Call(bob)).await,
        refused
    );
    assert_eq!(
        pair.alice.session.assistant_run(Intent::HangUp).await,
        refused
    );
    assert_eq!(
        answer(&pair.alice, "call Bob").await,
        "The app does not let me do this."
    );
    assert!(matches!(
        pair.alice.session.assistant_run(Intent::Ping(bob)).await,
        AssistantAnswer::Pinged { .. }
    ));

    assert_eq!(pair.alice.session.call_view(), CallView::None);
    assert_eq!(pair.bob.session.call_view(), CallView::None);
    assert_eq!(pair.alice.session.friends().unwrap().len(), 1);
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_words_that_are_no_action_get_their_sentences_and_the_exchange_keeps_50_turns() {
    let pair = friends("assistant-words").await;

    assert_eq!(pair.alice.session.assistant_view().turns, []);
    assert_eq!(
        pair.alice.session.assistant_view().label,
        "Ask the assistant"
    );
    assert_eq!(
        answer(&pair.alice, "help").await,
        "I can ping a friend, call a friend and hang up. Write, for example: ping Igor, call Igor, hang up."
    );
    assert_eq!(
        answer(&pair.alice, "call Oleg").await,
        "You have no friend with this name."
    );
    assert_eq!(
        answer(&pair.alice, "  what is the weather ").await,
        "I did not understand this. I can ping a friend, call a friend and hang up."
    );
    assert_eq!(
        answer(&pair.alice, "remove Bob").await,
        "I did not understand this. I can ping a friend, call a friend and hang up."
    );
    assert_eq!(
        pair.alice
            .session
            .assistant_say("   ".into())
            .await
            .turns
            .len(),
        4
    );
    for _ in 0..60 {
        answer(&pair.alice, "hello").await;
    }
    let turns = pair.alice.session.assistant_view().turns;
    assert_eq!(turns.len(), 50);
    assert!(turns.iter().all(|turn| turn.said == "hello"));
    let long = "x".repeat(2_000);
    let kept = pair.alice.session.assistant_say(long).await.turns;
    assert_eq!(kept.last().map(|turn| turn.said.len()), Some(500));

    assert_eq!(pair.alice.session.friends().unwrap().len(), 1);
    assert_eq!(pair.alice.session.call_view(), CallView::None);
    stop(pair).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_with_no_identity_and_no_node_gets_the_sentences_and_no_action() {
    let machine = Machine::new("assistant-empty", &LocalDirectory::new());

    assert_eq!(
        answer(&machine, "call Igor").await,
        "You have no friend with this name."
    );
    assert_eq!(answer(&machine, "hang up").await, "No call goes on now.");
    assert_eq!(
        machine.session.assistant_view().turns.first(),
        Some(&Turn {
            said: "call Igor".into(),
            answer: "You have no friend with this name.".into(),
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_limited_device_gets_from_the_assistant_what_its_buttons_give() {
    let directory = LocalDirectory::new();
    let alice = Machine::root("assistant-limited-alice", &directory).await;
    let bob = Machine::root("assistant-limited-bob", &directory).await;
    let mut pair = befriended(alice, bob).await;
    let mut tablet = Machine::new("assistant-limited-tablet", &directory);
    let invite = pair
        .alice
        .session
        .invite_start(secret(PASSPHRASE), "limited")
        .await
        .unwrap()
        .text;
    let joining = tablet.join("tablet", &invite);
    let (asked, _) = pair.alice.request().await;
    pair.alice.session.invite_answer(true, asked).unwrap();
    pair.alice
        .event(|event| matches!(event, AppEvent::Paired { .. }))
        .await;
    joining.await.unwrap().unwrap();

    pair.alice.session.devices_probe().await.unwrap();
    tablet.event(|event| *event == AppEvent::Friends).await;
    let incoming = |call: &CallView| matches!(call, CallView::Incoming { .. });

    let button = tablet.session.friend_ping(pair.bob_id.clone()).await;
    assert!(button.is_ok_and(|pinged| pinged.answered));
    assert!(
        answer(&tablet, "ping Bob")
            .await
            .starts_with("Bob: Answered in ")
    );

    assert_eq!(
        answer(&tablet, "call Bob").await,
        "Bob answered the ping. The call starts."
    );
    view(&mut pair.bob, incoming).await;
    pair.bob.session.call_answer(true);
    for machine in [&mut tablet, &mut pair.bob] {
        view(machine, |call| matches!(call, CallView::Talking { .. })).await;
    }
    assert_eq!(answer(&tablet, "hang up").await, "The call is ended.");
    for machine in [&mut tablet, &mut pair.bob] {
        ended(machine).await;
        machine.session.call_dismiss();
    }
    tablet.session.call_start(pair.bob_id.clone()).unwrap();
    view(&mut pair.bob, incoming).await;

    assert_eq!(
        tablet.session.friend_invite_start().await.err(),
        Some(sentence(&Error::FriendsNeedFullRole.to_string()))
    );
    assert_eq!(
        answer(&tablet, "remove Bob").await,
        "I did not understand this. I can ping a friend, call a friend and hang up."
    );
    assert_eq!(tablet.session.friends().unwrap().len(), 1);
    tablet.session.stop().await;
    stop(pair).await;
}
