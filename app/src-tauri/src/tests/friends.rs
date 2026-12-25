use net_core::LocalDirectory;

use super::{pairing::Machine, secret};
use crate::session::{Answered, AppEvent, FriendRow, Pinged};

pub(super) fn added(answered: Result<Answered, String>) -> FriendRow {
    match answered {
        Ok(Answered::Added { friend }) => friend,
        other => panic!("nobody was added: {other:?}"),
    }
}

#[expect(
    clippy::unreachable,
    reason = "the wait gives only the event that its filter names"
)]
async fn code_of_request(machine: &mut Machine) -> String {
    match machine
        .event(|event| matches!(event, AppEvent::FriendRequest { .. }))
        .await
    {
        AppEvent::FriendRequest { code } => code,
        _ => unreachable!(),
    }
}

#[expect(
    clippy::unreachable,
    reason = "the wait gives only the event that its filter names"
)]
async fn end_of_invite(machine: &mut Machine) -> String {
    match machine
        .event(|event| matches!(event, AppEvent::FriendEnded { .. }))
        .await
    {
        AppEvent::FriendEnded { text } => text,
        _ => unreachable!(),
    }
}

pub(super) async fn met(alice: &mut Machine, bob: &Machine) {
    let invite = alice.session.friend_invite_start().await.unwrap();
    assert_eq!(invite.minutes, 10);
    let pasted = bob
        .session
        .friend_invite_paste(secret(&invite.text))
        .await
        .unwrap();
    assert_eq!(code_of_request(alice).await, pasted.code);
    assert_eq!(pasted.code.len(), 6);
}

#[tokio::test]
async fn two_persons_add_each_other_see_each_other_ping_and_one_removes_the_other() {
    let directory = LocalDirectory::new();
    let mut alice = Machine::root("friends-alice", &directory).await;
    let mut bob = Machine::root("friends-bob", &directory).await;
    assert_eq!(alice.session.friends().unwrap(), []);

    met(&mut alice, &bob).await;
    let (at_alice, at_bob) = tokio::join!(
        alice.session.friend_answer(true, "Bob".into()),
        bob.session.friend_answer(true, "Alice".into())
    );
    let (at_alice, at_bob) = (added(at_alice), added(at_bob));

    assert_eq!((at_alice.name.as_str(), at_alice.devices), ("Bob", 1));
    assert_eq!((at_bob.name.as_str(), at_bob.devices), ("Alice", 1));
    alice.event(|event| *event == AppEvent::Friends).await;
    bob.event(|event| *event == AppEvent::Friends).await;
    assert_eq!(
        alice.session.friends().unwrap(),
        std::slice::from_ref(&at_alice)
    );
    assert_eq!(
        bob.session.friends().unwrap(),
        std::slice::from_ref(&at_bob)
    );
    assert_eq!(at_alice.last, None);

    let pinged = alice
        .session
        .friend_ping(at_alice.person.clone())
        .await
        .unwrap();
    assert!(pinged.answered);
    assert!(pinged.text.starts_with("Answered in "));
    assert!(pinged.ms.is_some());
    assert_eq!(alice.session.friends().unwrap()[0].last, Some(pinged));
    assert!(
        bob.session
            .friend_ping(at_bob.person.clone())
            .await
            .unwrap()
            .answered
    );

    alice
        .session
        .friend_remove(at_alice.person.clone())
        .await
        .unwrap();
    alice.event(|event| *event == AppEvent::Friends).await;
    assert_eq!(alice.session.friends().unwrap(), []);
    assert_eq!(bob.session.friends().unwrap().len(), 1);
    let unanswered = bob
        .session
        .friend_ping(at_bob.person.clone())
        .await
        .unwrap();
    assert!(!unanswered.answered);
    assert_eq!(unanswered.text, "No answer");
    assert_eq!(unanswered.ms, None);
    assert!(alice.session.friend_ping(at_alice.person).await.is_err());

    alice.session.stop().await;
    bob.session.stop().await;
}

#[tokio::test]
async fn when_one_person_says_that_the_digits_do_not_match_nobody_is_added() {
    let directory = LocalDirectory::new();
    let mut alice = Machine::root("friends-no-alice", &directory).await;
    let bob = Machine::root("friends-no-bob", &directory).await;
    met(&mut alice, &bob).await;

    assert_eq!(
        bob.session.friend_answer(false, String::new()).await,
        Ok(Answered::Declined)
    );
    let refused = alice.session.friend_answer(true, "Bob".into()).await;

    assert_eq!(
        refused,
        Ok(Answered::Ended {
            text: "Your friend did not confirm the 6 digits. Nobody was added.".to_string()
        })
    );
    assert_eq!(alice.session.friends().unwrap(), []);
    assert_eq!(bob.session.friends().unwrap(), []);
    assert_eq!(
        alice.session.friend_answer(true, "Bob".into()).await,
        Err("No friend waits for an answer.".to_string())
    );

    alice.session.stop().await;
    bob.session.stop().await;
}

#[tokio::test]
async fn a_name_that_the_core_refuses_keeps_the_request_for_a_second_answer() {
    let directory = LocalDirectory::new();
    let mut alice = Machine::root("friends-name-alice", &directory).await;
    let bob = Machine::root("friends-name-bob", &directory).await;
    met(&mut alice, &bob).await;

    let empty = alice.session.friend_answer(true, String::new()).await;
    let (at_alice, at_bob) = tokio::join!(
        alice.session.friend_answer(true, "Bob".into()),
        bob.session.friend_answer(true, "Alice".into())
    );

    assert_eq!(
        empty,
        Err("The name of a friend is not valid: the name is empty.".to_string())
    );
    assert_eq!(added(at_alice).name, "Bob");
    assert_eq!(added(at_bob).name, "Alice");

    alice.session.stop().await;
    bob.session.stop().await;
}

#[tokio::test]
async fn an_invite_that_is_not_for_a_friend_or_is_cancelled_adds_nobody_and_says_why() {
    let directory = LocalDirectory::new();
    let alice = Machine::root("friends-bad-alice", &directory).await;
    let bob = Machine::root("friends-bad-bob", &directory).await;

    let damaged = bob
        .session
        .friend_invite_paste(secret("not an invite"))
        .await;
    let invite = alice.session.friend_invite_start().await.unwrap();
    alice.session.friend_cancel().await;
    let cancelled = bob.session.friend_invite_paste(secret(&invite.text)).await;
    let again = alice.session.friend_invite_start().await.unwrap();
    let mut text = again.text.clone();
    let last = text.pop().unwrap();
    text.push(if last == 'a' { 'b' } else { 'a' });
    let mistyped = bob.session.friend_invite_paste(secret(&text)).await;

    assert!(damaged.is_err());
    assert!(mistyped.is_err());
    assert_eq!(
        cancelled.unwrap_err(),
        "The device of your friend does not wait for an invite. Somebody used the invite, or its time ended. Nobody was added."
    );
    assert_ne!(again.text, invite.text);
    assert_eq!(bob.session.friends().unwrap(), []);

    alice.session.stop().await;
    bob.session.stop().await;
}

#[tokio::test]
async fn an_invite_for_a_friend_that_a_new_device_uses_ends_with_its_sentence() {
    let directory = LocalDirectory::new();
    let mut alice = Machine::root("friends-kind-alice", &directory).await;
    let new = Machine::new("friends-kind-new", &directory);
    let invite = alice.session.friend_invite_start().await.unwrap();

    let joined = new.session.join("phone".into(), secret(&invite.text)).await;

    assert!(joined.is_err());
    assert_eq!(
        end_of_invite(&mut alice).await,
        "This invite is not an invite for a friend, or the two devices have different versions of The Net. Nobody was added."
    );
    assert_eq!(alice.session.friends().unwrap(), []);
    assert_eq!(
        alice.session.friend_answer(true, "Bob".into()).await,
        Err("No friend waits for an answer.".to_string())
    );

    alice.session.stop().await;
    new.session.stop().await;
}

#[test]
fn the_results_and_the_events_of_the_friends_cross_the_bridge_as_tagged_objects() {
    let row = FriendRow {
        person: "tnp_b".into(),
        name: "Bob".into(),
        devices: 2,
        last: Some(Pinged {
            answered: true,
            ms: Some(42),
            text: "Answered in 42 ms".into(),
            at: 7,
        }),
        note: Some("Not checked.".into()),
    };
    let row_json = concat!(
        r#"{"person":"tnp_b","name":"Bob","devices":2,"#,
        r#""last":{"answered":true,"ms":42,"text":"Answered in 42 ms","at":7},"#,
        r#""note":"Not checked."}"#
    );

    assert_eq!(serde_json::to_string(&row).unwrap(), row_json);
    assert_eq!(
        serde_json::to_string(&Answered::Added { friend: row }).unwrap(),
        format!(r#"{{"kind":"added","friend":{row_json}}}"#)
    );
    assert_eq!(
        serde_json::to_string(&Answered::Declined).unwrap(),
        r#"{"kind":"declined"}"#
    );
    assert_eq!(
        serde_json::to_string(&Answered::Ended { text: "No.".into() }).unwrap(),
        r#"{"kind":"ended","text":"No."}"#
    );
    assert_eq!(
        serde_json::to_string(&AppEvent::FriendRequest {
            code: "042917".into()
        })
        .unwrap(),
        r#"{"kind":"friend_request","code":"042917"}"#
    );
    assert_eq!(
        serde_json::to_string(&AppEvent::FriendEnded { text: "No.".into() }).unwrap(),
        r#"{"kind":"friend_ended","text":"No."}"#
    );
    assert_eq!(
        serde_json::to_string(&AppEvent::Friends).unwrap(),
        r#"{"kind":"friends"}"#
    );
}
