use std::time::Duration;

use iroh::endpoint::{ReadError, ReadToEndError};

use super::{
    Node,
    friend_tests::{
        ALICE, BOB, CAROL, LIMIT, World, answers, befriend, eventually, has_friends, person, raw,
        within,
    },
};
use crate::{
    call::{
        ACCEPT, Call, CallEnd, CallRequest, Calls, FRAMES_OF_200_MS, HANGUP, OFFER, QUEUE_COST,
        QUEUED, QUIET, RINGING, SOUND_FRAME, datagram,
    },
    device_proof::testing::list_with,
    error::Error,
    ping::ping,
    service::{CALL, UNKNOWN_SERVICE},
};

async fn friends(name: &str) -> (World, Node, Node) {
    let world = World::new(name);
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    (world, alice, bob)
}

async fn rings(calls: &mut Calls) -> CallRequest {
    within(calls.next()).await.expect("the node closed")
}

async fn talk(caller: &Node, friend: u8, calls: &mut Calls) -> (Call, Call) {
    let accepting = async { rings(calls).await.accept().await };
    let (made, taken) =
        within(async { tokio::join!(caller.call(person(friend)), accepting) }).await;
    (made.unwrap().unwrap(), taken.unwrap())
}

async fn not_made(caller: &Node, friend: u8) -> CallEnd {
    within(caller.call(person(friend)))
        .await
        .unwrap()
        .expect_err("the call started")
}

async fn ended(call: &mut Call) -> CallEnd {
    within(async { while call.recv().await.is_some() {} }).await;
    call.end().unwrap()
}

#[tokio::test]
async fn a_friend_calls_and_after_the_accept_the_frames_go_both_ways_with_their_numbers() {
    let (_world, alice, bob) = friends("call-talk").await;
    let mut calls = bob.calls();

    let (mut at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;

    assert_eq!(at_alice.person(), person(BOB));
    assert_eq!((at_alice.device(), at_bob.device()), (bob.id(), alice.id()));
    assert_eq!(at_bob.person(), person(ALICE));
    for seq in 0..3u32 {
        at_alice.sender().send(&[b'a', 1, 2]).unwrap();
        at_bob.sender().send(b"b").unwrap();
        assert_eq!(within(at_bob.recv()).await, Some((seq, vec![b'a', 1, 2])));
        assert_eq!(within(at_alice.recv()).await, Some((seq, b"b".to_vec())));
    }
    assert!(at_alice.route().is_some() && at_alice.rtt().is_some());
    assert_eq!((at_alice.end(), at_bob.end()), (None, None));
}

#[tokio::test]
async fn a_frame_that_is_empty_or_too_long_is_refused_and_the_call_goes_on() {
    let (_world, alice, bob) = friends("call-frame-size").await;
    let mut calls = bob.calls();
    let (at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;
    let sender = at_alice.sender();

    assert!(matches!(
        sender.send(&[]),
        Err(Error::CallFrameSize { size: 0 })
    ));
    let too_long = vec![0u8; Call::MAX_FRAME + 1];
    assert!(matches!(
        sender.send(&too_long),
        Err(Error::CallFrameSize { size }) if size == Call::MAX_FRAME + 1
    ));

    sender.send(&vec![7u8; Call::MAX_FRAME]).unwrap();
    assert_eq!(
        within(at_bob.recv()).await,
        Some((0, vec![7u8; Call::MAX_FRAME]))
    );
}

#[tokio::test]
async fn each_node_holds_at_most_the_frames_of_200_ms_of_sound_before_they_are_sent() {
    let (_world, alice, bob) = friends("call-queue-size").await;

    let from_alice = raw(&alice, &bob).await;
    let from_bob = raw(&bob, &alice).await;

    assert_eq!(QUEUED, 1540);
    assert_eq!(from_alice.datagram_send_buffer_space(), QUEUED - QUEUE_COST);
    assert_eq!(from_bob.datagram_send_buffer_space(), QUEUED - QUEUE_COST);
}

#[tokio::test]
async fn of_100_frames_given_at_once_the_20_newest_arrive_and_the_older_ones_are_dropped() {
    let (_world, alice, bob) = friends("call-queue-drops").await;
    let mut calls = bob.calls();
    let (at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;
    let sender = at_alice.sender();

    for _ in 0..100 {
        sender.send(&[7u8; SOUND_FRAME]).unwrap();
    }

    let mut arrived = Vec::new();
    while arrived.last() != Some(&99) {
        let (seq, frame) = within(at_bob.recv()).await.unwrap();
        assert_eq!(frame, [7u8; SOUND_FRAME]);
        arrived.push(seq);
    }
    let newest: Vec<u32> = (100 - FRAMES_OF_200_MS as u32..100).collect();
    assert_eq!(arrived, newest);
}

#[tokio::test]
async fn frames_that_were_sent_while_the_device_rang_are_not_given_after_the_accept() {
    let (_world, alice, bob) = friends("call-early").await;
    let mut calls = bob.calls();
    let conn = raw(&alice, &bob).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[CALL, OFFER]).await.unwrap();
    let mut byte = [0u8; 1];
    within(recv.read_exact(&mut byte)).await.unwrap();
    assert_eq!(byte, [RINGING]);
    let request = rings(&mut calls).await;

    for seq in 0..5 {
        conn.send_datagram(datagram(seq, b"early").into()).unwrap();
    }
    within(ping(&conn, 0)).await.unwrap();
    let (taken, ()) = within(async {
        tokio::join!(request.accept(), async {
            recv.read_exact(&mut byte).await.unwrap();
        })
    })
    .await;
    assert_eq!(byte, [ACCEPT]);
    conn.send_datagram(datagram(100, b"late").into()).unwrap();

    let mut at_bob = taken.unwrap();
    assert_eq!(within(at_bob.recv()).await, Some((100, b"late".to_vec())));
}

#[tokio::test]
async fn a_call_that_the_friend_declines_ends_as_declined_on_the_caller() {
    let (_world, alice, bob) = friends("call-decline").await;
    let mut calls = bob.calls();

    let declining = async { rings(&mut calls).await.decline() };
    let (made, ()) = within(async { tokio::join!(alice.call(person(BOB)), declining) }).await;

    assert_eq!(made.unwrap().unwrap_err(), CallEnd::Declined);
}

#[tokio::test]
async fn a_call_that_nobody_answers_ends_on_both_sides_when_the_ringing_time_is_over() {
    let (_world, alice, bob) = friends("call-no-answer").await;
    let mut calls = bob.calls();

    let ringing = async {
        let mut request = rings(&mut calls).await;
        request.withdrawn().await
    };
    let (made, withdrawn) = within(async { tokio::join!(alice.call(person(BOB)), ringing) }).await;

    assert_eq!(made.unwrap().unwrap_err(), CallEnd::NoAnswer);
    assert_eq!(withdrawn, CallEnd::Missed);
}

#[tokio::test]
async fn a_device_that_takes_no_calls_and_a_device_that_is_off_cannot_be_reached() {
    let (_world, alice, bob) = friends("call-unreachable").await;

    assert_eq!(not_made(&alice, BOB).await, CallEnd::Unreachable);

    bob.close().await;
    assert_eq!(not_made(&alice, BOB).await, CallEnd::Unreachable);
}

#[tokio::test]
async fn a_person_that_is_not_a_friend_is_not_called() {
    let (_world, alice, _bob) = friends("call-stranger").await;

    let made = within(alice.call(person(CAROL))).await;

    assert!(matches!(made, Err(Error::NotAFriend { person: who }) if who == person(CAROL)));
}

#[tokio::test]
async fn a_second_caller_learns_that_the_device_is_busy_and_the_first_call_goes_on() {
    let (world, alice, bob) = friends("call-busy").await;
    let carol = world.device(CAROL).await;
    befriend(&bob, &carol, "Carol", "Bob").await;
    let mut calls = bob.calls();
    let (at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;

    assert_eq!(not_made(&carol, BOB).await, CallEnd::Busy);

    at_alice.sender().send(b"still here").unwrap();
    assert_eq!(
        within(at_bob.recv()).await,
        Some((0, b"still here".to_vec()))
    );
}

#[tokio::test]
async fn a_device_that_rings_is_busy_for_a_second_caller() {
    let (world, alice, bob) = friends("call-busy-ringing").await;
    let carol = world.device(CAROL).await;
    befriend(&bob, &carol, "Carol", "Bob").await;
    let mut calls = bob.calls();
    let mut calling = Box::pin(alice.call(person(BOB)));
    let request = tokio::select! {
        _ = &mut calling => panic!("the call ended before it rang"),
        request = rings(&mut calls) => request,
    };

    assert_eq!(not_made(&carol, BOB).await, CallEnd::Busy);
    drop((request, calling));
}

#[tokio::test]
async fn a_device_in_a_call_starts_no_second_call() {
    let (_world, alice, bob) = friends("call-one-at-a-time").await;
    let mut calls = bob.calls();
    let (_at_alice, _at_bob) = talk(&alice, BOB, &mut calls).await;

    assert!(matches!(
        within(alice.call(person(BOB))).await,
        Err(Error::InACall)
    ));
    assert!(matches!(
        within(bob.call(person(ALICE))).await,
        Err(Error::InACall)
    ));
}

#[tokio::test]
async fn a_caller_that_stops_calling_stops_the_ringing() {
    let (_world, alice, bob) = friends("call-cancel").await;
    let mut calls = bob.calls();
    let mut calling = Box::pin(alice.call(person(BOB)));
    let mut request = tokio::select! {
        _ = &mut calling => panic!("the call ended before it rang"),
        request = rings(&mut calls) => request,
    };

    drop(calling);

    assert_eq!(within(request.withdrawn()).await, CallEnd::Cancelled);
    assert_eq!(
        within(request.accept()).await.unwrap_err(),
        CallEnd::Cancelled
    );
}

#[tokio::test]
async fn after_a_call_that_was_not_taken_the_same_friend_rings_again_only_after_the_quiet_time() {
    let (_world, alice, bob) = friends("call-too-soon").await;
    let mut calls = bob.calls();
    let declining = async { rings(&mut calls).await.decline() };
    let (made, ()) = within(async { tokio::join!(alice.call(person(BOB)), declining) }).await;
    assert_eq!(made.unwrap().unwrap_err(), CallEnd::Declined);
    let declined = std::time::Instant::now();

    assert_eq!(not_made(&alice, BOB).await, CallEnd::TooSoon);

    let taking = tokio::spawn(async move { rings(&mut calls).await.accept().await });
    let _at_alice = within(async {
        loop {
            match alice.call(person(BOB)).await.unwrap() {
                Ok(call) => break call,
                Err(end) => assert_eq!(end, CallEnd::TooSoon),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let _at_bob = within(taking).await.unwrap().unwrap();
    assert!(declined.elapsed() >= QUIET - Duration::from_millis(100));
}

#[tokio::test]
async fn when_one_side_hangs_up_the_other_side_learns_it_and_gets_no_more_frames() {
    for caller_ends in [true, false] {
        let (_world, alice, bob) = friends("call-hang-up").await;
        let mut calls = bob.calls();
        let (at_alice, at_bob) = talk(&alice, BOB, &mut calls).await;
        let (ending, mut other) = match caller_ends {
            true => (at_alice, at_bob),
            false => (at_bob, at_alice),
        };
        let (sender, late) = (other.sender(), ending.sender());

        ending.hang_up();

        assert_eq!(
            ended(&mut other).await,
            CallEnd::PeerHungUp,
            "{caller_ends}"
        );
        assert!(matches!(sender.send(b"late"), Err(Error::CallEnded)));
        eventually("the side that hung up still sends", || {
            matches!(late.send(b"late"), Err(Error::CallEnded))
        })
        .await;
        let (_again, _taken) = talk(&bob, ALICE, &mut alice.calls()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reason_of_the_end_is_known_at_the_moment_when_a_call_gives_no_more_frames() {
    let (_world, alice, bob) = friends("call-end-known").await;
    let mut calls = bob.calls();
    for round in 0..40 {
        let (at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;
        let reading = tokio::spawn(async move {
            while at_bob.recv().await.is_some() {}
            at_bob.end()
        });

        at_alice.hang_up();

        let end = within(reading).await.unwrap();
        assert_eq!(end, Some(CallEnd::PeerHungUp), "{round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_call_is_offered_and_accepted_at_once_after_a_hang_up_of_each_side() {
    let (_world, alice, bob) = friends("call-at-once").await;
    let (mut to_alice, mut to_bob) = (alice.calls(), bob.calls());
    for _ in 0..40 {
        let (at_alice, _at_bob) = talk(&alice, BOB, &mut to_bob).await;
        at_alice.hang_up();
        let (_at_alice, at_bob) = talk(&alice, BOB, &mut to_bob).await;
        at_bob.hang_up();
        let (at_bob, mut at_alice) = talk(&bob, ALICE, &mut to_alice).await;
        at_bob.hang_up();
        assert_eq!(ended(&mut at_alice).await, CallEnd::PeerHungUp);
        let (_at_alice, at_bob) = talk(&alice, BOB, &mut to_bob).await;
        at_bob.hang_up();
    }
}

#[tokio::test]
async fn a_call_that_is_dropped_ends_as_a_call_that_was_hung_up() {
    let (_world, alice, bob) = friends("call-drop").await;
    let mut calls = bob.calls();
    let (at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;

    drop(at_alice);

    assert_eq!(ended(&mut at_bob).await, CallEnd::PeerHungUp);
}

#[tokio::test]
async fn a_call_ends_as_lost_when_the_node_of_the_other_side_closes() {
    let (_world, alice, bob) = friends("call-closed").await;
    let mut calls = bob.calls();
    let (_at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;

    alice.close().await;

    assert_eq!(ended(&mut at_bob).await, CallEnd::Lost);
}

#[tokio::test]
async fn a_call_ends_as_lost_when_the_other_side_is_silent_for_the_silence_time() {
    let (_world, alice, bob) = friends("call-silent").await;
    let mut calls = bob.calls();
    let conn = raw(&alice, &bob).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[CALL, OFFER]).await.unwrap();
    let request = rings(&mut calls).await;
    let mut at_bob = within(request.accept()).await.unwrap();
    let mut signals = [0u8; 2];
    within(recv.read_exact(&mut signals)).await.unwrap();
    assert_eq!(signals, [RINGING, ACCEPT]);

    assert_eq!(ended(&mut at_bob).await, CallEnd::Lost);
    assert!(conn.close_reason().is_none());
}

#[tokio::test]
async fn a_friend_that_is_removed_during_a_call_loses_the_call_at_once() {
    let (_world, alice, bob) = friends("call-removed").await;
    let mut calls = bob.calls();
    let (mut at_alice, mut at_bob) = talk(&alice, BOB, &mut calls).await;

    within(bob.remove_friend(person(ALICE))).await.unwrap();

    assert_eq!(ended(&mut at_bob).await, CallEnd::NotAFriend);
    assert_eq!(ended(&mut at_alice).await, CallEnd::Lost);
    assert!(matches!(
        within(bob.call(person(ALICE))).await,
        Err(Error::NotAFriend { .. })
    ));
    assert_eq!(not_made(&alice, BOB).await, CallEnd::Unreachable);
}

#[tokio::test]
async fn a_device_that_is_revoked_during_a_call_loses_the_call() {
    let (world, alice, bob) = friends("call-revoked").await;
    let phone = world.device(BOB).await;
    let own = within(phone.dial(bob.id())).await.unwrap();
    has_friends(&phone, &["Alice"]).await;
    assert!(answers(&phone, ALICE).await);
    drop(own);
    eventually("alice did not remember the second device", || {
        alice.friends()[0].devices().contains(&phone.id())
    })
    .await;
    let mut calls = phone.calls();
    let (mut at_alice, mut at_phone) = talk(&alice, BOB, &mut calls).await;
    assert_eq!(at_alice.device(), phone.id());

    let list = list_with(BOB, &[], 1, &[phone.id()]);
    assert!(bob.update_revocation_list(list).await.unwrap());
    assert!(answers(&bob, ALICE).await);

    assert_eq!(ended(&mut at_alice).await, CallEnd::Revoked);
    assert_eq!(ended(&mut at_phone).await, CallEnd::Lost);
}

#[tokio::test]
async fn the_first_device_that_accepts_takes_the_call_and_the_other_stops_ringing() {
    for accepts in [true, false] {
        let (world, alice, bob) = friends("call-two-devices").await;
        let phone = world.device(BOB).await;
        let _own = within(phone.dial(bob.id())).await.unwrap();
        has_friends(&phone, &["Alice"]).await;
        assert!(answers(&phone, ALICE).await);
        eventually("alice did not remember the second device", || {
            alice.friends()[0].devices().contains(&phone.id())
        })
        .await;
        let (mut at_bob, mut at_phone) = (bob.calls(), phone.calls());

        let answering = async {
            let (first, mut second) = tokio::join!(rings(&mut at_bob), rings(&mut at_phone));
            let taken = match accepts {
                true => first.accept().await.ok(),
                false => {
                    first.decline();
                    None
                }
            };
            (taken, second.withdrawn().await)
        };
        let (made, (taken, withdrawn)) =
            within(async { tokio::join!(alice.call(person(BOB)), answering) }).await;

        assert_eq!(withdrawn, CallEnd::Elsewhere, "{accepts}");
        match made.unwrap() {
            Ok(call) => assert_eq!((call.device(), taken.is_some()), (bob.id(), true)),
            Err(end) => assert_eq!((end, accepts), (CallEnd::Declined, false)),
        }
    }
}

#[tokio::test]
async fn an_own_device_and_a_stream_with_no_offer_get_no_call() {
    let (world, alice, bob) = friends("call-not-for-own").await;
    let mut calls = bob.calls();
    let phone = world.device(BOB).await;

    let own = raw(&phone, &bob).await;
    let (mut send, mut recv) = own.open_bi().await.unwrap();
    send.write_all(&[CALL, OFFER]).await.unwrap();
    let rest = within(recv.read_to_end(8)).await;
    assert!(
        matches!(
            rest,
            Err(ReadToEndError::Read(ReadError::Reset(code))) if code == UNKNOWN_SERVICE.into()
        ),
        "{rest:?}"
    );

    let friend = raw(&alice, &bob).await;
    let (mut send, mut recv) = friend.open_bi().await.unwrap();
    send.write_all(&[CALL, HANGUP]).await.unwrap();
    assert_eq!(within(recv.read_to_end(8)).await.unwrap(), b"");
    let nothing = tokio::time::timeout(Duration::from_millis(300), calls.next()).await;
    assert!(nothing.is_err(), "a call rang with no offer");
    assert!(LIMIT > Duration::from_millis(300));
}
