use std::{sync::Arc, time::Duration};

use net_core::{AppSounds, CallEnd, Error, LocalDirectory, MicrophoneNotice};
use net_voice::{
    RATE, VoiceError,
    memory::{Memory, level_at},
};

use super::{
    friends::{added, met},
    pairing::Machine,
};
use crate::session::{AppEvent, CallView, sentence};

pub(super) struct Pair {
    pub(super) alice: Machine,
    pub(super) bob: Machine,
    pub(super) alice_id: String,
    pub(super) bob_id: String,
}

pub(super) async fn friends(name: &str) -> Pair {
    let pair = friends_with_the_sounds_of_the_app(name).await;
    without_the_sounds_of_the_app(&pair);
    pair
}

pub(super) async fn friends_with_the_sounds_of_the_app(name: &str) -> Pair {
    let directory = LocalDirectory::new();
    let alice = Machine::root(&format!("{name}-alice"), &directory).await;
    let bob = Machine::root(&format!("{name}-bob"), &directory).await;
    befriended(alice, bob).await
}

pub(super) fn without_the_sounds_of_the_app(pair: &Pair) {
    for machine in [&pair.alice, &pair.bob] {
        let mut choice = machine.locations().sound_choice().unwrap();
        choice.sounds = AppSounds {
            ring: false,
            waiting: false,
            ended: false,
        };
        machine.locations().set_sound_choice(&choice).unwrap();
    }
}

pub(super) async fn befriended(mut alice: Machine, bob: Machine) -> Pair {
    met(&mut alice, &bob).await;
    let (at_alice, at_bob) = tokio::join!(
        alice.session.friend_answer(true, "Bob".into()),
        bob.session.friend_answer(true, "Alice".into())
    );
    for machine in [&alice, &bob] {
        machine.session.noise_set(false).await.unwrap();
    }
    Pair {
        bob_id: added(at_alice).person,
        alice_id: added(at_bob).person,
        alice,
        bob,
    }
}

pub(super) async fn view(machine: &mut Machine, wanted: impl Fn(&CallView) -> bool) -> CallView {
    let event = machine
        .event(|event| matches!(event, AppEvent::Call { call } if wanted(call)))
        .await;
    match event {
        AppEvent::Call { call } => call,
        other => panic!("not a call: {other:?}"),
    }
}

pub(super) async fn ended(machine: &mut Machine) -> String {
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
        name: Some("Alice".into()),
    };
    assert_eq!(view(&mut pair.bob, |_| true).await, incoming);
}

pub(super) async fn rings(pair: &mut Pair) {
    pair.alice.session.call_start(pair.bob_id.clone()).unwrap();
    let calling = CallView::Calling {
        person: pair.bob_id.clone(),
    };
    assert_eq!(view(&mut pair.alice, |_| true).await, calling);
    let incoming = CallView::Incoming {
        person: pair.alice_id.clone(),
        name: Some("Alice".into()),
    };
    assert_eq!(view(&mut pair.bob, |_| true).await, incoming);
}

pub(super) async fn talks(pair: &mut Pair) {
    rings(pair).await;
    pair.bob.session.call_answer(true);
    for machine in [&mut pair.alice, &mut pair.bob] {
        view(machine, |call| matches!(call, CallView::Talking { .. })).await;
    }
}

fn microphones_are_closed(pair: &Pair) {
    assert!(!pair.alice.sound.is_open(), "the microphone of the caller");
    assert!(
        !pair.bob.sound.is_open(),
        "the microphone of the called side"
    );
}

fn level(memory: &Memory, samples: &[f32], hertz: f32) -> f32 {
    level_at(samples, hertz, memory.rate())
}

async fn second_of_sound(memory: &Memory) -> Vec<f32> {
    let second = memory.rate() as usize;
    let found = async {
        loop {
            let heard = memory.heard();
            let from = heard.iter().position(|sample| sample.abs() > 0.05);
            if let Some(from) = from
                && heard.len() >= from + second
            {
                return heard[from + second / 2..from + second].to_vec();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), found)
        .await
        .expect("a second of sound")
}

async fn tones_cross(name: &str, loss: Option<u8>, rate_of_the_caller: u32) {
    tones_cross_between(friends(name).await, loss, rate_of_the_caller).await;
}

pub(super) async fn tones_cross_between(mut pair: Pair, loss: Option<u8>, rate_of_the_caller: u32) {
    without_the_sounds_of_the_app(&pair);
    pair.alice.sound.runs_at(rate_of_the_caller);
    for (machine, hertz) in [(&pair.alice, 1000.0), (&pair.bob, 1400.0)] {
        machine.sound.says(Some(hertz));
        let devices = Arc::new(machine.sound.clone());
        machine.session.set_sound(devices, loss);
    }

    rings(&mut pair).await;
    microphones_are_closed(&pair);

    pair.bob.session.call_answer(true);
    for (machine, person) in [
        (&mut pair.alice, &pair.bob_id),
        (&mut pair.bob, &pair.alice_id),
    ] {
        let talking = view(machine, |call| matches!(call, CallView::Talking { .. })).await;
        assert!(
            matches!(&talking, CallView::Talking { person: with, line: "Good connection, direct", .. } if with == person),
            "{talking:?}"
        );
    }
    assert!(pair.alice.sound.is_open() && pair.bob.sound.is_open());
    let (at_alice, at_bob) = tokio::join!(
        second_of_sound(&pair.alice.sound),
        second_of_sound(&pair.bob.sound)
    );
    let bob_hears = |hertz| level(&pair.bob.sound, &at_bob, hertz);
    let alice_hears = |hertz| level(&pair.alice.sound, &at_alice, hertz);
    assert!(bob_hears(1000.0) > 0.25, "{}", bob_hears(1000.0));
    assert!(bob_hears(1400.0) < 0.05, "{}", bob_hears(1400.0));
    assert!(alice_hears(1400.0) > 0.25, "{}", alice_hears(1400.0));
    assert!(alice_hears(1000.0) < 0.05, "{}", alice_hears(1000.0));
    assert_eq!(
        pair.alice.session.call_start(pair.bob_id.clone()),
        Err(sentence(&Error::InACall.to_string()))
    );

    pair.alice.session.call_hang_up();

    assert_eq!(ended(&mut pair.alice).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::PeerHungUp.explain());
    microphones_are_closed(&pair);
    let played = (pair.alice.sound.heard().len(), pair.bob.sound.heard().len());
    assert_eq!((pair.alice.sound.opened(), pair.bob.sound.opened()), (1, 1));
    pair.alice.session.call_dismiss();
    assert_eq!(pair.alice.session.call_view(), CallView::None);
    assert_eq!(
        (pair.alice.sound.heard().len(), pair.bob.sound.heard().len()),
        played
    );
}

#[tokio::test]
async fn a_tone_crosses_a_call_in_both_directions_and_nothing_is_heard_before_the_accept_or_after_the_end()
 {
    tones_cross("call-tones", None, RATE).await;
}

#[tokio::test]
async fn the_tones_cross_a_call_with_the_same_frequency_when_one_side_runs_at_44100() {
    tones_cross("call-tones-44100", None, 44_100).await;
}

#[tokio::test]
async fn a_device_that_goes_away_in_a_call_ends_it_on_both_sides_and_closes_both_microphones() {
    let mut pair = friends("call-device-lost").await;
    talks(&mut pair).await;
    assert!(pair.alice.sound.is_open() && pair.bob.sound.is_open());

    pair.alice.sound.fails();

    assert_eq!(
        ended(&mut pair.alice).await,
        sentence(&VoiceError::Lost.to_string())
    );
    assert_eq!(ended(&mut pair.bob).await, CallEnd::PeerHungUp.explain());
    microphones_are_closed(&pair);
}

#[tokio::test]
async fn the_tones_still_cross_a_call_that_loses_5_frames_of_100() {
    tones_cross("call-tones-loss", Some(5), RATE).await;
}

#[tokio::test]
async fn a_muted_side_is_not_heard_and_is_heard_again_after_it() {
    let mut pair = friends("call-mute").await;
    pair.alice.sound.says(Some(1000.0));
    talks(&mut pair).await;
    second_of_sound(&pair.bob.sound).await;

    pair.alice.session.call_mute(true);

    let quiet = async {
        loop {
            let heard = pair.bob.sound.heard();
            if level(
                &pair.bob.sound,
                &heard[heard.len().saturating_sub(9600)..],
                1000.0,
            ) < 0.01
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), quiet)
        .await
        .expect("silence from the muted side");
    pair.alice.session.call_mute(false);
    let loud = async {
        loop {
            let heard = pair.bob.sound.heard();
            if level(
                &pair.bob.sound,
                &heard[heard.len().saturating_sub(9600)..],
                1000.0,
            ) > 0.25
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), loud)
        .await
        .expect("the tone after the mute");
}

#[tokio::test]
async fn a_call_ends_with_the_sentence_of_the_sound_when_the_devices_do_not_open() {
    let mut pair = friends("call-no-devices").await;
    pair.bob.sound.breaks();
    rings(&mut pair).await;

    pair.bob.session.call_answer(true);

    assert_eq!(
        ended(&mut pair.bob).await,
        sentence(&VoiceError::Device.to_string())
    );
    assert_eq!(ended(&mut pair.alice).await, CallEnd::PeerHungUp.explain());
    microphones_are_closed(&pair);
}

async fn says_of_the_microphone(machine: &mut Machine, wanted: Option<MicrophoneNotice>) {
    let wanted = wanted.map(|notice| notice.explain());
    let says = |call: &CallView| matches!(call, CallView::Talking { microphone, .. } if *microphone == wanted);
    if says(&machine.session.call_view()) {
        while machine.events.try_recv().is_ok() {}
        return;
    }
    view(machine, says).await;
}

#[tokio::test]
async fn a_call_goes_on_and_says_so_when_the_own_microphone_does_not_open() {
    let mut pair = friends("call-no-microphone").await;
    pair.bob.sound.has_no_microphone();
    pair.alice.sound.says(Some(1000.0));
    rings(&mut pair).await;

    pair.bob.session.call_answer(true);

    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Failed)).await;
    let heard = second_of_sound(&pair.bob.sound).await;
    assert!(level(&pair.bob.sound, &heard, 1000.0) > 0.25);
    assert!(matches!(
        pair.alice.session.call_view(),
        CallView::Talking {
            microphone: None,
            ..
        }
    ));
    assert!(pair.bob.sound.is_open());
}

#[tokio::test]
async fn a_call_goes_on_and_says_so_when_the_stream_of_the_own_microphone_fails_later() {
    let mut pair = friends("call-microphone-fails").await;
    pair.alice.sound.says(Some(1000.0));
    pair.bob.sound.says(Some(1400.0));
    talks(&mut pair).await;
    second_of_sound(&pair.alice.sound).await;

    pair.bob.sound.microphone_fails();

    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Failed)).await;
    let before = pair.bob.sound.heard().len();
    let more = async {
        while pair.bob.sound.heard().len() < before + 4800 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), more)
        .await
        .expect("the speaker goes on");
    assert!(matches!(
        pair.alice.session.call_view(),
        CallView::Talking { .. }
    ));
}

#[tokio::test]
async fn a_microphone_that_gives_zeros_gets_the_soft_sentence_and_loses_it_when_sound_comes() {
    let mut pair = friends("call-zeros").await;
    talks(&mut pair).await;

    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Silent)).await;
    pair.bob.sound.says(Some(1000.0));

    says_of_the_microphone(&mut pair.bob, None).await;
}

#[tokio::test]
async fn the_quiet_noise_of_a_room_gets_no_sentence_while_zeros_on_the_other_side_get_one_and_a_wait_shows_nothing_more()
 {
    let mut pair = friends("call-quiet-room").await;
    pair.alice.sound.is_in_a_quiet_room(true);
    talks(&mut pair).await;

    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Silent)).await;

    let any = view(
        &mut pair.alice,
        |call| matches!(call, CallView::Talking { microphone, .. } if microphone.is_some()),
    );
    let nothing = tokio::time::timeout(Duration::from_millis(1500), any).await;
    assert!(nothing.is_err());
}

#[tokio::test]
async fn a_muted_side_gets_no_sentence_of_the_microphone_and_gets_it_back_after_the_mute() {
    let mut pair = friends("call-muted-microphone").await;
    pair.bob.sound.has_no_microphone();
    talks(&mut pair).await;
    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Failed)).await;

    pair.bob.session.call_mute(true);
    says_of_the_microphone(&mut pair.bob, None).await;
    pair.bob.session.call_mute(false);

    says_of_the_microphone(&mut pair.bob, Some(MicrophoneNotice::Failed)).await;
}

#[tokio::test]
async fn a_declined_call_ends_on_the_caller_with_the_sentence_of_the_core_and_opens_no_microphone()
{
    let mut pair = friends("call-declined").await;
    rings(&mut pair).await;

    pair.bob.session.call_answer(false);

    assert_eq!(ended(&mut pair.alice).await, CallEnd::Declined.explain());
    assert_eq!(view(&mut pair.bob, |_| true).await, CallView::None);
    microphones_are_closed(&pair);
}

#[tokio::test]
async fn a_caller_that_stops_before_the_answer_ends_the_ringing_and_no_side_opens_a_microphone() {
    let mut pair = friends("call-stopped").await;
    rings(&mut pair).await;

    pair.alice.session.call_hang_up();

    assert_eq!(ended(&mut pair.alice).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::Cancelled.explain());
    microphones_are_closed(&pair);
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
    microphones_are_closed(&pair);
}

#[tokio::test]
async fn a_node_that_stops_during_a_call_hangs_up_and_the_call_ends_on_both_sides() {
    let mut pair = friends("call-node-stops").await;
    talks(&mut pair).await;

    pair.alice.session.stop().await;

    assert_eq!(ended(&mut pair.alice).await, CallEnd::Lost.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::PeerHungUp.explain());
    microphones_are_closed(&pair);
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
    microphones_are_closed(&pair);
}
