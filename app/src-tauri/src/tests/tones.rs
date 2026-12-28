use std::{sync::Arc, time::Duration};

use net_core::{CallEnd, Error, LocalDirectory, SoundChoice, SoundFallback};
use net_voice::{AppSound, VoiceError, memory::level_at};
use tokio::sync::mpsc::UnboundedReceiver;

use super::{
    calls::{Pair, ended, friends_with_the_sounds_of_the_app, rings, view},
    pairing::Machine,
};
use crate::session::{CallView, Session, Step, sentence, tone_after};

type Steps = UnboundedReceiver<(AppSound, Step)>;

async fn step(steps: &mut Steps) -> (AppSound, Step) {
    tokio::time::timeout(Duration::from_secs(20), steps.recv())
        .await
        .expect("a step of a sound of the app")
        .unwrap()
}

async fn sound_at(machine: &Machine, hertz: f32, after: usize) -> f32 {
    let found = async {
        loop {
            let heard = machine.sound.heard();
            let from = heard[after..].iter().position(|sample| sample.abs() > 0.05);
            if let Some(from) = from
                && heard.len() >= after + from + 4800
            {
                let piece = &heard[after + from + 720..after + from + 4800];
                return level_at(piece, hertz, 48_000);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), found)
        .await
        .expect("a tone of the app on the speaker")
}

async fn talking(machine: &mut Machine) {
    view(machine, |call| matches!(call, CallView::Talking { .. })).await;
}

fn in_a_call() -> String {
    sentence(&Error::InACall.to_string())
}

fn views() -> [CallView; 5] {
    let person = String::from("p");
    [
        CallView::None,
        CallView::Calling {
            person: person.clone(),
        },
        CallView::Incoming {
            person: person.clone(),
            name: None,
        },
        CallView::Talking {
            person: person.clone(),
            name: None,
            since: 0,
            muted: false,
            line: "",
            trouble: None,
            delay: None,
            microphone: None,
            devices: None,
        },
        CallView::Ended {
            person,
            text: String::new(),
        },
    ]
}

#[test]
fn each_change_of_a_call_starts_one_sound_or_stops_the_sound_or_leaves_it() {
    let [none, calling, incoming, talking, ended] = views();
    let ring = Some(Some(AppSound::Ring));
    let waiting = Some(Some(AppSound::Waiting));
    let end = Some(Some(AppSound::Ended));
    let quiet = Some(None);

    assert_eq!(tone_after(&none, &incoming), ring);
    assert_eq!(tone_after(&ended, &incoming), ring);
    assert_eq!(tone_after(&none, &calling), waiting);
    assert_eq!(tone_after(&ended, &calling), waiting);
    assert_eq!(tone_after(&incoming, &none), quiet);
    assert_eq!(tone_after(&incoming, &ended), quiet);
    assert_eq!(tone_after(&incoming, &talking), quiet);
    assert_eq!(tone_after(&calling, &talking), quiet);
    assert_eq!(tone_after(&calling, &ended), end);
    assert_eq!(tone_after(&talking, &ended), end);
    assert_eq!(tone_after(&talking, &talking), None);
    assert_eq!(tone_after(&ended, &none), None);
}

#[tokio::test]
async fn the_ring_and_the_tone_of_waiting_play_until_the_answer_and_never_over_the_sound_of_the_call()
 {
    let mut pair = friends_with_the_sounds_of_the_app("tones-answer").await;
    let (mut at_alice, mut at_bob) = (
        pair.alice.session.tone_steps(),
        pair.bob.session.tone_steps(),
    );
    pair.bob.session.main_focus(false);

    rings(&mut pair).await;

    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Plays));
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    assert!(sound_at(&pair.bob, 392.0, 0).await > 0.25);
    assert!(sound_at(&pair.alice, 350.0, 0).await > 0.25);

    pair.bob.session.call_answer(true);

    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Stopped));
    assert_eq!(
        step(&mut at_alice).await,
        (AppSound::Waiting, Step::Stopped)
    );
    talking(&mut pair.alice).await;
    talking(&mut pair.bob).await;
    for machine in [&pair.alice, &pair.bob] {
        assert_eq!(machine.sound.opened(), 2);
        assert_eq!(machine.sound.most_open(), 1);
        for name in ["ring", "waiting", "ended"] {
            assert_eq!(
                machine.session.sounds_listen(name.into()).await,
                Err(in_a_call())
            );
        }
        assert_eq!(machine.sound.opened(), 2);
    }
    pair.alice.session.call_hang_up();
    ended(&mut pair.bob).await;
}

#[tokio::test]
async fn the_tones_of_the_end_play_one_time_after_the_sound_of_the_call_closed_when_they_are_on() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-end").await;
    let (mut at_alice, mut at_bob) = (
        pair.alice.session.tone_steps(),
        pair.bob.session.tone_steps(),
    );
    let shown = pair.bob.session.sounds_set("ended".into(), true).await;
    assert!(shown.unwrap().sounds[2].on);
    rings(&mut pair).await;
    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Plays));
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    pair.bob.session.call_answer(true);
    talking(&mut pair.alice).await;
    talking(&mut pair.bob).await;
    assert_eq!(
        step(&mut at_alice).await,
        (AppSound::Waiting, Step::Stopped)
    );
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Stopped));
    let before = pair.bob.sound.heard().len();

    pair.alice.session.call_hang_up();
    ended(&mut pair.bob).await;

    assert_eq!(step(&mut at_bob).await, (AppSound::Ended, Step::Plays));
    assert!(sound_at(&pair.bob, 440.0, before).await > 0.25);
    assert_eq!(step(&mut at_bob).await, (AppSound::Ended, Step::Stopped));
    assert_eq!(step(&mut at_alice).await, (AppSound::Ended, Step::Off));
    assert_eq!(pair.bob.sound.opened(), 3);
    assert_eq!(pair.alice.sound.opened(), 2);
    assert_eq!(pair.bob.sound.most_open(), 1);
    assert!(!pair.bob.sound.is_open());
}

#[tokio::test]
async fn the_ring_stops_on_a_decline_and_the_caller_hears_the_end_and_not_the_called_side() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-decline").await;
    let (mut at_alice, mut at_bob) = (
        pair.alice.session.tone_steps(),
        pair.bob.session.tone_steps(),
    );
    for machine in [&pair.alice, &pair.bob] {
        machine
            .session
            .sounds_set("ended".into(), true)
            .await
            .unwrap();
    }
    rings(&mut pair).await;
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Plays));

    pair.bob.session.call_answer(false);

    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Stopped));
    assert_eq!(ended(&mut pair.alice).await, CallEnd::Declined.explain());
    assert_eq!(
        step(&mut at_alice).await,
        (AppSound::Waiting, Step::Stopped)
    );
    assert_eq!(step(&mut at_alice).await, (AppSound::Ended, Step::Plays));
    assert_eq!(step(&mut at_alice).await, (AppSound::Ended, Step::Stopped));
    assert_eq!(pair.alice.sound.most_open(), 1);
    assert_eq!(
        pair.bob.session.sounds_listen("waiting".into()).await,
        Ok(None)
    );
    assert_eq!(step(&mut at_bob).await, (AppSound::Waiting, Step::Plays));
}

#[tokio::test]
async fn the_ring_stops_when_the_caller_gives_up_and_no_tone_of_the_end_follows_it() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-given-up").await;
    let mut at_bob = pair.bob.session.tone_steps();
    pair.bob
        .session
        .sounds_set("ended".into(), true)
        .await
        .unwrap();
    pair.bob.session.main_focus(true);
    rings(&mut pair).await;
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));

    pair.alice.session.call_hang_up();

    assert_eq!(ended(&mut pair.bob).await, CallEnd::Cancelled.explain());
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Stopped));
    assert_eq!(
        pair.bob.session.sounds_listen("waiting".into()).await,
        Ok(None)
    );
    assert_eq!(step(&mut at_bob).await, (AppSound::Waiting, Step::Plays));
    assert_eq!(pair.bob.sound.opened(), 2);
}

#[tokio::test]
async fn a_sound_that_is_switched_off_does_not_start_and_opens_no_speaker() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-off").await;
    let (mut at_alice, mut at_bob) = (
        pair.alice.session.tone_steps(),
        pair.bob.session.tone_steps(),
    );
    pair.bob
        .session
        .sounds_set("ring".into(), false)
        .await
        .unwrap();
    pair.alice
        .session
        .sounds_set("waiting".into(), false)
        .await
        .unwrap();

    rings(&mut pair).await;

    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Off));
    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Off));
    assert_eq!(pair.bob.sound.opened(), 0);
    assert_eq!(pair.alice.sound.opened(), 0);
    pair.bob.session.call_answer(true);
    talking(&mut pair.bob).await;
    assert_eq!(pair.bob.sound.opened(), 1);
}

async fn waits(pair: &mut Pair) -> (Steps, Steps) {
    let steps = (
        pair.alice.session.tone_steps(),
        pair.bob.session.tone_steps(),
    );
    rings(pair).await;
    steps
}

#[tokio::test]
async fn a_speaker_that_does_not_open_for_the_ring_changes_nothing_in_the_call() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-no-ring").await;
    pair.bob.sound.breaks();

    let (_, mut at_bob) = waits(&mut pair).await;

    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Failed));
    assert!(matches!(
        pair.bob.session.call_view(),
        CallView::Incoming { .. }
    ));
    assert!(matches!(
        pair.alice.session.call_view(),
        CallView::Calling { .. }
    ));
    pair.bob.session.call_answer(false);
    assert_eq!(ended(&mut pair.alice).await, CallEnd::Declined.explain());
    assert_eq!(pair.bob.session.call_view(), CallView::None);
}

#[tokio::test]
async fn a_speaker_that_does_not_open_for_the_tone_of_waiting_changes_nothing_in_the_call() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-no-waiting").await;
    pair.alice.sound.breaks();

    let (mut at_alice, mut at_bob) = waits(&mut pair).await;

    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Plays));
    assert_eq!(step(&mut at_alice).await, (AppSound::Waiting, Step::Failed));
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    assert!(matches!(
        pair.alice.session.call_view(),
        CallView::Calling { .. }
    ));
    pair.alice.session.call_hang_up();
    assert_eq!(ended(&mut pair.alice).await, CallEnd::HungUp.explain());
    assert_eq!(ended(&mut pair.bob).await, CallEnd::Cancelled.explain());
}

#[tokio::test]
async fn listen_plays_a_sound_one_time_on_the_chosen_speaker_also_when_its_switch_is_off() {
    let machine = Machine::new("tones-listen", &LocalDirectory::new());
    machine
        .sound
        .has(&[], &[("s-1", "Headset"), ("s-2", "Screen")]);
    let session = &machine.session;
    session
        .sound_choose(false, Some("s-2".into()))
        .await
        .unwrap();
    session.sounds_set("ring".into(), false).await.unwrap();

    for (name, hertz) in [("ring", 392.0), ("waiting", 350.0), ("ended", 440.0)] {
        let before = machine.sound.heard().len();
        assert_eq!(session.sounds_listen(name.into()).await, Ok(None));
        assert!(sound_at(&machine, hertz, before).await > 0.25, "{name}");
        assert!(!machine.sound.is_open());
    }
    assert_eq!(machine.sound.opened(), 3);
    assert_eq!(machine.sound.opened_on().speaker, Some("s-2".into()));

    machine.sound.has(&[], &[("s-1", "Headset")]);
    assert_eq!(
        session.sounds_listen("ended".into()).await,
        Ok(Some(SoundFallback::Speaker.explain()))
    );
    assert!(session.sounds_listen("bell".into()).await.is_err());
    machine.sound.breaks();
    assert_eq!(
        session.sounds_listen("ended".into()).await,
        Err(sentence(&VoiceError::Device.to_string()))
    );
}

#[tokio::test]
async fn listen_is_refused_while_a_friend_calls_and_the_ring_goes_on() {
    let mut pair = friends_with_the_sounds_of_the_app("tones-listen-ring").await;
    let (_, mut at_bob) = waits(&mut pair).await;
    assert_eq!(step(&mut at_bob).await, (AppSound::Ring, Step::Plays));
    assert!(sound_at(&pair.bob, 392.0, 0).await > 0.25);

    let refused = pair.bob.session.sounds_listen("ended".into()).await;

    assert_eq!(refused, Err(in_a_call()));
    assert!(pair.bob.sound.is_open());
    assert_eq!(pair.bob.sound.opened(), 1);
}

#[tokio::test]
async fn the_three_switches_are_stored_on_this_device_and_start_as_on_on_and_off() {
    let machine = Machine::new("tones-stored", &LocalDirectory::new());
    let switches = |view: crate::session::SoundView| -> Vec<(&'static str, bool)> {
        view.sounds
            .iter()
            .map(|sound| (sound.id, sound.on))
            .collect()
    };
    let start = machine.session.sound_view().await.unwrap();
    assert_eq!(
        switches(start),
        [("ring", true), ("waiting", true), ("ended", false)]
    );

    machine
        .session
        .sounds_set("ring".into(), false)
        .await
        .unwrap();
    let set = machine
        .session
        .sounds_set("ended".into(), true)
        .await
        .unwrap();

    assert_eq!(
        switches(set),
        [("ring", false), ("waiting", true), ("ended", true)]
    );
    let stored = SoundChoice::load(&machine.locations().sound_file())
        .unwrap()
        .sounds;
    assert_eq!(
        (stored.ring, stored.waiting, stored.ended),
        (false, true, true)
    );
    let next = Session::new(
        machine.dir.locations(),
        machine.dir.small(),
        net_core::Discovery::Local(LocalDirectory::new()),
    );
    next.set_sound(Arc::new(machine.sound.clone()), None);
    let read = next.sound_view().await.unwrap();
    assert_eq!(
        switches(read),
        [("ring", false), ("waiting", true), ("ended", true)]
    );
    assert!(
        machine
            .session
            .sounds_set("bell".into(), true)
            .await
            .is_err()
    );
}
