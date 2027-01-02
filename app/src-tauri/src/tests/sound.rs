use std::time::Duration;

use net_core::{
    ChosenDevice, Error, LocalDirectory, MicrophoneNotice, NoiseSuppression, SoundChoice,
    SoundFallback,
};
use net_voice::{Chosen, Suppression, memory::level_at};

use super::{
    calls::{Pair, ended, friends, talks},
    devices::paired,
    pairing::Machine,
};
use crate::session::{AppEvent, CallView, Session, sentence};

fn with_two_of_each(machine: &Machine) {
    machine.sound.has(
        &[("m-1", "Headset"), ("m-2", "Camera")],
        &[("s-1", "Headset"), ("s-2", "Screen")],
    );
}

async fn chooses(machine: &Machine, microphone: &str, speaker: &str) {
    let session = &machine.session;
    session
        .sound_choose(true, Some(microphone.into()))
        .await
        .unwrap();
    session
        .sound_choose(false, Some(speaker.into()))
        .await
        .unwrap();
}

struct Level {
    level: f32,
    failed: Option<&'static str>,
    fallback: Option<&'static str>,
    noise: Option<&'static str>,
    in_call: bool,
}

async fn level(machine: &mut Machine, wanted: impl Fn(&Level) -> bool) -> Level {
    let of = |event: &AppEvent| match event {
        AppEvent::SoundLevel {
            level,
            failed,
            fallback,
            noise,
            in_call,
        } => Some(Level {
            level: *level,
            failed: *failed,
            fallback: *fallback,
            noise: *noise,
            in_call: *in_call,
        }),
        _ => None,
    };
    let event = machine
        .event(|event| of(event).is_some_and(|level| wanted(&level)))
        .await;
    of(&event).unwrap()
}

#[tokio::test]
async fn the_lists_give_the_devices_of_the_system_and_no_choice_is_the_default() {
    let machine = Machine::new("sound-lists", &LocalDirectory::new());
    with_two_of_each(&machine);

    let view = machine.session.sound_view().await.unwrap();

    let names = |listed: &[crate::session::Listed]| -> Vec<(String, bool)> {
        listed
            .iter()
            .map(|device| (device.name.clone(), device.there))
            .collect()
    };
    assert_eq!(
        names(&view.microphones),
        [("Headset".into(), true), ("Camera".into(), true)]
    );
    assert_eq!(
        names(&view.speakers),
        [("Headset".into(), true), ("Screen".into(), true)]
    );
    assert_eq!((view.microphone, view.speaker), (None, None));
    assert_eq!(machine.sound.opened(), 0);
    assert!(!machine.locations().sound_file().exists());
}

#[tokio::test]
async fn a_choice_is_stored_on_this_device_and_read_back_by_the_next_start_of_the_app() {
    let machine = Machine::new("sound-stored", &LocalDirectory::new());
    with_two_of_each(&machine);

    chooses(&machine, "m-2", "s-2").await;

    let stored = SoundChoice::load(&machine.locations().sound_file()).unwrap();
    let device = |id: &str, name: &str| {
        Some(ChosenDevice {
            id: id.into(),
            name: name.into(),
        })
    };
    assert_eq!(stored.microphone, device("m-2", "Camera"));
    assert_eq!(stored.speaker, device("s-2", "Screen"));
    let next = Session::new(
        machine.dir.locations(),
        machine.dir.small(),
        net_core::Discovery::Local(LocalDirectory::new()),
    );
    next.set_sound(std::sync::Arc::new(machine.sound.clone()), None);
    let view = next.sound_view().await.unwrap();
    assert_eq!(
        (view.microphone, view.speaker),
        (Some("m-2".into()), Some("s-2".into()))
    );

    let back = machine.session.sound_choose(true, None).await.unwrap();
    assert_eq!((back.microphone, back.speaker), (None, Some("s-2".into())));
}

#[tokio::test]
async fn a_second_device_of_the_person_does_not_get_the_choice() {
    let directory = LocalDirectory::new();
    let mut desk = Machine::root("sound-desk", &directory).await;
    with_two_of_each(&desk);
    chooses(&desk, "m-2", "s-2").await;

    let tablet = paired(&mut desk, "sound-tablet", &directory).await;
    with_two_of_each(&tablet);
    desk.session.devices_probe().await.unwrap();

    let view = tablet.session.sound_view().await.unwrap();
    assert_eq!((view.microphone, view.speaker), (None, None));
    assert!(!tablet.locations().sound_file().exists());
    assert!(desk.locations().sound_file().exists());
}

#[tokio::test]
async fn a_stored_device_that_the_system_no_longer_gives_stays_chosen_and_is_listed_as_not_there() {
    let machine = Machine::new("sound-gone", &LocalDirectory::new());
    with_two_of_each(&machine);
    chooses(&machine, "m-2", "s-2").await;

    machine
        .sound
        .has(&[("m-1", "Headset")], &[("s-1", "Headset")]);
    let view = machine.session.sound_view().await.unwrap();

    assert_eq!(view.microphone, Some("m-2".into()));
    let last = view.microphones.last().unwrap();
    assert_eq!(
        (last.id.as_str(), last.name.as_str(), last.there),
        ("m-2", "Camera", false)
    );
    let last = view.speakers.last().unwrap();
    assert_eq!((last.name.as_str(), last.there), ("Screen", false));
    assert_eq!(view.not_there, ChosenDevice::NOT_THERE);
    let stored = SoundChoice::load(&machine.locations().sound_file()).unwrap();
    assert_eq!(stored.microphone.unwrap().id, "m-2");
}

async fn talking_on(pair: &mut Pair) -> CallView {
    talks(pair).await;
    pair.bob.session.call_view()
}

#[tokio::test]
async fn a_call_opens_the_chosen_devices_and_its_line_says_nothing_of_them() {
    let mut pair = friends("sound-call-chosen").await;
    with_two_of_each(&pair.bob);
    chooses(&pair.bob, "m-2", "s-2").await;

    let call = talking_on(&mut pair).await;

    assert_eq!(
        pair.bob.sound.opened_on(),
        Chosen {
            microphone: Some("m-2".into()),
            speaker: Some("s-2".into()),
            ..Chosen::default()
        }
    );
    assert!(matches!(call, CallView::Talking { devices: None, .. }));
    assert_eq!(pair.alice.sound.opened_on(), Chosen::default());
}

#[tokio::test]
async fn a_call_uses_the_default_for_a_chosen_device_that_is_not_there_and_its_line_says_so() {
    let mut pair = friends("sound-call-gone").await;
    with_two_of_each(&pair.bob);
    chooses(&pair.bob, "m-2", "s-2").await;
    pair.bob.sound.has(
        &[("m-1", "Headset")],
        &[("s-1", "Headset"), ("s-2", "Screen")],
    );
    pair.alice.sound.says(Some(1000.0));

    let call = talking_on(&mut pair).await;

    let said = Some(SoundFallback::Microphone.explain());
    assert!(matches!(call, CallView::Talking { devices, .. } if devices == said));
    let on = pair.bob.sound.opened_on();
    assert_eq!((on.microphone, on.speaker), (None, Some("s-2".into())));
    let stored = SoundChoice::load(&pair.bob.locations().sound_file()).unwrap();
    assert_eq!(stored.microphone.unwrap().id, "m-2");
    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;
}

#[tokio::test]
async fn the_level_follows_the_microphone_while_the_tab_is_open_and_the_microphone_closes_after_it()
{
    let mut machine = Machine::new("sound-level", &LocalDirectory::new());
    with_two_of_each(&machine);
    chooses(&machine, "m-2", "s-1").await;
    assert_eq!(machine.sound.opened(), 0);

    machine.session.noise_set(false).await.unwrap();
    machine.session.sound_open();
    machine.sound.says(Some(1000.0));
    let loud = level(&mut machine, |level| level.level > 0.45).await;
    machine.sound.says(None);
    let quiet = level(&mut machine, |level| level.level == 0.0).await;

    assert!(loud.level <= 1.0 && !loud.in_call && !quiet.in_call);
    assert_eq!((loud.failed, loud.fallback), (None, None));
    assert_eq!(machine.sound.opened_on().microphone, Some("m-2".into()));
    assert!(machine.sound.heard().is_empty());
    assert!(machine.sound.is_open());
    machine.session.sound_close().await;
    assert!(!machine.sound.is_open());
    assert_eq!(machine.sound.opened(), 1);
}

#[tokio::test]
async fn the_bar_gets_the_sentence_of_a_call_when_the_microphone_does_not_open() {
    let mut machine = Machine::new("sound-failed", &LocalDirectory::new());
    machine.sound.has_no_microphone();

    machine.session.sound_open();

    let failed = level(&mut machine, |level| level.failed.is_some()).await;
    assert_eq!(failed.failed, Some(MicrophoneNotice::Failed.explain()));
    assert_eq!(failed.level, 0.0);
    machine.session.sound_close().await;
}

#[tokio::test]
async fn the_bar_uses_the_default_for_a_chosen_microphone_that_is_not_there_and_says_so() {
    let mut machine = Machine::new("sound-bar-gone", &LocalDirectory::new());
    with_two_of_each(&machine);
    chooses(&machine, "m-2", "s-2").await;
    machine.sound.has(&[("m-1", "Headset")], &[]);
    machine.sound.says(Some(1000.0));
    machine.session.noise_set(false).await.unwrap();

    machine.session.sound_open();

    let heard = level(&mut machine, |level| level.level > 0.45).await;
    assert_eq!(heard.fallback, Some(SoundFallback::Microphone.explain()));
    assert_eq!(heard.failed, None);
    assert_eq!(machine.sound.opened_on().microphone, None);
    machine.session.sound_close().await;
}

#[tokio::test]
async fn in_a_call_the_bar_shows_the_microphone_of_the_call_and_nothing_opens_a_second_time() {
    let mut pair = friends("sound-in-call").await;
    pair.bob.session.sound_open();
    level(&mut pair.bob, |level| !level.in_call).await;
    assert_eq!(pair.bob.sound.opened(), 1);

    talks(&mut pair).await;
    pair.bob.sound.says(Some(1000.0));
    let loud = level(&mut pair.bob, |level| level.in_call && level.level > 0.45).await;

    assert_eq!(loud.failed, None);
    assert_eq!(pair.bob.sound.opened(), 2);
    assert_eq!(
        pair.bob.session.sound_test().await,
        Err(sentence(&Error::InACall.to_string()))
    );
    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;
    level(&mut pair.bob, |level| !level.in_call).await;
    assert_eq!(pair.bob.sound.opened(), 3);
    pair.bob.session.sound_close().await;
    assert!(!pair.bob.sound.is_open());
}

#[tokio::test]
async fn the_test_sound_plays_a_tone_on_the_chosen_speaker_and_says_when_it_is_not_there() {
    let machine = Machine::new("sound-test", &LocalDirectory::new());
    with_two_of_each(&machine);
    chooses(&machine, "m-2", "s-2").await;

    assert_eq!(machine.session.sound_test().await, Ok(None));

    assert_eq!(machine.sound.opened_on().speaker, Some("s-2".into()));
    let heard = machine.sound.heard();
    let from = heard.iter().position(|sample| sample.abs() > 0.05).unwrap();
    let tone = level_at(&heard[from + 2400..from + 12_000], 440.0, 48_000);
    assert!(tone > 0.15, "{tone}");
    assert!(!machine.sound.is_open());
    machine.sound.has(&[], &[("s-1", "Headset")]);
    assert_eq!(
        machine.session.sound_test().await,
        Ok(Some(SoundFallback::Speaker.explain()))
    );
}

#[tokio::test]
async fn the_noise_suppression_is_on_at_the_start_and_the_switch_is_stored_on_this_device() {
    let machine = Machine::new("noise-switch", &LocalDirectory::new());

    let view = machine.session.sound_view().await.unwrap();
    assert!(view.noise);
    assert_eq!(view.noise_label, NoiseSuppression::LABEL);
    assert_eq!(view.noise_cost, NoiseSuppression::Light.explain());

    let off = machine.session.noise_set(false).await.unwrap();
    assert!(!off.noise);
    assert_eq!(off.noise_cost, NoiseSuppression::Off.explain());
    let stored = machine.locations().sound_choice().unwrap();
    assert_eq!(stored.suppression, NoiseSuppression::Off);

    let next = Session::new(
        machine.dir.locations(),
        machine.dir.small(),
        net_core::Discovery::Local(LocalDirectory::new()),
    );
    assert!(!next.sound_view().await.unwrap().noise);
    assert!(next.noise_set(true).await.unwrap().noise);
    let stored = machine.locations().sound_choice().unwrap();
    assert_eq!(stored.suppression, NoiseSuppression::Light);
}

#[tokio::test]
async fn a_call_starts_with_the_stored_noise_suppression_and_a_change_in_the_call_takes_effect() {
    let mut pair = friends("noise-call").await;
    pair.alice.session.noise_set(true).await.unwrap();

    talking_on(&mut pair).await;

    assert_eq!(pair.alice.sound.opened_on().suppression, Suppression::Light);
    assert_eq!(pair.bob.sound.opened_on().suppression, Suppression::Off);
    assert_eq!(
        pair.alice.session.noise_of_the_call(),
        Some(Suppression::Light)
    );

    pair.alice.session.noise_set(false).await.unwrap();
    pair.bob.session.noise_set(true).await.unwrap();

    let changed = async {
        while pair.alice.session.noise_of_the_call() != Some(Suppression::Off)
            || pair.bob.session.noise_of_the_call() != Some(Suppression::Light)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), changed)
        .await
        .expect("both sides run the new noise suppression");
    pair.bob.session.call_hang_up();
    ended(&mut pair.bob).await;
}

#[tokio::test]
async fn a_stored_mode_that_no_build_has_runs_as_the_light_one_and_the_bar_says_so() {
    let mut machine = Machine::new("noise-strong", &LocalDirectory::new());
    let choice = SoundChoice {
        suppression: NoiseSuppression::Strong,
        ..SoundChoice::default()
    };
    machine.locations().set_sound_choice(&choice).unwrap();

    let view = machine.session.sound_view().await.unwrap();
    machine.session.sound_open();

    let said = level(&mut machine, |level| level.noise.is_some()).await;
    assert!(view.noise);
    assert_eq!(
        said.noise,
        NoiseSuppression::Strong.instead(NoiseSuppression::Light)
    );
    assert_eq!(machine.sound.opened_on().suppression, Suppression::Strong);
    machine.session.sound_close().await;
}
