use std::{
    thread,
    time::{Duration, Instant},
};

use super::LIMIT;
use crate::{
    Chosen, Devices, Meter, Microphone, Missing, Peaks, Voice,
    memory::{Memory, level},
    play_test_sound,
};

pub(super) fn two_of_each() -> Memory {
    let memory = Memory::default();
    memory.has(
        &[("m-1", "Headset"), ("m-2", "Camera")],
        &[("s-1", "Headset"), ("s-2", "Screen")],
    );
    memory
}

pub(super) fn chosen(microphone: &str, speaker: &str) -> Chosen {
    Chosen {
        microphone: Some(microphone.into()),
        speaker: Some(speaker.into()),
        ..Chosen::default()
    }
}

pub(super) fn until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < LIMIT, "{what}: not in 10 seconds");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_list_gives_the_devices_of_the_system_and_opens_none() {
    let memory = two_of_each();

    let list = memory.list();

    let names = |devices: &[crate::SoundDevice]| -> Vec<String> {
        devices.iter().map(|device| device.name.clone()).collect()
    };
    assert_eq!(names(&list.microphones), ["Headset", "Camera"]);
    assert_eq!(names(&list.speakers), ["Headset", "Screen"]);
    assert_eq!(memory.opened(), 0);
}

#[test]
fn a_voice_opens_the_chosen_microphone_and_the_chosen_speaker() {
    let memory = two_of_each();

    let voice = Voice::start_on(&memory, &chosen("m-2", "s-2"), |_| {}, || {}).unwrap();

    assert_eq!(memory.opened_on(), chosen("m-2", "s-2"));
    assert_eq!(voice.missing(), Missing::default());
}

#[test]
fn a_voice_with_no_choice_opens_the_defaults_and_misses_nothing() {
    let memory = two_of_each();

    let voice = Voice::start(&memory, |_| {}, || {}).unwrap();

    assert_eq!(memory.opened_on(), Chosen::default());
    assert_eq!(voice.missing(), Missing::default());
}

#[test]
fn a_chosen_device_that_is_not_there_falls_back_to_the_default_and_the_voice_says_which() {
    let memory = two_of_each();

    let voice = Voice::start_on(&memory, &chosen("m-9", "s-2"), |_| {}, || {}).unwrap();

    let on = memory.opened_on();
    assert_eq!((on.microphone, on.speaker), (None, Some("s-2".into())));
    assert_eq!(
        voice.missing(),
        Missing {
            microphone: true,
            speaker: false
        }
    );
    assert_eq!(voice.microphone(), Microphone::Works);
}

#[test]
fn the_level_is_the_highest_sample_of_the_last_5_pieces() {
    let mut peaks = Peaks::default();

    assert_eq!(peaks.push(&[0.1, -0.6, 0.2]), 0.6);
    for _ in 0..4 {
        assert_eq!(peaks.push(&[0.1]), 0.6);
    }
    assert_eq!(peaks.push(&[0.1]), 0.1);
}

#[test]
fn the_level_of_a_meter_follows_the_sound_and_no_speaker_opens_for_it() {
    let memory = two_of_each();
    let meter = Meter::start(&memory, &chosen("m-2", "s-2")).unwrap();
    assert_eq!(memory.opened_on().microphone, Some("m-2".into()));

    memory.says(Some(1000.0));
    until("the level of the tone", || meter.level() > 0.45);
    assert!(meter.level() <= 0.51);
    memory.says(None);
    until("the level of silence", || meter.level() == 0.0);

    assert!(memory.heard().is_empty());
    assert_eq!(meter.microphone(), Microphone::Works);
}

#[test]
fn the_microphone_is_closed_when_the_meter_is_dropped() {
    let memory = Memory::default();
    let meter = Meter::start(&memory, &Chosen::default()).unwrap();
    assert!(memory.is_open());

    drop(meter);

    assert!(!memory.is_open());
    assert_eq!(memory.opened(), 1);
}

#[test]
fn a_meter_says_that_the_microphone_failed_or_that_the_chosen_one_is_not_there() {
    let memory = two_of_each();
    let missing = Meter::start(&memory, &chosen("m-9", "s-1")).unwrap();
    assert!(missing.missing().microphone);
    assert_eq!(missing.microphone(), Microphone::Works);
    drop(missing);

    memory.has_no_microphone();
    let failed = Meter::start(&memory, &Chosen::default()).unwrap();

    until("the failed microphone", || {
        failed.microphone() == Microphone::Failed
    });
    assert_eq!(failed.level(), 0.0);
}

#[test]
fn the_level_of_a_voice_follows_its_own_microphone() {
    let memory = Memory::default();
    let voice = Voice::start(&memory, |_| {}, || {}).unwrap();

    memory.says(Some(1000.0));
    until("the level of the tone", || voice.level() > 0.45);
    memory.says(None);

    until("the level of silence", || voice.level() == 0.0);
}

#[test]
fn the_test_sound_plays_a_tone_of_440_hz_on_the_chosen_speaker_and_closes_it() {
    let memory = two_of_each();
    memory.says(Some(1000.0));

    let missing = play_test_sound(&memory, &chosen("m-1", "s-2")).unwrap();

    assert_eq!(missing, Missing::default());
    assert_eq!(memory.opened_on().speaker, Some("s-2".into()));
    assert!(!memory.is_open());
    let heard = memory.heard();
    let from = heard.iter().position(|sample| sample.abs() > 0.05).unwrap();
    let middle = &heard[from + 2400..from + 12_000];
    assert!(level(middle, 440.0) > 0.15, "{}", level(middle, 440.0));
    assert!(level(middle, 1000.0) < 0.02);
    assert!(heard.iter().all(|sample| sample.abs() <= 0.21));
}

#[test]
fn the_test_sound_on_a_speaker_that_is_not_there_plays_on_the_default_and_says_so() {
    let memory = two_of_each();

    let missing = play_test_sound(&memory, &chosen("m-1", "s-9")).unwrap();

    assert!(missing.speaker);
    assert!(!missing.microphone);
    assert_eq!(memory.opened_on().speaker, None);
}
