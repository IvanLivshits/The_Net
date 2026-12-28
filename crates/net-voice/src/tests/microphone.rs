use std::{
    sync::{atomic::Ordering, mpsc::channel},
    thread,
    time::{Duration, Instant},
};

use super::{LIMIT, Side, with_much_work};
use crate::{Microphone, RATE, Voice, memory::Memory};

const QUIET: f32 = 0.0005;

fn becomes(voice: &Voice, wanted: Microphone) {
    let start = Instant::now();
    while voice.microphone() != wanted {
        assert!(start.elapsed() < LIMIT, "not {wanted:?} in 10 seconds");
        thread::sleep(Duration::from_millis(5));
    }
}

fn plays(memory: &Memory) {
    let before = memory.heard().len();
    let start = Instant::now();
    while memory.heard().len() < before + 4800 {
        assert!(start.elapsed() < LIMIT, "the speaker stopped");
        thread::sleep(Duration::from_millis(5));
    }
}

fn silent_at(side: &mut Side, millis: std::ops::Range<u64>, says: impl Fn(u64) -> f32) -> bool {
    for now in millis {
        for _ in 0..48 {
            side.microphone.push(says(now)).unwrap();
            let _ = side.speaker.pop();
        }
        side.work
            .turn(&mut |_: &[u8]| {}, &|| Duration::from_millis(now + 1));
    }
    side.silent.load(Ordering::Relaxed)
}

#[test]
fn a_microphone_that_does_not_open_is_reported_and_the_voice_starts_and_plays() {
    let memory = Memory::default();
    memory.has_no_microphone();
    let (sign, signs) = channel();

    let voice = Voice::start(&memory, |_| {}, move || sign.send(()).unwrap()).unwrap();

    becomes(&voice, Microphone::Failed);
    plays(&memory);
    assert!(signs.try_recv().is_err());
    assert!(memory.is_open());
}

#[test]
fn a_microphone_whose_stream_fails_later_is_reported_and_the_voice_goes_on() {
    let memory = Memory::default();
    memory.says(Some(1000.0));
    let (sign, signs) = channel();
    let voice = Voice::start(&memory, |_| {}, move || sign.send(()).unwrap()).unwrap();
    plays(&memory);
    assert_eq!(voice.microphone(), Microphone::Works);

    memory.microphone_fails();

    becomes(&voice, Microphone::Failed);
    plays(&memory);
    assert!(signs.try_recv().is_err());
}

#[test]
fn a_muted_voice_reports_no_microphone_that_failed() {
    let memory = Memory::default();
    memory.has_no_microphone();
    let voice = Voice::start(&memory, |_| {}, || {}).unwrap();
    becomes(&voice, Microphone::Failed);

    voice.mute(true);
    assert_eq!(voice.microphone(), Microphone::Works);
    voice.mute(false);

    assert_eq!(voice.microphone(), Microphone::Failed);
}

#[test]
fn exact_zeros_for_3_seconds_are_silent_and_not_one_millisecond_sooner() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);

    assert!(!silent_at(&mut side, 0..2_999, |_| 0.0));
    assert!(silent_at(&mut side, 2_999..3_000, |_| 0.0));
}

#[test]
fn a_microphone_that_gives_no_sample_at_all_for_3_seconds_is_silent() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);

    for now in 1..=3_000 {
        side.work
            .turn(&mut |_: &[u8]| {}, &|| Duration::from_millis(now));
    }

    assert!(side.silent.load(Ordering::Relaxed));
}

#[test]
fn the_quiet_noise_of_a_room_is_not_silent() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);
    let room = |now: u64| if now % 2 == 0 { QUIET } else { -QUIET };

    assert!(!silent_at(&mut side, 0..10_000, room));
}

#[test]
fn a_silent_microphone_is_no_longer_silent_when_one_sample_of_sound_comes() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);
    assert!(silent_at(&mut side, 0..4_000, |_| 0.0));

    assert!(!silent_at(&mut side, 4_000..4_010, |_| QUIET));
    assert!(!silent_at(&mut side, 4_010..10_000, |_| 0.0));
}

#[test]
fn the_time_that_a_microphone_is_muted_does_not_count_to_the_3_seconds() {
    let _alone = with_much_work();
    let mut side = Side::new(RATE);
    assert!(!silent_at(&mut side, 0..2_000, |_| 0.0));

    side.muted.store(true, Ordering::Relaxed);
    assert!(!silent_at(&mut side, 2_000..9_000, |_| 0.0));
    side.muted.store(false, Ordering::Relaxed);

    assert!(!silent_at(&mut side, 9_000..9_999, |_| 0.0));
    assert!(silent_at(&mut side, 9_999..10_000, |_| 0.0));
}

#[test]
fn a_microphone_in_memory_with_zeros_is_silent_after_3_seconds_and_works_with_the_noise_of_a_room()
{
    let memory = Memory::default();
    let voice = Voice::start(&memory, |_| {}, || {}).unwrap();
    assert_eq!(voice.microphone(), Microphone::Works);

    becomes(&voice, Microphone::Silent);
    memory.is_in_a_quiet_room(true);

    becomes(&voice, Microphone::Works);
}
