use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use super::sound::{chosen, two_of_each, until};
use crate::{
    AppSound, Missing, RATE, VoiceError,
    app_sound::{LOUD, Part, RAMP_MILLIS, sample, sample_of},
    memory::{Memory, level_at},
    play_app_sound, play_variant,
};

const ALL: [AppSound; 3] = [AppSound::Ring, AppSound::Waiting, AppSound::Ended];
const MILLI: u32 = RATE / 1000;

fn round(sound: AppSound) -> Vec<f32> {
    (0..sound.millis() * MILLI)
        .map(|at| sample(sound, at, RATE))
        .collect()
}

fn numbers(sound: AppSound) -> Vec<(Option<f32>, u32)> {
    sound
        .parts()
        .iter()
        .map(|Part { hertz, millis }| (*hertz, *millis))
        .collect()
}

#[test]
fn the_three_patterns_are_these_numbers() {
    assert_eq!(
        numbers(AppSound::Ring),
        [
            (Some(660.0), 180),
            (None, 80),
            (Some(880.0), 260),
            (None, 1480)
        ]
    );
    assert_eq!(
        numbers(AppSound::Waiting),
        [(Some(425.0), 1000), (None, 3000)]
    );
    assert_eq!(
        numbers(AppSound::Ended),
        [(Some(520.0), 140), (None, 60), (Some(390.0), 180)]
    );
    assert_eq!(AppSound::Ring.millis(), 2000);
    assert_eq!(AppSound::Waiting.millis(), 4000);
    assert_eq!(AppSound::Ended.millis(), 380);
}

#[test]
fn each_tone_of_a_pattern_has_its_frequency_and_its_length_and_each_pause_is_silent() {
    for sound in ALL {
        let samples = round(sound);
        let mut from = 0;
        for part in sound.parts() {
            let to = from + (part.millis * MILLI) as usize;
            let piece = &samples[from..to];
            match part.hertz {
                Some(hertz) => {
                    let middle = &piece[1440..piece.len() - 1440];
                    let level = level_at(middle, hertz, RATE);
                    assert!(level > 0.3 && level < 0.34, "{sound:?} {hertz}: {level}");
                }
                None => assert!(piece.iter().all(|sample| *sample == 0.0), "{sound:?}"),
            }
            from = to;
        }
        assert_eq!(from, samples.len());
        assert_eq!(sample(sound, samples.len() as u32 + 5, RATE), 0.0);
    }
}

#[test]
fn each_tone_starts_and_ends_with_a_ramp_so_nothing_clicks_and_the_peak_is_a_third() {
    let ramp = (RAMP_MILLIS * MILLI) as usize;
    for sound in ALL {
        let samples = round(sound);
        let peak = samples.iter().fold(0.0_f32, |peak, s| peak.max(s.abs()));
        assert!(peak > 0.32 && peak <= LOUD, "{sound:?}: {peak}");
        let step = samples
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .fold(0.0_f32, f32::max);
        assert!(step < 0.04, "{sound:?}: a step of {step}");
        let mut from = 0;
        for part in sound.parts() {
            let to = from + (part.millis * MILLI) as usize;
            if part.hertz.is_some() {
                let piece = &samples[from..to];
                let edge = |piece: &[f32]| piece.iter().fold(0.0_f32, |peak, s| peak.max(s.abs()));
                assert!(piece[0].abs() < 0.001 && piece[piece.len() - 1].abs() < 0.001);
                assert!(edge(&piece[..ramp / 4]) < LOUD / 3.0, "{sound:?}");
                assert!(
                    edge(&piece[piece.len() - ramp / 4..]) < LOUD / 3.0,
                    "{sound:?}"
                );
                assert!(edge(&piece[ramp..ramp * 2]) > LOUD * 0.9, "{sound:?}");
            }
            from = to;
        }
    }
}

fn first_sound(heard: &[f32]) -> Option<usize> {
    heard.iter().position(|sample| sample.abs() > 0.01)
}

#[test]
fn a_sound_that_plays_one_time_is_whole_on_the_chosen_speaker_and_the_speaker_closes() {
    let memory = two_of_each();
    let stop = AtomicBool::new(false);

    let missing = play_app_sound(
        &memory,
        &chosen("m-1", "s-2"),
        AppSound::Ended,
        false,
        &stop,
    )
    .unwrap();

    assert_eq!(missing, Missing::default());
    assert_eq!(memory.opened_on().speaker, Some("s-2".into()));
    assert!(!memory.is_open());
    let heard = memory.heard();
    let from = first_sound(&heard).unwrap();
    let last = heard
        .iter()
        .rposition(|sample| sample.abs() > 0.01)
        .unwrap();
    let length = (last - from) as u32 / MILLI;
    assert!((370..=380).contains(&length), "{length} ms");
    assert!(level_at(&heard[from + 1440..from + 5280], 520.0, RATE) > 0.3);
    let second = from + 200 * MILLI as usize;
    assert!(level_at(&heard[second + 1440..second + 7200], 390.0, RATE) > 0.3);
    assert!(heard.iter().all(|sample| sample.abs() <= LOUD));
}

fn playing(memory: &Memory, sound: AppSound) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (devices, told) = (memory.clone(), Arc::clone(&stop));
    let thread = thread::spawn(move || {
        play_app_sound(&devices, &Default::default(), sound, true, &told).unwrap();
    });
    (stop, thread)
}

#[test]
fn a_sound_that_repeats_plays_again_after_its_pause_until_it_is_told_to_stop() {
    let memory = Memory::default();
    let (stop, thread) = playing(&memory, AppSound::Ring);
    let round = (AppSound::Ring.millis() * MILLI) as usize;

    until("the second round of the ring", || {
        let heard = memory.heard();
        first_sound(&heard).is_some_and(|from| heard.len() > from + round + 9600)
    });
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();

    let heard = memory.heard();
    let from = first_sound(&heard).unwrap();
    for start in [from, from + round] {
        assert!(level_at(&heard[start + 1440..start + 7200], 660.0, RATE) > 0.3);
    }
    let pause = &heard[from + 600 * MILLI as usize..from + 1900 * MILLI as usize];
    assert!(pause.iter().all(|sample| *sample == 0.0));
    assert!(!memory.is_open());
}

#[test]
fn a_sound_stops_within_one_buffer_of_the_speaker_when_it_is_told_to() {
    let memory = Memory::default();
    let (stop, thread) = playing(&memory, AppSound::Waiting);
    until("the tone", || first_sound(&memory.heard()).is_some());
    let one_buffer = (RATE / 200) as usize;

    let before = memory.heard().len();
    let told = Instant::now();
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
    let took = told.elapsed();

    let after = memory.heard().len();
    assert!(!memory.is_open());
    assert!(
        after - before <= 2 * one_buffer,
        "{} samples",
        after - before
    );
    assert!(took < Duration::from_millis(100), "{took:?}");
    assert_eq!(memory.heard().len(), after);
}

#[test]
fn a_speaker_that_does_not_open_is_an_error_and_a_missing_one_falls_back() {
    let memory = two_of_each();
    let stop = AtomicBool::new(false);

    let missing = play_app_sound(
        &memory,
        &chosen("m-1", "s-9"),
        AppSound::Ended,
        false,
        &stop,
    )
    .unwrap();
    assert!(missing.speaker);

    memory.breaks();
    let refused = play_app_sound(&memory, &Default::default(), AppSound::Ended, false, &stop);
    assert!(matches!(refused, Err(VoiceError::Device)));
}

#[test]
fn a_sound_that_is_stopped_before_it_starts_plays_nothing() {
    let memory = Memory::default();
    let stop = AtomicBool::new(true);

    play_app_sound(&memory, &Default::default(), AppSound::Ring, true, &stop).unwrap();

    assert!(first_sound(&memory.heard()).is_none());
    assert!(!memory.is_open());
}

#[test]
fn each_sound_has_three_variants_that_differ_and_the_app_uses_the_first() {
    for sound in ALL {
        let [first, second, third] = sound.variants();
        assert_eq!(first.parts, sound.parts());
        assert!(first.parts != second.parts && second.parts != third.parts);
        assert!(first.parts != third.parts);
        assert!(first.words() != second.words() && second.words() != third.words());
    }
    let [ring, ..] = AppSound::Ring.variants();
    assert_eq!(ring.words(), "two soft tones that go up");
    assert_eq!(
        ring.numbers(),
        "660 Hz for 180 ms, pause 80 ms, 880 Hz for 260 ms, pause 1480 ms"
    );
}

#[test]
fn each_variant_has_the_ramps_and_the_peak_of_a_third_and_a_ring_of_about_2_seconds() {
    for sound in ALL {
        for variant in sound.variants() {
            let samples: Vec<f32> = (0..variant.millis() * MILLI)
                .map(|at| sample_of(variant.parts, at, RATE))
                .collect();
            let peak = samples.iter().fold(0.0_f32, |peak, s| peak.max(s.abs()));
            assert!(peak > 0.32 && peak <= LOUD, "{}: {peak}", variant.words());
            let step = samples
                .windows(2)
                .map(|pair| (pair[1] - pair[0]).abs())
                .fold(0.0_f32, f32::max);
            assert!(step < 0.04, "{}: a step of {step}", variant.words());
            assert!(variant.parts.first().unwrap().hertz.is_some());
            let tones = variant.parts.iter().filter(|part| part.hertz.is_some());
            assert!(tones.clone().all(|part| part.millis >= 3 * RAMP_MILLIS));
        }
    }
    for ring in AppSound::Ring.variants() {
        assert!((1800..=2400).contains(&ring.millis()), "{}", ring.millis());
    }
    for ended in AppSound::Ended.variants() {
        assert!(ended.parts.last().unwrap().hertz.is_some());
        assert!(ended.millis() <= 800);
    }
}

#[test]
fn a_variant_plays_on_the_speaker_with_its_own_tones() {
    let memory = Memory::default();
    let stop = AtomicBool::new(false);
    let [_, _, third] = AppSound::Ended.variants();

    play_variant(&memory, &Default::default(), third, false, &stop).unwrap();

    let heard = memory.heard();
    let from = first_sound(&heard).unwrap();
    let own = level_at(&heard[from + 1440..from + 9600], 440.0, RATE);
    let of_the_first = level_at(&heard[from + 1440..from + 9600], 520.0, RATE);
    assert!(
        own > 0.3 && of_the_first < own / 3.0,
        "{own} and {of_the_first}"
    );
    assert!(!memory.is_open());
}
