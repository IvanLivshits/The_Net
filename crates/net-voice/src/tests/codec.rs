use std::sync::OnceLock;

use super::with_much_work;
use crate::{FRAME, worker::codec};

const LOUD: f32 = 0.5;
const LIMIT: f32 = 0.7;
const SILENCE: usize = 28_800;
const SECOND: usize = 48_000;
const BACK_AT_ITS_LEVEL: usize = 33_600;
const STARTS: usize = 30;
const STEP: usize = 16;
const DOUBLED: &[usize] = if cfg!(windows) {
    &[
        16, 32, 48, 64, 96, 128, 160, 176, 192, 224, 272, 336, 368, 448, 464,
    ]
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    &[
        0, 32, 48, 80, 96, 112, 128, 144, 176, 192, 224, 240, 272, 288, 336, 368, 416, 464,
    ]
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    &[
        0, 16, 32, 48, 80, 96, 112, 128, 144, 192, 272, 320, 336, 416, 432, 448,
    ]
} else {
    &[0, 32, 48, 112, 288, 320, 368, 384, 448]
};

struct Heard {
    start: usize,
    peak: f32,
    later: f32,
}

fn sine(samples: usize) -> impl Iterator<Item = f32> {
    (0..samples).map(|at| LOUD * (std::f32::consts::TAU * 1000.0 * at as f32 / 48_000.0).sin())
}

fn through_the_codec(sound: &[f32]) -> Vec<f32> {
    let (mut encoder, mut decoder) = codec().unwrap();
    let mut heard = Vec::new();
    for samples in sound.as_chunks::<FRAME>().0 {
        let mut packet = [0_u8; 400];
        let size = encoder.encode_float(samples, &mut packet).unwrap();
        assert_eq!(size, 40);
        let mut frame = [0.0_f32; FRAME];
        decoder
            .decode_float(&packet[..size], &mut frame, false)
            .unwrap();
        heard.extend_from_slice(&frame);
    }
    heard
}

fn tone_after_silence(tone_before: usize, start: usize, tone: usize) -> Vec<f32> {
    let sound: Vec<f32> = sine(tone_before)
        .chain(std::iter::repeat_n(0.0, SILENCE + start))
        .chain(sine(tone))
        .collect();
    through_the_codec(&sound).split_off(tone_before + SILENCE + start)
}

fn peak(samples: &[f32]) -> f32 {
    samples
        .iter()
        .fold(0.0, |peak, sample| peak.max(sample.abs()))
}

fn after_silence() -> &'static [Heard] {
    static HEARD: OnceLock<Vec<Heard>> = OnceLock::new();
    HEARD.get_or_init(|| {
        let _alone = with_much_work();
        (0..STARTS)
            .map(|place| {
                let start = place * STEP;
                let heard = tone_after_silence(0, start, SECOND);
                Heard {
                    start,
                    peak: peak(&heard),
                    later: peak(&heard[BACK_AT_ITS_LEVEL..]),
                }
            })
            .collect()
    })
}

fn report() -> String {
    after_silence()
        .iter()
        .map(|heard| format!("{}: {:.2} then {:.2}", heard.start, heard.peak, heard.later))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn a_tone_of_1_khz_after_silence_keeps_its_level_on_each_start_that_holds_it_on_this_system() {
    let holds = after_silence()
        .iter()
        .filter(|heard| !DOUBLED.contains(&heard.start));

    assert_eq!(holds.clone().count(), STARTS - DOUBLED.len());
    for heard in holds {
        assert!(heard.peak < LIMIT, "{}", report());
    }
}

#[test]
fn the_codec_doubles_a_pure_tone_on_the_known_starts_after_silence_and_on_nearly_each_start_when_10_ms_of_tone_came_before_the_silence()
 {
    let doubled: Vec<&Heard> = after_silence()
        .iter()
        .filter(|heard| heard.peak >= LIMIT)
        .collect();
    let starts: Vec<usize> = doubled.iter().map(|heard| heard.start).collect();
    assert_eq!(starts, DOUBLED, "{}", report());
    let highest = doubled
        .iter()
        .fold(0.0_f32, |highest, heard| highest.max(heard.peak));
    assert!((0.95..=1.01).contains(&highest), "{}", report());
    assert!(
        doubled.iter().all(|heard| heard.later < LIMIT),
        "{}",
        report()
    );

    let _alone = with_much_work();
    let after_10_ms_of_tone: Vec<usize> = (0..STARTS)
        .map(|place| place * STEP)
        .filter(|start| peak(&tone_after_silence(FRAME, *start, 2 * SECOND)) >= LIMIT)
        .collect();
    eprintln!(
        "pure tone of 1 kHz at {LOUD}: after silence {} of {STARTS} starts pass {LIMIT}, highest peak {highest:.2}; after 10 ms of tone and silence {} of {STARTS}",
        DOUBLED.len(),
        after_10_ms_of_tone.len()
    );
    assert!(after_10_ms_of_tone.len() >= 25, "{after_10_ms_of_tone:?}");
}
