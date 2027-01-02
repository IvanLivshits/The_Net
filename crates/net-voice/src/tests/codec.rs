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
fn a_tone_of_1_khz_after_silence_keeps_its_level_on_each_start() {
    for heard in after_silence() {
        assert!(heard.peak < LIMIT, "{}", report());
        assert!(heard.later < LIMIT, "{}", report());
    }
}

#[test]
fn a_tone_of_1_khz_keeps_its_level_on_each_start_when_10_ms_of_tone_came_before_the_silence() {
    let _alone = with_much_work();
    let peaks: Vec<(usize, f32)> = (0..STARTS)
        .map(|place| place * STEP)
        .map(|start| (start, peak(&tone_after_silence(FRAME, start, 2 * SECOND))))
        .collect();
    let highest = peaks
        .iter()
        .fold(0.0_f32, |highest, (_, peak)| highest.max(*peak));
    eprintln!("pure tone of 1 kHz at {LOUD} after 10 ms of tone and silence: {peaks:?}");

    assert!(highest < LIMIT, "{peaks:?}");
}

fn voice_with_breath(at: usize) -> f32 {
    let time = at as f32 / 48_000.0;
    let voice: f32 = (1..=12)
        .map(|part| (std::f32::consts::TAU * 140.0 * part as f32 * time).sin() / part as f32)
        .sum();
    let breath = (at as u32).wrapping_mul(2_654_435_761) >> 16;
    voice * 0.2 + (breath as f32 / 32_768.0 - 1.0) * 0.02
}

#[test]
fn a_voice_is_coded_in_the_full_band_of_20_khz_in_packets_of_40_bytes() {
    let (mut encoder, _) = codec().unwrap();
    let sound: Vec<f32> = (0..3 * SECOND).map(voice_with_breath).collect();

    let bands: Vec<u8> = sound
        .as_chunks::<FRAME>()
        .0
        .iter()
        .map(|samples| {
            let mut packet = [0_u8; 400];
            assert_eq!(encoder.encode_float(samples, &mut packet).unwrap(), 40);
            packet[0] >> 3
        })
        .collect();

    let full = |config: &u8| matches!(config, 14 | 15 | 28..=31);
    assert!(bands.iter().skip(50).all(full), "{bands:?}");
}
