use crate::{FRAME, worker::codec};

const LOUD: f32 = 0.5;
const LIMIT: f32 = 0.7;
const SILENCE: usize = 28_800;
const TONE: usize = 96_000;
const BACK_AT_ITS_LEVEL: usize = 33_600;
const HOLD: [usize; 21] = [
    16, 64, 80, 96, 128, 144, 160, 176, 192, 208, 224, 240, 256, 272, 304, 336, 352, 400, 416, 432,
    464,
];
const DOUBLED: [usize; 9] = [0, 32, 48, 112, 288, 320, 368, 384, 448];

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

fn tone_after_silence(tone_before: usize, start: usize) -> Vec<f32> {
    let sound: Vec<f32> = sine(tone_before)
        .chain(std::iter::repeat_n(0.0, SILENCE + start))
        .chain(sine(TONE))
        .collect();
    through_the_codec(&sound).split_off(tone_before + SILENCE + start)
}

fn peak(samples: &[f32]) -> f32 {
    samples
        .iter()
        .fold(0.0, |peak, sample| peak.max(sample.abs()))
}

fn starts_above_the_limit(tone_before: usize) -> Vec<usize> {
    (0..FRAME)
        .step_by(16)
        .filter(|start| peak(&tone_after_silence(tone_before, *start)) >= LIMIT)
        .collect()
}

#[test]
fn a_tone_of_1_khz_after_silence_keeps_its_level_on_each_of_the_21_starts_that_hold_it() {
    for start in HOLD {
        let highest = peak(&tone_after_silence(0, start));

        assert!(highest < LIMIT, "start at sample {start}: {highest}");
    }
}

#[test]
fn the_codec_doubles_a_pure_tone_on_9_of_30_starts_after_silence_and_on_29_of_30_when_10_ms_of_tone_came_before_the_silence()
 {
    assert_eq!(starts_above_the_limit(0), DOUBLED);
    let mut highest = 0.0_f32;
    for start in DOUBLED {
        let heard = tone_after_silence(0, start);
        highest = highest.max(peak(&heard));
        let later = peak(&heard[BACK_AT_ITS_LEVEL..]);
        assert!(later < LIMIT, "start at sample {start}: {later}");
    }
    assert!((0.95..=1.01).contains(&highest), "{highest}");

    let after_10_ms_of_tone = starts_above_the_limit(480);
    eprintln!(
        "pure tone of 1 kHz at {LOUD}: after silence {} of 30 starts pass {LIMIT}, highest peak {highest:.2}; after 10 ms of tone and silence {} of 30",
        DOUBLED.len(),
        after_10_ms_of_tone.len()
    );
    assert_eq!(after_10_ms_of_tone.len(), 29, "{after_10_ms_of_tone:?}");
}
