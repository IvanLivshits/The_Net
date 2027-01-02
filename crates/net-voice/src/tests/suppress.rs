use std::f32::consts::TAU;

use super::{CD, Side, mouth_to_ear_with, with_much_work};
use crate::{
    FRAME, RATE, Suppression,
    suppress::{Chain, Dial, HighPass, Light, Suppressor, WARM_FRAMES},
    worker::codec,
};

const SECOND: usize = 48_000;
const NORMAL: f32 = 0.1;
const WORD: usize = 28_800;
const PAUSE: usize = 38_400;
const QUIET_NOISE: f32 = 0.003;
const CLICK: usize = 96;
const CHANGE_AT: usize = 60;

fn at(millis: u64) -> std::time::Duration {
    std::time::Duration::from_millis(millis)
}

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> f32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 40) as f32 / (1_u64 << 23) as f32) - 1.0
    }
}

fn rms(samples: &[f32]) -> f32 {
    (samples.iter().map(|sample| sample * sample).sum::<f32>() / samples.len().max(1) as f32).sqrt()
}

fn peak(samples: &[f32]) -> f32 {
    samples
        .iter()
        .fold(0.0, |peak, sample| peak.max(sample.abs()))
}

fn db(part: f32, whole: f32) -> f32 {
    20.0 * (part.max(1e-9) / whole.max(1e-9)).log10()
}

fn to_level(mut sound: Vec<f32>, level: f32) -> Vec<f32> {
    let gain = level / rms(&sound).max(1e-9);
    sound.iter_mut().for_each(|sample| *sample *= gain);
    sound
}

fn noise(samples: usize, level: f32, seed: u64) -> Vec<f32> {
    let mut dice = Dice(seed);
    let mut low = 0.0_f32;
    let sound = (0..samples)
        .map(|_| {
            let white = dice.next();
            low += 0.02 * (white - low);
            white * 0.3 + low * 4.0
        })
        .collect();
    to_level(sound, level)
}

fn voice(samples: usize, level: f32, pitch: f32) -> Vec<f32> {
    let mut phase = 0.0_f32;
    let sound: Vec<f32> = (0..samples)
        .map(|at| {
            let time = at as f32 / SECOND as f32;
            let tone = pitch + 25.0 * (TAU * 1.3 * time).sin() + 10.0 * (TAU * 3.1 * time).sin();
            phase = (phase + tone / SECOND as f32).fract();
            let first = 500.0 + 250.0 * (TAU * 0.7 * time).sin();
            let second = 1500.0 + 500.0 * (TAU * 0.45 * time).cos();
            let near = |hertz: f32, middle: f32, width: f32| {
                1.0 / (1.0 + ((hertz - middle) / width).powi(2))
            };
            let mut sum = 0.0;
            let mut part = 1.0;
            while part * tone < 7000.0 {
                let hertz = part * tone;
                let gain = near(hertz, first, 120.0)
                    + 0.5 * near(hertz, second, 180.0)
                    + 0.15 * near(hertz, 2600.0, 250.0)
                    + 0.02 / part;
                sum += gain * (TAU * part * phase).sin();
                part += 1.0;
            }
            let edge = (at.min(samples - at) as f32 / 240.0).min(1.0);
            sum * edge
        })
        .collect();
    to_level(sound, level)
}

fn words(count: usize, level: f32) -> Vec<f32> {
    let word = voice(WORD, level, 120.0);
    let mut sound = vec![0.0; PAUSE];
    for _ in 0..count {
        sound.extend_from_slice(&word);
        sound.extend(std::iter::repeat_n(0.0, PAUSE));
    }
    sound
}

fn word_at(number: usize) -> usize {
    PAUSE + number * (WORD + PAUSE)
}

fn sum(one: &[f32], other: &[f32]) -> Vec<f32> {
    one.iter()
        .zip(other)
        .map(|(one, other)| one + other)
        .collect()
}

struct Heard {
    sound: Vec<f32>,
    voice: Vec<f32>,
    open: Vec<bool>,
}

fn through(mut light: Light, sound: &[f32]) -> Heard {
    let mut heard = Heard {
        sound: Vec::new(),
        voice: Vec::new(),
        open: Vec::new(),
    };
    for samples in sound.as_chunks::<FRAME>().0 {
        let mut frame = *samples;
        light.run(&mut frame);
        heard.sound.extend_from_slice(&frame);
        heard.voice.push(light.voice());
        heard.open.push(light.is_open());
    }
    heard.sound.drain(..FRAME);
    heard
}

fn clicks(samples: usize, places: &[usize]) -> Vec<f32> {
    let mut sound = vec![0.0; samples];
    let mut dice = Dice(5);
    for place in places {
        for at in 0..CLICK {
            sound[place + at] = 0.3 * dice.next() * (1.0 - at as f32 / CLICK as f32);
        }
    }
    sound
}

fn with_noise(clean: &[f32]) -> Vec<f32> {
    sum(clean, &noise(clean.len(), QUIET_NOISE, 3))
}

#[test]
fn steady_noise_alone_falls_by_30_db_and_the_gate_takes_8_db_more() {
    let steady = noise(5 * SECOND, 0.01, 3);

    let alone = through(Light::without_the_gate(), &steady);
    let chain = through(Light::new(), &steady);

    let fall = |heard: &Heard| db(rms(&heard.sound[SECOND..]), rms(&steady[SECOND..]));
    eprintln!(
        "steady noise at -40 dBFS: the suppressor alone {:.1} dB, the whole chain {:.1} dB",
        fall(&alone),
        fall(&chain)
    );
    assert!(fall(&alone) < -30.0, "{}", fall(&alone));
    assert!(fall(&chain) < fall(&alone) - 8.0, "{}", fall(&chain));
    let open = chain.open[200..].iter().filter(|open| **open).count();
    eprintln!(
        "the gate is open in {open} of {} frames of noise",
        chain.open.len() - 200
    );
    assert!(open * 3 < chain.open.len() - 200, "{open}");
}

#[test]
fn a_voice_in_steady_noise_keeps_its_level_within_1_db_and_the_noise_between_its_words_falls() {
    let clean = words(4, NORMAL);
    let loud = with_noise(&clean);

    let heard = through(Light::new(), &loud);

    let (from, to) = (word_at(2), word_at(2) + WORD);
    let pause = to + WORD..to + PAUSE - FRAME;
    let word = db(rms(&heard.sound[from..to]), rms(&clean[from..to]));
    let first = db(
        rms(&heard.sound[from..from + FRAME]),
        rms(&clean[from..from + FRAME]),
    );
    let between = db(rms(&heard.sound[pause.clone()]), rms(&loud[pause]));
    eprintln!(
        "a voice at -20 dBFS in noise at -50 dBFS: the word {word:.1} dB, its first 10 ms {first:.1} dB, the noise between the words {between:.1} dB"
    );
    assert!(word.abs() < 1.0, "{word}");
    assert!(first.abs() < 1.0, "{first}");
    assert!(between < -35.0, "{between}");
}

#[test]
fn quiet_speech_20_db_under_normal_is_not_taken_for_a_pause() {
    for level in [NORMAL / 10.0, NORMAL / 31.6] {
        let clean = words(4, level);

        let heard = through(Light::new(), &clean);

        let (from, to) = (word_at(2), word_at(2) + WORD);
        let word = db(rms(&heard.sound[from..to]), rms(&clean[from..to]));
        let open = &heard.open[from / FRAME + 1..to / FRAME];
        eprintln!(
            "a voice at {:.0} dBFS: the word {word:.1} dB, the gate open in {} of {} frames",
            db(level, 1.0),
            open.iter().filter(|open| **open).count(),
            open.len()
        );
        assert!(word.abs() < 1.0, "{word}");
        assert!(open.iter().all(|open| *open));
    }
}

fn what_is_left_of_the_clicks(place: usize, gate: bool) -> (f32, bool) {
    let light = || {
        if gate {
            Light::new()
        } else {
            Light::without_the_gate()
        }
    };
    let clean = words(4, NORMAL);
    let click = clicks(clean.len(), &[place, place + 4_800]);
    let calm = through(light(), &with_noise(&clean));
    let heard = through(light(), &with_noise(&sum(&clean, &click)));
    let left: Vec<f32> = heard.sound[place..place + CLICK]
        .iter()
        .zip(&calm.sound[place..place + CLICK])
        .map(|(with, without)| with - without)
        .collect();
    (
        db(rms(&left), rms(&click[place..place + CLICK])),
        heard.open[place / FRAME + 1],
    )
}

#[test]
fn short_clicks_between_two_words_fall_by_20_db_and_the_clicks_in_a_word_by_less() {
    let between = word_at(2) + WORD + SECOND / 2;
    let during = word_at(2) + 9_600;

    let (alone, _) = what_is_left_of_the_clicks(between, false);
    let (in_a_pause, open_in_a_pause) = what_is_left_of_the_clicks(between, true);
    let (in_a_word, open_in_a_word) = what_is_left_of_the_clicks(during, true);

    eprintln!(
        "clicks of 2 ms: between two words {alone:.1} dB with the suppressor alone and {in_a_pause:.1} dB with the gate, in a word {in_a_word:.1} dB"
    );
    assert!(alone < -10.0, "{alone}");
    assert!(in_a_pause < -20.0, "{in_a_pause}");
    assert!(in_a_pause < alone - 8.0, "{in_a_pause} {alone}");
    assert!(!open_in_a_pause);
    assert!(in_a_word > in_a_pause, "{in_a_word}");
    assert!(in_a_word < -3.0, "{in_a_word}");
    assert!(open_in_a_word);
}

#[test]
fn hum_at_50_hz_is_removed_by_the_first_step_and_a_low_voice_is_not() {
    let hum: Vec<f32> = (0..2 * SECOND)
        .map(|at| NORMAL * (TAU * 50.0 * at as f32 / SECOND as f32).sin())
        .collect();
    let low = voice(2 * SECOND, NORMAL, 95.0);
    let filtered = |sound: &[f32]| {
        let mut made = sound.to_vec();
        HighPass::new().run(&mut made);
        db(rms(&made[SECOND..]), rms(&sound[SECOND..]))
    };

    eprintln!(
        "the high-pass filter: hum at 50 Hz {:.1} dB, a voice at 95 Hz {:.2} dB",
        filtered(&hum),
        filtered(&low)
    );
    assert!(filtered(&hum) < -18.0, "{}", filtered(&hum));
    assert!(filtered(&low).abs() < 0.5, "{}", filtered(&low));
}

#[test]
fn silence_in_is_silence_out_and_a_full_scale_signal_stays_in_full_scale() {
    let silence = through(Light::new(), &vec![0.0; SECOND]);
    assert_eq!(peak(&silence.sound), 0.0);

    let square: Vec<f32> = (0..SECOND)
        .map(|at| if (at / 100) % 2 == 0 { 1.0 } else { -1.0 })
        .collect();
    let alone = through(Light::without_the_gate(), &square);
    assert!(peak(&alone.sound) <= 1.0, "{}", peak(&alone.sound));
    assert!(peak(&through(Light::new(), &square).sound) <= 1.0);
}

fn through_a_change(from: Suppression, to: Suppression) -> (Vec<f32>, Vec<f32>, Dial, Chain) {
    let sound = voice(2 * SECOND, NORMAL, 120.0);
    let dial = Dial::of(from);
    let mut chain = Chain::new(dial.clone());
    let mut heard = Vec::new();
    for (number, samples) in sound.as_chunks::<FRAME>().0.iter().enumerate() {
        if number == CHANGE_AT {
            dial.set(to);
        }
        let mut frame = *samples;
        chain.run(&mut frame);
        heard.extend_from_slice(&frame);
    }
    (sound, heard, dial, chain)
}

#[test]
fn a_change_of_the_mode_during_a_call_comes_after_300_ms_with_no_jump_of_the_level() {
    for (from, to) in [
        (Suppression::Off, Suppression::Light),
        (Suppression::Light, Suppression::Off),
    ] {
        let (sound, heard, dial, chain) = through_a_change(from, to);

        let levels = |samples: &[f32]| -> Vec<f32> {
            samples
                .as_chunks::<FRAME>()
                .0
                .iter()
                .map(|frame| rms(frame))
                .collect()
        };
        let came = levels(&heard);
        let old = levels(&through_a_change(from, from).1);
        let new = levels(&through_a_change(to, to).1);
        let around = CHANGE_AT + WARM_FRAMES - 5..CHANGE_AT + WARM_FRAMES + 5;
        let worst = around
            .map(|at| {
                let (low, high) = (old[at].min(new[at]), old[at].max(new[at]));
                db(came[at], high).max(db(low, came[at])).max(0.0)
            })
            .fold(0.0_f32, f32::max);
        let step = |samples: &[f32]| {
            samples
                .windows(2)
                .map(|pair| (pair[1] - pair[0]).abs())
                .fold(0.0_f32, f32::max)
        };
        let faded = (CHANGE_AT + WARM_FRAMES - 1) * FRAME;
        eprintln!(
            "{from:?} to {to:?}: the level of a frame around the change is {worst:.2} dB at most outside the levels of the two modes; the largest step of a sample {:.3}, and {:.3} in the voice itself",
            step(&heard[faded - FRAME..faded + 2 * FRAME]),
            step(&sound)
        );
        assert!(worst < 4.0, "{worst}");
        assert!(step(&heard[faded - FRAME..faded + 2 * FRAME]) < step(&sound) * 1.5);
        assert_eq!(dial.used(), to);
        assert_eq!(
            chain.delay(),
            if to == Suppression::Light {
                at(10)
            } else {
                at(0)
            }
        );
    }
}

#[test]
fn the_old_mode_runs_until_the_new_one_had_300_ms_of_the_microphone() {
    let (sound, heard, _, _) = through_a_change(Suppression::Off, Suppression::Light);

    let unchanged = (CHANGE_AT + WARM_FRAMES - 1) * FRAME;
    assert_eq!(heard[..unchanged], sound[..unchanged]);
    assert_ne!(heard[unchanged..], sound[unchanged..]);
}

#[test]
fn a_mode_that_no_build_has_runs_as_the_next_lighter_one() {
    let dial = Dial::of(Suppression::Strong);

    let chain = Chain::new(dial.clone());

    assert_eq!(dial.used(), Suppression::Light);
    assert_eq!(chain.delay(), at(10));
}

#[test]
fn with_the_suppression_off_each_sample_is_the_same_bit_for_bit() {
    let sound = with_noise(&words(1, NORMAL));
    let mut chain = Chain::new(Dial::default());

    for samples in sound.as_chunks::<FRAME>().0 {
        let mut frame = *samples;
        chain.run(&mut frame);
        assert_eq!(frame.map(f32::to_bits), samples.map(f32::to_bits));
    }
    assert_eq!(chain.delay(), at(0));
}

#[test]
fn with_the_suppression_off_a_side_sends_the_packets_that_the_encoder_alone_makes() {
    let _alone = with_much_work();
    let sound = with_noise(&words(1, NORMAL));
    let mut side = Side::new(RATE);
    let mut sent = Vec::new();

    for (number, samples) in sound.as_chunks::<FRAME>().0.iter().enumerate() {
        for sample in samples {
            side.microphone.push(*sample).unwrap();
        }
        side.work
            .turn(&mut |frame: &[u8]| sent.push(frame.to_vec()), &|| {
                at(10 * number as u64)
            });
    }

    let (mut encoder, _) = codec().unwrap();
    let alone: Vec<Vec<u8>> = sound
        .as_chunks::<FRAME>()
        .0
        .iter()
        .map(|samples| {
            let mut packet = [0_u8; 400];
            let size = encoder.encode_float(samples, &mut packet).unwrap();
            packet[..size].to_vec()
        })
        .collect();
    assert_eq!(sent, alone);
}

#[test]
fn light_adds_10_ms_from_mouth_to_ear_on_a_steady_network_three_ways_and_the_numbers_count_it() {
    let _alone = with_much_work();
    for rates in [(RATE, RATE), (CD, RATE), (RATE, CD)] {
        let (off, _, off_path) = mouth_to_ear_with(rates, 0, Suppression::Off);
        let (light, _, light_path) = mouth_to_ear_with(rates, 0, Suppression::Light);

        eprintln!(
            "{rates:?}: mouth to ear {off} microseconds with the suppression off and {light} with the light one"
        );
        assert!((light - off).abs_diff(10_000) <= 1_000, "{off} {light}");
        assert_eq!(light_path, off_path + at(10));
    }
}

#[test]
fn the_level_of_a_side_is_the_level_after_the_suppression() {
    let _alone = with_much_work();
    let steady = noise(3 * SECOND, 0.05, 3);
    let level = |suppression: Suppression| {
        let mut side = Side::with(RATE, suppression);
        for (number, samples) in steady.as_chunks::<FRAME>().0.iter().enumerate() {
            for sample in samples {
                side.microphone.push(*sample).unwrap();
            }
            side.work
                .turn(&mut |_: &[u8]| {}, &|| at(10 * number as u64));
        }
        side.level.get()
    };

    let (off, light) = (level(Suppression::Off), level(Suppression::Light));

    assert!(off > 0.05, "{off}");
    assert!(light < off / 10.0, "{light} {off}");
}
