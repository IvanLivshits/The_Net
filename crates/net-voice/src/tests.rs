use std::{
    sync::{Arc, Mutex, mpsc::channel},
    thread,
    time::{Duration, Instant},
};

use crate::{
    FRAME, RATE, Voice,
    jitter::{Jitter, Pulled},
    memory::{Memory, level, level_at},
    resample::Rate,
};

const LIMIT: Duration = Duration::from_secs(10);
const SECOND: usize = RATE as usize;

fn frame(seq: u8) -> Vec<u8> {
    vec![seq; 3]
}

#[test]
fn the_buffer_waits_for_its_size_and_then_gives_the_frames_in_order() {
    let mut jitter = Jitter::new(2);

    jitter.push(8, frame(8));
    assert_eq!(jitter.pull(), Pulled::Wait);
    jitter.push(7, frame(7));

    assert_eq!(jitter.pull(), Pulled::Frame(frame(7)));
    assert_eq!(jitter.pull(), Pulled::Frame(frame(8)));
}

#[test]
fn a_frame_that_did_not_come_is_missing_and_the_next_one_plays() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1));
    jitter.push(3, frame(3));

    assert_eq!(jitter.pull(), Pulled::Frame(frame(1)));
    assert_eq!(jitter.pull(), Pulled::Missing);
    assert_eq!(jitter.pull(), Pulled::Frame(frame(3)));
}

#[test]
fn a_frame_that_comes_after_its_turn_is_dropped() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1));
    jitter.push(3, frame(3));
    jitter.pull();
    jitter.pull();

    jitter.push(2, frame(2));

    assert_eq!(jitter.pull(), Pulled::Frame(frame(3)));
}

#[test]
fn an_empty_buffer_conceals_one_frame_and_then_fills_again_to_its_size() {
    let mut jitter = Jitter::new(2);
    jitter.push(1, frame(1));
    jitter.push(2, frame(2));
    jitter.pull();
    jitter.pull();

    assert_eq!(jitter.pull(), Pulled::Missing);
    assert_eq!(jitter.pull(), Pulled::Wait);
    jitter.push(5, frame(5));
    assert_eq!(jitter.pull(), Pulled::Wait);
    jitter.push(6, frame(6));
    assert_eq!(jitter.pull(), Pulled::Frame(frame(5)));
}

#[test]
fn a_buffer_that_grew_too_long_drops_the_oldest_frames_down_to_its_size() {
    let mut jitter = Jitter::new(2);

    for seq in 0..7 {
        jitter.push(seq, frame(seq as u8));
    }

    assert_eq!(jitter.pull(), Pulled::Frame(frame(5)));
    assert_eq!(jitter.pull(), Pulled::Frame(frame(6)));
}

struct Line {
    said: Memory,
    heard: Memory,
    sizes: Arc<Mutex<Vec<usize>>>,
    speaker: Voice,
    _listener: Arc<Voice>,
}

fn line(lost_of_100: u32) -> Line {
    line_at(lost_of_100, (RATE, RATE), Some(1000.0))
}

fn line_at(lost_of_100: u32, (says_at, hears_at): (u32, u32), tone: Option<f32>) -> Line {
    let (said, heard) = (Memory::default(), Memory::default());
    said.runs_at(says_at);
    heard.runs_at(hears_at);
    said.says(tone);
    let listener = Arc::new(Voice::start(&heard, |_| {}, || {}).unwrap());
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let (wire, arriving) = channel::<Vec<u8>>();
    let seen = Arc::clone(&sizes);
    let speaker = Voice::start(
        &said,
        move |frame| {
            seen.lock().unwrap().push(frame.len());
            let _ = wire.send(frame.to_vec());
        },
        || {},
    )
    .unwrap();
    let to = Arc::clone(&listener);
    thread::spawn(move || {
        for (seq, frame) in (0_u32..).zip(arriving) {
            if (seq.wrapping_mul(2_654_435_761) >> 16) % 100 >= lost_of_100 {
                to.heard(seq, frame);
            }
        }
    });
    Line {
        said,
        heard,
        sizes,
        speaker,
        _listener: listener,
    }
}

fn after_a_second_of_sound(memory: &Memory) -> Vec<f32> {
    let start = Instant::now();
    loop {
        let heard = memory.heard();
        let from = heard.iter().position(|sample| sample.abs() > 0.05);
        if let Some(from) = from
            && heard.len() >= from + SECOND
        {
            return heard[from + SECOND / 2..from + SECOND].to_vec();
        }
        assert!(start.elapsed() < LIMIT, "no second of sound in 10 seconds");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_tone_that_one_side_says_comes_out_of_the_other_side_with_no_gap() {
    let line = line(0);

    let heard = after_a_second_of_sound(&line.heard);

    assert!(level(&heard, 1000.0) > 0.3, "{}", level(&heard, 1000.0));
    assert!(level(&heard, 1400.0) < 0.03, "{}", level(&heard, 1400.0));
    let quiet = heard
        .windows(48)
        .filter(|w| w.iter().all(|s| s.abs() < 0.01));
    assert_eq!(quiet.count(), 0);
}

#[test]
fn the_tone_is_still_there_when_5_frames_of_100_are_lost() {
    let line = line(5);

    let heard = after_a_second_of_sound(&line.heard);

    assert!(level(&heard, 1000.0) > 0.25, "{}", level(&heard, 1000.0));
    assert!(level(&heard, 1400.0) < 0.05, "{}", level(&heard, 1400.0));
}

#[test]
fn each_frame_has_40_bytes_for_a_tone_and_for_silence() {
    let line = line(0);
    after_a_second_of_sound(&line.heard);
    line.said.says(None);
    let frames = line.sizes.lock().unwrap().len();

    let start = Instant::now();
    while line.sizes.lock().unwrap().len() < frames + 50 {
        assert!(start.elapsed() < LIMIT, "no 50 more frames in 10 seconds");
        thread::sleep(Duration::from_millis(20));
    }

    let sizes = line.sizes.lock().unwrap();
    assert!(sizes.iter().all(|size| *size == 40), "{sizes:?}");
}

#[test]
fn a_muted_side_sends_silence() {
    let line = line(0);
    after_a_second_of_sound(&line.heard);

    line.speaker.mute(true);

    let start = Instant::now();
    loop {
        let heard = line.heard.heard();
        let last = &heard[heard.len().saturating_sub(SECOND / 5)..];
        if level(last, 1000.0) < 0.01 {
            break;
        }
        assert!(
            start.elapsed() < LIMIT,
            "the tone did not stop in 10 seconds"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_devices_are_open_while_the_voice_lives_and_closed_when_it_is_dropped() {
    let memory = Memory::default();

    let voice = Voice::start(&memory, |_| {}, || {}).unwrap();
    assert!(memory.is_open());
    drop(voice);

    assert!(!memory.is_open());
    assert_eq!(memory.opened(), 1);
}

#[test]
fn a_voice_does_not_start_when_the_devices_do_not_open() {
    let memory = Memory::default();
    memory.breaks();

    let started = Voice::start(&memory, |_| {}, || {});

    assert!(started.is_err());
    assert!(!memory.is_open());
}

#[test]
fn a_tone_that_starts_after_silence_keeps_its_level() {
    let line = line(0);
    line.said.says(None);
    thread::sleep(Duration::from_millis(600));
    let silent = line.heard.heard().len();
    line.said.says(Some(1000.0));

    let start = Instant::now();
    while line.heard.heard().len() < silent + 2 * SECOND {
        assert!(
            start.elapsed() < LIMIT,
            "no 2 seconds of sound in 10 seconds"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let heard = line.heard.heard();
    let peak = heard[silent..]
        .iter()
        .fold(0.0_f32, |peak, s| peak.max(s.abs()));
    assert!(peak < 0.7, "{peak}");
}

const CD: u32 = 44_100;

fn impulse_delay(rate: &mut Rate, pieces: usize) -> usize {
    let mut made = Vec::new();
    let mut fed = 0;
    for _ in 0..pieces {
        let input: Vec<f32> = (0..rate.needs())
            .map(|at| if fed + at == 1000 { 1.0 } else { 0.0 })
            .collect();
        fed += input.len();
        made.extend_from_slice(rate.run(&input));
    }
    let peak = made
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.abs().total_cmp(&b.1.abs()))
        .unwrap()
        .0;
    let on_time = 1000 * made.len() / fed;
    peak - on_time
}

#[test]
fn the_same_rate_on_both_sides_passes_the_samples_with_no_change_and_no_delay() {
    let mut rate = Rate::to_frames(RATE, RATE, FRAME).unwrap();
    let samples: Vec<f32> = (0..FRAME).map(|at| at as f32).collect();

    assert_eq!(rate.needs(), FRAME);
    assert_eq!(rate.run(&samples), samples);
    assert_eq!(rate.delay(), 0);
}

#[test]
fn the_microphone_side_gives_whole_frames_and_a_click_comes_out_as_late_as_it_says() {
    let mut rate = Rate::to_frames(CD, RATE, FRAME).unwrap();
    let input = vec![0.0; rate.needs()];
    assert_eq!(rate.run(&input).len(), FRAME);

    let said = rate.delay();
    let measured = impulse_delay(&mut rate, 20);

    assert!(measured.abs_diff(said) <= 2, "{measured} and {said}");
    assert!(said <= 48, "{said} samples at 48 kHz are over 1 ms");
}

#[test]
fn the_speaker_side_takes_whole_frames_and_a_click_comes_out_as_late_as_it_says() {
    let mut rate = Rate::from_frames(RATE, CD, FRAME).unwrap();
    assert_eq!(rate.needs(), FRAME);

    let said = rate.delay();
    let measured = impulse_delay(&mut rate, 20);

    assert!(measured.abs_diff(said) <= 2, "{measured} and {said}");
    assert!(said <= 44, "{said} samples at 44.1 kHz are over 1 ms");
}

#[test]
fn a_tone_keeps_its_frequency_when_one_side_runs_at_44100_and_the_other_at_48000() {
    for (says_at, hears_at) in [(CD, RATE), (RATE, CD)] {
        let line = line_at(0, (says_at, hears_at), Some(1000.0));

        let heard = after_a_second_of_sound(&line.heard);

        let tone = level_at(&heard, 1000.0, hears_at);
        let other = level_at(&heard, 1400.0, hears_at);
        assert!(tone > 0.3, "{says_at} to {hears_at}: {tone}");
        assert!(other < 0.03, "{says_at} to {hears_at}: {other}");
        let quiet = heard
            .windows(48)
            .filter(|w| w.iter().all(|s| s.abs() < 0.01));
        assert_eq!(quiet.count(), 0, "{says_at} to {hears_at}");
    }
}

fn mouth_to_ear(rates: (u32, u32)) -> Duration {
    let line = line_at(0, rates, None);
    let start = Instant::now();
    while line.heard.heard().len() < SECOND / 2 {
        assert!(
            start.elapsed() < LIMIT,
            "no half second of silence in 10 seconds"
        );
        thread::sleep(Duration::from_millis(20));
    }
    line.said.says(Some(1000.0));
    loop {
        let heard = line.heard.heard();
        if let Some(first) = heard.iter().position(|sample| sample.abs() > 0.05) {
            let played = Duration::from_secs_f64(first as f64 / f64::from(rates.1));
            let at = line.heard.opened_at().unwrap() + played;
            return at.saturating_duration_since(line.said.spoke_at().unwrap());
        }
        assert!(start.elapsed() < LIMIT, "no tone in 10 seconds");
        thread::sleep(Duration::from_millis(20));
    }
}

fn best_of_3(rates: (u32, u32)) -> Duration {
    (0..3).map(|_| mouth_to_ear(rates)).min().unwrap()
}

#[test]
fn a_side_at_44100_adds_no_more_delay_than_its_resampler_and_one_frame_of_the_buffer() {
    let resampler = Duration::from_millis(1);
    let one_frame = Duration::from_millis(10);
    let clock = Duration::from_millis(4);
    let most = resampler + one_frame + clock;

    let same = best_of_3((RATE, RATE));
    let from_cd = best_of_3((CD, RATE));
    let to_cd = best_of_3((RATE, CD));

    eprintln!(
        "mouth to ear in memory: 48 to 48 {same:?}, 44.1 to 48 {from_cd:?}, 48 to 44.1 {to_cd:?}"
    );
    assert!(from_cd <= same + most, "{from_cd:?} {same:?}");
    assert!(to_cd <= same + most, "{to_cd:?} {same:?}");
}

#[test]
fn a_device_that_goes_away_runs_the_sign_of_the_loss_one_time() {
    let memory = Memory::default();
    let (sign, signs) = channel();
    let voice = Voice::start(&memory, |_| {}, move || sign.send(()).unwrap()).unwrap();

    memory.fails();

    assert_eq!(signs.recv_timeout(LIMIT), Ok(()));
    drop(voice);
    assert!(signs.try_recv().is_err());
    assert!(!memory.is_open());
}

#[test]
fn frames_of_random_bytes_from_the_other_side_do_not_stop_the_sound() {
    let heard = Memory::default();
    let listener = Voice::start(&heard, |_| {}, || {}).unwrap();
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for seq in 0..5000_u32 {
        let size = 1 + (random() % 1000) as usize;
        let frame = (0..size).map(|_| random() as u8).collect();
        listener.heard(seq, frame);
        if seq % 100 == 0 {
            thread::sleep(Duration::from_millis(10));
        }
    }

    let before = heard.heard().len();
    let start = Instant::now();
    while heard.heard().len() < before + SECOND / 10 {
        assert!(start.elapsed() < LIMIT, "the speaker stopped");
        thread::sleep(Duration::from_millis(20));
    }
}
