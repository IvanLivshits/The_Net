use std::{
    sync::{
        Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::AtomicBool,
        mpsc::{Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

use rtrb::RingBuffer;

use crate::{
    Consumer, FRAME, Level, Lost, Producer, RATE, RING, Suppression, Voice,
    memory::{Memory, level, level_at},
    numbers::Counts,
    resample::Rate,
    suppress::Dial,
    worker::Work,
};

mod app_sound;
mod buffer;
mod codec;
mod microphone;
mod numbers;
mod sound;
mod suppress;

const LIMIT: Duration = Duration::from_secs(10);
const SECOND: usize = RATE as usize;

static PROCESSOR: RwLock<()> = RwLock::new(());

fn in_real_time() -> RwLockReadGuard<'static, ()> {
    PROCESSOR.read().unwrap_or_else(PoisonError::into_inner)
}

fn with_much_work() -> RwLockWriteGuard<'static, ()> {
    PROCESSOR.write().unwrap_or_else(PoisonError::into_inner)
}

struct Line {
    _in_real_time: RwLockReadGuard<'static, ()>,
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
    let in_real_time = in_real_time();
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
        _in_real_time: in_real_time,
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

struct Side {
    work: Work,
    microphone: Producer<f32>,
    speaker: Consumer<f32>,
    rate: u64,
    ticks: u64,
    at: u64,
    played: Vec<f32>,
    muted: Arc<AtomicBool>,
    silent: Arc<AtomicBool>,
    counts: Counts,
    level: Level,
    _frames: Sender<(Instant, u32, Vec<u8>)>,
}

impl Side {
    fn new(rate: u32) -> Self {
        Self::with(rate, Suppression::Off)
    }

    fn with(rate: u32, suppression: Suppression) -> Self {
        let (microphone, capture) = RingBuffer::new(RING);
        let (playback, speaker) = RingBuffer::new(RING);
        let (frames, arriving) = channel();
        let (muted, silent) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
        let signs = (Arc::default(), Arc::clone(&muted), Lost::default());
        let counts = Counts::default();
        let (level, dial) = (Level::default(), Dial::of(suppression));
        Self {
            work: Work::new(
                (capture, playback),
                (rate, rate),
                arriving,
                signs,
                (Arc::clone(&silent), level.clone(), counts.clone()),
                dial.clone(),
            )
            .unwrap(),
            level,
            muted,
            silent,
            microphone,
            speaker,
            rate: u64::from(rate),
            ticks: 0,
            at: 0,
            played: Vec::new(),
            counts,
            _frames: frames,
        }
    }

    fn tick(&mut self, tone_from: Option<u64>) {
        self.ticks += 1;
        while self.at < self.ticks * self.rate / 200 {
            let said = match tone_from {
                Some(from) if self.at >= from => {
                    let time = (self.at - from) as f64 / self.rate as f64;
                    0.5 * (std::f64::consts::TAU * 1000.0 * time).sin() as f32
                }
                _ => 0.0,
            };
            self.microphone.push(said).unwrap();
            self.played.push(self.speaker.pop().unwrap_or(0.0));
            self.at += 1;
        }
    }
}

fn mouth_to_ear(rates: (u32, u32), speaker_after: u64) -> u64 {
    mouth_to_ear_and_the_wait(rates, speaker_after).0
}

fn mouth_to_ear_and_the_wait(rates: (u32, u32), speaker_after: u64) -> (u64, u64) {
    let (delay, waited, _) = mouth_to_ear_with(rates, speaker_after, Suppression::Off);
    (delay, waited)
}

fn mouth_to_ear_with(
    (says_at, hears_at): (u32, u32),
    speaker_after: u64,
    suppression: Suppression,
) -> (u64, u64, Duration) {
    let (mut says, mut hears) = (Side::with(says_at, suppression), Side::new(hears_at));
    let tone_from = u64::from(says_at) / 2;
    let mut seq = 0_u32;
    for millis in 1..=1_000_u64 {
        let now = Duration::from_millis(millis);
        if millis % 5 == 0 {
            says.tick(Some(tone_from));
        }
        if millis % 5 == speaker_after {
            hears.tick(None);
        }
        let mut sent = Vec::new();
        says.work
            .turn(&mut |frame: &[u8]| sent.push(frame.to_vec()), &|| now);
        for frame in sent {
            hears.work.hear(seq, frame, now);
            seq += 1;
        }
        hears.work.turn(&mut |_: &[u8]| {}, &|| now);
    }
    let first = hears
        .played
        .iter()
        .position(|sample| sample.abs() > 0.05)
        .unwrap() as u64;
    let counts = hears.counts.get();
    let waited = counts.waited.as_micros() as u64 / counts.played.max(1);
    let delay =
        first * 1_000_000 / u64::from(hears_at) - tone_from * 1_000_000 / u64::from(says_at);
    (delay, waited, says.counts.get().path)
}

#[test]
fn a_side_at_44100_adds_no_more_delay_than_its_resampler_and_one_frame_of_the_buffer() {
    let _alone = with_much_work();
    let most = 1_500 + 10_000;

    for speaker_after in 0..5 {
        let same = mouth_to_ear((RATE, RATE), speaker_after);
        let from_cd = mouth_to_ear((CD, RATE), speaker_after);
        let to_cd = mouth_to_ear((RATE, CD), speaker_after);

        eprintln!(
            "mouth to ear, speaker {speaker_after} ms after the microphone, in microseconds: 48 to 48 {same}, 44.1 to 48 {from_cd}, 48 to 44.1 {to_cd}"
        );
        assert!(from_cd <= same + most, "{from_cd} {same}");
        assert!(to_cd <= same + most, "{to_cd} {same}");
    }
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
