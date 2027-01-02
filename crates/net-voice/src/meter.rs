use std::{
    f32::consts::TAU,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rtrb::RingBuffer;

use crate::{
    Chosen, Devices, FRAME, Level, Lost, Microphone, Missing, Peaks, RATE, RING, Stream,
    Suppression, VoiceError,
    resample::Rate,
    suppress::{Chain, Dial},
};

const POLL: Duration = Duration::from_millis(5);
const TONE_HERTZ: f32 = 440.0;
const TONE_LOUD: f32 = 0.2;
const TONE_PARTS_OF_A_SECOND: u32 = 5;
const TONE_PARTS: u32 = 2;
const EDGE_PARTS_OF_A_SECOND: u32 = 50;
const PLAY_LIMIT: Duration = Duration::from_secs(3);

/// The own microphone, open only to show how loud it is. No sample leaves this value:
/// it gives one number.
pub struct Meter {
    stream: Option<Box<dyn Stream>>,
    stop: Arc<AtomicBool>,
    level: Level,
    dial: Dial,
    missing: Missing,
    gone: Lost,
    worker: Option<JoinHandle<()>>,
}

impl Meter {
    /// Opens the chosen microphone, and no speaker.
    pub fn start(devices: &dyn Devices, chosen: &Chosen) -> Result<Self, VoiceError> {
        let (captured, mut capture) = RingBuffer::new(RING);
        let gone = Lost::default();
        let stream = devices.open(chosen, Some(captured), None, gone.clone())?;
        let missing = stream.missing();
        let mut to_codec = Rate::to_frames(stream.rates().0, RATE, FRAME)?;
        let dial = Dial::of(chosen.suppression);
        let mut chain = Chain::new(dial.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let level = Level::default();
        let (stopped, shown) = (Arc::clone(&stop), level.clone());
        let worker = thread::Builder::new()
            .name("net-voice-meter".into())
            .spawn(move || {
                let mut peaks = Peaks::default();
                let mut raw = Vec::new();
                while !stopped.load(Ordering::Relaxed) {
                    while capture.slots() >= to_codec.needs() {
                        raw.clear();
                        for _ in 0..to_codec.needs() {
                            raw.push(capture.pop().unwrap_or(0.0));
                        }
                        if let Ok(mut samples) = <[f32; FRAME]>::try_from(to_codec.run(&raw)) {
                            chain.run(&mut samples);
                            shown.set(peaks.push(&samples));
                        }
                    }
                    thread::sleep(POLL);
                }
            })
            .map_err(|_| VoiceError::Start)?;
        Ok(Self {
            stream: Some(stream),
            stop,
            level,
            dial,
            missing,
            gone,
            worker: Some(worker),
        })
    }

    /// Changes the noise suppression, as [`crate::Voice::suppress`].
    pub fn suppress(&self, wanted: Suppression) {
        self.dial.set(wanted);
    }

    /// The noise suppression that runs now.
    pub fn suppression(&self) -> Suppression {
        self.dial.used()
    }

    /// How loud the microphone is now, from 0 to 1, after the noise suppression: the highest
    /// sample of the last 50 ms.
    pub fn level(&self) -> f32 {
        if self.gone.microphone_is_reported() {
            0.0
        } else {
            self.level.get()
        }
    }

    /// `Failed` when the microphone did not open or its stream failed.
    pub fn microphone(&self) -> Microphone {
        if self.gone.microphone_is_reported() {
            Microphone::Failed
        } else {
            Microphone::Works
        }
    }

    /// The chosen microphone was not there, and the default of the system runs.
    pub fn missing(&self) -> Missing {
        self.missing
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.stream = None;
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn tone(at: u32, rate: u32) -> f32 {
    let total = rate / TONE_PARTS_OF_A_SECOND * TONE_PARTS;
    let edge = (rate / EDGE_PARTS_OF_A_SECOND).max(1);
    let from_an_end = at.min(total.saturating_sub(at));
    let gain = (from_an_end as f32 / edge as f32).min(1.0);
    gain * TONE_LOUD * (TAU * TONE_HERTZ * at as f32 / rate as f32).sin()
}

/// Plays a short tone on the chosen speaker and returns when the speaker took all of it.
/// It opens no microphone.
pub fn play_test_sound(devices: &dyn Devices, chosen: &Chosen) -> Result<Missing, VoiceError> {
    let (mut playback, played) = RingBuffer::new(RING);
    let gone = Lost::default();
    let stream = devices.open(chosen, None, Some(played), gone.clone())?;
    let rate = stream.rates().1;
    let total = rate / TONE_PARTS_OF_A_SECOND * TONE_PARTS;
    let start = Instant::now();
    let mut at = 0;
    while at < total || playback.slots() < RING {
        if gone.is_reported() {
            return Err(VoiceError::Lost);
        }
        if start.elapsed() > PLAY_LIMIT {
            return Err(VoiceError::Device);
        }
        while at < total && playback.push(tone(at, rate)).is_ok() {
            at += 1;
        }
        thread::sleep(POLL);
    }
    Ok(stream.missing())
}
