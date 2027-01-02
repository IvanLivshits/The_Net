//! The sound of a call: the microphone, the speaker, Opus and the buffers between them.
//!
//! The crate knows nothing about the network. It gives frames of Opus to a function and
//! takes the frames of the other side with their sequence numbers.
//!
//! The callback of a sound device only copies samples to and from a ring buffer. A worker
//! thread encodes, decodes and keeps the jitter buffer.

mod app_sound;
mod jitter;
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub mod memory;
mod meter;
mod numbers;
mod resample;
mod suppress;
mod system;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{Sender, channel},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

pub use app_sound::{AppSound, SoundVariant, play_app_sound, play_variant};
pub use meter::{Meter, play_test_sound};
pub use numbers::VoiceNumbers;
use rtrb::RingBuffer;
pub use rtrb::{Consumer, Producer};
pub use suppress::Suppression;
pub use system::System;

/// Samples in one second in the codec. A device with another rate is resampled to it.
pub const RATE: u32 = 48_000;
/// Samples in one frame of 10 ms.
pub const FRAME: usize = 480;
/// Frames that the jitter buffer holds before it plays on a steady network. It holds more
/// while the frames arrive unevenly, up to 200 ms.
pub const JITTER_FRAMES: usize = 2;

const RING: usize = FRAME * 40;

/// Why the sound of a call did not start.
#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    /// The system gives no speaker.
    #[error("this device has no speaker")]
    NoSpeaker,
    /// The speaker did not open.
    #[error("the speaker did not open")]
    Device,
    /// The codec or the worker did not start.
    #[error("the sound of the call did not start")]
    Start,
    /// The speaker went away during the call.
    #[error("the speaker went away")]
    Lost,
}

/// One microphone or one speaker of the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoundDevice {
    /// The identifier that the system gives. It stays the same between starts.
    pub id: String,
    /// The name for a person.
    pub name: String,
}

/// The microphones and the speakers that the system gives now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceList {
    /// The microphones.
    pub microphones: Vec<SoundDevice>,
    /// The speakers.
    pub speakers: Vec<SoundDevice>,
}

/// The identifiers of the devices that the person chose. `None` is the default of the system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chosen {
    /// The microphone.
    pub microphone: Option<String>,
    /// The speaker.
    pub speaker: Option<String>,
    /// The noise suppression of the microphone.
    pub suppression: Suppression,
}

/// The chosen devices that the system did not give. The default of the system runs in
/// place of each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Missing {
    /// The chosen microphone is not there.
    pub microphone: bool,
    /// The chosen speaker is not there.
    pub speaker: bool,
}

/// An open microphone, an open speaker, or both. They close when the value is dropped.
pub trait Stream: Send + Sync {
    /// Samples in one second: of the microphone, then of the speaker.
    fn rates(&self) -> (u32, u32);

    /// The chosen devices that were not there.
    fn missing(&self) -> Missing;
}

/// The signs that a device went away or did not open. The devices give them.
#[derive(Debug, Clone, Default)]
pub struct Lost {
    gone: Arc<AtomicBool>,
    microphone: Arc<AtomicBool>,
}

impl Lost {
    /// Says that the speaker went away. The call ends.
    pub fn report(&self) {
        self.gone.store(true, Ordering::Relaxed);
    }

    /// Says that the microphone did not open or that its stream failed. The call goes on.
    pub fn report_microphone(&self) {
        self.microphone.store(true, Ordering::Relaxed);
    }

    fn is_reported(&self) -> bool {
        self.gone.load(Ordering::Relaxed)
    }

    fn microphone_is_reported(&self) -> bool {
        self.microphone.load(Ordering::Relaxed)
    }
}

/// What the own microphone does in a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Microphone {
    /// It gives sound, or it is muted, or the call is younger than 3 seconds.
    Works,
    /// It did not open, or its stream failed.
    Failed,
    /// It gave only exact zeros, or nothing, for the first 3 seconds that it was not muted.
    Silent,
}

/// The microphone and the speaker of a machine.
pub trait Devices: Send + Sync {
    /// The devices that the system gives now. It opens none of them.
    fn list(&self) -> DeviceList;

    /// Opens the microphone when `captured` is given and the speaker when `played` is
    /// given. The microphone writes its samples to `captured`, and the speaker reads its
    /// samples from `played`. One channel each, at the rates that the stream names.
    /// A chosen device that is not there is no error: the default of the system opens, and
    /// the stream says so. A microphone that does not open is no error: it is reported to
    /// `lost`. A device that goes away later reports it to `lost` too.
    fn open(
        &self,
        chosen: &Chosen,
        captured: Option<Producer<f32>>,
        played: Option<Consumer<f32>>,
        lost: Lost,
    ) -> Result<Box<dyn Stream>, VoiceError>;
}

pub(crate) fn peak(samples: &[f32]) -> f32 {
    samples
        .iter()
        .fold(0.0, |peak, sample| peak.max(sample.abs()))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Level(Arc<AtomicU32>);

impl Level {
    pub(crate) fn set(&self, level: f32) {
        self.0
            .store(level.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> f32 {
        f32::from_bits(self.0.load(Ordering::Relaxed))
    }
}

pub(crate) const LEVEL_PIECES: usize = 5;

#[derive(Debug, Default)]
pub(crate) struct Peaks {
    last: [f32; LEVEL_PIECES],
    at: usize,
}

impl Peaks {
    pub(crate) fn push(&mut self, samples: &[f32]) -> f32 {
        if let Some(slot) = self.last.get_mut(self.at) {
            *slot = peak(samples);
        }
        self.at = (self.at + 1) % LEVEL_PIECES;
        peak(&self.last)
    }
}

/// The running sound of one call. The devices close when the value is dropped.
pub struct Voice {
    stream: Option<Box<dyn Stream>>,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    silent: Arc<AtomicBool>,
    level: Level,
    dial: suppress::Dial,
    counts: numbers::Counts,
    missing: Missing,
    gone: Lost,
    heard: Sender<(Instant, u32, Vec<u8>)>,
    worker: Option<JoinHandle<()>>,
}

impl Voice {
    /// Opens the devices and starts the worker. `send` gets each frame of this side.
    /// `lost` runs one time if the microphone or the speaker goes away.
    pub fn start(
        devices: &dyn Devices,
        send: impl FnMut(&[u8]) + Send + 'static,
        lost: impl FnOnce() + Send + 'static,
    ) -> Result<Self, VoiceError> {
        Self::start_on(devices, &Chosen::default(), send, lost)
    }

    /// As [`Voice::start`], on the devices that the person chose.
    pub fn start_on(
        devices: &dyn Devices,
        chosen: &Chosen,
        send: impl FnMut(&[u8]) + Send + 'static,
        lost: impl FnOnce() + Send + 'static,
    ) -> Result<Self, VoiceError> {
        let (captured, capture) = RingBuffer::new(RING);
        let (playback, played) = RingBuffer::new(RING);
        let stop = Arc::new(AtomicBool::new(false));
        let muted = Arc::new(AtomicBool::new(false));
        let silent = Arc::new(AtomicBool::new(false));
        let gone = Lost::default();
        let (heard, frames) = channel();
        let level = Level::default();
        let dial = suppress::Dial::of(chosen.suppression);
        let counts = numbers::Counts::default();
        let stream = devices.open(chosen, Some(captured), Some(played), gone.clone())?;
        let missing = stream.missing();
        let work = worker::Work::new(
            (capture, playback),
            stream.rates(),
            frames,
            (Arc::clone(&stop), Arc::clone(&muted), gone.clone()),
            (Arc::clone(&silent), level.clone(), counts.clone()),
            dial.clone(),
        )?;
        let worker = thread::Builder::new()
            .name("net-voice".into())
            .spawn(move || work.run(send, lost))
            .map_err(|_| VoiceError::Start)?;
        Ok(Self {
            stream: Some(stream),
            stop,
            muted,
            silent,
            level,
            dial,
            counts,
            missing,
            gone,
            heard,
            worker: Some(worker),
        })
    }

    /// Takes a frame of the other side with its sequence number.
    pub fn heard(&self, seq: u32, frame: Vec<u8>) {
        let _ = self.heard.send((Instant::now(), seq, frame));
    }

    /// What the own microphone does now. A muted microphone gives no finding.
    pub fn microphone(&self) -> Microphone {
        if self.muted.load(Ordering::Relaxed) {
            Microphone::Works
        } else if self.gone.microphone_is_reported() {
            Microphone::Failed
        } else if self.silent.load(Ordering::Relaxed) {
            Microphone::Silent
        } else {
            Microphone::Works
        }
    }

    /// Changes the noise suppression of the microphone. The change is heard about 300 ms
    /// later, with no jump of the level.
    pub fn suppress(&self, wanted: Suppression) {
        self.dial.set(wanted);
    }

    /// The noise suppression that runs now. It is lighter than the wanted one when that
    /// one did not start.
    pub fn suppression(&self) -> Suppression {
        self.dial.used()
    }

    /// How loud the own microphone is now, from 0 to 1, after the noise suppression: the
    /// highest sample of the last 50 ms. A muted microphone still shows its level.
    pub fn level(&self) -> f32 {
        if self.gone.microphone_is_reported() {
            0.0
        } else {
            self.level.get()
        }
    }

    /// The counts of the call up to now. They hold no sample of sound.
    pub fn numbers(&self) -> VoiceNumbers {
        self.counts.get()
    }

    /// The chosen devices that were not there when the call started.
    pub fn missing(&self) -> Missing {
        self.missing
    }

    /// Sends silence in place of the microphone, or stops doing so.
    pub fn mute(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }
}

impl Drop for Voice {
    fn drop(&mut self) {
        self.stream = None;
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
