//! The sound of a call: the microphone, the speaker, Opus and the buffers between them.
//!
//! The crate knows nothing about the network. It gives frames of Opus to a function and
//! takes the frames of the other side with their sequence numbers.
//!
//! The callback of a sound device only copies samples to and from a ring buffer. A worker
//! thread encodes, decodes and keeps the jitter buffer.

mod jitter;
#[cfg(any(test, debug_assertions))]
#[doc(hidden)]
pub mod memory;
mod resample;
mod system;
#[cfg(test)]
mod tests;
mod worker;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Sender, channel},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use rtrb::RingBuffer;
pub use rtrb::{Consumer, Producer};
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

/// An open microphone and an open speaker. Both close when the value is dropped.
pub trait Stream: Send + Sync {
    /// Samples in one second: of the microphone, then of the speaker.
    fn rates(&self) -> (u32, u32);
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
    /// Opens both. The microphone writes its samples to `captured`, and the speaker reads
    /// its samples from `played`. One channel each, at the rates that the stream names.
    /// A microphone that does not open is no error: it is reported to `lost`, and the
    /// speaker opens alone. A device that goes away later reports it to `lost` too.
    fn open(
        &self,
        captured: Producer<f32>,
        played: Consumer<f32>,
        lost: Lost,
    ) -> Result<Box<dyn Stream>, VoiceError>;
}

/// The running sound of one call. The devices close when the value is dropped.
pub struct Voice {
    stream: Option<Box<dyn Stream>>,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    silent: Arc<AtomicBool>,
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
        let (captured, capture) = RingBuffer::new(RING);
        let (playback, played) = RingBuffer::new(RING);
        let stop = Arc::new(AtomicBool::new(false));
        let muted = Arc::new(AtomicBool::new(false));
        let silent = Arc::new(AtomicBool::new(false));
        let gone = Lost::default();
        let (heard, frames) = channel();
        let stream = devices.open(captured, played, gone.clone())?;
        let work = worker::Work::new(
            (capture, playback),
            stream.rates(),
            frames,
            (Arc::clone(&stop), Arc::clone(&muted), gone.clone()),
            Arc::clone(&silent),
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
