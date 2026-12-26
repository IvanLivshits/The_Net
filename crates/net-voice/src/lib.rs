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
};

use rtrb::RingBuffer;
pub use rtrb::{Consumer, Producer};
pub use system::System;

/// Samples in one second. Each device and the codec use this rate.
pub const RATE: u32 = 48_000;
/// Samples in one frame of 10 ms.
pub const FRAME: usize = 480;
/// Frames that the jitter buffer holds before it plays.
pub const JITTER_FRAMES: usize = 2;

const RING: usize = FRAME * 20;

/// Why the sound of a call did not start.
#[derive(Debug, thiserror::Error)]
pub enum VoiceError {
    /// The system gives no microphone.
    #[error("this device has no microphone")]
    NoMicrophone,
    /// The system gives no speaker.
    #[error("this device has no speaker")]
    NoSpeaker,
    /// The microphone or the speaker did not open.
    #[error("the microphone or the speaker did not open")]
    Device,
    /// The codec or the worker did not start.
    #[error("the sound of the call did not start")]
    Start,
}

/// An open microphone and an open speaker. Both close when the value is dropped.
pub trait Stream: Send + Sync {}

/// The microphone and the speaker of a machine.
pub trait Devices: Send + Sync {
    /// Opens both. The microphone writes its samples to `captured`, and the speaker reads
    /// its samples from `played`. One channel, [`RATE`] samples in a second.
    fn open(
        &self,
        captured: Producer<f32>,
        played: Consumer<f32>,
    ) -> Result<Box<dyn Stream>, VoiceError>;
}

/// The running sound of one call. The devices close when the value is dropped.
pub struct Voice {
    stream: Option<Box<dyn Stream>>,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    heard: Sender<(u32, Vec<u8>)>,
    worker: Option<JoinHandle<()>>,
}

impl Voice {
    /// Opens the devices and starts the worker. `send` gets each frame of this side.
    pub fn start(
        devices: &dyn Devices,
        send: impl FnMut(&[u8]) + Send + 'static,
    ) -> Result<Self, VoiceError> {
        let (captured, capture) = RingBuffer::new(RING);
        let (playback, played) = RingBuffer::new(RING);
        let stop = Arc::new(AtomicBool::new(false));
        let muted = Arc::new(AtomicBool::new(false));
        let (heard, frames) = channel();
        let work = worker::Work::new(
            (capture, playback),
            frames,
            (Arc::clone(&stop), Arc::clone(&muted)),
        )?;
        let stream = devices.open(captured, played)?;
        let worker = thread::Builder::new()
            .name("net-voice".into())
            .spawn(move || work.run(send))
            .map_err(|_| VoiceError::Start)?;
        Ok(Self {
            stream: Some(stream),
            stop,
            muted,
            heard,
            worker: Some(worker),
        })
    }

    /// Takes a frame of the other side with its sequence number.
    pub fn heard(&self, seq: u32, frame: Vec<u8>) {
        let _ = self.heard.send((seq, frame));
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
