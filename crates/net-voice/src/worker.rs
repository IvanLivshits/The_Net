use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::Receiver,
    },
    thread,
    time::Duration,
};

use opus::{Application, Bitrate, Channels, Decoder, Encoder};
use rtrb::{Consumer, Producer};

use crate::{
    FRAME, JITTER_FRAMES, RATE, VoiceError,
    jitter::{Jitter, Pulled},
};

const BITRATE: i32 = 32_000;
const PACKET: usize = 400;
const POLL: Duration = Duration::from_millis(1);
const PLAYOUT: usize = FRAME;
const BACKLOG: usize = FRAME * 4;

pub(crate) struct Work {
    capture: Consumer<f32>,
    playback: Producer<f32>,
    frames: Receiver<(u32, Vec<u8>)>,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    encoder: Encoder,
    decoder: Decoder,
    jitter: Jitter,
}

impl Work {
    pub(crate) fn new(
        (capture, playback): (Consumer<f32>, Producer<f32>),
        frames: Receiver<(u32, Vec<u8>)>,
        (stop, muted): (Arc<AtomicBool>, Arc<AtomicBool>),
    ) -> Result<Self, VoiceError> {
        let mut encoder =
            Encoder::new(RATE, Channels::Mono, Application::Voip).map_err(|_| VoiceError::Start)?;
        encoder
            .set_bitrate(Bitrate::Bits(BITRATE))
            .and_then(|()| encoder.set_vbr(false))
            .map_err(|_| VoiceError::Start)?;
        let decoder = Decoder::new(RATE, Channels::Mono).map_err(|_| VoiceError::Start)?;
        Ok(Self {
            capture,
            playback,
            frames,
            stop,
            muted,
            encoder,
            decoder,
            jitter: Jitter::new(JITTER_FRAMES),
        })
    }

    pub(crate) fn run(mut self, mut send: impl FnMut(&[u8])) {
        while !self.stop.load(Ordering::Relaxed) {
            self.say(&mut send);
            while let Ok((seq, frame)) = self.frames.try_recv() {
                self.jitter.push(seq, frame);
            }
            self.play();
            thread::sleep(POLL);
        }
    }

    fn say(&mut self, send: &mut impl FnMut(&[u8])) {
        while self.capture.slots() > BACKLOG {
            let _ = self.capture.pop();
        }
        let mut samples = [0.0_f32; FRAME];
        let mut packet = [0_u8; PACKET];
        while self.capture.slots() >= FRAME {
            for sample in &mut samples {
                *sample = self.capture.pop().unwrap_or(0.0);
            }
            if self.muted.load(Ordering::Relaxed) {
                samples = [0.0; FRAME];
            }
            if let Ok(size) = self.encoder.encode_float(&samples, &mut packet)
                && let Some(frame) = packet.get(..size)
            {
                send(frame);
            }
        }
    }

    fn play(&mut self) {
        let mut samples = [0.0_f32; FRAME];
        while self.held() < PLAYOUT {
            let decoded = match self.jitter.pull() {
                Pulled::Wait => return,
                Pulled::Frame(frame) => self.decoder.decode_float(&frame, &mut samples, false),
                Pulled::Missing => self.decoder.decode_float(&[], &mut samples, false),
            };
            if decoded.is_err() {
                samples = [0.0; FRAME];
            }
            for sample in samples {
                let _ = self.playback.push(sample);
            }
        }
    }

    fn held(&self) -> usize {
        self.playback.buffer().capacity() - self.playback.slots()
    }
}
