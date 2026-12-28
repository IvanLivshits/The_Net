use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::Receiver,
    },
    thread,
    time::{Duration, Instant},
};

use opus::{Application, Bitrate, Channels, Decoder, Encoder};
use rtrb::{Consumer, Producer};

use crate::{
    FRAME, JITTER_FRAMES, Lost, RATE, VoiceError,
    jitter::{Jitter, Pulled},
    resample::Rate,
};

const BITRATE: i32 = 32_000;
const EXPECTED_LOSS: i32 = 7;
const PACKET: usize = 400;
const POLL: Duration = Duration::from_millis(1);
const BACKLOG_FRAMES: usize = 4;

fn frames_of(rate: u32, frames: usize) -> usize {
    usize::try_from(rate / 100).map_or(FRAME, |frame| frame * frames)
}

pub(crate) fn codec() -> Result<(Encoder, Decoder), VoiceError> {
    let mut encoder =
        Encoder::new(RATE, Channels::Mono, Application::Voip).map_err(|_| VoiceError::Start)?;
    encoder
        .set_bitrate(Bitrate::Bits(BITRATE))
        .and_then(|()| encoder.set_vbr(false))
        .and_then(|()| encoder.set_inband_fec(true))
        .and_then(|()| encoder.set_packet_loss_perc(EXPECTED_LOSS))
        .map_err(|_| VoiceError::Start)?;
    let decoder = Decoder::new(RATE, Channels::Mono).map_err(|_| VoiceError::Start)?;
    Ok((encoder, decoder))
}

pub(crate) struct Work {
    capture: Consumer<f32>,
    playback: Producer<f32>,
    frames: Receiver<(Instant, u32, Vec<u8>)>,
    started: Instant,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    lost: Lost,
    backlog: usize,
    playout: usize,
    to_codec: Rate,
    to_speaker: Rate,
    raw: Vec<f32>,
    encoder: Encoder,
    decoder: Decoder,
    jitter: Jitter,
}

impl Work {
    pub(crate) fn new(
        (capture, playback): (Consumer<f32>, Producer<f32>),
        (microphone, speaker): (u32, u32),
        frames: Receiver<(Instant, u32, Vec<u8>)>,
        (stop, muted, lost): (Arc<AtomicBool>, Arc<AtomicBool>, Lost),
    ) -> Result<Self, VoiceError> {
        let (encoder, decoder) = codec()?;
        Ok(Self {
            capture,
            playback,
            frames,
            started: Instant::now(),
            stop,
            muted,
            lost,
            backlog: frames_of(microphone, BACKLOG_FRAMES),
            playout: frames_of(speaker, 1),
            to_codec: Rate::to_frames(microphone, RATE, FRAME)?,
            to_speaker: Rate::from_frames(RATE, speaker, FRAME)?,
            raw: Vec::new(),
            encoder,
            decoder,
            jitter: Jitter::new(JITTER_FRAMES),
        })
    }

    pub(crate) fn run(mut self, mut send: impl FnMut(&[u8]), lost: impl FnOnce()) {
        while !self.stop.load(Ordering::Relaxed) {
            if self.lost.is_reported() {
                lost();
                return;
            }
            self.say(&mut send);
            while let Ok((at, seq, frame)) = self.frames.try_recv() {
                let at = at.saturating_duration_since(self.started);
                self.jitter.push(seq, frame, at);
            }
            self.play();
            thread::sleep(POLL);
        }
    }

    fn say(&mut self, send: &mut impl FnMut(&[u8])) {
        while self.capture.slots() > self.backlog {
            let _ = self.capture.pop();
        }
        let mut packet = [0_u8; PACKET];
        loop {
            let needed = self.to_codec.needs();
            if self.capture.slots() < needed {
                return;
            }
            self.raw.clear();
            for _ in 0..needed {
                self.raw.push(self.capture.pop().unwrap_or(0.0));
            }
            let silence = [0.0_f32; FRAME];
            let samples = if self.muted.load(Ordering::Relaxed) {
                &silence
            } else {
                self.to_codec.run(&self.raw)
            };
            if samples.len() == FRAME
                && let Ok(size) = self.encoder.encode_float(samples, &mut packet)
                && let Some(frame) = packet.get(..size)
            {
                send(frame);
            }
        }
    }

    fn play(&mut self) {
        let mut samples = [0.0_f32; FRAME];
        while self.held() < self.playout {
            let decoded = match self.jitter.pull(self.started.elapsed()) {
                Pulled::Wait => return,
                Pulled::Frame(frame) => self.decoder.decode_float(&frame, &mut samples, false),
                Pulled::Recovered(following) => {
                    self.decoder.decode_float(&following, &mut samples, true)
                }
                Pulled::Missing => self.decoder.decode_float(&[], &mut samples, false),
            };
            if decoded.is_err() {
                samples = [0.0; FRAME];
            }
            for sample in self.to_speaker.run(&samples) {
                let _ = self.playback.push(*sample);
            }
        }
    }

    fn held(&self) -> usize {
        self.playback.buffer().capacity() - self.playback.slots()
    }
}
