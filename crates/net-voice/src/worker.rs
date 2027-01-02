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
    FRAME, JITTER_FRAMES, Level, Lost, Peaks, RATE, VoiceError,
    jitter::{CONCEALED, Jitter, Pulled},
    numbers::{Counts, FRAME_TIME, own_path},
    resample::Rate,
    suppress::{Chain, Dial},
};

const BITRATE: i32 = 32_000;
const PACKET: usize = 400;
const POLL: Duration = Duration::from_millis(1);
const BACKLOG_FRAMES: usize = 4;
pub(crate) const SILENT_AFTER: Duration = Duration::from_secs(3);

pub(crate) fn part(left: usize, of: usize) -> f32 {
    let scale = |count: usize| f32::from(u8::try_from(count).unwrap_or(u8::MAX));
    (scale(left) / scale(of).max(1.0)).min(1.0)
}

pub(crate) fn ramp(samples: &mut [f32], from: f32, to: f32) {
    let count = samples.iter().fold(0.0_f32, |count, _| count + 1.0);
    let step = (to - from) / count.max(1.0);
    let mut gain = from;
    for sample in samples {
        gain += step;
        *sample *= gain;
    }
}

fn frames_of(rate: u32, frames: usize) -> usize {
    usize::try_from(rate / 100).map_or(FRAME, |frame| frame * frames)
}

pub(crate) fn codec() -> Result<(Encoder, Decoder), VoiceError> {
    let mut encoder =
        Encoder::new(RATE, Channels::Mono, Application::Voip).map_err(|_| VoiceError::Start)?;
    encoder
        .set_bitrate(Bitrate::Bits(BITRATE))
        .and_then(|()| encoder.set_vbr(false))
        .and_then(|()| encoder.set_inband_fec(false))
        .and_then(|()| encoder.set_packet_loss_perc(0))
        .map_err(|_| VoiceError::Start)?;
    let decoder = Decoder::new(RATE, Channels::Mono).map_err(|_| VoiceError::Start)?;
    Ok((encoder, decoder))
}

pub(crate) struct Ear {
    decoder: Decoder,
    jitter: Jitter,
    gain: f32,
    heard: bool,
    counts: Counts,
}

impl Ear {
    pub(crate) fn new(decoder: Decoder, counts: Counts) -> Self {
        Self {
            decoder,
            jitter: Jitter::new(JITTER_FRAMES),
            gain: 1.0,
            heard: false,
            counts,
        }
    }

    pub(crate) fn take(&mut self, seq: u32, frame: Vec<u8>, now: Duration) {
        self.jitter.push(seq, frame, now);
    }

    pub(crate) fn give(&mut self, now: Duration) -> [f32; FRAME] {
        let mut samples = [0.0_f32; FRAME];
        let pulled = self.jitter.pull(now);
        self.count(&pulled);
        let (decoded, gain) = match pulled {
            Pulled::Wait => {
                if self.heard {
                    self.gain = 0.0;
                }
                return samples;
            }
            Pulled::Frame(frame) => (self.decoder.decode_float(&frame, &mut samples, false), 1.0),
            Pulled::Missing => (self.decoder.decode_float(&[], &mut samples, false), 1.0),
            Pulled::Fading(left) => (
                self.decoder.decode_float(&[], &mut samples, false),
                part(left, CONCEALED),
            ),
        };
        if decoded.is_err() {
            samples = [0.0; FRAME];
        }
        ramp(&mut samples, self.gain, gain);
        self.gain = gain;
        self.heard = true;
        samples
    }
}

impl Ear {
    fn count(&self, pulled: &Pulled) {
        let (waited, latest, heard) = (self.jitter.waited(), self.jitter.latest(), self.heard);
        self.counts.change(|numbers| {
            numbers.latest = latest;
            match pulled {
                Pulled::Frame(_) => {
                    numbers.played += 1;
                    numbers.waited = numbers.waited.saturating_add(waited);
                }
                Pulled::Missing | Pulled::Fading(_) => numbers.concealed += 1,
                Pulled::Wait if heard => {
                    numbers.silence = numbers.silence.saturating_add(FRAME_TIME);
                }
                Pulled::Wait => {}
            }
        });
    }
}

pub(crate) struct Work {
    capture: Consumer<f32>,
    playback: Producer<f32>,
    frames: Receiver<(Instant, u32, Vec<u8>)>,
    started: Instant,
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    lost: Lost,
    silent: Arc<AtomicBool>,
    level: Level,
    counts: Counts,
    peaks: Peaks,
    sound: bool,
    listened: Duration,
    looked: Duration,
    backlog: usize,
    playout: usize,
    to_codec: Rate,
    to_speaker: Rate,
    raw: Vec<f32>,
    chain: Chain,
    path: Duration,
    encoder: Encoder,
    ear: Ear,
}

impl Work {
    pub(crate) fn new(
        (capture, playback): (Consumer<f32>, Producer<f32>),
        (microphone, speaker): (u32, u32),
        frames: Receiver<(Instant, u32, Vec<u8>)>,
        (stop, muted, lost): (Arc<AtomicBool>, Arc<AtomicBool>, Lost),
        (silent, level, counts): (Arc<AtomicBool>, Level, Counts),
        dial: Dial,
    ) -> Result<Self, VoiceError> {
        let (encoder, decoder) = codec()?;
        let chain = Chain::new(dial);
        let path = own_path(microphone, speaker);
        counts.change(|numbers| numbers.path = path.saturating_add(chain.delay()));
        Ok(Self {
            capture,
            playback,
            frames,
            started: Instant::now(),
            stop,
            muted,
            lost,
            silent,
            level,
            peaks: Peaks::default(),
            sound: false,
            listened: Duration::ZERO,
            looked: Duration::ZERO,
            backlog: frames_of(microphone, BACKLOG_FRAMES),
            playout: frames_of(speaker, 1),
            to_codec: Rate::to_frames(microphone, RATE, FRAME)?,
            to_speaker: Rate::from_frames(RATE, speaker, FRAME)?,
            raw: Vec::new(),
            chain,
            path,
            encoder,
            ear: Ear::new(decoder, counts.clone()),
            counts,
        })
    }

    pub(crate) fn run(mut self, mut send: impl FnMut(&[u8]), lost: impl FnOnce()) {
        while !self.stop.load(Ordering::Relaxed) {
            if self.lost.is_reported() {
                lost();
                return;
            }
            let started = self.started;
            self.turn(&mut send, &|| started.elapsed());
            thread::sleep(POLL);
        }
    }

    pub(crate) fn turn(&mut self, send: &mut impl FnMut(&[u8]), clock: &impl Fn() -> Duration) {
        self.say(send);
        self.watch(clock());
        while let Ok((at, seq, frame)) = self.frames.try_recv() {
            let at = at.saturating_duration_since(self.started);
            self.ear.take(seq, frame, at);
        }
        self.play(clock);
    }

    fn watch(&mut self, now: Duration) {
        let passed = now.saturating_sub(self.looked);
        self.looked = now;
        if !self.muted.load(Ordering::Relaxed) {
            self.listened = self.listened.saturating_add(passed);
        }
        let silent = !self.sound && self.listened >= SILENT_AFTER;
        self.silent.store(silent, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn hear(&mut self, seq: u32, frame: Vec<u8>, now: Duration) {
        self.ear.take(seq, frame, now);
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
            self.sound = self.sound || self.raw.iter().any(|sample| *sample != 0.0);
            let Ok(mut samples) = <[f32; FRAME]>::try_from(self.to_codec.run(&self.raw)) else {
                continue;
            };
            let delay = self.chain.delay();
            self.chain.run(&mut samples);
            if self.chain.delay() != delay {
                let path = self.path.saturating_add(self.chain.delay());
                self.counts.change(|numbers| numbers.path = path);
            }
            self.level.set(self.peaks.push(&samples));
            if self.muted.load(Ordering::Relaxed) {
                samples = [0.0; FRAME];
            }
            if let Ok(size) = self.encoder.encode_float(&samples, &mut packet)
                && let Some(frame) = packet.get(..size)
            {
                send(frame);
                let bytes = u64::try_from(size).unwrap_or(0);
                self.counts.change(|numbers| {
                    numbers.sent += 1;
                    numbers.sent_bytes += bytes;
                });
            }
        }
    }

    fn play(&mut self, clock: &impl Fn() -> Duration) {
        while self.held() < self.playout {
            let samples = self.ear.give(clock());
            for sample in self.to_speaker.run(&samples) {
                let _ = self.playback.push(*sample);
            }
        }
    }

    fn held(&self) -> usize {
        self.playback.buffer().capacity() - self.playback.slots()
    }
}
