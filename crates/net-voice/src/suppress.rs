use std::{
    f32::consts::TAU,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use nnnoiseless::DenoiseState;

use crate::{FRAME, numbers::FRAME_TIME};

const CUTOFF_HERTZ: f32 = 90.0;
const SHARPNESS: [f32; 2] = [0.541_196_1, 1.306_563];
const FULL: f32 = 32_768.0;
pub(crate) const VOICE: f32 = 0.5;
pub(crate) const HOLD_FRAMES: usize = 30;
pub(crate) const FLOOR: f32 = 0.178;
const OPENS_IN_SAMPLES: f32 = 240.0;
const CLOSES_IN_SAMPLES: f32 = 9_600.0;
pub(crate) const WARM_FRAMES: usize = 30;
const FADE_STEP: f32 = 1.0 / 480.0;

/// How much of the noise of the room the microphone of a call loses before its sound
/// goes to the other side.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Suppression {
    /// The sound goes out as the microphone gives it.
    #[default]
    Off,
    /// A filter for hum, the suppression of steady noise, and a soft gate between the
    /// words. It adds 10 ms.
    Light,
    /// A stronger suppression. No build has it yet: the light one runs in its place.
    Strong,
}

impl Suppression {
    fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Light => 1,
            Self::Strong => 2,
        }
    }

    fn of(code: u8) -> Self {
        match code {
            1 => Self::Light,
            2 => Self::Strong,
            _ => Self::Off,
        }
    }

    fn lighter(self) -> Self {
        match self {
            Self::Strong => Self::Light,
            Self::Light | Self::Off => Self::Off,
        }
    }
}

pub(crate) trait Suppressor: Send {
    fn run(&mut self, frame: &mut [f32; FRAME]);

    fn delay_frames(&self) -> u32;
}

#[derive(Clone, Copy, Default)]
struct Stage {
    feed: [f32; 3],
    back: [f32; 2],
    held: [f32; 2],
}

impl Stage {
    fn high_pass(sharpness: f32) -> Self {
        let turn = TAU * CUTOFF_HERTZ / 48_000.0;
        let (sine, cosine) = turn.sin_cos();
        let alpha = sine / (2.0 * sharpness);
        let scale = 1.0 / (1.0 + alpha);
        let edge = (1.0 + cosine) / 2.0 * scale;
        Self {
            feed: [edge, -2.0 * edge, edge],
            back: [-2.0 * cosine * scale, (1.0 - alpha) * scale],
            held: [0.0; 2],
        }
    }

    fn run(&mut self, sample: f32) -> f32 {
        let [first, second] = self.held;
        let [direct, once, twice] = self.feed;
        let [back_once, back_twice] = self.back;
        let made = direct * sample + first;
        self.held = [
            once * sample - back_once * made + second,
            twice * sample - back_twice * made,
        ];
        made
    }
}

pub(crate) struct HighPass([Stage; 2]);

impl HighPass {
    pub(crate) fn new() -> Self {
        Self(SHARPNESS.map(Stage::high_pass))
    }

    pub(crate) fn run(&mut self, samples: &mut [f32]) {
        for sample in samples {
            *sample = self
                .0
                .iter_mut()
                .fold(*sample, |sample, stage| stage.run(sample));
        }
    }
}

pub(crate) struct Gate {
    gain: f32,
    quiet: usize,
}

impl Gate {
    pub(crate) fn new() -> Self {
        Self {
            gain: 1.0,
            quiet: 0,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.quiet <= HOLD_FRAMES
    }

    pub(crate) fn run(&mut self, voice: f32, samples: &mut [f32]) {
        self.quiet = if voice >= VOICE {
            0
        } else {
            self.quiet.saturating_add(1)
        };
        let open = self.is_open();
        for sample in samples {
            self.gain = if open {
                (self.gain + 1.0 / OPENS_IN_SAMPLES).min(1.0)
            } else {
                (self.gain - (1.0 - FLOOR) / CLOSES_IN_SAMPLES).max(FLOOR)
            };
            *sample *= self.gain;
        }
    }
}

pub(crate) struct Light {
    high: HighPass,
    state: Box<DenoiseState<'static>>,
    gate: Option<Gate>,
    voice: f32,
}

impl Light {
    pub(crate) fn new() -> Self {
        Self {
            high: HighPass::new(),
            state: DenoiseState::new(),
            gate: Some(Gate::new()),
            voice: 0.0,
        }
    }

    #[cfg(test)]
    pub(crate) fn without_the_gate() -> Self {
        Self {
            gate: None,
            ..Self::new()
        }
    }

    #[cfg(test)]
    pub(crate) fn voice(&self) -> f32 {
        self.voice
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.gate.as_ref().is_none_or(Gate::is_open)
    }
}

impl Suppressor for Light {
    fn run(&mut self, frame: &mut [f32; FRAME]) {
        self.high.run(frame);
        let heard = frame.map(|sample| sample * FULL);
        self.voice = self.state.process_frame(frame, &heard);
        for sample in frame.iter_mut() {
            *sample /= FULL;
        }
        if let Some(gate) = &mut self.gate {
            gate.run(self.voice, frame);
        }
        for sample in frame {
            *sample = sample.clamp(-1.0, 1.0);
        }
    }

    fn delay_frames(&self) -> u32 {
        1
    }
}

fn start(wanted: Suppression) -> (Suppression, Option<Box<dyn Suppressor>>) {
    match wanted {
        Suppression::Off => (wanted, None),
        Suppression::Light => (wanted, Some(Box::new(Light::new()))),
        Suppression::Strong => start(wanted.lighter()),
    }
}

/// The value that the person wants and the value that runs, shared with the worker.
#[derive(Debug, Clone, Default)]
pub(crate) struct Dial {
    wanted: Arc<AtomicU8>,
    used: Arc<AtomicU8>,
}

impl Dial {
    pub(crate) fn of(wanted: Suppression) -> Self {
        let dial = Self::default();
        dial.set(wanted);
        dial
    }

    pub(crate) fn set(&self, wanted: Suppression) {
        self.wanted.store(wanted.code(), Ordering::Relaxed);
    }

    pub(crate) fn used(&self) -> Suppression {
        Suppression::of(self.used.load(Ordering::Relaxed))
    }

    fn wanted(&self) -> Suppression {
        Suppression::of(self.wanted.load(Ordering::Relaxed))
    }
}

struct Next {
    mode: Suppression,
    stage: Option<Box<dyn Suppressor>>,
    warmed: usize,
}

pub(crate) struct Chain {
    dial: Dial,
    asked: Suppression,
    mode: Suppression,
    now: Option<Box<dyn Suppressor>>,
    next: Option<Next>,
}

impl Chain {
    pub(crate) fn new(dial: Dial) -> Self {
        let asked = dial.wanted();
        let (mode, now) = start(asked);
        dial.used.store(mode.code(), Ordering::Relaxed);
        Self {
            dial,
            asked,
            mode,
            now,
            next: None,
        }
    }

    pub(crate) fn delay(&self) -> Duration {
        let frames = self.now.as_ref().map_or(0, |stage| stage.delay_frames());
        FRAME_TIME * frames
    }

    pub(crate) fn run(&mut self, frame: &mut [f32; FRAME]) {
        let wanted = self.dial.wanted();
        if wanted != self.asked {
            self.asked = wanted;
            let (mode, stage) = start(wanted);
            self.next = (mode != self.mode).then_some(Next {
                mode,
                stage,
                warmed: 0,
            });
        }
        let heard = *frame;
        if let Some(stage) = &mut self.now {
            stage.run(frame);
        }
        let Some(next) = &mut self.next else {
            return;
        };
        let mut coming = heard;
        if let Some(stage) = &mut next.stage {
            stage.run(&mut coming);
        }
        next.warmed += 1;
        if next.warmed < WARM_FRAMES {
            return;
        }
        let mut share = 0.0;
        for (sample, new) in frame.iter_mut().zip(coming) {
            share += FADE_STEP;
            *sample = *sample * (1.0 - share) + new * share;
        }
        if let Some(next) = self.next.take() {
            self.mode = next.mode;
            self.now = next.stage;
            self.dial.used.store(next.mode.code(), Ordering::Relaxed);
        }
    }
}
