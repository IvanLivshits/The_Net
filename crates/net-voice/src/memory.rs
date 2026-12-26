//! A microphone and a speaker in memory, for tests only. A release build does not hold it.

use std::{
    f32::consts::TAU,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rtrb::{Consumer, Producer};

use crate::{Devices, RATE, Stream, VoiceError};

const STEP: usize = 240;
const TICK: Duration = Duration::from_millis(5);
const LOUD: f32 = 0.5;

#[derive(Default)]
struct State {
    says: Mutex<Option<f32>>,
    heard: Mutex<Vec<f32>>,
    open: AtomicUsize,
    opened: AtomicUsize,
    broken: AtomicBool,
}

/// The microphone says a tone or silence. The speaker keeps each sample that it plays.
#[derive(Clone, Default)]
pub struct Memory(Arc<State>);

struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    state: Arc<State>,
}

impl Stream for Running {}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.state.open.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Memory {
    /// The microphone says a tone of this frequency from now on, or silence.
    pub fn says(&self, hertz: Option<f32>) {
        *self.0.says.lock().unwrap_or_else(PoisonError::into_inner) = hertz;
    }

    /// Each sample that the speaker played while it was open.
    pub fn heard(&self) -> Vec<f32> {
        self.0
            .heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// True while the microphone and the speaker are open.
    pub fn is_open(&self) -> bool {
        self.0.open.load(Ordering::SeqCst) > 0
    }

    /// How many times the devices were opened.
    pub fn opened(&self) -> usize {
        self.0.opened.load(Ordering::SeqCst)
    }

    /// The devices refuse to open from now on.
    pub fn breaks(&self) {
        self.0.broken.store(true, Ordering::SeqCst);
    }
}

impl Devices for Memory {
    fn open(
        &self,
        captured: Producer<f32>,
        played: Consumer<f32>,
    ) -> Result<Box<dyn Stream>, VoiceError> {
        if self.0.broken.load(Ordering::SeqCst) {
            return Err(VoiceError::NoMicrophone);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::clone(&self.0);
        let stopped = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("net-voice-memory".into())
            .spawn(move || run(&state, captured, played, &stopped))
            .map_err(|_| VoiceError::Start)?;
        self.0.open.fetch_add(1, Ordering::SeqCst);
        self.0.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Running {
            stop,
            thread: Some(thread),
            state: Arc::clone(&self.0),
        }))
    }
}

fn run(state: &State, mut captured: Producer<f32>, mut played: Consumer<f32>, stop: &AtomicBool) {
    let mut at = 0_u64;
    let mut next = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let says = *state.says.lock().unwrap_or_else(PoisonError::into_inner);
        let mut played_now = [0.0_f32; STEP];
        for sample in &mut played_now {
            let time = at as f32 / RATE as f32;
            let said = says.map_or(0.0, |hertz| LOUD * (TAU * hertz * time).sin());
            let _ = captured.push(said);
            *sample = played.pop().unwrap_or(0.0);
            at += 1;
        }
        state
            .heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(&played_now);
        next += TICK;
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }
}

/// The level of one frequency in the samples: about the amplitude of a tone of it.
pub fn level(samples: &[f32], hertz: f32) -> f32 {
    const WINDOW: usize = 480;
    let k = 2.0 * (TAU * hertz / RATE as f32).cos();
    let mut sum = 0.0;
    let mut windows = 0;
    for window in samples.as_chunks::<WINDOW>().0 {
        let (mut a, mut b) = (0.0_f32, 0.0_f32);
        for sample in window {
            (a, b) = (sample + k * a - b, a);
        }
        sum += (a * a + b * b - k * a * b).max(0.0).sqrt() * 2.0 / WINDOW as f32;
        windows += 1;
    }
    if windows == 0 {
        0.0
    } else {
        sum / windows as f32
    }
}
