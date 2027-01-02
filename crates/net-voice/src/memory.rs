//! A microphone and a speaker in memory, for tests only. A release build does not hold it.

use std::{
    f32::consts::TAU,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use rtrb::{Consumer, Producer};

use crate::{Chosen, DeviceList, Devices, Lost, Missing, RATE, SoundDevice, Stream, VoiceError};

const TICKS_IN_A_SECOND: u64 = 200;
const TICK: Duration = Duration::from_millis(5);
const LOUD: f32 = 0.5;
const QUIET: f32 = 0.0005;

#[derive(Default)]
struct State {
    says: Mutex<Option<f32>>,
    heard: Mutex<Vec<f32>>,
    open: AtomicUsize,
    most_open: AtomicUsize,
    opened: AtomicUsize,
    broken: AtomicBool,
    fails: AtomicBool,
    no_microphone: AtomicBool,
    microphone_fails: AtomicBool,
    quiet_room: AtomicBool,
    rate: AtomicU32,
    opened_at: Mutex<Option<Instant>>,
    list: Mutex<DeviceList>,
    opened_on: Mutex<Chosen>,
    spoke_at: Mutex<Option<Instant>>,
}

impl State {
    fn rate(&self) -> u32 {
        match self.rate.load(Ordering::SeqCst) {
            0 => RATE,
            rate => rate,
        }
    }
}

/// The microphone says a tone or silence. The speaker keeps each sample that it plays.
#[derive(Clone, Default)]
pub struct Memory(Arc<State>);

struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    state: Arc<State>,
    missing: Missing,
}

impl Stream for Running {
    fn rates(&self) -> (u32, u32) {
        (self.state.rate(), self.state.rate())
    }

    fn missing(&self) -> Missing {
        self.missing
    }
}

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
        if hertz.is_none() {
            *self
                .0
                .spoke_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = None;
        }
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

    /// The system gives these devices from now on: an identifier and a name for each.
    pub fn has(&self, microphones: &[(&str, &str)], speakers: &[(&str, &str)]) {
        let named = |devices: &[(&str, &str)]| {
            devices
                .iter()
                .map(|(id, name)| SoundDevice {
                    id: (*id).to_string(),
                    name: (*name).to_string(),
                })
                .collect()
        };
        *self.0.list.lock().unwrap_or_else(PoisonError::into_inner) = DeviceList {
            microphones: named(microphones),
            speakers: named(speakers),
        };
    }

    /// The devices that the last opening ran on. `None` is the default of the system.
    pub fn opened_on(&self) -> Chosen {
        self.0
            .opened_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The microphone does not open from now on. The speaker does.
    pub fn has_no_microphone(&self) {
        self.0.no_microphone.store(true, Ordering::SeqCst);
    }

    /// The stream of the open microphone fails now. The speaker goes on.
    pub fn microphone_fails(&self) {
        self.0.microphone_fails.store(true, Ordering::SeqCst);
    }

    /// The microphone adds the quiet noise of a room to what it says, or stops doing so.
    pub fn is_in_a_quiet_room(&self, quiet: bool) {
        self.0.quiet_room.store(quiet, Ordering::SeqCst);
    }

    /// The highest count of streams that were open at the same time.
    pub fn most_open(&self) -> usize {
        self.0.most_open.load(Ordering::SeqCst)
    }

    /// The devices refuse to open from now on.
    pub fn breaks(&self) {
        self.0.broken.store(true, Ordering::SeqCst);
    }

    /// The open speaker goes away now, and the call ends.
    pub fn fails(&self) {
        self.0.fails.store(true, Ordering::SeqCst);
    }

    /// The devices run at this rate from the next time that they open.
    pub fn runs_at(&self, rate: u32) {
        self.0.rate.store(rate, Ordering::SeqCst);
    }

    /// Samples in one second of the microphone and of the speaker.
    pub fn rate(&self) -> u32 {
        self.0.rate()
    }

    /// When the devices opened the last time.
    pub fn opened_at(&self) -> Option<Instant> {
        *self
            .0
            .opened_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// When the first sample of a tone went into the open microphone.
    pub fn spoke_at(&self) -> Option<Instant> {
        *self
            .0
            .spoke_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Devices for Memory {
    fn list(&self) -> DeviceList {
        self.0
            .list
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn open(
        &self,
        chosen: &Chosen,
        captured: Option<Producer<f32>>,
        played: Option<Consumer<f32>>,
        lost: Lost,
    ) -> Result<Box<dyn Stream>, VoiceError> {
        if self.0.broken.load(Ordering::SeqCst) {
            return Err(VoiceError::Device);
        }
        let list = self.list();
        let there = |devices: &[SoundDevice], id: &Option<String>| {
            id.clone()
                .filter(|id| devices.iter().any(|device| device.id == *id))
        };
        let on = Chosen {
            microphone: there(&list.microphones, &chosen.microphone),
            speaker: there(&list.speakers, &chosen.speaker),
            suppression: chosen.suppression,
        };
        let missing = Missing {
            microphone: captured.is_some() && on.microphone != chosen.microphone,
            speaker: played.is_some() && on.speaker != chosen.speaker,
        };
        *self
            .0
            .opened_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = on;
        self.0.fails.store(false, Ordering::SeqCst);
        self.0.microphone_fails.store(false, Ordering::SeqCst);
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::clone(&self.0);
        let stopped = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("net-voice-memory".into())
            .spawn(move || run(&state, captured, played, &stopped, &lost))
            .map_err(|_| VoiceError::Start)?;
        let open = self.0.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.most_open.fetch_max(open, Ordering::SeqCst);
        self.0.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Running {
            stop,
            thread: Some(thread),
            state: Arc::clone(&self.0),
            missing,
        }))
    }
}

fn run(
    state: &State,
    mut captured: Option<Producer<f32>>,
    mut played: Option<Consumer<f32>>,
    stop: &AtomicBool,
    lost: &Lost,
) {
    let rate = state.rate();
    let start = Instant::now();
    *state
        .opened_at
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Some(start);
    *state
        .spoke_at
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = None;
    let (mut at, mut ticks) = (0_u64, 0_u64);
    let mut microphone = !state.no_microphone.load(Ordering::SeqCst);
    if !microphone {
        lost.report_microphone();
    }
    let mut noise = 0x2545_f491_u32;
    let mut next = start;
    while !stop.load(Ordering::Relaxed) {
        if state.fails.load(Ordering::SeqCst) {
            lost.report();
            return;
        }
        if microphone && state.microphone_fails.load(Ordering::SeqCst) {
            microphone = false;
            lost.report_microphone();
        }
        let quiet_room = state.quiet_room.load(Ordering::SeqCst);
        ticks += 1;
        let until = ticks * u64::from(rate) / TICKS_IN_A_SECOND;
        let says = *state.says.lock().unwrap_or_else(PoisonError::into_inner);
        if says.is_some() {
            state
                .spoke_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert_with(Instant::now);
        }
        let mut played_now = Vec::new();
        while at < until {
            let time = at as f32 / rate as f32;
            let said = says.map_or(0.0, |hertz| LOUD * (TAU * hertz * time).sin());
            noise = noise.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let room = if quiet_room {
                QUIET * ((noise >> 16) as f32 / 32_768.0 - 1.0)
            } else {
                0.0
            };
            if microphone && let Some(captured) = &mut captured {
                let _ = captured.push(said + room);
            }
            if let Some(played) = &mut played {
                played_now.push(played.pop().unwrap_or(0.0));
            }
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

/// The level of one frequency in samples at 48 kHz: about the amplitude of a tone of it.
pub fn level(samples: &[f32], hertz: f32) -> f32 {
    level_at(samples, hertz, RATE)
}

/// The level of one frequency in samples at this rate. A window is 10 ms.
pub fn level_at(samples: &[f32], hertz: f32, rate: u32) -> f32 {
    let window = (rate / 100).max(1) as usize;
    let k = 2.0 * (TAU * hertz / rate as f32).cos();
    let mut sum = 0.0;
    let mut windows = 0;
    for piece in samples.chunks_exact(window) {
        let (mut a, mut b) = (0.0_f32, 0.0_f32);
        for sample in piece {
            (a, b) = (sample + k * a - b, a);
        }
        sum += (a * a + b * b - k * a * b).max(0.0).sqrt() * 2.0 / window as f32;
        windows += 1;
    }
    if windows == 0 {
        0.0
    } else {
        sum / windows as f32
    }
}
