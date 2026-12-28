use std::{
    f32::consts::TAU,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use rtrb::RingBuffer;

use crate::{Chosen, Devices, Lost, Missing, RING, VoiceError};

/// A sound that the app makes around a call. Each is a few tones that the code makes: the
/// app holds no sound file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppSound {
    /// A friend calls: two soft tones, again and again.
    Ring,
    /// The person calls and waits for the answer: one long low tone and a long pause,
    /// again and again.
    Waiting,
    /// A call ended: two short tones that go down, one time.
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Part {
    pub(crate) hertz: Option<f32>,
    pub(crate) millis: u32,
}

const fn tone(hertz: f32, millis: u32) -> Part {
    Part {
        hertz: Some(hertz),
        millis,
    }
}

const fn pause(millis: u32) -> Part {
    Part {
        hertz: None,
        millis,
    }
}

/// One way that a sound of the app can sound: what it is like in words, and its tones and
/// pauses.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SoundVariant {
    words: &'static str,
    pub(crate) parts: &'static [Part],
}

const fn variant(words: &'static str, parts: &'static [Part]) -> SoundVariant {
    SoundVariant { words, parts }
}

const RINGS: [SoundVariant; 3] = [
    variant(
        "two soft tones that go up",
        &[tone(660.0, 180), pause(80), tone(880.0, 260), pause(1480)],
    ),
    variant(
        "three quick low tones of one pitch",
        &[
            tone(520.0, 120),
            pause(100),
            tone(520.0, 120),
            pause(100),
            tone(520.0, 120),
            pause(1540),
        ],
    ),
    variant(
        "two slow deep tones that go up",
        &[tone(392.0, 350), pause(150), tone(523.0, 450), pause(1250)],
    ),
];
const WAITING: [SoundVariant; 3] = [
    variant(
        "one long low tone and a long pause",
        &[tone(425.0, 1000), pause(3000)],
    ),
    variant(
        "two low tones close together and a pause",
        &[tone(400.0, 400), pause(200), tone(400.0, 400), pause(2000)],
    ),
    variant(
        "one very long deep tone and a very long pause",
        &[tone(350.0, 1500), pause(3500)],
    ),
];
const ENDED: [SoundVariant; 3] = [
    variant(
        "two short tones that go down",
        &[tone(520.0, 140), pause(60), tone(390.0, 180)],
    ),
    variant(
        "three quick tones that fall",
        &[
            tone(660.0, 90),
            pause(40),
            tone(520.0, 90),
            pause(40),
            tone(392.0, 140),
        ],
    ),
    variant(
        "two slow deep tones that go down",
        &[tone(440.0, 250), pause(100), tone(294.0, 350)],
    ),
];
pub(crate) const LOUD: f32 = 0.33;
pub(crate) const RAMP_MILLIS: u32 = 15;
const POLL: Duration = Duration::from_millis(1);
const AHEAD_MILLIS: u32 = 40;

impl AppSound {
    /// The ways that this sound can sound. The app uses the first.
    pub fn variants(self) -> &'static [SoundVariant; 3] {
        match self {
            Self::Ring => &RINGS,
            Self::Waiting => &WAITING,
            Self::Ended => &ENDED,
        }
    }

    #[cfg(test)]
    pub(crate) fn parts(self) -> &'static [Part] {
        let [used, ..] = self.variants();
        used.parts
    }

    #[cfg(test)]
    pub(crate) fn millis(self) -> u32 {
        let [used, ..] = self.variants();
        used.millis()
    }
}

impl SoundVariant {
    /// What the variant sounds like, in a few words.
    pub fn words(&self) -> &'static str {
        self.words
    }

    /// The tones and the pauses of the variant in their order, as text.
    pub fn numbers(&self) -> String {
        let parts = self.parts.iter().map(|part| match part.hertz {
            Some(hertz) => format!("{hertz} Hz for {} ms", part.millis),
            None => format!("pause {} ms", part.millis),
        });
        parts.collect::<Vec<_>>().join(", ")
    }

    pub(crate) fn millis(&self) -> u32 {
        self.parts.iter().map(|part| part.millis).sum()
    }
}

fn samples_of(millis: u32, rate: u32) -> u32 {
    u32::try_from(u64::from(millis) * u64::from(rate) / 1000).unwrap_or(u32::MAX)
}

#[cfg(test)]
pub(crate) fn sample(sound: AppSound, at: u32, rate: u32) -> f32 {
    sample_of(sound.parts(), at, rate)
}

pub(crate) fn sample_of(parts: &[Part], at: u32, rate: u32) -> f32 {
    let mut from = 0;
    for part in parts {
        let length = samples_of(part.millis, rate);
        if at < from + length {
            let Some(hertz) = part.hertz else {
                return 0.0;
            };
            let within = at - from;
            let ramp = samples_of(RAMP_MILLIS, rate).max(1);
            let from_an_end = within.min(length - 1 - within);
            let gain = (from_an_end as f32 / ramp as f32).min(1.0);
            return gain * LOUD * (TAU * hertz * within as f32 / rate as f32).sin();
        }
        from += length;
    }
    0.0
}

/// Plays a sound of the app on the chosen speaker and opens no microphone. With
/// `again`, the sound repeats until `stop` is set. Without it, the sound plays one time,
/// and the call returns when the speaker took all of it.
///
/// When `stop` is set, the speaker closes at once and what it did not play yet is dropped.
pub fn play_app_sound(
    devices: &dyn Devices,
    chosen: &Chosen,
    sound: AppSound,
    again: bool,
    stop: &AtomicBool,
) -> Result<Missing, VoiceError> {
    let [used, ..] = sound.variants();
    play_variant(devices, chosen, used, again, stop)
}

/// Plays one variant of a sound of the app, as [`play_app_sound`] plays the first.
pub fn play_variant(
    devices: &dyn Devices,
    chosen: &Chosen,
    variant: &SoundVariant,
    again: bool,
    stop: &AtomicBool,
) -> Result<Missing, VoiceError> {
    let (mut playback, played) = RingBuffer::new(RING);
    let gone = Lost::default();
    let stream = devices.open(chosen, None, Some(played), gone.clone())?;
    let rate = stream.rates().1;
    let round = samples_of(variant.millis(), rate).max(1);
    let ahead = usize::try_from(samples_of(AHEAD_MILLIS, rate)).unwrap_or(RING);
    let mut at = 0;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(stream.missing());
        }
        if gone.is_reported() {
            return Err(VoiceError::Lost);
        }
        let waiting = RING - playback.slots();
        if at == round && !again {
            if waiting == 0 {
                return Ok(stream.missing());
            }
        } else {
            for _ in waiting..ahead {
                if at == round && again {
                    at = 0;
                }
                if at == round || playback.push(sample_of(variant.parts, at, rate)).is_err() {
                    break;
                }
                at += 1;
            }
        }
        thread::sleep(POLL);
    }
}
