use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

/// The counts of one call, from its start. Each count only grows, but `latest`, which is
/// the largest value so far, and `path`, which is fixed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoiceNumbers {
    /// Frames of the other side that came in time and were played.
    pub played: u64,
    /// Frames that did not come in time and were made from the frame after them.
    pub recovered: u64,
    /// Frames that did not come in time and were filled by the codec.
    pub concealed: u64,
    /// Silence that the speaker got after the first sound of the call, because no frame
    /// was there.
    pub silence: Duration,
    /// The sum of the times that the played frames waited in the buffer.
    pub waited: Duration,
    /// How much later than the earliest frame of the last seconds the latest frame came.
    pub latest: Duration,
    /// Frames of this side that were given to the sender.
    pub sent: u64,
    /// The bytes of those frames.
    pub sent_bytes: u64,
    /// An estimate of what the sound path of this side adds between mouth and ear, with
    /// no network and no wait in the buffer.
    pub path: Duration,
}

pub(crate) const FRAME_TIME: Duration = Duration::from_millis(10);
pub(crate) const OWN_PATH: Duration = Duration::from_micros(23_500);
pub(crate) const NOT_AT_48: Duration = Duration::from_micros(5_700);

pub(crate) fn own_path(microphone: u32, speaker: u32) -> Duration {
    let other_rates = [microphone, speaker]
        .into_iter()
        .filter(|rate| *rate != crate::RATE)
        .count();
    (0..other_rates).fold(OWN_PATH, |path, _| path.saturating_add(NOT_AT_48))
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Counts(Arc<Mutex<VoiceNumbers>>);

impl Counts {
    pub(crate) fn change(&self, change: impl FnOnce(&mut VoiceNumbers)) {
        change(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }

    pub(crate) fn get(&self) -> VoiceNumbers {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
