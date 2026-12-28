use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

use net_core::{AppSounds, Error, SoundFallback};
use net_voice::{AppSound, Missing, VoiceError, play_app_sound};
use tokio::{sync::oneshot, task::spawn_blocking};

use super::{
    CallView, Session, blocking, sentence,
    sound::{SoundView, chosen, told},
};

pub const SOUNDS: [(&str, AppSound); 3] = [
    ("ring", AppSound::Ring),
    ("waiting", AppSound::Waiting),
    ("ended", AppSound::Ended),
];

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Off,
    Plays,
    Stopped,
    Failed,
}

struct Playing {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[cfg(test)]
#[derive(Default)]
struct Steps {
    made: Vec<(AppSound, Step)>,
    told: Option<tokio::sync::mpsc::UnboundedSender<(AppSound, Step)>>,
}

#[derive(Default)]
pub(super) struct ToneDesk {
    playing: Option<Playing>,
    #[cfg(test)]
    steps: Arc<std::sync::Mutex<Steps>>,
}

type Played = Result<Missing, VoiceError>;

fn is_on(sounds: AppSounds, sound: AppSound) -> bool {
    match sound {
        AppSound::Ring => sounds.ring,
        AppSound::Waiting => sounds.waiting,
        AppSound::Ended => sounds.ended,
    }
}

fn sound_of(name: &str) -> Result<AppSound, String> {
    let found = SOUNDS.iter().find(|(id, _)| *id == name);
    found
        .map(|(_, sound)| *sound)
        .ok_or_else(|| sentence(&VoiceError::Start.to_string()))
}

pub fn after(old: &CallView, new: &CallView) -> Option<Option<AppSound>> {
    match (old, new) {
        (_, CallView::Incoming { .. }) => Some(Some(AppSound::Ring)),
        (_, CallView::Calling { .. }) => Some(Some(AppSound::Waiting)),
        (CallView::Calling { .. } | CallView::Talking { .. }, CallView::Ended { .. }) => {
            Some(Some(AppSound::Ended))
        }
        (CallView::Incoming { .. } | CallView::Calling { .. }, _) => Some(None),
        _ => None,
    }
}

impl Session {
    #[cfg(test)]
    pub fn tone_steps(&self) -> tokio::sync::mpsc::UnboundedReceiver<(AppSound, Step)> {
        let (told, steps) = tokio::sync::mpsc::unbounded_channel();
        let log = Arc::clone(&self.inner().tones.steps);
        let mut log = log.lock().unwrap();
        for step in &log.made {
            let _ = told.send(*step);
        }
        log.told = Some(told);
        steps
    }

    fn tone(&self, sound: AppSound, asked: Option<oneshot::Sender<Played>>) -> Result<(), ()> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let (devices, locations) = (self.sound(), self.locations().clone());
        let mut inner = self.inner();
        if inner.calls.opening || inner.calls.voice.is_some() {
            return Err(());
        }
        #[cfg(test)]
        let steps = Arc::clone(&inner.tones.steps);
        let before = inner.tones.playing.take();
        if let Some(before) = &before {
            before.stop.store(true, Ordering::Relaxed);
        }
        let again = asked.is_none() && sound != AppSound::Ended;
        let run = move || {
            if let Some(before) = before {
                let _ = before.thread.join();
            }
            let choice = locations.sound_choice().unwrap_or_default();
            let wanted = asked.is_some() || is_on(choice.sounds, sound);
            #[cfg(test)]
            let note = |step| {
                let mut steps = steps.lock().unwrap();
                steps.made.push((sound, step));
                if let Some(told) = &steps.told {
                    let _ = told.send((sound, step));
                }
            };
            if !wanted || stopped.load(Ordering::Relaxed) {
                #[cfg(test)]
                note(Step::Off);
                return;
            }
            #[cfg(test)]
            note(Step::Plays);
            let played = play_app_sound(&*devices, &chosen(&choice), sound, again, &stopped);
            #[cfg(test)]
            note(match played {
                Ok(_) => Step::Stopped,
                Err(_) => Step::Failed,
            });
            if let Some(asked) = asked {
                let _ = asked.send(played);
            }
        };
        let thread = thread::Builder::new().name("app-sound".into()).spawn(run);
        if let Ok(thread) = thread {
            inner.tones.playing = Some(Playing { stop, thread });
        }
        Ok(())
    }

    pub(super) fn tone_after(&self, old: &CallView, new: &CallView) {
        match after(old, new) {
            Some(Some(sound)) => {
                let _ = self.tone(sound, None);
            }
            Some(None) => self.tone_quiet(),
            None => {}
        }
    }

    pub(super) fn tone_quiet(&self) {
        if let Some(playing) = &self.inner().tones.playing {
            playing.stop.store(true, Ordering::Relaxed);
        }
    }

    pub(super) async fn tone_close(&self) {
        let playing = self.inner().tones.playing.take();
        if let Some(playing) = playing {
            playing.stop.store(true, Ordering::Relaxed);
            let _ = spawn_blocking(move || playing.thread.join()).await;
        }
    }

    pub async fn sounds_listen(&self, name: String) -> Result<Option<&'static str>, String> {
        let sound = sound_of(&name)?;
        let in_a_call = || sentence(&Error::InACall.to_string());
        if self.call_view().holds_the_line() {
            return Err(in_a_call());
        }
        let (asked, played) = oneshot::channel();
        self.tone(sound, Some(asked)).map_err(|()| in_a_call())?;
        match played.await {
            Ok(Ok(missing)) => {
                Ok(SoundFallback::of(false, missing.speaker).map(|fallback| fallback.explain()))
            }
            Ok(Err(error)) => Err(sentence(&error.to_string())),
            Err(_) => Ok(None),
        }
    }

    pub async fn sounds_set(self: &Arc<Self>, name: String, on: bool) -> Result<SoundView, String> {
        let sound = sound_of(&name)?;
        let session = Arc::clone(self);
        blocking(move || {
            let mut choice = session.locations().sound_choice().map_err(told)?;
            match sound {
                AppSound::Ring => choice.sounds.ring = on,
                AppSound::Waiting => choice.sounds.waiting = on,
                AppSound::Ended => choice.sounds.ended = on,
            }
            session
                .locations()
                .set_sound_choice(&choice)
                .map_err(told)?;
            session.sound_view_now()
        })
        .await
    }
}
