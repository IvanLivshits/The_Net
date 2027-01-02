use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use net_core::{
    AppSounds, CallNumbers, ChosenDevice, Error, MicrophoneNotice, NoiseSuppression, SoundChoice,
    SoundFallback,
};
use net_voice::{Chosen, Meter, Microphone, SoundDevice, Suppression, play_test_sound};
use serde::Serialize;
use tokio::task::{JoinHandle, spawn_blocking};

use super::{AppEvent, Session, blocking, sentence, tones::SOUNDS};

const LEVEL_EACH: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listed {
    pub id: String,
    pub name: String,
    pub there: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SoundView {
    pub microphones: Vec<Listed>,
    pub speakers: Vec<Listed>,
    pub microphone: Option<String>,
    pub speaker: Option<String>,
    pub not_there: &'static str,
    pub numbers: bool,
    pub numbers_label: &'static str,
    pub copy_label: &'static str,
    pub copied: &'static str,
    pub sounds: Vec<SoundSwitch>,
    pub noise: bool,
    pub noise_label: &'static str,
    pub noise_cost: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SoundSwitch {
    pub id: &'static str,
    pub on: bool,
}

#[derive(Default)]
pub(super) struct SoundDesk {
    showing: Option<JoinHandle<()>>,
    meter: Option<Meter>,
    failed: bool,
    wanted: Option<NoiseSuppression>,
}

fn for_the_sound(wanted: NoiseSuppression) -> Suppression {
    match wanted {
        NoiseSuppression::Light => Suppression::Light,
        NoiseSuppression::Strong => Suppression::Strong,
        _ => Suppression::Off,
    }
}

fn of_the_sound(runs: Suppression) -> NoiseSuppression {
    match runs {
        Suppression::Off => NoiseSuppression::Off,
        Suppression::Light => NoiseSuppression::Light,
        Suppression::Strong => NoiseSuppression::Strong,
    }
}

pub(super) fn chosen(choice: &SoundChoice) -> Chosen {
    let id = |device: &Option<ChosenDevice>| device.as_ref().map(|device| device.id.clone());
    Chosen {
        microphone: id(&choice.microphone),
        speaker: id(&choice.speaker),
        suppression: for_the_sound(choice.suppression),
    }
}

fn switches(sounds: AppSounds) -> Vec<SoundSwitch> {
    let on = [sounds.ring, sounds.waiting, sounds.ended];
    SOUNDS
        .iter()
        .zip(on)
        .map(|((id, _), on)| SoundSwitch { id, on })
        .collect()
}

fn listed(devices: Vec<SoundDevice>, choice: Option<&ChosenDevice>) -> Vec<Listed> {
    let mut all: Vec<Listed> = devices
        .into_iter()
        .map(|device| Listed {
            id: device.id,
            name: device.name,
            there: true,
        })
        .collect();
    if let Some(choice) = choice
        && !all.iter().any(|device| device.id == choice.id)
    {
        all.push(Listed {
            id: choice.id.clone(),
            name: choice.name.clone(),
            there: false,
        });
    }
    all
}

fn pick(
    listed: &[Listed],
    id: Option<String>,
    gone: SoundFallback,
) -> Result<Option<ChosenDevice>, String> {
    let Some(id) = id else {
        return Ok(None);
    };
    let found = listed.iter().find(|device| device.id == id);
    let device = found.ok_or_else(|| gone.explain().to_string())?;
    Ok(Some(ChosenDevice {
        id,
        name: device.name.clone(),
    }))
}

impl Session {
    pub(super) fn sound_view_now(&self) -> Result<SoundView, String> {
        let choice = self.locations().sound_choice().map_err(told)?;
        let list = self.sound().list();
        self.inner().sound.wanted = Some(choice.suppression);
        Ok(SoundView {
            microphones: listed(list.microphones, choice.microphone.as_ref()),
            speakers: listed(list.speakers, choice.speaker.as_ref()),
            microphone: choice.microphone.as_ref().map(|device| device.id.clone()),
            speaker: choice.speaker.as_ref().map(|device| device.id.clone()),
            not_there: ChosenDevice::NOT_THERE,
            numbers: choice.call_numbers,
            numbers_label: CallNumbers::SWITCH,
            copy_label: CallNumbers::COPY,
            copied: CallNumbers::COPIED,
            sounds: switches(choice.sounds),
            noise: choice.suppression != NoiseSuppression::Off,
            noise_label: NoiseSuppression::LABEL,
            noise_cost: choice.suppression.explain(),
        })
    }

    pub async fn sound_view(self: &Arc<Self>) -> Result<SoundView, String> {
        let session = Arc::clone(self);
        blocking(move || session.sound_view_now()).await
    }

    pub async fn sound_choose(
        self: &Arc<Self>,
        microphone: bool,
        id: Option<String>,
    ) -> Result<SoundView, String> {
        let session = Arc::clone(self);
        let view = blocking(move || {
            let view = session.sound_view_now()?;
            let mut choice = session.locations().sound_choice().map_err(told)?;
            if microphone {
                choice.microphone = pick(&view.microphones, id, SoundFallback::Microphone)?;
            } else {
                choice.speaker = pick(&view.speakers, id, SoundFallback::Speaker)?;
            }
            session
                .locations()
                .set_sound_choice(&choice)
                .map_err(told)?;
            session.sound_view_now()
        })
        .await?;
        if microphone {
            self.close_meter().await;
        }
        Ok(view)
    }

    pub async fn noise_set(self: &Arc<Self>, on: bool) -> Result<SoundView, String> {
        let session = Arc::clone(self);
        let (view, wanted) = blocking(move || {
            let mut choice = session.locations().sound_choice().map_err(told)?;
            choice.suppression = if on {
                NoiseSuppression::Light
            } else {
                NoiseSuppression::Off
            };
            session
                .locations()
                .set_sound_choice(&choice)
                .map_err(told)?;
            Ok((session.sound_view_now()?, for_the_sound(choice.suppression)))
        })
        .await?;
        let inner = self.inner();
        if let Some(voice) = &inner.calls.voice {
            voice.suppress(wanted);
        }
        if let Some(meter) = &inner.sound.meter {
            meter.suppress(wanted);
        }
        Ok(view)
    }

    #[cfg(test)]
    pub fn noise_of_the_call(&self) -> Option<Suppression> {
        let inner = self.inner();
        inner.calls.voice.as_ref().map(|voice| voice.suppression())
    }

    pub async fn sound_test(self: &Arc<Self>) -> Result<Option<&'static str>, String> {
        if self.sound_in_a_call() {
            return Err(sentence(&Error::InACall.to_string()));
        }
        let session = Arc::clone(self);
        blocking(move || {
            let choice = session.locations().sound_choice().map_err(told)?;
            let missing = play_test_sound(&*session.sound(), &chosen(&choice))
                .map_err(|error| sentence(&error.to_string()))?;
            Ok(SoundFallback::of(false, missing.speaker).map(|fallback| fallback.explain()))
        })
        .await
    }

    pub fn sound_open(self: &Arc<Self>) {
        let showing = tokio::spawn(show(Arc::downgrade(self)));
        if let Some(old) = self.inner().sound.showing.replace(showing) {
            old.abort();
        }
    }

    pub async fn sound_close(&self) {
        let showing = self.inner().sound.showing.take();
        if let Some(showing) = showing {
            showing.abort();
            let _ = showing.await;
        }
        self.close_meter().await;
    }

    pub(super) async fn close_meter(&self) {
        let meter = {
            let mut inner = self.inner();
            inner.sound.failed = false;
            inner.sound.meter.take()
        };
        if meter.is_some() {
            let _ = spawn_blocking(move || drop(meter)).await;
        }
    }

    fn sound_in_a_call(&self) -> bool {
        let inner = self.inner();
        inner.calls.opening || inner.calls.voice.is_some()
    }

    async fn open_meter(self: &Arc<Self>) {
        let session = Arc::clone(self);
        let opened = spawn_blocking(move || {
            let choice = session.locations().sound_choice().unwrap_or_default();
            Meter::start(&*session.sound(), &chosen(&choice)).ok()
        })
        .await
        .ok()
        .flatten();
        let unused = {
            let mut inner = self.inner();
            let in_a_call = inner.calls.opening || inner.calls.voice.is_some();
            if in_a_call || inner.sound.showing.is_none() {
                opened
            } else {
                inner.sound.failed = opened.is_none();
                inner.sound.meter = opened;
                None
            }
        };
        if unused.is_some() {
            let _ = spawn_blocking(move || drop(unused)).await;
        }
    }

    fn sound_level(&self) -> Option<AppEvent> {
        let inner = self.inner();
        let failed = Some(MicrophoneNotice::Failed.explain());
        let noise = |runs: Suppression| {
            let wanted = inner.sound.wanted?;
            wanted.instead(of_the_sound(runs))
        };
        if let Some(voice) = &inner.calls.voice {
            return Some(AppEvent::SoundLevel {
                level: voice.level(),
                failed: (voice.microphone() == Microphone::Failed)
                    .then_some(failed)
                    .flatten(),
                fallback: None,
                noise: noise(voice.suppression()),
                in_call: true,
            });
        }
        if inner.calls.opening {
            return Some(AppEvent::SoundLevel {
                level: 0.0,
                failed: None,
                fallback: None,
                noise: None,
                in_call: true,
            });
        }
        if inner.sound.failed {
            return Some(AppEvent::SoundLevel {
                level: 0.0,
                failed,
                fallback: None,
                noise: None,
                in_call: false,
            });
        }
        let meter = inner.sound.meter.as_ref()?;
        let missing = meter.missing().microphone;
        Some(AppEvent::SoundLevel {
            level: meter.level(),
            failed: (meter.microphone() == Microphone::Failed)
                .then_some(failed)
                .flatten(),
            fallback: SoundFallback::of(missing, false).map(|fallback| fallback.explain()),
            noise: noise(meter.suppression()),
            in_call: false,
        })
    }
}

pub(super) fn told(error: Error) -> String {
    sentence(&error.to_string())
}

async fn show(session: Weak<Session>) {
    let mut each = tokio::time::interval(LEVEL_EACH);
    loop {
        each.tick().await;
        let Some(session) = session.upgrade() else {
            return;
        };
        match session.sound_level() {
            Some(event) => session.emit(event),
            None => session.open_meter().await,
        }
    }
}
