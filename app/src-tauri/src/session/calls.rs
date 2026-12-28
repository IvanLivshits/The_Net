use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use net_core::{
    Call, CallEnd, CallSender, Calls, Error, MicrophoneNotice, Node, PersonId, SoundFallback,
};
use net_voice::{Devices, Microphone, Voice, VoiceError};
use serde::Serialize;
use tokio::{
    runtime::Handle,
    sync::oneshot,
    task::{JoinHandle, spawn_blocking},
};

use super::{
    AppEvent, NO_NODE, Session, friends::person_of, now, numbers::second, sentence, sound::chosen,
};

const LOOK: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallView {
    #[default]
    None,
    Calling {
        person: String,
    },
    Incoming {
        person: String,
        name: Option<String>,
    },
    Talking {
        person: String,
        name: Option<String>,
        since: u64,
        muted: bool,
        line: &'static str,
        trouble: Option<&'static str>,
        delay: Option<String>,
        microphone: Option<&'static str>,
        devices: Option<&'static str>,
    },
    Ended {
        person: String,
        text: String,
    },
}

impl CallView {
    pub(super) fn holds_the_line(&self) -> bool {
        matches!(
            self,
            Self::Calling { .. } | Self::Incoming { .. } | Self::Talking { .. }
        )
    }
}

fn default_sound() -> Arc<dyn Devices> {
    #[cfg(test)]
    {
        Arc::new(net_voice::memory::Memory::default())
    }
    #[cfg(not(test))]
    {
        Arc::new(net_voice::System)
    }
}

#[derive(Default)]
pub(super) struct CallDesk {
    pub(super) view: CallView,
    stop: Option<oneshot::Sender<()>>,
    answer: Option<oneshot::Sender<bool>>,
    pub(super) voice: Option<Arc<Voice>>,
    pub(super) opening: bool,
    muted: bool,
    sound: Option<Arc<dyn Devices>>,
    #[cfg(test)]
    loss: Option<u8>,
    placing: Option<JoinHandle<()>>,
    taking: Option<JoinHandle<()>>,
    runtime: Option<Handle>,
}

fn microphone(voice: &Voice) -> Option<&'static str> {
    match voice.microphone() {
        Microphone::Works => None,
        Microphone::Failed => Some(MicrophoneNotice::Failed.explain()),
        Microphone::Silent => Some(MicrophoneNotice::Silent.explain()),
    }
}

fn heard(voice: &Voice, muted: bool) -> Option<&'static str> {
    match muted {
        true => None,
        false => microphone(voice),
    }
}

fn fallback(voice: &Voice) -> Option<&'static str> {
    let missing = voice.missing();
    SoundFallback::of(missing.microphone, missing.speaker).map(|fallback| fallback.explain())
}

impl Session {
    fn show(&self, view: CallView) {
        let before = {
            let mut inner = self.inner();
            if inner.calls.view == view {
                return;
            }
            std::mem::replace(&mut inner.calls.view, view.clone())
        };
        self.tone_after(&before, &view);
        self.tell_call_window(&view);
        self.emit(AppEvent::Call { call: view });
    }

    fn end_call(&self, person: String, text: &str) {
        {
            let mut inner = self.inner();
            inner.calls.stop = None;
            inner.calls.answer = None;
        }
        let text = text.to_string();
        self.show(CallView::Ended { person, text });
    }

    pub fn call_view(&self) -> CallView {
        self.inner().calls.view.clone()
    }

    pub fn call_mute(&self, muted: bool) {
        let view = {
            let mut inner = self.inner();
            let Some(voice) = inner.calls.voice.clone() else {
                return;
            };
            voice.mute(muted);
            inner.calls.muted = muted;
            let mut view = inner.calls.view.clone();
            let CallView::Talking {
                muted: shown,
                microphone: said,
                ..
            } = &mut view
            else {
                return;
            };
            *shown = muted;
            *said = heard(&voice, muted);
            view
        };
        self.show(view);
    }

    fn friend_name(&self, person: &str) -> Option<String> {
        let friends = self.node()?.friends();
        let friend = friends
            .iter()
            .find(|friend| friend.person().to_string() == person)?;
        Some(friend.name().to_string())
    }

    #[cfg(test)]
    pub fn set_sound(&self, devices: Arc<dyn Devices>, loss: Option<u8>) {
        let mut inner = self.inner();
        inner.calls.sound = Some(devices);
        inner.calls.loss = loss;
    }

    pub(super) fn sound(&self) -> Arc<dyn Devices> {
        let devices = self.inner().calls.sound.clone();
        devices.unwrap_or_else(default_sound)
    }

    async fn open_sound(
        &self,
        sender: CallSender,
    ) -> Result<(Arc<Voice>, oneshot::Receiver<()>, bool), String> {
        let (numbers, noted) = std::sync::mpsc::channel();
        let devices = self.sound();
        {
            let mut inner = self.inner();
            inner.calls.opening = true;
            inner.calls.muted = false;
        }
        self.tone_close().await;
        self.close_meter().await;
        let choice = self.locations().clone();
        #[cfg(test)]
        if let Some(percent) = self.inner().calls.loss {
            sender.lose(percent);
        }
        let (lost, device_lost) = oneshot::channel();
        let started = spawn_blocking(move || {
            let choice = choice.sound_choice().unwrap_or_default();
            let _ = numbers.send(choice.call_numbers);
            Voice::start_on(
                &*devices,
                &chosen(&choice),
                move |frame| {
                    let _ = sender.send(frame);
                },
                move || {
                    let _ = lost.send(());
                },
            )
        })
        .await;
        self.inner().calls.opening = false;
        let voice = match started {
            Ok(Ok(voice)) => Arc::new(voice),
            Ok(Err(error)) => return Err(sentence(&error.to_string())),
            Err(_) => return Err(sentence(&VoiceError::Start.to_string())),
        };
        self.inner().calls.voice = Some(Arc::clone(&voice));
        Ok((voice, device_lost, noted.try_recv().unwrap_or(false)))
    }

    async fn close_sound(&self, voice: Option<Arc<Voice>>) {
        let kept = self.inner().calls.voice.take();
        let _ = spawn_blocking(move || drop((voice, kept))).await;
    }

    pub fn call_start(self: &Arc<Self>, person: String) -> Result<(), String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let friend = person_of(&person)?;
        self.off()?;
        let (stop, stopped) = oneshot::channel();
        let runtime = {
            let mut inner = self.inner();
            if inner.calls.view.holds_the_line() {
                return Err(sentence(&Error::InACall.to_string()));
            }
            let runtime = inner.calls.runtime.clone();
            let runtime = runtime.ok_or_else(|| NO_NODE.to_string())?;
            inner.calls.stop = Some(stop);
            runtime
        };
        self.show(CallView::Calling {
            person: person.clone(),
        });
        let placing = runtime.spawn(place(node, (friend, person), stopped, Arc::downgrade(self)));
        self.inner().calls.placing = Some(placing);
        Ok(())
    }

    pub fn call_answer(&self, accept: bool) {
        let answer = self.inner().calls.answer.take();
        if let Some(answer) = answer {
            self.tone_quiet();
            let _ = answer.send(accept);
        }
    }

    pub fn call_hang_up(&self) {
        let stop = self.inner().calls.stop.take();
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
    }

    pub fn call_dismiss(&self) {
        if !self.call_view().holds_the_line() {
            self.show(CallView::None);
        }
    }

    pub(super) fn take_calls(self: &Arc<Self>, node: &Node) {
        let taking = tokio::spawn(take(node.calls(), Arc::downgrade(self)));
        let mut inner = self.inner();
        inner.calls.runtime = Some(Handle::current());
        if let Some(old) = inner.calls.taking.replace(taking) {
            old.abort();
        }
    }

    pub(super) async fn stop_calls(&self) {
        let (placing, taking, view) = {
            let mut inner = self.inner();
            inner.calls.stop = None;
            inner.calls.answer = None;
            (
                inner.calls.placing.take(),
                inner.calls.taking.take(),
                inner.calls.view.clone(),
            )
        };
        for task in [placing, taking].into_iter().flatten() {
            task.abort();
            let _ = task.await;
        }
        self.close_sound(None).await;
        self.numbers_end();
        if let CallView::Calling { person }
        | CallView::Incoming { person, .. }
        | CallView::Talking { person, .. } = view
        {
            self.end_call(person, CallEnd::Lost.explain());
        }
    }
}

async fn place(
    node: Arc<Node>,
    (friend, person): (PersonId, String),
    mut stopped: oneshot::Receiver<()>,
    session: Weak<Session>,
) {
    let made = tokio::select! {
        made = node.call(friend) => Some(made),
        _ = &mut stopped => None,
    };
    drop(node);
    let ended = |text: &str| {
        if let Some(session) = session.upgrade() {
            session.end_call(person.clone(), text);
        }
    };
    match made {
        Some(Ok(Ok(call))) => talk(call, person, stopped, &session).await,
        Some(Ok(Err(end))) => ended(end.explain()),
        Some(Err(error)) => ended(&sentence(&error.to_string())),
        None => ended(CallEnd::HungUp.explain()),
    }
}

async fn take(mut calls: Calls, session: Weak<Session>) {
    while let Some(mut request) = calls.next().await {
        let person = request.person().to_string();
        let (answer, answered) = oneshot::channel();
        let (stop, stopped) = oneshot::channel();
        let shown = session.upgrade().is_some_and(|session| {
            let mut inner = session.inner();
            if inner.calls.view.holds_the_line() {
                return false;
            }
            inner.calls.answer = Some(answer);
            inner.calls.stop = Some(stop);
            drop(inner);
            session.show(CallView::Incoming {
                name: session.friend_name(&person),
                person: person.clone(),
            });
            true
        });
        if !shown {
            continue;
        }
        let decided = tokio::select! {
            end = request.withdrawn() => Err(end),
            accept = answered => Ok(accept.unwrap_or(false)),
        };
        let ended = |text: Option<&str>| {
            if let Some(session) = session.upgrade() {
                match text {
                    Some(text) => session.end_call(person.clone(), text),
                    None => {
                        session.inner().calls.stop = None;
                        session.show(CallView::None);
                    }
                }
            }
        };
        match decided {
            Err(end) => ended(Some(end.explain())),
            Ok(false) => {
                request.decline();
                ended(None);
            }
            Ok(true) => match request.accept().await {
                Ok(call) => talk(call, person, stopped, &session).await,
                Err(end) => ended(Some(end.explain())),
            },
        }
    }
}

async fn talk(
    mut call: Call,
    person: String,
    mut stopped: oneshot::Receiver<()>,
    session: &Weak<Session>,
) {
    let Some(opening) = session.upgrade() else {
        return;
    };
    let (voice, mut device_lost, numbers) = match opening.open_sound(call.sender()).await {
        Ok(opened) => opened,
        Err(text) => {
            call.hang_up();
            opening.end_call(person, &text);
            return;
        }
    };
    let name = opening.friend_name(&person);
    let since = now();
    let counted = |call: &Call| second(call.rtt(), call.route(), voice.numbers());
    let mut first = Some(opening.numbers_start(numbers, counted(&call)));
    drop(opening);
    let mut showing = |call: &Call| {
        if let Some(session) = session.upgrade() {
            let words = match first.take() {
                Some(first) => first,
                None => session.numbers_second(counted(call)),
            };
            let muted = session.inner().calls.muted;
            session.show(CallView::Talking {
                person: person.clone(),
                name: name.clone(),
                since,
                muted,
                line: words.line,
                trouble: words.trouble,
                delay: words.delay,
                microphone: heard(&voice, muted),
                devices: fallback(&voice),
            });
        }
    };
    showing(&call);
    let mut looking = tokio::time::interval_at(tokio::time::Instant::now() + LOOK, LOOK);
    let end = loop {
        tokio::select! {
            frame = call.recv() => {
                let Some((seq, bytes)) = frame else {
                    break call.end().unwrap_or(CallEnd::Lost).explain().to_string();
                };
                voice.heard(seq, bytes);
            }
            _ = &mut stopped => {
                call.hang_up();
                break CallEnd::HungUp.explain().to_string();
            }
            Ok(()) = &mut device_lost => {
                call.hang_up();
                break sentence(&VoiceError::Lost.to_string());
            }
            _ = looking.tick() => showing(&call),
        }
    };
    if let Some(session) = session.upgrade() {
        session.close_sound(Some(voice)).await;
        session.numbers_end();
        session.end_call(person, &end);
    }
}
