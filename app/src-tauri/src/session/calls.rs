use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use net_core::{Call, CallEnd, CallSender, Calls, Error, Node, PersonId, Route};
use serde::Serialize;
use tokio::{runtime::Handle, sync::oneshot, task::JoinHandle};

use super::{AppEvent, NO_NODE, Session, friends::person_of, sentence};

const LOOK: Duration = Duration::from_secs(1);

pub type FrameSink = Arc<dyn Fn(u32, Vec<u8>) + Send + Sync>;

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
    },
    Talking {
        person: String,
        route: Option<&'static str>,
        ms: Option<u64>,
    },
    Ended {
        person: String,
        text: String,
    },
}

impl CallView {
    fn holds_the_line(&self) -> bool {
        matches!(
            self,
            Self::Calling { .. } | Self::Incoming { .. } | Self::Talking { .. }
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CallSetup {
    pub frame_ms: Option<u32>,
    pub buffer_frames: Option<u32>,
}

#[cfg(debug_assertions)]
fn test_number(name: &str) -> Option<u32> {
    std::env::var(name).ok()?.parse().ok()
}

pub fn call_setup() -> CallSetup {
    #[cfg(debug_assertions)]
    {
        CallSetup {
            frame_ms: test_number("NET_TEST_CALL_FRAME_MS"),
            buffer_frames: test_number("NET_TEST_CALL_BUFFER_FRAMES"),
        }
    }
    #[cfg(not(debug_assertions))]
    {
        CallSetup::default()
    }
}

fn with_test_loss(sender: CallSender) -> CallSender {
    #[cfg(debug_assertions)]
    if let Some(percent) = test_number("NET_TEST_CALL_LOSS") {
        sender.lose(u8::try_from(percent).unwrap_or(100));
    }
    sender
}

#[derive(Default)]
pub(super) struct CallDesk {
    view: CallView,
    stop: Option<oneshot::Sender<()>>,
    answer: Option<oneshot::Sender<bool>>,
    sender: Option<CallSender>,
    frames: Option<FrameSink>,
    placing: Option<JoinHandle<()>>,
    taking: Option<JoinHandle<()>>,
    runtime: Option<Handle>,
}

fn path(call: &Call) -> (Option<&'static str>, Option<u64>) {
    let route = call.route().map(|route| match route {
        Route::Direct(_) => "direct",
        Route::Relay(_) => "relay",
        _ => "other",
    });
    let ms = call
        .rtt()
        .map(|rtt| rtt.as_millis().try_into().unwrap_or(u64::MAX));
    (route, ms)
}

impl Session {
    fn show(&self, view: CallView) {
        {
            let mut inner = self.inner();
            if inner.calls.view == view {
                return;
            }
            inner.calls.view = view.clone();
        }
        self.emit(AppEvent::Call { call: view });
    }

    fn end_call(&self, person: String, text: &str) {
        {
            let mut inner = self.inner();
            inner.calls.stop = None;
            inner.calls.answer = None;
            inner.calls.sender = None;
        }
        let text = text.to_string();
        self.show(CallView::Ended { person, text });
    }

    pub fn call_view(&self) -> CallView {
        self.inner().calls.view.clone()
    }

    pub fn call_frames(&self, sink: FrameSink) {
        self.inner().calls.frames = Some(sink);
    }

    pub fn call_send(&self, frame: &[u8]) -> Result<(), String> {
        let sender = self.inner().calls.sender.clone();
        sender
            .ok_or(Error::CallEnded)
            .and_then(|sender| sender.send(frame))
            .map_err(|error| sentence(&error.to_string()))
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
            inner.calls.sender = None;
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
        if let CallView::Calling { person }
        | CallView::Incoming { person }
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
    let showing = |call: &Call| {
        let (route, ms) = path(call);
        if let Some(session) = session.upgrade() {
            let person = person.clone();
            session.show(CallView::Talking { person, route, ms });
        }
    };
    if let Some(session) = session.upgrade() {
        session.inner().calls.sender = Some(with_test_loss(call.sender()));
    }
    showing(&call);
    let mut looking = tokio::time::interval(LOOK);
    let end = loop {
        tokio::select! {
            frame = call.recv() => {
                let Some((seq, bytes)) = frame else {
                    break call.end().unwrap_or(CallEnd::Lost);
                };
                let sink = session.upgrade().and_then(|session| session.inner().calls.frames.clone());
                if let Some(sink) = sink {
                    sink(seq, bytes);
                }
            }
            _ = &mut stopped => {
                call.hang_up();
                break CallEnd::HungUp;
            }
            _ = looking.tick() => showing(&call),
        }
    };
    if let Some(session) = session.upgrade() {
        session.end_call(person, end.explain());
    }
}
