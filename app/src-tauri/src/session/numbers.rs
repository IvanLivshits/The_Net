use std::sync::Arc;

use net_core::{CallNumbers, CallPath, CallSecond, Route};
use net_voice::VoiceNumbers;
use serde::Serialize;

use super::{Session, SoundView, blocking, sound::told};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Value {
    pub label: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NumbersView {
    pub label: &'static str,
    pub now: String,
    pub minute: String,
    pub graph: Vec<Option<u64>>,
    pub graph_text: String,
    pub values: [Value; 3],
}

pub(super) struct Words {
    pub(super) line: &'static str,
    pub(super) trouble: Option<&'static str>,
    pub(super) delay: Option<String>,
}

#[derive(Default)]
pub(super) struct NumbersDesk {
    pub(super) on: bool,
    now: Option<CallNumbers>,
    last: Option<CallNumbers>,
    told: bool,
}

pub(super) fn second(
    there_and_back: Option<std::time::Duration>,
    route: Option<Route>,
    voice: VoiceNumbers,
) -> CallSecond {
    let path = route.and_then(|route| match route {
        Route::Direct(_) => Some(CallPath::Direct),
        Route::Relay(_) => Some(CallPath::Relay),
        _ => None,
    });
    CallSecond {
        there_and_back,
        path,
        played: voice.played,
        recovered: voice.recovered,
        concealed: voice.concealed,
        silence: voice.silence,
        waited: voice.waited,
        latest: voice.latest,
        sent_bytes: voice.sent_bytes,
        own_path: voice.path,
    }
}

fn view(numbers: &CallNumbers) -> NumbersView {
    let shown = numbers.shown();
    let value = |label, value| Value { label, value };
    NumbersView {
        label: CallNumbers::NOW,
        now: shown.now,
        minute: shown.minute,
        graph: shown.graph,
        graph_text: shown.graph_text,
        values: [
            value(CallNumbers::LOST, shown.lost),
            value(CallNumbers::WAITS, shown.waits),
            value(CallNumbers::MOUTH_TO_EAR, shown.mouth_to_ear),
        ],
    }
}

fn system() -> String {
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

impl Session {
    pub(super) fn numbers_start(&self, on: bool, first: CallSecond) -> Words {
        let numbers = CallNumbers::start(first);
        let words = Words {
            line: numbers.line(),
            trouble: None,
            delay: numbers.there_and_back().filter(|_| on),
        };
        let mut inner = self.inner();
        inner.numbers.on = on;
        inner.numbers.now = Some(numbers);
        words
    }

    pub(super) fn numbers_second(&self, second: CallSecond) -> Words {
        let (words, shown) = {
            let mut inner = self.inner();
            let on = inner.numbers.on;
            let numbers = inner.numbers.now.get_or_insert_default();
            numbers.second(second);
            let words = Words {
                line: numbers.line(),
                trouble: numbers.trouble().map(|trouble| trouble.explain()),
                delay: numbers.there_and_back().filter(|_| on),
            };
            (words, on.then(|| view(numbers)))
        };
        self.tell_numbers(shown);
        words
    }

    fn tell_numbers(&self, shown: Option<NumbersView>) {
        {
            let mut inner = self.inner();
            if shown.is_none() && !inner.numbers.told {
                return;
            }
            inner.numbers.told = shown.is_some();
        }
        self.tell_call_numbers(shown);
    }

    pub(super) fn numbers_end(&self) {
        {
            let mut inner = self.inner();
            if let Some(ended) = inner.numbers.now.take() {
                inner.numbers.last = Some(ended);
            }
        }
        self.tell_numbers(None);
    }

    pub(super) fn numbers_now(&self) -> Option<NumbersView> {
        let inner = self.inner();
        let numbers = inner.numbers.now.as_ref().filter(|_| inner.numbers.on)?;
        Some(view(numbers))
    }

    pub async fn numbers_set(self: &Arc<Self>, on: bool) -> Result<SoundView, String> {
        let session = Arc::clone(self);
        let view = blocking(move || {
            let mut choice = session.locations().sound_choice().map_err(told)?;
            choice.call_numbers = on;
            session
                .locations()
                .set_sound_choice(&choice)
                .map_err(told)?;
            session.sound_view_now()
        })
        .await?;
        self.inner().numbers.on = on;
        if !on {
            self.tell_numbers(None);
        }
        self.place_call_window();
        Ok(view)
    }

    pub fn numbers_text(&self) -> Result<String, String> {
        let inner = self.inner();
        let numbers = inner.numbers.now.as_ref().or(inner.numbers.last.as_ref());
        let numbers = numbers.ok_or_else(|| CallNumbers::NO_CALL.to_string())?;
        let app = format!("The Net {}", env!("CARGO_PKG_VERSION"));
        Ok(numbers.report(&app, &system()))
    }
}
