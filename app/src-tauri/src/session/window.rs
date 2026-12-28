use std::sync::Arc;

use super::{CallView, Session};

pub const WIDTH: u32 = 360;
const INCOMING: u32 = 176;
const TALKING: u32 = 148;
const NOTE_GAP: u32 = 10;
const NOTE_LINE: u32 = 20;
const NOTE_LETTERS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallWindow {
    pub height: u32,
}

pub type WindowHook = Arc<dyn Fn(Option<CallWindow>) + Send + Sync>;
pub type CallSink = Arc<dyn Fn(CallView) + Send + Sync>;

pub(super) struct WindowDesk {
    main_in_focus: bool,
    asked: Option<CallWindow>,
    hook: Option<WindowHook>,
    watch: Option<CallSink>,
}

impl Default for WindowDesk {
    fn default() -> Self {
        Self {
            main_in_focus: true,
            asked: None,
            hook: None,
            watch: None,
        }
    }
}

fn lines(sentence: &str) -> u32 {
    let letters = sentence.chars().count().div_ceil(NOTE_LETTERS);
    u32::try_from(letters).unwrap_or(u32::MAX)
}

pub fn call_window(view: &CallView, main_in_focus: bool) -> Option<CallWindow> {
    if main_in_focus {
        return None;
    }
    match view {
        CallView::Incoming { .. } => Some(CallWindow { height: INCOMING }),
        CallView::Talking {
            microphone,
            devices,
            ..
        } => {
            let note: u32 = [microphone, devices]
                .into_iter()
                .flatten()
                .map(|sentence| NOTE_GAP + lines(sentence).saturating_mul(NOTE_LINE))
                .sum();
            Some(CallWindow {
                height: TALKING + note,
            })
        }
        _ => None,
    }
}

impl Session {
    pub fn window_hook(&self, hook: WindowHook) {
        {
            let mut inner = self.inner();
            inner.window.hook = Some(hook);
            inner.window.asked = None;
        }
        self.place_call_window();
    }

    pub fn main_focus(&self, in_focus: bool) {
        self.inner().window.main_in_focus = in_focus;
        self.place_call_window();
    }

    pub fn call_watch(&self, sink: CallSink) {
        let view = {
            let mut inner = self.inner();
            inner.window.watch = Some(Arc::clone(&sink));
            inner.calls.view.clone()
        };
        sink(view);
    }

    pub(super) fn tell_call_window(&self, view: &CallView) {
        let watch = self.inner().window.watch.clone();
        if let Some(watch) = watch {
            watch(view.clone());
        }
        self.place_call_window();
    }

    fn place_call_window(&self) {
        let (hook, wanted) = {
            let mut inner = self.inner();
            let wanted = call_window(&inner.calls.view, inner.window.main_in_focus);
            if wanted == inner.window.asked {
                return;
            }
            let Some(hook) = inner.window.hook.clone() else {
                return;
            };
            inner.window.asked = wanted;
            (hook, wanted)
        };
        hook(wanted);
    }
}
