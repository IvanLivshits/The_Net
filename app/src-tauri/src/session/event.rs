use std::sync::Arc;

use serde::Serialize;

use super::{CallView, NodeState};

pub type Sink = Arc<dyn Fn(AppEvent) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppEvent {
    Node {
        state: NodeState,
        message: Option<String>,
    },
    PairRequest {
        device: String,
        name: String,
        code: String,
    },
    Paired {
        name: String,
    },
    PairEnded {
        text: String,
    },
    JoinCode {
        code: String,
    },
    Devices,
    FriendRequest {
        code: String,
    },
    FriendEnded {
        text: String,
    },
    Friends,
    Call {
        call: CallView,
    },
    SoundLevel {
        level: f32,
        failed: Option<&'static str>,
        fallback: Option<&'static str>,
        noise: Option<&'static str>,
        in_call: bool,
    },
    Model,
    ModelProgress {
        id: String,
        line: String,
        percent: u8,
    },
    ModelPiece {
        text: String,
    },
}
