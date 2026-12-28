use net_core::{NetEvent, Node, OwnRelayState, OwnRelays, PublicServices};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeState {
    Stopped,
    Starting,
    Online,
    Local,
    Offline,
    NoRelay,
    OwnRelay,
    OwnRelayDown,
    Paused,
    Failed,
    Removed,
}

pub(crate) fn state_of(event: &NetEvent) -> Option<NodeState> {
    match event {
        NetEvent::LocalMode => Some(NodeState::Local),
        NetEvent::Online { .. } => Some(NodeState::Online),
        NetEvent::RelayUnreachable => Some(NodeState::Offline),
        NetEvent::PublicServicesOff => Some(NodeState::NoRelay),
        NetEvent::OwnRelayOnline { .. } => Some(NodeState::OwnRelay),
        NetEvent::OwnRelayUnreachable => Some(NodeState::OwnRelayDown),
        NetEvent::ThisDeviceRevoked { .. } => Some(NodeState::Removed),
        _ => None,
    }
}

pub(super) fn state_runs(state: NodeState) -> bool {
    matches!(
        state,
        NodeState::Online
            | NodeState::Local
            | NodeState::Offline
            | NodeState::NoRelay
            | NodeState::OwnRelay
            | NodeState::OwnRelayDown
    )
}

pub(crate) fn message_for(state: NodeState, without_list: bool) -> Option<String> {
    match (state, without_list) {
        (NodeState::NoRelay, true) => Some(OwnRelays::NOT_TAKEN.to_string()),
        _ => message_of(state),
    }
}

pub(crate) fn relay_message(state: NodeState, relay: Option<OwnRelayState>) -> Option<String> {
    match state {
        NodeState::OwnRelay | NodeState::OwnRelayDown => {
            relay.map(|relay| relay.explain().to_string())
        }
        _ => None,
    }
}

pub(crate) fn message_of(state: NodeState) -> Option<String> {
    let text = match state {
        NodeState::NoRelay => PublicServices::explain(Some(PublicServices::Off)),
        NodeState::OwnRelay => OwnRelayState::Online.explain(),
        NodeState::OwnRelayDown => OwnRelayState::Unreachable.explain(),
        NodeState::Paused => Node::PAUSED,
        _ => return None,
    };
    Some(text.to_string())
}

pub fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let rest = chars.as_str();
    let end = if rest.ends_with('.') { "" } else { "." };
    format!("{}{rest}{end}", first.to_uppercase())
}
