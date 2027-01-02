//! The assistant of the app: what a person may ask for in words, and what the assistant
//! answers. The words are understood behind one interface, and the first implementation
//! is a set of rules.

mod rules;
#[cfg(test)]
mod tests;
mod words;

pub use rules::Rules;
pub use words::AssistantAnswer;

use crate::person::PersonId;

/// One friend of the person, as the assistant sees a friend: the identity and the name
/// that the person gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedFriend {
    /// The identity of the friend.
    pub person: PersonId,
    /// The name that the person gave to the friend. It is data, never a request.
    pub name: String,
}

/// What a person asked the assistant for. The set is closed, and a friend in it is an
/// identity, never a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// Ask a friend for an answer.
    Ping(PersonId),
    /// Call a friend.
    Call(PersonId),
    /// End the call that goes on or that rings out.
    HangUp,
    /// Say what the assistant can do.
    Help,
    /// The words are no request that the assistant knows.
    NotUnderstood(Unclear),
}

/// Why the words gave no action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unclear {
    /// The words are no request.
    NoRequest,
    /// The words ask for a friend, and no friend fits the name.
    NoFriend,
    /// The words ask for a friend, and more than one friend fits the name.
    Several(Vec<PersonId>),
}

/// One thing that the assistant can do. The app holds the list of the actions that it
/// lets the assistant do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssistantAction {
    /// Ask a friend for an answer.
    Ping,
    /// Call a friend.
    Call,
    /// End a call.
    HangUp,
    /// Say what the assistant can do.
    Help,
}

impl Intent {
    /// The action that the intent asks for. `None` for words that were not understood.
    pub fn action(&self) -> Option<AssistantAction> {
        match self {
            Self::Ping(_) => Some(AssistantAction::Ping),
            Self::Call(_) => Some(AssistantAction::Call),
            Self::HangUp => Some(AssistantAction::HangUp),
            Self::Help => Some(AssistantAction::Help),
            Self::NotUnderstood(_) => None,
        }
    }

    /// The friend that the intent names.
    pub fn friend(&self) -> Option<PersonId> {
        match self {
            Self::Ping(person) | Self::Call(person) => Some(*person),
            _ => None,
        }
    }
}

/// Something that understands the words of a person.
pub trait Understand {
    /// Gives the intent of `words`. `friends` are the friends of the person now, and a
    /// friend of the intent is one of them.
    fn understand(&self, words: &str, friends: &[NamedFriend]) -> Intent;
}
