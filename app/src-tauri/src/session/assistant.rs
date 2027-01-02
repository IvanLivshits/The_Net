use std::sync::Arc;

use net_core::{
    AssistantAction, AssistantAnswer, Intent, NamedFriend, PersonId, Rules, Unclear, Understand,
};
use serde::Serialize;

use super::{CallView, Session};

const ALLOWED: [AssistantAction; 4] = [
    AssistantAction::Ping,
    AssistantAction::Call,
    AssistantAction::HangUp,
    AssistantAction::Help,
];
const TURNS: usize = 50;
const LONGEST: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Turn {
    pub said: String,
    pub answer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TalkView {
    pub label: &'static str,
    pub example: &'static str,
    pub turns: Vec<Turn>,
}

pub(super) struct AssistantDesk {
    turns: Vec<Turn>,
    allowed: Vec<AssistantAction>,
}

impl Default for AssistantDesk {
    fn default() -> Self {
        Self {
            turns: Vec::new(),
            allowed: ALLOWED.to_vec(),
        }
    }
}

fn name_of(person: PersonId, friends: &[NamedFriend]) -> Option<String> {
    friends
        .iter()
        .find(|friend| friend.person == person)
        .map(|friend| friend.name.clone())
}

impl Session {
    pub fn assistant_view(&self) -> TalkView {
        TalkView {
            label: AssistantAnswer::LABEL,
            example: AssistantAnswer::EXAMPLE,
            turns: self.inner().assistant.turns.clone(),
        }
    }

    pub async fn assistant_say(self: &Arc<Self>, words: String) -> TalkView {
        let said: String = words.trim().chars().take(LONGEST).collect();
        if said.is_empty() {
            return self.assistant_view();
        }
        let friends = self.assistant_friends();
        let intent = Rules.understand(&said, &friends);
        let answer = self.assistant_run(intent).await.explain();
        {
            let mut inner = self.inner();
            let turns = &mut inner.assistant.turns;
            turns.push(Turn { said, answer });
            let extra = turns.len().saturating_sub(TURNS);
            turns.drain(..extra);
        }
        self.assistant_view()
    }

    pub(crate) async fn assistant_run(self: &Arc<Self>, intent: Intent) -> AssistantAnswer {
        let friends = self.assistant_friends();
        let named = intent.friend().map(|person| name_of(person, &friends));
        let allowed = intent
            .action()
            .is_none_or(|action| self.inner().assistant.allowed.contains(&action));
        if !allowed || named == Some(None) {
            return AssistantAnswer::NotAllowed;
        }
        let name = named.flatten().unwrap_or_default();
        match intent {
            Intent::Help => AssistantAnswer::Help,
            Intent::NotUnderstood(Unclear::Several(persons)) => AssistantAnswer::WhichOne {
                names: persons
                    .into_iter()
                    .filter_map(|person| name_of(person, &friends))
                    .collect(),
            },
            Intent::NotUnderstood(Unclear::NoFriend) => AssistantAnswer::NoFriend,
            Intent::NotUnderstood(Unclear::NoRequest) => AssistantAnswer::NotUnderstood,
            Intent::HangUp => self.assistant_hang_up(),
            Intent::Ping(person) => match self.friend_ping(person.to_string()).await {
                Ok(pinged) => AssistantAnswer::Pinged {
                    name,
                    result: pinged.text,
                },
                Err(text) => AssistantAnswer::Failed(text),
            },
            Intent::Call(person) => self.assistant_call(person, name).await,
        }
    }

    async fn assistant_call(self: &Arc<Self>, person: PersonId, name: String) -> AssistantAnswer {
        if self.call_view().holds_the_line() {
            return AssistantAnswer::InACall;
        }
        let pinged = match self.friend_ping(person.to_string()).await {
            Ok(pinged) => pinged,
            Err(text) => return AssistantAnswer::Failed(text),
        };
        if !pinged.answered {
            return AssistantAnswer::NoAnswer { name };
        }
        match self.call_start(person.to_string()) {
            Ok(()) => AssistantAnswer::Calling { name },
            Err(text) => AssistantAnswer::Failed(text),
        }
    }

    fn assistant_hang_up(&self) -> AssistantAnswer {
        match self.call_view() {
            CallView::Calling { .. } | CallView::Talking { .. } => {
                self.call_hang_up();
                AssistantAnswer::HungUp
            }
            CallView::Incoming { .. } => AssistantAnswer::Ringing,
            CallView::None | CallView::Ended { .. } => AssistantAnswer::NoCall,
        }
    }

    fn assistant_friends(&self) -> Vec<NamedFriend> {
        let Some(node) = self.node() else {
            return Vec::new();
        };
        node.friends()
            .iter()
            .map(|friend| NamedFriend {
                person: friend.person(),
                name: friend.name().to_string(),
            })
            .collect()
    }

    #[cfg(test)]
    pub fn set_assistant_actions(&self, allowed: &[AssistantAction]) {
        self.inner().assistant.allowed = allowed.to_vec();
    }
}
