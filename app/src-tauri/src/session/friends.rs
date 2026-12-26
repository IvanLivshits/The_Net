use std::{collections::HashMap, sync::Arc, time::Duration};

use net_core::{
    Error, Friend, FriendHosting, FriendName, FriendPing, FriendRequest, Invite, PairSide, PersonId,
};
use serde::Serialize;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::{AppEvent, NO_NODE, Session, now, sentence, told};

const NO_REQUEST: &str = "No friend waits for an answer.";
const PING_LIMIT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pinged {
    pub answered: bool,
    pub ms: Option<u64>,
    pub text: String,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FriendRow {
    pub person: String,
    pub name: String,
    pub devices: usize,
    pub last: Option<Pinged>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FriendInvite {
    pub text: String,
    pub minutes: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FriendCode {
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Answered {
    Added { friend: FriendRow },
    Declined,
    Ended { text: String },
}

#[derive(Default)]
pub(super) struct Friends {
    hosting: Option<JoinHandle<()>>,
    request: Option<FriendRequest>,
    pings: HashMap<String, Pinged>,
}

fn row(friend: &Friend, pings: &HashMap<String, Pinged>) -> FriendRow {
    let person = friend.person().to_string();
    FriendRow {
        last: pings.get(&person).cloned(),
        person,
        name: friend.name().to_string(),
        devices: friend.devices().len(),
        note: friend.trust().explain().map(str::to_string),
    }
}

pub(super) fn person_of(text: &str) -> Result<PersonId, String> {
    text.parse()
        .map_err(|error: Error| sentence(&error.to_string()))
}

fn pinged(ping: &FriendPing) -> Pinged {
    let ms = match ping {
        FriendPing::Answered { rtt, .. } => Some(rtt.as_millis().try_into().unwrap_or(u64::MAX)),
        _ => None,
    };
    Pinged {
        answered: ms.is_some(),
        ms,
        text: ping.explain(),
        at: now(),
    }
}

impl Session {
    pub fn friends(&self) -> Result<Vec<FriendRow>, String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let inner = self.inner();
        Ok(node
            .friends()
            .iter()
            .map(|friend| row(friend, &inner.friends.pings))
            .collect())
    }

    pub async fn friend_invite_start(self: &Arc<Self>) -> Result<FriendInvite, String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        self.off()?;
        self.friend_cancel().await;
        node.own_relay_ready().await;
        let hosting = node
            .host_friend_invite()
            .map_err(|error| told(&error, PairSide::Friend))?;
        node.announce_invite(hosting.invite())
            .await
            .map_err(|error| sentence(&error.to_string()))?;
        let shown = FriendInvite {
            text: hosting.invite().to_text().to_string(),
            minutes: Invite::LIFETIME.as_secs() / 60,
            note: hosting
                .invite()
                .is_local_only()
                .then(|| Invite::LOCAL_ONLY.to_string()),
        };
        let task = tokio::spawn(host(hosting, Arc::downgrade(self)));
        self.inner().friends.hosting = Some(task);
        Ok(shown)
    }

    pub async fn friend_invite_paste(
        self: &Arc<Self>,
        invite: Zeroizing<String>,
    ) -> Result<FriendCode, String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let invite = Invite::parse(invite.trim()).map_err(|error| sentence(&error.to_string()))?;
        self.off()?;
        self.friend_cancel().await;
        let request = node
            .join_friend(&invite)
            .await
            .map_err(|error| told(&error, PairSide::Friend))?;
        let code = request.code().to_string();
        self.inner().friends.request = Some(request);
        Ok(FriendCode { code })
    }

    pub async fn friend_answer(&self, matches: bool, name: String) -> Result<Answered, String> {
        let name = match matches {
            true => Some(FriendName::try_from(name).map_err(|error| sentence(&error.to_string()))?),
            false => None,
        };
        let request = self.inner().friends.request.take();
        let request = request.ok_or_else(|| NO_REQUEST.to_string())?;
        let Some(name) = name else {
            request.reject();
            return Ok(Answered::Declined);
        };
        Ok(match request.approve(name).await {
            Ok(friend) => Answered::Added {
                friend: row(&friend, &self.inner().friends.pings),
            },
            Err(reason) => Answered::Ended {
                text: reason.explain(PairSide::Friend),
            },
        })
    }

    pub async fn friend_cancel(&self) {
        let (hosting, request) = {
            let mut inner = self.inner();
            (inner.friends.hosting.take(), inner.friends.request.take())
        };
        drop(request);
        if let Some(hosting) = hosting {
            hosting.abort();
            let _ = hosting.await;
        }
    }

    pub async fn friend_ping(&self, person: String) -> Result<Pinged, String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let friend = person_of(&person)?;
        self.off()?;
        let ping = node
            .ping_friend(friend, PING_LIMIT)
            .await
            .map_err(|error| sentence(&error.to_string()))?;
        let pinged = pinged(&ping);
        self.inner().friends.pings.insert(person, pinged.clone());
        Ok(pinged)
    }

    pub async fn friend_remove(&self, person: String) -> Result<(), String> {
        let node = self.node().ok_or_else(|| NO_NODE.to_string())?;
        let friend = person_of(&person)?;
        node.remove_friend(friend)
            .await
            .map_err(|error| sentence(&error.to_string()))?;
        self.inner().friends.pings.remove(&person);
        Ok(())
    }
}

async fn host(mut hosting: FriendHosting, session: std::sync::Weak<Session>) {
    let asked = hosting.request().await;
    let Some(session) = session.upgrade() else {
        return;
    };
    let event = match asked {
        Ok(request) => {
            let code = request.code().to_string();
            session.inner().friends.request = Some(request);
            AppEvent::FriendRequest { code }
        }
        Err(reason) => AppEvent::FriendEnded {
            text: reason.explain(PairSide::Friend),
        },
    };
    session.inner().friends.hosting = None;
    session.emit(event);
}
