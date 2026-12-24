use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use iroh::{Endpoint, endpoint::Connection};
use tokio::sync::Semaphore;

use crate::{
    event::Route,
    hello::{ALPN, CLOSED_NORMALLY, Hello, Refusal, greet},
    id::NodeId,
    paths::current_route,
    ping::ping,
    registry::Entry,
    relay::net::Relays,
    sync::Syncer,
};

pub(crate) const AT_ONCE: usize = 8;
pub(crate) const ONE_LIMIT: Duration = Duration::from_secs(5);
const DIRECT_WAIT: Duration = Duration::from_secs(1);
const DIRECT_POLL: Duration = Duration::from_millis(50);

pub(crate) const NO_ANSWER: &str = "no answer";
pub(crate) const REJECTED: &str = "rejected";
pub(crate) const HELLO_FAILED: &str = "hello failed";
pub(crate) const NOT_CHECKED: &str = "not checked in time";
pub(crate) const KEY_LOG_CONFLICT: &str = "key log conflict";
pub(crate) const NOT_REISSUED: &str = "not re-issued";

/// What a probe found out about one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    node: NodeId,
    status: ProbeStatus,
}

impl Probe {
    /// The node that was probed.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// If the node answered, and how.
    pub fn status(&self) -> &ProbeStatus {
        &self.status
    }

    pub(crate) fn not_checked_if_offline(&mut self) {
        if matches!(self.status, ProbeStatus::Offline(NO_ANSWER | NOT_CHECKED)) {
            self.status = ProbeStatus::Paused;
        }
    }
}

/// The result of a probe of one node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProbeStatus {
    /// The node admitted this node in the hello and answered a ping.
    Online {
        /// The route of the connection when the ping was sent, if one was selected.
        route: Option<Route>,
        /// The time that the answer to the ping took.
        rtt: Duration,
    },
    /// The node did not answer as a device that this node talks to. The text is one of
    /// `no answer`, `rejected`, `hello failed`, `not checked in time`, `key log conflict`
    /// and `not re-issued`.
    Offline(&'static str),
    /// The node did not answer, and this node was paused during the probe, because another
    /// process on this machine used the same key: see
    /// [`Node::is_paused`](crate::Node::is_paused). So the probe says nothing about the
    /// node.
    Paused,
}

impl ProbeStatus {
    /// One short plain sentence for the person: if the node answered, over which route and
    /// in what time, or why it counts as offline. The text names no command and no button.
    pub fn explain(&self) -> String {
        match self {
            Self::Online { route, rtt } => {
                let time = match rtt.as_millis() {
                    0 => "under 1 ms".to_string(),
                    _ => format!("{:.0} ms", rtt.as_secs_f64() * 1000.0),
                };
                match route {
                    Some(Route::Direct(_)) => format!("Online, direct, {time}."),
                    Some(Route::Relay(_)) => format!("Online, through a relay, {time}."),
                    _ => format!("Online, {time}."),
                }
            }
            Self::Paused => "Not checked: another command of The Net is using this device.".into(),
            Self::Offline(reason) => match *reason {
                NO_ANSWER => "Did not answer.".into(),
                REJECTED => "Answered, and did not accept this machine.".into(),
                HELLO_FAILED => {
                    "Answered, but the two machines did not understand each other.".into()
                }
                NOT_CHECKED => "Not checked in time.".into(),
                KEY_LOG_CONFLICT => {
                    "Its key log conflicts with the key log of this machine.".into()
                }
                NOT_REISSUED => {
                    "Missed a rotation of the root key and has no new certificate.".into()
                }
                other => format!("Offline: {other}."),
            },
        }
    }
}

pub(crate) async fn probe_all<F, Fut>(
    nodes: &[NodeId],
    at_once: usize,
    limit: Duration,
    one: F,
) -> Vec<Probe>
where
    F: Fn(NodeId) -> Fut,
    Fut: Future<Output = ProbeStatus> + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + limit;
    let gate = Arc::new(Semaphore::new(at_once));
    let mut tasks = Vec::with_capacity(nodes.len());
    for node in nodes {
        let (gate, check) = (gate.clone(), one(*node));
        tasks.push(tokio::spawn(async move {
            let checking = async {
                let _permit = gate.acquire().await.ok()?;
                Some(check.await)
            };
            tokio::time::timeout_at(deadline, checking)
                .await
                .ok()
                .flatten()
        }));
    }

    let mut probes = Vec::with_capacity(nodes.len());
    for (node, task) in nodes.iter().zip(tasks) {
        let status = task
            .await
            .ok()
            .flatten()
            .unwrap_or(ProbeStatus::Offline(NOT_CHECKED));
        probes.push(Probe {
            node: *node,
            status,
        });
    }
    probes
}

pub(crate) async fn probe_one(
    endpoint: Endpoint,
    relays: Arc<Relays>,
    hello: Arc<Hello>,
    syncer: Arc<Syncer>,
    id: NodeId,
) -> ProbeStatus {
    let checked = tokio::time::timeout(ONE_LIMIT, check(&endpoint, &relays, &hello, id))
        .await
        .unwrap_or(Err(NO_ANSWER));
    match checked {
        Ok((status, own)) => {
            if let Some((conn, entry)) = own {
                tokio::spawn(async move {
                    syncer.offer_friends(conn.0.clone(), id).await;
                    drop((entry, conn));
                });
            }
            status
        }
        Err(reason) => ProbeStatus::Offline(reason),
    }
}

pub(crate) struct Closing(pub(crate) Connection);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close(CLOSED_NORMALLY.into(), b"bye");
    }
}

async fn check(
    endpoint: &Endpoint,
    relays: &Relays,
    hello: &Hello,
    id: NodeId,
) -> Result<(ProbeStatus, Option<(Closing, Entry)>), &'static str> {
    let (conn, entry, own) = match greeted(endpoint, relays, hello, id).await? {
        Err(refusal) if refusal.is_catch_up() => greeted(endpoint, relays, hello, id).await?,
        outcome => outcome,
    }
    .map_err(|refusal| reason(&refusal))?;

    let mut rtt = timed_ping(&conn.0, 0).await?;
    if !is_direct(&conn.0) {
        wait_until(|| is_direct(&conn.0), DIRECT_WAIT, DIRECT_POLL).await;
        if let Ok(second) = timed_ping(&conn.0, 1).await {
            rtt = second;
        }
    }
    let status = ProbeStatus::Online {
        route: current_route(&conn.0),
        rtt,
    };
    Ok((status, own.then_some((conn, entry))))
}

pub(crate) async fn greeted(
    endpoint: &Endpoint,
    relays: &Relays,
    hello: &Hello,
    id: NodeId,
) -> Result<Result<(Closing, Entry, bool), Refusal>, &'static str> {
    let address = relays.dial_address(id).await.map_err(|_| NO_ANSWER)?;
    let conn = endpoint
        .connect(address, ALPN)
        .await
        .map_err(|_| NO_ANSWER)?;
    let conn = Closing(conn);
    Ok(greet(&conn.0, hello)
        .await
        .map(|(peer, entry)| (conn, entry, peer.friend_level().is_none())))
}

async fn timed_ping(conn: &Connection, seq: u32) -> Result<Duration, &'static str> {
    let started = Instant::now();
    ping(conn, seq).await.map_err(|_| NO_ANSWER)?;
    Ok(started.elapsed())
}

fn is_direct(conn: &Connection) -> bool {
    matches!(current_route(conn), Some(Route::Direct(_)))
}

pub(crate) fn reason(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::Failed(_) | Refusal::CaughtUp { .. } | Refusal::PeerCaughtUp { .. } => {
            HELLO_FAILED
        }
        Refusal::Rejected { .. } | Refusal::RejectedByPeer => REJECTED,
        Refusal::Conflict => KEY_LOG_CONFLICT,
        Refusal::NotReissued => NOT_REISSUED,
    }
}

pub(crate) async fn wait_until(done: impl Fn() -> bool, limit: Duration, poll: Duration) -> bool {
    let end = Instant::now() + limit;
    while !done() {
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(poll).await;
    }
    true
}

#[cfg(test)]
mod tests;
