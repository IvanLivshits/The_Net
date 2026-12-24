use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use iroh::{
    Endpoint,
    endpoint::{Connection, RecvStream, SendStream},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

use super::{CLOSED, Outcome, Syncer, TIMED_OUT};
use crate::{
    error::{Error, Result},
    event::NetEvent,
    hello::Hello,
    id::NodeId,
    own::NO_PROOF,
    pair::PairCode,
    ping::PEER_TIMEOUT,
    probe::{NO_ANSWER, greeted, reason as refusal_reason},
    quorum::{self, CollectedShares, GIVEN, NOT_OWN_CALL, Request, ShareCall},
    rotation::KeyLog,
    service::SHARE_REQUEST,
    shamir::os_random,
    share::{MAX_BYTES, ShareMessage},
};

const REFUSED: u8 = 0x00;
const GAVE: u8 = 0x01;
const OTHER_SET: u8 = 0x02;

#[cfg(not(test))]
pub(crate) const APPROVAL: Duration = Duration::from_secs(120);
#[cfg(test)]
pub(crate) const APPROVAL: Duration = Duration::from_secs(2);

#[cfg(not(test))]
pub(crate) const COOLDOWN: Duration = Duration::from_secs(60);
#[cfg(test)]
pub(crate) const COOLDOWN: Duration = Duration::from_millis(1500);

pub(crate) const REQUEST_TOO_LARGE: &str = "the request is too large";
pub(crate) const REQUEST_MALFORMED: &str = "the request is not well formed";
pub(crate) const NO_SHARE: &str = "this node holds no share that it can give";
pub(crate) const HOLDS_OTHER_SET: &str = "this node holds a share of another set";
pub(crate) const NO_APPROVER: &str = "nobody can approve the request on this node";
pub(crate) const BUSY: &str = "another request waits for the person on this node";
pub(crate) const COOLING: &str = "the person did not approve a request of this peer a moment ago";
pub(crate) const NOT_APPROVED: &str = "the person did not approve the request";
pub(crate) const NOT_GIVEN: &str = "the share could not be prepared";
pub(crate) const DEVICE_REFUSED: &str = "the device did not give its share";
pub(crate) const DEVICE_HOLDS_OTHER_SET: &str = "the device holds a share of another set";
pub(crate) const ANSWER_NOT_VALID: &str = "the answer of the device is not valid";

/// The requests for the share of this node that wait for the person.
///
/// [`Node::share_requests`](crate::Node::share_requests) returns it. While this value
/// lives, each valid request comes here. Without it, the node refuses each request.
#[derive(Debug)]
pub struct ShareRequests {
    requests: mpsc::Receiver<ShareRequest>,
}

impl ShareRequests {
    /// Waits for the next request. `None` comes when the node closed, or when a later call
    /// of [`Node::share_requests`](crate::Node::share_requests) took the requests over.
    pub async fn next(&mut self) -> Option<ShareRequest> {
        self.requests.recv().await
    }
}

/// A request for the share of this node, signed by the current root key of its person.
///
/// The share lets the machine that asks restore the next root key. So only the person
/// approves it, and only for an operation that they started themselves. Dropping the
/// request rejects it.
///
/// At most one request waits for the person at a time: the node refuses each other
/// request in that time. After a rejection, or after 2 minutes without an answer, the node
/// refuses each request of the same peer for 60 seconds.
#[derive(Debug)]
pub struct ShareRequest {
    peer: NodeId,
    code: PairCode,
    answer: oneshot::Sender<()>,
}

impl ShareRequest {
    /// The node that asks: the machine that holds the root keys.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The 6 digits that the machine that asks also shows.
    pub fn code(&self) -> PairCode {
        self.code
    }

    /// Gives the share to the node that asks. Returns `false` if the answer came too late:
    /// the node waits 2 minutes for the person, and then it gives nothing.
    pub fn approve(self) -> bool {
        self.answer.send(()).is_ok()
    }

    /// Gives nothing.
    pub fn reject(self) {}
}

#[derive(Debug, Default)]
struct Desk {
    sender: Option<mpsc::Sender<ShareRequest>>,
    waiting: bool,
    turned_away: Vec<(NodeId, Instant)>,
}

#[derive(Debug, Default)]
pub(crate) struct Approver(Mutex<Desk>);

impl Approver {
    fn desk(&self) -> MutexGuard<'_, Desk> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn listen(&self) -> ShareRequests {
        let (sender, requests) = mpsc::channel(1);
        self.desk().sender = Some(sender);
        ShareRequests { requests }
    }

    fn ask(&self, peer: NodeId, code: PairCode) -> Outcome<oneshot::Receiver<()>> {
        let mut desk = self.desk();
        let now = Instant::now();
        desk.turned_away
            .retain(|(_, at)| now.duration_since(*at) < COOLDOWN);
        if desk.waiting {
            return Err(BUSY);
        }
        if desk.turned_away.iter().any(|(node, _)| *node == peer) {
            return Err(COOLING);
        }
        let (answer, approved) = oneshot::channel();
        desk.sender
            .as_ref()
            .ok_or(NO_APPROVER)?
            .try_send(ShareRequest { peer, code, answer })
            .map_err(|_| NO_APPROVER)?;
        desk.waiting = true;
        Ok(approved)
    }

    fn answered(&self, peer: NodeId, approved: bool) {
        let mut desk = self.desk();
        desk.waiting = false;
        if !approved {
            desk.turned_away.push((peer, Instant::now()));
        }
    }
}

enum Held {
    Share(Box<ShareMessage>),
    OtherSet(u32),
}

fn held(request: &Request, log: &KeyLog, own: NodeId, path: &Path) -> Outcome<Held> {
    let stored = ShareMessage::load(path).ok().flatten().ok_or(NO_SHARE)?;
    if stored.node() != own || stored.verify(log).is_err() {
        return Err(NO_SHARE);
    }
    if stored.set() != request.set() {
        return Ok(Held::OtherSet(stored.set()));
    }
    Ok(Held::Share(Box::new(stored)))
}

fn lend(stored: &ShareMessage, request: &Request, own: &SigningKey) -> Outcome<[u8; GIVEN]> {
    let share = stored.open(own).map_err(|_| NO_SHARE)?;
    quorum::give(&share, stored.node(), request, os_random).map_err(|_| NOT_GIVEN)
}

fn reason(error: Error) -> &'static str {
    match error {
        Error::InvalidShareRequest(reason) => reason,
        _ => REQUEST_MALFORMED,
    }
}

impl Syncer {
    pub(crate) async fn answer_share_request(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
    ) {
        let (answer, event) = match self.lent(&mut recv, peer).await {
            Ok((given, root_seq, set)) => {
                let mut answer = vec![GAVE];
                answer.extend_from_slice(&given);
                let event = NetEvent::ShareGiven {
                    to: peer,
                    root_seq,
                    set,
                };
                (answer, event)
            }
            Err((reason, other)) => {
                let answer = match other {
                    Some(set) => [&[OTHER_SET][..], &set.to_be_bytes()].concat(),
                    None => vec![REFUSED],
                };
                (answer, NetEvent::ShareSyncFailed { peer, reason })
            }
        };
        let reply = async {
            send.write_all(&answer).await.ok()?;
            send.finish().ok()
        };
        let sent = tokio::time::timeout(PEER_TIMEOUT, reply).await;
        let event = match (sent, event) {
            (Ok(Some(())), event) => event,
            (_, NetEvent::ShareGiven { .. }) => NetEvent::ShareSyncFailed {
                peer,
                reason: CLOSED,
            },
            (_, event) => event,
        };
        let _ = self.events.send(event);
    }

    async fn lent(
        &self,
        recv: &mut RecvStream,
        peer: NodeId,
    ) -> std::result::Result<([u8; GIVEN], u32, u32), (&'static str, Option<u32>)> {
        let plain = |reason: &'static str| (reason, None);
        let request = tokio::time::timeout(PEER_TIMEOUT, read_request(recv))
            .await
            .unwrap_or(Err(TIMED_OUT))
            .map_err(plain)?;

        let proof = self.own.proof().ok_or(plain(NO_PROOF))?;
        request
            .verify(proof.log(), peer)
            .map_err(|error| plain(reason(error)))?;
        let path = self.own.files().share.clone().ok_or(plain(NO_SHARE))?;
        let own = self.own.node();
        let (asked, log) = (request.clone(), proof.clone());
        let stored = tokio::task::spawn_blocking(move || held(&asked, log.log(), own, &path))
            .await
            .map_err(|_| plain(NOT_GIVEN))?
            .map_err(plain)?;
        let stored = match stored {
            Held::Share(stored) => stored,
            Held::OtherSet(set) => return Err((HOLDS_OTHER_SET, Some(set))),
        };

        let approved = self.approver.ask(peer, request.code()).map_err(plain)?;
        let approved = matches!(tokio::time::timeout(APPROVAL, approved).await, Ok(Ok(())));
        self.approver.answered(peer, approved);
        if !approved {
            return Err(plain(NOT_APPROVED));
        }

        let secret = self.endpoint.secret_key().clone();
        let numbers = (request.root_seq(), request.set());
        let given =
            tokio::task::spawn_blocking(move || lend(&stored, &request, secret.as_signing_key()))
                .await
                .map_err(|_| plain(NOT_GIVEN))?
                .map_err(plain)?;
        Ok((given, numbers.0, numbers.1))
    }

    pub(crate) async fn collect(
        self: &Arc<Self>,
        hello: &Arc<Hello>,
        call: &ShareCall,
        limit: Duration,
    ) -> Result<CollectedShares> {
        let own = self.own.node();
        if call.request.requester() != own {
            return Err(Error::InvalidShareRequest(NOT_OWN_CALL));
        }
        let need = call.need();
        let bytes = Arc::new(call.request.to_bytes());
        let mut asking = JoinSet::new();
        for (device, x) in call.devices.iter().copied() {
            let (syncer, hello, bytes) = (self.clone(), hello.clone(), bytes.clone());
            asking.spawn(async move {
                let answer = ask(&syncer, &hello, device, &bytes).await;
                (device, x, answer)
            });
        }

        let mut collected = CollectedShares {
            root_seq: call.request.root_seq(),
            set: call.request.set(),
            shares: Vec::new(),
            from: Vec::new(),
        };
        let secret = self.endpoint.secret_key().clone();
        let deadline = tokio::time::Instant::now() + limit;
        while collected.shares.len() < need {
            let Ok(Some(joined)) = tokio::time::timeout_at(deadline, asking.join_next()).await
            else {
                break;
            };
            let Ok((device, x, answer)) = joined else {
                continue;
            };
            let taken = answer.and_then(|answer| {
                quorum::taken(&answer, device, x, call, secret.as_signing_key())
                    .map_err(|_| ANSWER_NOT_VALID)
            });
            match taken {
                Ok(share) => {
                    collected.shares.push(share);
                    collected.from.push(device);
                }
                Err(reason) => {
                    let _ = self.events.send(NetEvent::ShareSyncFailed {
                        peer: device,
                        reason,
                    });
                }
            }
        }
        asking.shutdown().await;
        if collected.shares.len() < need {
            return Err(Error::TooFewShares {
                have: collected.shares.len(),
                need,
            });
        }
        Ok(collected)
    }
}

async fn read_request(recv: &mut RecvStream) -> Outcome<Request> {
    let mut length = [0u8; 2];
    recv.read_exact(&mut length).await.map_err(|_| CLOSED)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length > MAX_BYTES {
        return Err(REQUEST_TOO_LARGE);
    }
    let mut bytes = vec![0u8; length];
    recv.read_exact(&mut bytes).await.map_err(|_| CLOSED)?;
    if !matches!(recv.read_to_end(0).await, Ok(rest) if rest.is_empty()) {
        return Err(REQUEST_MALFORMED);
    }
    Request::from_bytes(&bytes).map_err(reason)
}

async fn ask(
    syncer: &Arc<Syncer>,
    hello: &Hello,
    device: NodeId,
    request: &[u8],
) -> Outcome<[u8; GIVEN]> {
    let endpoint: &Endpoint = &syncer.endpoint;
    let connecting = async {
        match greeted(endpoint, &syncer.relays, hello, device).await? {
            Err(refusal) if refusal.is_catch_up() => {
                greeted(endpoint, &syncer.relays, hello, device).await
            }
            outcome => Ok(outcome),
        }
    };
    let (conn, _entry, _own) = tokio::time::timeout(crate::probe::ONE_LIMIT, connecting)
        .await
        .unwrap_or(Err(NO_ANSWER))?
        .map_err(|refusal| refusal_reason(&refusal))?;
    syncer.clone().offer_share(conn.0.clone(), device).await;
    exchange(&conn.0, request).await
}

async fn exchange(conn: &Connection, request: &[u8]) -> Outcome<[u8; GIVEN]> {
    let sending = async {
        let (mut send, recv) = conn.open_bi().await.map_err(|_| CLOSED)?;
        let mut frame = vec![SHARE_REQUEST];
        let length = u16::try_from(request.len()).map_err(|_| REQUEST_TOO_LARGE)?;
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(request);
        send.write_all(&frame).await.map_err(|_| CLOSED)?;
        send.finish().map_err(|_| CLOSED)?;
        Outcome::Ok(recv)
    };
    let mut recv = tokio::time::timeout(PEER_TIMEOUT, sending)
        .await
        .map_err(|_| TIMED_OUT)??;

    let answering = async {
        let mut status = [0u8; 1];
        recv.read_exact(&mut status).await.map_err(|_| CLOSED)?;
        match status[0] {
            GAVE => {
                let mut given = [0u8; GIVEN];
                recv.read_exact(&mut given).await.map_err(|_| CLOSED)?;
                Ok(given)
            }
            OTHER_SET => Err(DEVICE_HOLDS_OTHER_SET),
            _ => Err(DEVICE_REFUSED),
        }
    };
    tokio::time::timeout(APPROVAL + PEER_TIMEOUT, answering)
        .await
        .map_err(|_| TIMED_OUT)?
}
