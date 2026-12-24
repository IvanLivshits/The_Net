use std::{future::Future, sync::Arc, time::Duration};

use iroh::endpoint::{
    Connection, ConnectionError, ReadExactError, ReadToEndError, RecvStream, SendStream,
};

use tokio::sync::mpsc;

use crate::{
    access::{Kin, NO_PROOF, admit},
    device_cert::{DeviceCert, DeviceRole},
    device_proof::DeviceProof,
    event::Direction,
    friend::book::FriendBook,
    id::NodeId,
    own::{Origin, Own},
    peer::Peer,
    person::PersonId,
    ping::PEER_TIMEOUT,
    registry::{Entry, REVOKED, Registry},
    revocation,
    rotation::{KeyLog, MAX_ROTATIONS, RotationRecord},
};

pub(crate) const ALPN: &[u8] = b"thenet/0";
pub(crate) const CLOSED_NORMALLY: u32 = 0;
pub(crate) const CLOSED_AFTER_HELLO_FAILED: u32 = 1;
pub(crate) const CLOSED_AFTER_REJECTION: u32 = 2;
pub(crate) const CLOSED_AFTER_CONFLICT: u32 = 3;
pub(crate) const CLOSED_AFTER_CATCH_UP: u32 = 4;

const VERSION: u8 = 0x02;
const NO_HEAD: u8 = 0x00;
const HAS_HEAD: u8 = 0x01;
const NOT_REISSUED: u8 = 0x00;
const REISSUED: u8 = 0x01;
const READY: u8 = 0x01;
const MAX_CERT: usize = 8 * 1024;
const MAX_RECORD: usize = 8 * 1024;
const REVOKED_MARK: [u8; 2] = [0xff, 0xff];
const HANDOVER: Duration = Duration::from_secs(3);
const HANDED_BUFFER: usize = 4;

pub(crate) type Handed = mpsc::Receiver<(NodeId, Vec<u8>)>;

pub(crate) const NO_HELLO: &str = "the peer sent no hello in time";
pub(crate) const CLOSED: &str = "the peer closed the connection during the hello";
pub(crate) const UNKNOWN_VERSION: &str = "the version of the hello is not known";
pub(crate) const MALFORMED: &str = "the hello is not well formed";
pub(crate) const TOO_LARGE: &str = "the certificate is larger than 8 KiB";
pub(crate) const NOT_A_CERT: &str = "the certificate is not a device certificate";
pub(crate) const NOT_VALID: &str = "the certificate is not valid";
pub(crate) const FOREIGN: &str = "the certificate is for another node";
const NOT_CHECKED: &str = "the certificate could not be checked";
pub(crate) const RECORD_TOO_LARGE: &str = "a rotation record is larger than 8 KiB";
pub(crate) const NOT_RECORDS: &str = "the rotation records are not well formed";
pub(crate) const NOT_CONTINUED: &str =
    "the rotation records do not continue the key log of this node";
pub(crate) const PEER_NOT_REISSUED: &str = "the peer has an older key log and the rotation bundle has no certificate for it; \
     if it is your device, pair it again";
pub(crate) const NOT_FINISHED: &str = "the hello did not finish after a catch-up";

type Outcome<T> = Result<T, &'static str>;

#[derive(Debug)]
pub(crate) struct Hello {
    own: Arc<Own>,
    registry: Arc<Registry>,
    friends: Arc<FriendBook>,
    handed: mpsc::Sender<(NodeId, Vec<u8>)>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Failed(&'static str),
    Rejected {
        person: Option<PersonId>,
        reason: &'static str,
    },
    RejectedByPeer,
    Conflict,
    CaughtUp {
        root_seq: u32,
    },
    PeerCaughtUp {
        root_seq: u32,
    },
    NotReissued,
}

impl Refusal {
    pub(crate) fn is_catch_up(&self) -> bool {
        matches!(self, Self::CaughtUp { .. } | Self::PeerCaughtUp { .. })
    }
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Self {
        Self::Failed(reason)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Head {
    person: PersonId,
    root_seq: u32,
    tip: [u8; 32],
}

impl Head {
    pub(crate) fn of(log: &KeyLog) -> Self {
        Self {
            person: log.person_id(),
            root_seq: log.root_seq(),
            tip: log.tip(),
        }
    }
}

pub(crate) fn head_frame(head: Option<&Head>) -> Vec<u8> {
    let Some(head) = head else {
        return vec![VERSION, NO_HEAD];
    };
    let mut bytes = Vec::with_capacity(2 + 32 + 4 + 32);
    bytes.push(VERSION);
    bytes.push(HAS_HEAD);
    bytes.extend_from_slice(head.person.as_bytes());
    bytes.extend_from_slice(&head.root_seq.to_be_bytes());
    bytes.extend_from_slice(&head.tip);
    bytes
}

pub(crate) fn cert_frame(cert: &DeviceCert) -> Vec<u8> {
    let mut bytes = Vec::new();
    cert.write_framed(&mut bytes);
    bytes
}

pub(crate) fn records_frame(records: &[RotationRecord]) -> Outcome<Vec<u8>> {
    let mut bytes = vec![u8::try_from(records.len()).map_err(|_| NOT_RECORDS)?];
    for record in records {
        record.write_framed(&mut bytes);
    }
    Ok(bytes)
}

pub(crate) fn reissued_frame(cert: Option<&DeviceCert>) -> Vec<u8> {
    match cert {
        Some(cert) => [&[REISSUED][..], &cert_frame(cert)].concat(),
        None => vec![NOT_REISSUED],
    }
}

#[cfg(test)]
pub(crate) fn frame(proof: Option<&DeviceProof>) -> Vec<u8> {
    let Some(proof) = proof else {
        return head_frame(None);
    };
    [
        head_frame(Some(&Head::of(proof.log()))),
        cert_frame(proof.cert()),
    ]
    .concat()
}

pub(crate) type Admitted = (Peer, Entry);

struct Streams<'a> {
    conn: &'a Connection,
    send: SendStream,
    recv: RecvStream,
    remote: NodeId,
    direction: Direction,
}

impl Hello {
    pub(crate) fn new(
        own: Arc<Own>,
        registry: Arc<Registry>,
        friends: Arc<FriendBook>,
    ) -> (Self, Handed) {
        let (handed, lists) = mpsc::channel(HANDED_BUFFER);
        let hello = Self {
            own,
            registry,
            friends,
            handed,
        };
        (hello, lists)
    }

    fn revokes(&self, remote: &NodeId, mine: Option<&Head>, theirs: Option<&Head>) -> Option<bool> {
        self.registry
            .revokes(remote)
            .then(|| mine.is_some() && mine == theirs)
    }

    #[cfg(test)]
    pub(crate) fn of(node: NodeId, proof: Option<DeviceProof>) -> Self {
        let own = Own::new(node, proof, None, crate::own::Files::default());
        Self::new(Arc::new(own), Arc::default(), Arc::default()).0
    }

    fn admitted(&self, streams: &Streams<'_>, peer: &Peer) -> Result<Entry, Refusal> {
        let person = peer.person();
        self.registry
            .enter(
                streams.conn,
                peer.node(),
                person,
                streams.direction,
                peer.friend_level().is_some(),
                peer.proof()
                    .is_some_and(|proof| *proof.cert().role() == DeviceRole::Full),
            )
            .ok_or(Refusal::Rejected {
                person,
                reason: REVOKED,
            })
    }

    async fn proceed(
        &self,
        mut streams: Streams<'_>,
        proof: Option<Arc<DeviceProof>>,
        theirs: Option<Head>,
    ) -> Result<Admitted, Refusal> {
        let rejected = |reason| Refusal::Rejected {
            person: theirs.map(|head| head.person),
            reason,
        };
        let mine = proof.as_deref().map(|proof| Head::of(proof.log()));
        match (
            self.revokes(&streams.remote, mine.as_ref(), theirs.as_ref()),
            &proof,
        ) {
            (Some(true), Some(proof)) => return self.dismiss(streams, proof).await,
            (Some(_), _) => return Err(rejected(REVOKED)),
            (None, _) => {}
        }
        let (proof, theirs) = match (proof, theirs) {
            (None, None) => {
                finish(&mut streams.send)?;
                end(&mut streams.recv).await?;
                let peer = Peer::new(streams.remote, None);
                let entry = self.admitted(&streams, &peer)?;
                return Ok((peer, entry));
            }
            (None, Some(_)) => {
                finish(&mut streams.send)?;
                return Err(match array::<1>(&mut streams.recv).await {
                    Err(CLOSED) => CLOSED.into(),
                    _ => MALFORMED.into(),
                });
            }
            (Some(_), None) => return Err(rejected(NO_PROOF)),
            (Some(proof), Some(theirs)) => (proof, theirs),
        };

        let mine = Head::of(proof.log());
        let kin = admit(Some(mine.person), Some(theirs.person), |person| {
            self.friends.level_of(person)
        })
        .map_err(rejected)?;
        if let Kin::Friend(level) = kin {
            return self.meet(streams, &proof, theirs, level).await;
        }
        if mine.root_seq > theirs.root_seq {
            self.lead(streams, &proof, theirs).await
        } else if mine.root_seq < theirs.root_seq {
            self.lag(streams, &proof, theirs).await
        } else if mine.tip == theirs.tip {
            self.show(streams, proof).await
        } else {
            Err(Refusal::Conflict)
        }
    }

    async fn show(
        &self,
        mut streams: Streams<'_>,
        proof: Arc<DeviceProof>,
    ) -> Result<Admitted, Refusal> {
        let own = cert_frame(proof.cert());
        if streams.direction == Direction::Outgoing {
            write(&mut streams.send, &own).await?;
            finish(&mut streams.send)?;
        }

        let Some(bytes) = shown(&mut streams.recv).await? else {
            return self.dismissed(streams, &own).await;
        };
        end(&mut streams.recv).await?;
        let (remote, log) = (streams.remote, proof.clone());
        let cert = tokio::task::spawn_blocking(move || check(&bytes, remote, log.log()))
            .await
            .map_err(|_| NOT_CHECKED)??;
        let peer = Peer::new(remote, Some(DeviceProof::new(proof.log().clone(), cert)));
        let entry = self.admitted(&streams, &peer)?;

        if streams.direction == Direction::Incoming {
            write(&mut streams.send, &own).await?;
            finish(&mut streams.send)?;
        }
        Ok((peer, entry))
    }

    async fn dismiss(
        &self,
        mut streams: Streams<'_>,
        proof: &Arc<DeviceProof>,
    ) -> Result<Admitted, Refusal> {
        let rejected = Refusal::Rejected {
            person: Some(proof.cert().person_id()),
            reason: REVOKED,
        };
        let Some(list) = self.registry.list() else {
            return Err(rejected);
        };
        let handing = async {
            if streams.direction == Direction::Outgoing {
                write(&mut streams.send, &REVOKED_MARK).await?;
            }
            let bytes = part(&mut streams.recv, MAX_CERT, TOO_LARGE).await?;
            end(&mut streams.recv).await?;
            let (remote, log) = (streams.remote, proof.clone());
            tokio::task::spawn_blocking(move || check(&bytes, remote, log.log()))
                .await
                .map_err(|_| NOT_CHECKED)??;

            if streams.direction == Direction::Incoming {
                write(&mut streams.send, &REVOKED_MARK).await?;
            }
            let list = list.to_canonical_bytes();
            let length = u32::try_from(list.len()).map_err(|_| MALFORMED)?;
            write(&mut streams.send, &length.to_be_bytes()).await?;
            write(&mut streams.send, &list).await?;
            finish(&mut streams.send)?;
            let _ = streams.send.stopped().await;
            Ok::<(), &'static str>(())
        };
        let _ = tokio::time::timeout(HANDOVER, handing).await;
        Err(rejected)
    }

    async fn dismissed(&self, mut streams: Streams<'_>, own: &[u8]) -> Result<Admitted, Refusal> {
        if streams.direction == Direction::Incoming {
            write(&mut streams.send, own).await?;
            finish(&mut streams.send)?;
        }
        let length = u32::from_be_bytes(array(&mut streams.recv).await?);
        if u64::from(length) > revocation::MAX_BYTES {
            return Err(MALFORMED.into());
        }
        let length = usize::try_from(length).map_err(|_| MALFORMED)?;
        let mut list = vec![0u8; length];
        streams
            .recv
            .read_exact(&mut list)
            .await
            .map_err(cut_short)?;
        end(&mut streams.recv).await?;
        let _ = self.handed.try_send((streams.remote, list));
        Err(Refusal::RejectedByPeer)
    }

    async fn lead(
        &self,
        mut streams: Streams<'_>,
        proof: &Arc<DeviceProof>,
        theirs: Head,
    ) -> Result<Admitted, Refusal> {
        let log = proof.log();
        let continued = log
            .prefix(theirs.root_seq)
            .is_some_and(|older| older.tip() == theirs.tip);
        if !continued {
            return Err(Refusal::Conflict);
        }
        write(
            &mut streams.send,
            &records_frame(log.after(theirs.root_seq))?,
        )
        .await?;

        let [ready] = array(&mut streams.recv).await?;
        if ready != READY {
            return Err(MALFORMED.into());
        }
        end(&mut streams.recv).await?;

        let remote = streams.remote;
        let bundle = self.own.bundle().filter(|bundle| bundle.log() == log);
        let cert = bundle.as_ref().and_then(|bundle| bundle.cert_for(remote));
        write(&mut streams.send, &reissued_frame(cert)).await?;
        finish(&mut streams.send)?;
        if !caught_up(&streams.conn.closed().await) {
            return Err(CLOSED.into());
        }
        Err(match cert {
            Some(_) => Refusal::PeerCaughtUp {
                root_seq: log.root_seq(),
            },
            None => Refusal::Rejected {
                person: Some(theirs.person),
                reason: PEER_NOT_REISSUED,
            },
        })
    }

    async fn lag(
        &self,
        mut streams: Streams<'_>,
        proof: &Arc<DeviceProof>,
        theirs: Head,
    ) -> Result<Admitted, Refusal> {
        let missing = theirs.root_seq - proof.log().root_seq();
        let records = records(&mut streams.recv, missing).await?;
        let older = proof.clone();
        let log = tokio::task::spawn_blocking(move || older.log().extended(records))
            .await
            .map_err(|_| NOT_CHECKED)?
            .ok()
            .filter(|log| Head::of(log) == theirs)
            .ok_or(NOT_CONTINUED)?;

        write(&mut streams.send, &[READY]).await?;
        finish(&mut streams.send)?;

        let [reissued] = array(&mut streams.recv).await?;
        let bytes = match reissued {
            NOT_REISSUED => {
                end(&mut streams.recv).await?;
                return Err(Refusal::NotReissued);
            }
            REISSUED => part(&mut streams.recv, MAX_CERT, TOO_LARGE).await?,
            _ => return Err(MALFORMED.into()),
        };
        end(&mut streams.recv).await?;

        let (own, root_seq) = (self.own.node(), log.root_seq());
        let new = tokio::task::spawn_blocking(move || {
            check(&bytes, own, &log).map(|cert| DeviceProof::new(log, cert))
        })
        .await
        .map_err(|_| NOT_CHECKED)??;
        self.own.adopt(new, Origin::Peer).await?;
        Err(Refusal::CaughtUp { root_seq })
    }
}

pub(crate) async fn greet(conn: &Connection, own: &Hello) -> Result<Admitted, Refusal> {
    let outcome = within(async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| CLOSED)?;
        let proof = own.own.proof();
        let mine = proof.as_deref().map(|proof| Head::of(proof.log()));
        write(&mut send, &head_frame(mine.as_ref())).await?;
        let theirs = head(&mut recv).await?;
        let streams = Streams {
            conn,
            send,
            recv,
            remote: NodeId::new(conn.remote_id()),
            direction: Direction::Outgoing,
        };
        own.proceed(streams, proof, theirs).await
    })
    .await;
    settle(conn, outcome.map_err(|refusal| heard(conn, refusal)))
}

pub(crate) async fn answer(conn: &Connection, own: &Hello) -> Result<Admitted, Refusal> {
    let outcome = within(async {
        let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| CLOSED)?;
        let theirs = head(&mut recv).await?;
        let person = theirs.map(|head| head.person);
        let rejected = |reason| Refusal::Rejected { person, reason };
        admit(own.own.person(), person, |person| {
            own.friends.level_of(person)
        })
        .map_err(rejected)?;
        let proof = own.own.proof();
        let mine = proof.as_deref().map(|proof| Head::of(proof.log()));
        let remote = NodeId::new(conn.remote_id());
        if own.revokes(&remote, mine.as_ref(), theirs.as_ref()) == Some(false) {
            return Err(rejected(REVOKED));
        }
        write(&mut send, &head_frame(mine.as_ref())).await?;
        let streams = Streams {
            conn,
            send,
            recv,
            remote: NodeId::new(conn.remote_id()),
            direction: Direction::Incoming,
        };
        own.proceed(streams, proof, theirs).await
    })
    .await;
    settle(conn, outcome.map_err(|refusal| heard(conn, refusal)))
}

async fn within(
    exchange: impl Future<Output = Result<Admitted, Refusal>>,
) -> Result<Admitted, Refusal> {
    tokio::time::timeout(PEER_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(Refusal::Failed(NO_HELLO)))
}

fn closed_with(reason: Option<&ConnectionError>, code: u32) -> bool {
    matches!(
        reason,
        Some(ConnectionError::ApplicationClosed(close)) if close.error_code == code.into()
    )
}

pub(crate) fn rejected_by_peer(conn: &Connection) -> bool {
    closed_with(conn.close_reason().as_ref(), CLOSED_AFTER_REJECTION)
}

fn caught_up(reason: &ConnectionError) -> bool {
    closed_with(Some(reason), CLOSED_AFTER_CATCH_UP)
}

fn heard(conn: &Connection, refusal: Refusal) -> Refusal {
    if refusal != Refusal::Failed(CLOSED) {
        return refusal;
    }
    let reason = conn.close_reason();
    if closed_with(reason.as_ref(), CLOSED_AFTER_REJECTION) {
        Refusal::RejectedByPeer
    } else if closed_with(reason.as_ref(), CLOSED_AFTER_CONFLICT) {
        Refusal::Conflict
    } else {
        refusal
    }
}

fn settle(conn: &Connection, outcome: Result<Admitted, Refusal>) -> Result<Admitted, Refusal> {
    let code = match &outcome {
        Ok(_) | Err(Refusal::RejectedByPeer | Refusal::PeerCaughtUp { .. }) => return outcome,
        Err(Refusal::Failed(_)) => CLOSED_AFTER_HELLO_FAILED,
        Err(Refusal::Rejected { .. }) => CLOSED_AFTER_REJECTION,
        Err(Refusal::Conflict) => CLOSED_AFTER_CONFLICT,
        Err(Refusal::CaughtUp { .. } | Refusal::NotReissued) => CLOSED_AFTER_CATCH_UP,
    };
    conn.close(code.into(), b"hello");
    outcome
}

async fn write(send: &mut SendStream, frame: &[u8]) -> Outcome<()> {
    send.write_all(frame).await.map_err(|_| CLOSED)
}

fn finish(send: &mut SendStream) -> Outcome<()> {
    send.finish().map_err(|_| CLOSED)
}

async fn head(recv: &mut RecvStream) -> Outcome<Option<Head>> {
    let [version, kind] = array(recv).await?;
    if version != VERSION {
        return Err(UNKNOWN_VERSION);
    }
    match kind {
        NO_HEAD => Ok(None),
        HAS_HEAD => Ok(Some(Head {
            person: PersonId::from_bytes(array(recv).await?),
            root_seq: u32::from_be_bytes(array(recv).await?),
            tip: array(recv).await?,
        })),
        _ => Err(MALFORMED),
    }
}

async fn part(recv: &mut RecvStream, limit: usize, too_large: &'static str) -> Outcome<Vec<u8>> {
    let length = usize::from(u16::from_be_bytes(array(recv).await?));
    if length > limit {
        return Err(too_large);
    }
    let mut bytes = vec![0u8; length];
    recv.read_exact(&mut bytes).await.map_err(cut_short)?;
    Ok(bytes)
}

async fn shown(recv: &mut RecvStream) -> Outcome<Option<Vec<u8>>> {
    let length = array(recv).await?;
    if length == REVOKED_MARK {
        return Ok(None);
    }
    let length = usize::from(u16::from_be_bytes(length));
    if length > MAX_CERT {
        return Err(TOO_LARGE);
    }
    let mut bytes = vec![0u8; length];
    recv.read_exact(&mut bytes).await.map_err(cut_short)?;
    Ok(Some(bytes))
}

async fn records(recv: &mut RecvStream, missing: u32) -> Outcome<Vec<RotationRecord>> {
    let [count] = array(recv).await?;
    if u32::from(count) != missing || usize::from(count) > MAX_ROTATIONS {
        return Err(NOT_RECORDS);
    }
    let mut records = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let bytes = part(recv, MAX_RECORD, RECORD_TOO_LARGE).await?;
        records.push(RotationRecord::from_canonical_bytes(&bytes).map_err(|_| NOT_RECORDS)?);
    }
    Ok(records)
}

async fn end(recv: &mut RecvStream) -> Outcome<()> {
    match recv.read_to_end(0).await {
        Ok(_) => Ok(()),
        Err(ReadToEndError::TooLong) => Err(MALFORMED),
        Err(ReadToEndError::Read(_)) => Err(CLOSED),
    }
}

async fn array<const N: usize>(recv: &mut RecvStream) -> Outcome<[u8; N]> {
    let mut bytes = [0u8; N];
    recv.read_exact(&mut bytes).await.map_err(cut_short)?;
    Ok(bytes)
}

fn cut_short(error: ReadExactError) -> &'static str {
    match error {
        ReadExactError::FinishedEarly(_) => MALFORMED,
        ReadExactError::ReadError(_) => CLOSED,
    }
}

fn check(bytes: &[u8], node: NodeId, log: &KeyLog) -> Outcome<DeviceCert> {
    let cert = DeviceCert::from_canonical_bytes(bytes).map_err(|_| NOT_A_CERT)?;
    if cert.node() != node {
        return Err(FOREIGN);
    }
    cert.verify(log).map_err(|_| NOT_VALID)?;
    Ok(cert)
}

pub(crate) mod friend;

#[cfg(test)]
mod tests;
