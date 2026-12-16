use std::{future::Future, sync::Arc, time::Duration};

use iroh::endpoint::{
    Connection, ConnectionError, ReadExactError, ReadToEndError, RecvStream, SendStream,
};

use tokio::sync::mpsc;

use crate::{
    access::{NO_PROOF, admit},
    device_cert::DeviceCert,
    device_proof::DeviceProof,
    event::Direction,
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
    let cert = cert.to_canonical_bytes();
    let mut bytes = Vec::with_capacity(2 + cert.len());
    bytes.extend_from_slice(&(cert.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&cert);
    bytes
}

pub(crate) fn records_frame(records: &[RotationRecord]) -> Vec<u8> {
    let mut bytes = vec![records.len() as u8];
    for record in records {
        let record = record.to_canonical_bytes();
        bytes.extend_from_slice(&(record.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&record);
    }
    bytes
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
    pub(crate) fn new(own: Arc<Own>, registry: Arc<Registry>) -> (Self, Handed) {
        let (handed, lists) = mpsc::channel(HANDED_BUFFER);
        let hello = Self {
            own,
            registry,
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
        Self::new(Arc::new(own), Arc::default()).0
    }

    fn admitted(&self, streams: &Streams<'_>, peer: &Peer) -> Result<Entry, Refusal> {
        let person = peer.person();
        self.registry
            .enter(streams.conn, peer.node(), person, streams.direction)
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
        admit(Some(mine.person), Some(theirs.person)).map_err(rejected)?;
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
            write(&mut streams.send, &(list.len() as u32).to_be_bytes()).await?;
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
        let length = u32::from_be_bytes(array(&mut streams.recv).await?) as usize;
        if length > revocation::MAX_BYTES as usize {
            return Err(MALFORMED.into());
        }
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
            &records_frame(log.after(theirs.root_seq)),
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
        admit(own.own.person(), person).map_err(rejected)?;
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

#[cfg(test)]
mod tests {
    use std::{
        fs::{read, write},
        time::{Duration, Instant},
    };

    use iroh::{
        SecretKey,
        endpoint::{Connection, ConnectionError, RecvStream, SendStream},
    };

    use super::{
        ALPN, CLOSED, FOREIGN, Head, Hello, MALFORMED, NO_HELLO, NOT_A_CERT, NOT_CONTINUED,
        NOT_RECORDS, NOT_VALID, PEER_NOT_REISSUED, READY, RECORD_TOO_LARGE, Refusal, TOO_LARGE,
        UNKNOWN_VERSION, cert_frame, check, frame, greet, head_frame, records_frame,
        reissued_frame,
    };
    use crate::{
        access::{ANOTHER_PERSON, Access, NO_PROOF},
        bundle::RotationBundle,
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::{
            DeviceProof,
            testing::{
                ROTATED, bundle_with, cert_with, list_with, proof_after_rotation, proof_for,
                proof_of, proof_with, rotated,
            },
        },
        error::Error,
        event::{Direction, Events, NetEvent},
        fs::testing::TempDir,
        id::NodeId,
        identity::Identity,
        node::{Node, bind_local},
        own::PROOF_NOT_STORED,
        person::PersonId,
        ping::ping,
        registry::REVOKED,
        revocation::RevocationList,
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;

    fn person(seed: u8) -> PersonId {
        proof_of(seed, Identity::generate().id()).log().person_id()
    }

    async fn node(directory: &LocalDirectory, person: Option<u8>) -> Node {
        let identity = Identity::generate();
        let proof = person.map(|seed| proof_of(seed, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    async fn pair(dialer: Option<u8>, listener: Option<u8>) -> (Node, Node) {
        let directory = LocalDirectory::new();
        (
            node(&directory, dialer).await,
            node(&directory, listener).await,
        )
    }

    async fn hello_event(events: &mut Events) -> NetEvent {
        let waiting = async {
            loop {
                match events.next().await {
                    Some(
                        event @ (NetEvent::PeerIdentified { .. }
                        | NetEvent::HelloFailed { .. }
                        | NetEvent::PeerRejected { .. }
                        | NetEvent::RejectedByPeer { .. }
                        | NetEvent::KeyLogConflict { .. }
                        | NetEvent::CaughtUp { .. }
                        | NetEvent::PeerCaughtUp { .. }
                        | NetEvent::NotReissued { .. }),
                    ) => return event,
                    Some(_) => continue,
                    None => panic!("the node closed"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(8), waiting)
            .await
            .expect("no hello event within 8 s")
    }

    async fn sees(dialer: Option<u8>, listener: Option<u8>) {
        let (dialing, listening) = pair(dialer, listener).await;
        let mut events = listening.events();

        let mut conn = dialing.dial(listening.id()).await.unwrap();

        assert_eq!(conn.peer().node(), listening.id());
        assert_eq!(conn.peer().person(), listener.map(person));
        assert_eq!(conn.peer().proof(), listening.proof().as_ref());
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerIdentified {
                peer: dialing.id(),
                person: dialer.map(person),
                direction: Direction::Incoming
            }
        );
        conn.ping().await.unwrap();
        drop(conn);
        dialing.close().await;
        listening.close().await;
        while let Some(event) = events.next().await {
            assert!(!matches!(event, NetEvent::PeerRejected { .. }), "{event:?}");
        }
    }

    #[test]
    fn a_head_is_the_version_the_kind_the_person_the_number_and_the_tip() {
        let (log, _) = rotated(ALICE, &[ROTATED]);
        let head = head_frame(Some(&Head::of(&log)));

        assert_eq!(head_frame(None), [0x02, 0x00]);
        assert_eq!(head.len(), 70);
        assert_eq!(head[..2], [0x02, 0x01]);
        assert_eq!(head[2..34], *log.person_id().as_bytes());
        assert_eq!(head[34..38], 1u32.to_be_bytes());
        assert_eq!(head[38..], log.tip());
    }

    #[test]
    fn the_frames_of_a_certificate_and_of_records_put_a_length_before_each_part() {
        let node = Identity::generate().id();
        let cert = cert_with(ALICE, &[], node);
        let bytes = cert.to_canonical_bytes();
        let (log, _) = rotated(ALICE, &[ROTATED, 101]);
        let [first, second] = log.rotations() else {
            panic!("two rotations");
        };
        let (first, second) = (first.to_canonical_bytes(), second.to_canonical_bytes());

        let framed = cert_frame(&cert);
        let records = records_frame(log.rotations());

        assert_eq!(framed[..2], (bytes.len() as u16).to_be_bytes());
        assert_eq!(framed[2..], bytes);
        assert_eq!(reissued_frame(None), [0x00]);
        assert_eq!(reissued_frame(Some(&cert)), [&[0x01][..], &framed].concat());
        assert_eq!(records_frame(&[]), [0x00]);
        assert_eq!(
            records,
            [
                &[0x02][..],
                &(first.len() as u16).to_be_bytes(),
                &first,
                &(second.len() as u16).to_be_bytes(),
                &second,
            ]
            .concat()
        );
        assert_eq!(
            frame(Some(&proof_for(node))),
            [
                head_frame(Some(&Head::of(proof_for(node).log()))),
                cert_frame(proof_for(node).cert())
            ]
            .concat()
        );
    }

    #[test]
    fn a_received_certificate_must_parse_name_the_peer_and_verify_with_the_log() {
        let peer = Identity::generate().id();
        let (old, new) = (proof_of(ALICE, peer), proof_after_rotation(ALICE, peer));
        let bytes = old.cert().to_canonical_bytes();
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 0x01;

        assert_eq!(check(&bytes, peer, old.log()), Ok(old.cert().clone()));
        assert_eq!(
            check(&bytes, Identity::generate().id(), old.log()),
            Err(FOREIGN)
        );
        assert_eq!(check(&changed, peer, old.log()), Err(NOT_VALID));
        assert_eq!(check(&bytes, peer, new.log()), Err(NOT_VALID));
        assert_eq!(
            check(&new.cert().to_canonical_bytes(), peer, old.log()),
            Err(NOT_VALID)
        );
        assert_eq!(
            check(&bytes, peer, proof_of(BOB, peer).log()),
            Err(NOT_VALID)
        );
        assert_eq!(
            check(&bytes[..bytes.len() - 1], peer, old.log()),
            Err(NOT_A_CERT)
        );
        assert_eq!(check(&[], peer, old.log()), Err(NOT_A_CERT));
    }

    #[tokio::test]
    async fn two_devices_of_one_person_connect_both_ways() {
        let (first, second) = pair(Some(ALICE), Some(ALICE)).await;

        let mut there = first.dial(second.id()).await.unwrap();
        let mut back = second.dial(first.id()).await.unwrap();

        assert_eq!(there.peer().person(), Some(person(ALICE)));
        assert_eq!(back.peer().person(), Some(person(ALICE)));
        there.ping().await.unwrap();
        back.ping().await.unwrap();
        sees(Some(ALICE), Some(ALICE)).await;
    }

    #[tokio::test]
    async fn two_nodes_without_proofs_connect() {
        sees(None, None).await;
    }

    #[tokio::test]
    async fn the_access_of_a_node_follows_its_proof() {
        let (with, without) = pair(Some(ALICE), None).await;

        assert_eq!(with.access(), Access::OwnDevices);
        assert_eq!(without.access(), Access::Open);
    }

    async fn lifecycle(events: &mut Events, count: usize) -> Vec<NetEvent> {
        let mut seen = Vec::new();
        while seen.len() < count {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .expect("the node closed");
            if is_lifecycle(&event) {
                seen.push(event);
            }
        }
        seen
    }

    fn is_lifecycle(event: &NetEvent) -> bool {
        matches!(
            event,
            NetEvent::Connected { .. }
                | NetEvent::PeerIdentified { .. }
                | NetEvent::HelloFailed { .. }
                | NetEvent::PeerRejected { .. }
                | NetEvent::RejectedByPeer { .. }
                | NetEvent::KeyLogConflict { .. }
                | NetEvent::CaughtUp { .. }
                | NetEvent::PeerCaughtUp { .. }
                | NetEvent::NotReissued { .. }
                | NetEvent::Disconnected { .. }
        )
    }

    async fn nothing_more(node: Node, mut events: Events) {
        node.close().await;
        while let Some(event) = events.next().await {
            assert!(!is_lifecycle(&event), "{event:?}");
        }
    }

    const OUT: Direction = Direction::Outgoing;

    #[tokio::test]
    async fn a_dialer_gets_the_events_of_its_connection_and_one_disconnect_after_close() {
        let (dialer, listener) = pair(Some(ALICE), Some(ALICE)).await;
        let mut events = dialer.events();
        let peer = listener.id();

        let conn = dialer.dial(peer).await.unwrap();
        let before = lifecycle(&mut events, 2).await;
        conn.close();

        assert_eq!(
            before,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::PeerIdentified {
                    peer,
                    person: Some(person(ALICE)),
                    direction: OUT
                },
            ]
        );
        assert_eq!(
            lifecycle(&mut events, 1).await,
            [NetEvent::Disconnected {
                peer,
                direction: OUT
            }]
        );
        nothing_more(dialer, events).await;
    }

    #[tokio::test]
    async fn a_dropped_connection_gives_one_disconnect_to_both_sides() {
        let (dialer, listener) = pair(None, None).await;
        let mut events = dialer.events();
        let mut heard = listener.events();
        let peer = listener.id();

        let conn = dialer.dial(peer).await.unwrap();
        drop(conn);

        assert_eq!(
            lifecycle(&mut events, 3).await[2],
            NetEvent::Disconnected {
                peer,
                direction: OUT
            }
        );
        assert_eq!(
            lifecycle(&mut heard, 3).await[2],
            NetEvent::Disconnected {
                peer: dialer.id(),
                direction: Direction::Incoming
            }
        );
        nothing_more(dialer, events).await;
        nothing_more(listener, heard).await;
    }

    #[tokio::test]
    async fn a_dialer_gets_one_disconnect_when_the_peer_goes_away() {
        let (dialer, listener) = pair(None, None).await;
        let mut events = dialer.events();
        let peer = listener.id();

        let conn = dialer.dial(peer).await.unwrap();
        listener.close().await;

        assert_eq!(
            lifecycle(&mut events, 3).await[2],
            NetEvent::Disconnected {
                peer,
                direction: OUT
            }
        );
        drop(conn);
        nothing_more(dialer, events).await;
    }

    #[tokio::test]
    async fn a_dialer_that_rejects_the_peer_gets_each_event_one_time() {
        let (dialer, listener) = pair(Some(ALICE), None).await;
        let mut events = dialer.events();
        let peer = listener.id();

        dialer.dial(peer).await.unwrap_err();

        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::PeerRejected {
                    peer,
                    person: None,
                    reason: NO_PROOF,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
            ]
        );
        nothing_more(dialer, events).await;
    }

    #[tokio::test]
    async fn a_dialer_that_the_peer_rejects_gets_each_event_one_time() {
        let (dialer, listener) = pair(None, Some(ALICE)).await;
        let mut events = dialer.events();
        let peer = listener.id();

        dialer.dial(peer).await.unwrap_err();

        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::RejectedByPeer {
                    peer,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
            ]
        );
        nothing_more(dialer, events).await;
    }

    #[tokio::test]
    async fn a_dialer_whose_hello_fails_gets_each_event_one_time() {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, None).await;
        let mut events = dialer.events();
        let (peer, _closed) = acceptor(&directory, |_| vec![0x01, 0x00]).await;

        dialer.dial(peer).await.unwrap_err();

        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::HelloFailed {
                    peer,
                    reason: UNKNOWN_VERSION,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
            ]
        );
        nothing_more(dialer, events).await;
    }

    async fn turned_away(dialer: Option<u8>, listener: u8, reason: &'static str) {
        let (dialing, listening) = pair(dialer, Some(listener)).await;
        let mut events = listening.events();
        let mut own = dialing.events();
        let rejected = NetEvent::PeerRejected {
            peer: dialing.id(),
            person: dialer.map(person),
            reason,
            direction: Direction::Incoming,
        };

        let error = dialing.dial(listening.id()).await.unwrap_err();

        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        assert_eq!(error.to_string(), "the peer rejected this node");
        assert_eq!(hello_event(&mut events).await, rejected);

        let conn = dialing.connect(listening.id()).await.unwrap();
        let hello = frame(dialing.proof().as_ref());
        let (_send, mut recv) = send(&conn, &hello, true).await;

        assert_eq!(hello_event(&mut events).await, rejected);
        let reply = recv.read_to_end(64 * 1024).await;
        assert!(
            !matches!(&reply, Ok(bytes) if !bytes.is_empty()),
            "{reply:?}"
        );
        assert!(
            matches!(
                conn.closed().await,
                ConnectionError::ApplicationClosed(close) if close.error_code == 2u32.into()
            ),
            "{:?}",
            conn.close_reason()
        );
        assert!(ping(&conn, 1).await.is_err());

        dialing.close().await;
        while let Some(event) = own.next().await {
            assert!(
                !matches!(
                    event,
                    NetEvent::PeerRejected { .. } | NetEvent::PeerIdentified { .. }
                ),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_acceptor_rejects_a_device_of_another_person_and_sends_no_head() {
        turned_away(Some(BOB), ALICE, ANOTHER_PERSON).await;
    }

    #[tokio::test]
    async fn an_acceptor_with_a_proof_rejects_a_dialer_without_a_proof_and_sends_no_head() {
        turned_away(None, ALICE, NO_PROOF).await;
    }

    #[tokio::test]
    async fn a_dialer_with_a_proof_rejects_an_acceptor_without_a_proof_and_shows_no_certificate() {
        let (dialer, listener) = pair(Some(ALICE), None).await;
        let mut events = dialer.events();
        let mut heard = listener.events();

        let error = dialer.dial(listener.id()).await.unwrap_err();

        assert!(
            matches!(error, Error::PeerRejected(reason) if reason == NO_PROOF),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "the peer was rejected: the peer has no device proof"
        );
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerRejected {
                peer: listener.id(),
                person: None,
                reason: NO_PROOF,
                direction: Direction::Outgoing
            }
        );
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::RejectedByPeer {
                peer: dialer.id(),
                direction: Direction::Incoming
            }
        );
        listener.close().await;
        while let Some(event) = heard.next().await {
            assert!(
                !matches!(
                    event,
                    NetEvent::PeerRejected { .. } | NetEvent::PeerIdentified { .. }
                ),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_open_acceptor_fails_the_hello_of_a_peer_that_sends_more_than_a_head() {
        let shown = |own| frame(Some(&proof_for(own)));

        assert_eq!(refused_by(None, shown, true).await, MALFORMED);
        assert_eq!(
            refused_by(
                None,
                |own| frame(Some(&proof_for(own)))[..70].to_vec(),
                true
            )
            .await,
            MALFORMED
        );
    }

    #[tokio::test]
    async fn a_dialer_rejects_an_acceptor_of_another_person_with_the_code_2() {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, Some(ALICE)).await;
        let mut events = dialer.events();
        let (id, closed) = acceptor(&directory, |own| frame(Some(&proof_of(BOB, own)))).await;

        let error = dialer.dial(id).await.unwrap_err();

        assert!(
            matches!(error, Error::PeerRejected(reason) if reason == ANOTHER_PERSON),
            "{error}"
        );
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerRejected {
                peer: id,
                person: Some(person(BOB)),
                reason: ANOTHER_PERSON,
                direction: Direction::Outgoing
            }
        );
        let reason = closed.await.unwrap();
        assert!(
            matches!(
                &reason,
                ConnectionError::ApplicationClosed(close) if close.error_code == 2u32.into()
            ),
            "{reason:?}"
        );
    }

    async fn send(conn: &Connection, bytes: &[u8], finish: bool) -> (SendStream, RecvStream) {
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(bytes).await.unwrap();
        if finish {
            send.finish().unwrap();
        }
        (send, recv)
    }

    async fn refused(bytes_for: impl FnOnce(NodeId) -> Vec<u8>, finish: bool) -> &'static str {
        refused_by(Some(ALICE), bytes_for, finish).await
    }

    async fn refused_by(
        listener: Option<u8>,
        bytes_for: impl FnOnce(NodeId) -> Vec<u8>,
        finish: bool,
    ) -> &'static str {
        let (dialer, listener) = pair(None, listener).await;
        let mut events = listener.events();
        let conn = dialer.connect(listener.id()).await.unwrap();
        let started = Instant::now();

        let (_send, mut recv) = send(&conn, &bytes_for(dialer.id()), finish).await;

        let NetEvent::HelloFailed {
            peer,
            reason,
            direction: Direction::Incoming,
        } = hello_event(&mut events).await
        else {
            panic!("the hello was accepted");
        };
        assert_eq!(peer, dialer.id());
        assert!(started.elapsed() < Duration::from_secs(3), "{reason}");
        let reply = recv.read_to_end(64 * 1024).await;
        let head = frame(listener.proof().as_ref());
        assert!(
            !matches!(&reply, Ok(bytes) if !bytes.is_empty() && bytes[..] != head[..70.min(head.len())]),
            "{reply:?}"
        );
        assert!(
            matches!(
                conn.closed().await,
                ConnectionError::ApplicationClosed(close) if close.error_code == 1u32.into()
            ),
            "{:?}",
            conn.close_reason()
        );
        assert!(ping(&conn, 1).await.is_err());
        reason
    }

    fn head_of(own: NodeId) -> Vec<u8> {
        frame(Some(&proof_for(own)))[..70].to_vec()
    }

    #[tokio::test]
    async fn a_certificate_for_another_node_closes_the_connection() {
        let foreign = |_| frame(Some(&proof_for(Identity::generate().id())));

        assert_eq!(refused(foreign, true).await, FOREIGN);
    }

    #[tokio::test]
    async fn a_certificate_with_a_changed_byte_closes_the_connection() {
        let tampered = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            let last = hello.len() - 1;
            hello[last] ^= 0x01;
            hello
        };

        assert_eq!(refused(tampered, true).await, NOT_VALID);
    }

    #[tokio::test]
    async fn a_certificate_of_another_root_key_closes_the_connection() {
        let other = |own| [head_of(own), cert_frame(&cert_with(ALICE, &[ROTATED], own))].concat();

        assert_eq!(refused(other, true).await, NOT_VALID);
    }

    #[tokio::test]
    async fn bytes_that_are_not_a_certificate_close_the_connection() {
        let garbage = |own| [&head_of(own)[..], &[0, 3], b"abc"].concat();

        assert_eq!(refused(garbage, true).await, NOT_A_CERT);
    }

    #[tokio::test]
    async fn a_certificate_longer_than_8_kib_closes_the_connection_before_it_is_read() {
        let announced = |own| [&head_of(own)[..], &(8 * 1024 + 1u16).to_be_bytes()].concat();

        assert_eq!(refused(announced, false).await, TOO_LARGE);
    }

    #[tokio::test]
    async fn a_certificate_of_8_kib_is_read_and_then_checked() {
        let largest = |own| {
            [
                &head_of(own)[..],
                &(8 * 1024u16).to_be_bytes(),
                &vec![0u8; 8 * 1024],
            ]
            .concat()
        };

        assert_eq!(refused(largest, true).await, NOT_A_CERT);
    }

    #[tokio::test]
    async fn an_unknown_version_closes_the_connection() {
        assert_eq!(refused(|_| vec![0x01, 0x00], true).await, UNKNOWN_VERSION);
        assert_eq!(refused(|_| vec![0x03, 0x00], true).await, UNKNOWN_VERSION);
        assert_eq!(refused(|_| vec![0x00, 0x00], true).await, UNKNOWN_VERSION);
    }

    #[tokio::test]
    async fn a_hello_that_is_not_well_formed_closes_the_connection() {
        let cut = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            hello.pop();
            hello
        };
        let trailing = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            hello.push(0);
            hello
        };
        let half_a_head = |own| head_of(own)[..69].to_vec();
        let no_certificate = |own| [&head_of(own)[..], &[0]].concat();

        assert_eq!(refused(|_| vec![0x02, 0x02], true).await, MALFORMED);
        assert_eq!(refused(|_| vec![0x02], true).await, MALFORMED);
        assert_eq!(refused(|_| vec![], true).await, MALFORMED);
        assert_eq!(
            refused_by(None, |_| vec![0x02, 0x00, 0x00], true).await,
            MALFORMED
        );
        assert_eq!(refused(half_a_head, true).await, MALFORMED);
        assert_eq!(refused(no_certificate, true).await, MALFORMED);
        assert_eq!(refused(cut, true).await, MALFORMED);
        assert_eq!(refused(trailing, true).await, MALFORMED);
    }

    #[tokio::test]
    async fn a_ping_before_the_hello_is_not_answered() {
        let (dialer, listener) = pair(None, None).await;
        let mut events = listener.events();
        let conn = dialer.connect(listener.id()).await.unwrap();

        let error = ping(&conn, 7).await.unwrap_err();

        assert!(matches!(error, Error::Stream(_)), "{error}");
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::HelloFailed {
                peer: dialer.id(),
                reason: UNKNOWN_VERSION,
                direction: Direction::Incoming
            }
        );
    }

    #[tokio::test]
    async fn a_peer_that_sends_no_hello_is_closed_after_the_timeout() {
        let (dialer, listener) = pair(None, None).await;
        let mut events = listener.events();
        let started = Instant::now();
        let conn = dialer.connect(listener.id()).await.unwrap();

        let event = hello_event(&mut events).await;

        assert_eq!(
            event,
            NetEvent::HelloFailed {
                peer: dialer.id(),
                reason: NO_HELLO,
                direction: Direction::Incoming
            }
        );
        assert!(started.elapsed() >= Duration::from_millis(4500));
        assert!(ping(&conn, 1).await.is_err());
    }

    #[tokio::test]
    async fn the_events_of_a_good_a_failed_and_a_rejected_hello_are_in_order() {
        let (dialer, listener) = pair(Some(ALICE), Some(ALICE)).await;
        let mut events = listener.events();
        let peer = dialer.id();

        dialer.dial(listener.id()).await.unwrap().close();
        let conn = dialer.connect(listener.id()).await.unwrap();
        send(&conn, &[0x01, 0x00], true).await;
        conn.closed().await;
        let conn = dialer.connect(listener.id()).await.unwrap();
        send(&conn, &frame(None), true).await;

        let mut seen = Vec::new();
        while seen.len() < 9 {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .unwrap();
            if !matches!(
                event,
                NetEvent::LocalMode
                    | NetEvent::RouteOpened { .. }
                    | NetEvent::RouteClosed { .. }
                    | NetEvent::RouteSelected { .. }
            ) {
                seen.push(event);
            }
        }
        assert_eq!(
            seen,
            [
                NetEvent::Connected {
                    peer,
                    direction: Direction::Incoming
                },
                NetEvent::PeerIdentified {
                    peer,
                    person: Some(person(ALICE)),
                    direction: Direction::Incoming
                },
                NetEvent::Disconnected {
                    peer,
                    direction: Direction::Incoming
                },
                NetEvent::Connected {
                    peer,
                    direction: Direction::Incoming
                },
                NetEvent::HelloFailed {
                    peer,
                    reason: UNKNOWN_VERSION,
                    direction: Direction::Incoming
                },
                NetEvent::Disconnected {
                    peer,
                    direction: Direction::Incoming
                },
                NetEvent::Connected {
                    peer,
                    direction: Direction::Incoming
                },
                NetEvent::PeerRejected {
                    peer,
                    person: None,
                    reason: NO_PROOF,
                    direction: Direction::Incoming
                },
                NetEvent::Disconnected {
                    peer,
                    direction: Direction::Incoming
                },
            ]
        );
    }

    async fn acceptor(
        directory: &LocalDirectory,
        reply: impl FnOnce(NodeId) -> Vec<u8>,
    ) -> (NodeId, tokio::task::JoinHandle<ConnectionError>) {
        let (id, closed) = recording(directory, reply, None).await;
        (id, tokio::spawn(async move { closed.await.unwrap().1 }))
    }

    async fn recording(
        directory: &LocalDirectory,
        reply: impl FnOnce(NodeId) -> Vec<u8>,
        close: Option<u32>,
    ) -> (NodeId, tokio::task::JoinHandle<(Vec<u8>, ConnectionError)>) {
        let endpoint = bind_local(SecretKey::generate(), directory, None)
            .await
            .unwrap();
        let id = NodeId::new(endpoint.id());
        let reply = reply(id);
        let closed = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(conn.alpn(), ALPN);
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut head = [0u8; 2];
            recv.read_exact(&mut head).await.unwrap();
            send.write_all(&reply).await.unwrap();
            send.finish().unwrap();
            let rest = drain(&mut recv).await;
            if let Some(code) = close {
                conn.close(code.into(), b"test");
                endpoint.close().await;
            }
            ([&head[..], &rest].concat(), conn.closed().await)
        });
        (id, closed)
    }

    async fn drain(recv: &mut RecvStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        while let Ok(Some(read)) = recv.read(&mut buffer).await {
            bytes.extend_from_slice(&buffer[..read]);
        }
        bytes
    }

    async fn dial(reply: impl FnOnce(NodeId) -> Vec<u8>) -> crate::error::Result<Option<PersonId>> {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, None).await;
        let (id, _closed) = acceptor(&directory, reply).await;

        let conn = dialer.dial(id).await?;
        assert_eq!(conn.peer().node(), id);
        Ok(conn.peer().person())
    }

    async fn dial_as(
        person: Option<u8>,
        reply: impl FnOnce(NodeId) -> Vec<u8>,
    ) -> crate::error::Result<Option<PersonId>> {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, person).await;
        let (id, _closed) = acceptor(&directory, reply).await;

        let conn = dialer.dial(id).await?;
        assert_eq!(conn.peer().node(), id);
        Ok(conn.peer().person())
    }

    #[tokio::test]
    async fn the_dialer_accepts_a_good_hello_of_the_acceptor() {
        assert_eq!(dial(|_| frame(None)).await.unwrap(), None);
        assert_eq!(
            dial_as(Some(BOB), |own| frame(Some(&proof_of(BOB, own))))
                .await
                .unwrap(),
            Some(person(BOB))
        );
    }

    #[tokio::test]
    async fn the_dialer_refuses_a_bad_hello_of_the_acceptor() {
        type Reply = Box<dyn FnOnce(NodeId) -> Vec<u8>>;
        let foreign = |_| frame(Some(&proof_for(Identity::generate().id())));
        let tampered = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            let last = hello.len() - 1;
            hello[last] ^= 0x01;
            hello
        };
        let trailing = |own| [frame(Some(&proof_for(own))), vec![0]].concat();

        for (person, reply, reason) in [
            (Some(ALICE), Box::new(foreign) as Reply, FOREIGN),
            (Some(ALICE), Box::new(tampered), NOT_VALID),
            (Some(ALICE), Box::new(trailing), MALFORMED),
            (None, Box::new(|_| vec![0x01, 0x00]), UNKNOWN_VERSION),
            (None, Box::new(|_| vec![]), MALFORMED),
            (None, Box::new(|_| vec![0x02, 0x00, 0x00]), MALFORMED),
            (
                None,
                Box::new(|own| frame(Some(&proof_for(own)))),
                MALFORMED,
            ),
        ] {
            let error = dial_as(person, reply).await.unwrap_err();

            assert!(
                matches!(error, Error::HelloFailed(found) if found == reason),
                "{error}"
            );
            assert_eq!(error.to_string(), format!("the hello failed: {reason}"));
        }
    }

    #[tokio::test]
    async fn a_dialer_whose_hello_is_refused_learns_that_the_peer_closed() {
        let (dialer, listener) = pair(None, Some(ALICE)).await;
        let conn = dialer.connect(listener.id()).await.unwrap();
        let hello = Hello::of(dialer.id(), Some(proof_for(Identity::generate().id())));

        assert_eq!(
            greet(&conn, &hello).await.unwrap_err(),
            Refusal::Failed(CLOSED)
        );
    }

    const FORK: u8 = 101;
    const SECOND: u8 = 102;

    struct Disk {
        dir: TempDir,
    }

    impl Disk {
        fn new(name: &str) -> Self {
            Self {
                dir: TempDir::new(name),
            }
        }

        fn proof(&self) -> std::path::PathBuf {
            self.dir.file("node.proof")
        }

        fn bundle(&self) -> std::path::PathBuf {
            self.dir.file("node.bundle")
        }

        fn revoked(&self) -> std::path::PathBuf {
            self.dir.file("node.revoked")
        }
    }

    #[derive(Default)]
    struct Setup<'a> {
        branch: &'a [u8],
        bundle: Option<RotationBundle>,
        list: Option<RevocationList>,
        disk: Option<&'a Disk>,
    }

    async fn start(directory: &LocalDirectory, identity: Identity, setup: Setup<'_>) -> Node {
        let proof = proof_with(ALICE, setup.branch, identity.id());
        if let Some(disk) = setup.disk {
            proof.save(&disk.proof()).unwrap();
            if let Some(list) = &setup.list {
                list.store(&disk.revoked()).unwrap();
            }
        }
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: Some(proof),
            revocation: setup.list,
            revocation_file: setup.disk.map(Disk::revoked),
            proof_file: setup.disk.map(Disk::proof),
            bundle: setup.bundle,
            bundle_file: setup.disk.map(Disk::bundle),
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
        .unwrap()
    }

    async fn old(directory: &LocalDirectory, identity: Identity) -> Node {
        start(directory, identity, Setup::default()).await
    }

    async fn root_with(directory: &LocalDirectory, devices: &[NodeId]) -> (Node, RotationBundle) {
        let identity = Identity::generate();
        let nodes = [&[identity.id()][..], devices].concat();
        let bundle = bundle_with(ALICE, &[ROTATED], &nodes);
        let setup = Setup {
            branch: &[ROTATED],
            bundle: Some(bundle.clone()),
            ..Setup::default()
        };
        (start(directory, identity, setup).await, bundle)
    }

    fn seq(node: &Node) -> u32 {
        node.proof().unwrap().log().root_seq()
    }

    async fn eventually(what: &str, done: impl Fn() -> bool) {
        let waiting = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap_or_else(|_| panic!("{what}"));
    }

    fn behind(proof: &DeviceProof) -> Vec<u8> {
        [head_frame(Some(&Head::of(proof.log()))), vec![READY]].concat()
    }

    fn holds(bytes: &[u8], part: &[u8]) -> bool {
        bytes.windows(part.len()).any(|window| window == part)
    }

    #[tokio::test]
    async fn a_device_that_missed_a_rotation_catches_up_from_the_root_machine_and_connects() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let (root, bundle) = root_with(&directory, &[own]).await;
        let laptop = old(&directory, identity).await;
        let (mut events, mut heard) = (laptop.events(), root.events());
        let peer = root.id();

        let mut conn = laptop.dial(peer).await.unwrap();

        conn.ping().await.unwrap();
        assert_eq!(conn.peer().proof(), root.proof().as_ref());
        assert_eq!(laptop.proof(), bundle.proof_for(own));
        assert_eq!(seq(&laptop), 1);
        assert_eq!(
            lifecycle(&mut events, 5).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::CaughtUp {
                    peer,
                    root_seq: 1,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::PeerIdentified {
                    peer,
                    person: Some(person(ALICE)),
                    direction: OUT
                },
            ]
        );
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::PeerCaughtUp {
                peer: own,
                root_seq: 1,
                direction: Direction::Incoming
            }
        );
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::PeerIdentified {
                peer: own,
                person: Some(person(ALICE)),
                direction: Direction::Incoming
            }
        );
    }

    #[tokio::test]
    async fn a_device_that_missed_a_rotation_catches_up_when_the_root_machine_dials_it() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let (root, bundle) = root_with(&directory, &[own]).await;
        let laptop = old(&directory, identity).await;
        let (mut events, mut heard) = (root.events(), laptop.events());

        let mut conn = root.dial(own).await.unwrap();

        conn.ping().await.unwrap();
        assert_eq!(conn.peer().proof(), bundle.proof_for(own).as_ref());
        assert_eq!(laptop.proof(), bundle.proof_for(own));
        let seen = lifecycle(&mut events, 5).await;
        assert_eq!(
            seen[1],
            NetEvent::PeerCaughtUp {
                peer: own,
                root_seq: 1,
                direction: OUT
            }
        );
        assert!(matches!(seen[4], NetEvent::PeerIdentified { .. }));
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::CaughtUp {
                peer: root.id(),
                root_seq: 1,
                direction: Direction::Incoming
            }
        );
        assert_eq!(seq(&root), 1);
    }

    #[tokio::test]
    async fn a_device_catches_up_from_a_device_that_caught_up_before_it() {
        let directory = LocalDirectory::new();
        let (first, second) = (Identity::generate(), Identity::generate());
        let (laptop_id, phone_id) = (first.id(), second.id());
        let (root, bundle) = root_with(&directory, &[laptop_id, phone_id]).await;
        let laptop = old(&directory, first).await;
        let phone = old(&directory, second).await;
        let mut events = laptop.events();

        let conn = laptop.dial(root.id()).await.unwrap();
        eventually("the laptop did not get the bundle", || {
            laptop.rotation_bundle().is_some()
        })
        .await;
        drop(conn);
        let from = root.id();
        root.close().await;
        let mut conn = phone.dial(laptop_id).await.unwrap();

        conn.ping().await.unwrap();
        assert_eq!(laptop.rotation_bundle(), Some(bundle.clone()));
        assert_eq!(phone.proof(), bundle.proof_for(phone_id));
        assert_eq!(conn.peer().proof(), bundle.proof_for(laptop_id).as_ref());
        let updated = async {
            loop {
                if let Some(event @ NetEvent::RotationBundleUpdated { .. }) = events.next().await {
                    return event;
                }
            }
        };
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), updated)
                .await
                .unwrap(),
            NetEvent::RotationBundleUpdated {
                from: Some(from),
                root_seq: 1
            }
        );
        eventually("the phone did not get the bundle", || {
            phone.rotation_bundle() == Some(bundle.clone())
        })
        .await;
    }

    #[tokio::test]
    async fn two_devices_that_both_missed_a_rotation_still_connect() {
        let directory = LocalDirectory::new();
        let (first, second) = (Identity::generate(), Identity::generate());
        let (_root, _bundle) = root_with(&directory, &[first.id(), second.id()]).await;
        let laptop = old(&directory, first).await;
        let phone = old(&directory, second).await;

        let mut conn = phone.dial(laptop.id()).await.unwrap();

        conn.ping().await.unwrap();
        assert_eq!(conn.peer().proof(), laptop.proof().as_ref());
        assert_eq!((seq(&laptop), seq(&phone)), (0, 0));
    }

    #[tokio::test]
    async fn the_lagging_dialer_gets_the_records_and_its_certificate_and_not_that_of_the_peer() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let (root, bundle) = root_with(&directory, &[own]).await;
        let laptop = old(&directory, identity).await;
        let conn = laptop.connect(root.id()).await.unwrap();

        let (_send, mut recv) = send(&conn, &behind(&laptop.proof().unwrap()), true).await;
        let got = recv.read_to_end(256 * 1024).await.unwrap();

        let theirs = root.proof().unwrap();
        assert_eq!(
            got,
            [
                head_frame(Some(&Head::of(bundle.log()))),
                records_frame(bundle.log().rotations()),
                reissued_frame(bundle.cert_for(own)),
            ]
            .concat()
        );
        assert!(holds(
            &got,
            &bundle.cert_for(own).unwrap().to_canonical_bytes()
        ));
        assert!(!holds(&got, &theirs.cert().to_canonical_bytes()));
        assert!(!holds(&got, root.id().endpoint_id().as_bytes()));
        assert!(ping(&conn, 1).await.is_err());
    }

    #[tokio::test]
    async fn the_lagging_acceptor_gets_the_records_and_its_certificate_and_not_that_of_the_peer() {
        let directory = LocalDirectory::new();
        let reply = |own| behind(&proof_for(own));
        let (laptop, recorded) = recording(&directory, reply, Some(4)).await;
        let (root, bundle) = root_with(&directory, &[laptop]).await;
        let conn = root.connect(laptop).await.unwrap();

        let refusal = greet(&conn, root.hello()).await.unwrap_err();
        let (got, _) = recorded.await.unwrap();

        assert_eq!(refusal, Refusal::PeerCaughtUp { root_seq: 1 });
        assert_eq!(
            got,
            [
                head_frame(Some(&Head::of(bundle.log()))),
                records_frame(bundle.log().rotations()),
                reissued_frame(bundle.cert_for(laptop)),
            ]
            .concat()
        );
        assert!(!holds(
            &got,
            &root.proof().unwrap().cert().to_canonical_bytes()
        ));
    }

    #[tokio::test]
    async fn a_revoked_device_that_missed_a_rotation_does_not_catch_up() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let root_identity = Identity::generate();
        let setup = Setup {
            branch: &[ROTATED],
            bundle: Some(bundle_with(ALICE, &[ROTATED], &[root_identity.id(), own])),
            list: Some(list_with(ALICE, &[ROTATED], 2, &[own])),
            disk: None,
        };
        let root = start(&directory, root_identity, setup).await;
        let laptop = old(&directory, identity).await;
        let mut heard = root.events();
        let rejected = |direction| NetEvent::PeerRejected {
            peer: own,
            person: Some(person(ALICE)),
            reason: REVOKED,
            direction,
        };

        let error = laptop.dial(root.id()).await.unwrap_err();
        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        assert_eq!(hello_event(&mut heard).await, rejected(Direction::Incoming));

        let error = root.dial(own).await.unwrap_err();
        assert!(
            matches!(error, Error::PeerRejected(reason) if reason == REVOKED),
            "{error}"
        );
        assert_eq!(hello_event(&mut heard).await, rejected(OUT));
        assert_eq!(seq(&laptop), 0);

        let conn = laptop.connect(root.id()).await.unwrap();
        let (_send, mut recv) = send(&conn, &behind(&laptop.proof().unwrap()), true).await;
        let reply = recv.read_to_end(64 * 1024).await;
        assert!(
            !matches!(&reply, Ok(bytes) if !bytes.is_empty()),
            "{reply:?}"
        );
    }

    async fn conflict(name: &str, ours: &[u8], theirs: &[u8]) {
        let directory = LocalDirectory::new();
        let disk = Disk::new(name);
        let setup = Setup {
            branch: ours,
            disk: Some(&disk),
            ..Setup::default()
        };
        let dialer = start(&directory, Identity::generate(), setup).await;
        let other = Setup {
            branch: theirs,
            ..Setup::default()
        };
        let listener = start(&directory, Identity::generate(), other).await;
        let (mut events, mut heard) = (dialer.events(), listener.events());
        let (before, stored) = (dialer.proof(), read(disk.proof()).unwrap());
        let peer = listener.id();

        let error = dialer.dial(peer).await.unwrap_err();

        assert!(matches!(error, Error::KeyLogConflict), "{error}");
        assert_eq!(
            error.to_string(),
            "the key log of the peer conflicts with the key log of this node"
        );
        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::KeyLogConflict {
                    peer,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
            ]
        );
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::KeyLogConflict {
                peer: dialer.id(),
                direction: Direction::Incoming
            }
        );
        assert_eq!(dialer.proof(), before);
        assert_eq!(read(disk.proof()).unwrap(), stored);
        assert_eq!(
            listener.proof().unwrap().log().rotations().len(),
            theirs.len()
        );
        assert!(!disk.bundle().exists());
    }

    #[tokio::test]
    async fn two_logs_with_different_rotations_of_one_number_close_the_connection_on_both_sides() {
        conflict("hello-conflict-same", &[ROTATED], &[FORK]).await;
    }

    #[tokio::test]
    async fn a_longer_log_that_does_not_continue_the_shorter_one_is_a_conflict() {
        conflict("hello-conflict-shorter", &[FORK], &[ROTATED, SECOND]).await;
        conflict("hello-conflict-longer", &[ROTATED, SECOND], &[FORK]).await;
    }

    #[tokio::test]
    async fn a_conflict_closes_the_connection_with_the_code_3_and_shows_no_certificate() {
        let directory = LocalDirectory::new();
        let setup = Setup {
            branch: &[ROTATED],
            ..Setup::default()
        };
        let listener = start(&directory, Identity::generate(), setup).await;
        let dialer = node(&directory, None).await;
        let forked = proof_with(ALICE, &[FORK], dialer.id());
        let conn = dialer.connect(listener.id()).await.unwrap();

        let (_send, mut recv) = send(&conn, &frame(Some(&forked)), true).await;
        let reply = recv.read_to_end(64 * 1024).await;

        assert!(
            !matches!(&reply, Ok(bytes) if bytes.len() > 70),
            "{reply:?}"
        );
        assert!(
            matches!(
                conn.closed().await,
                ConnectionError::ApplicationClosed(close) if close.error_code == 3u32.into()
            ),
            "{:?}",
            conn.close_reason()
        );
    }

    async fn not_reissued(name: &str, bundle: Option<RotationBundle>) {
        let directory = LocalDirectory::new();
        let disk = Disk::new(name);
        let setup = Setup {
            disk: Some(&disk),
            ..Setup::default()
        };
        let laptop = start(&directory, Identity::generate(), setup).await;
        let setup = Setup {
            branch: &[ROTATED],
            bundle,
            ..Setup::default()
        };
        let root = start(&directory, Identity::generate(), setup).await;
        let (mut events, mut heard) = (laptop.events(), root.events());
        let (before, stored) = (laptop.proof(), read(disk.proof()).unwrap());
        let peer = root.id();

        let error = laptop.dial(peer).await.unwrap_err();

        assert!(matches!(error, Error::NotReissued), "{error}");
        assert_eq!(
            error.to_string(),
            "this device missed a rotation of the root key and was not re-issued"
        );
        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer,
                    direction: OUT
                },
                NetEvent::NotReissued {
                    peer,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer,
                    direction: OUT
                },
            ]
        );
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::PeerRejected {
                peer: laptop.id(),
                person: Some(person(ALICE)),
                reason: PEER_NOT_REISSUED,
                direction: Direction::Incoming
            }
        );
        assert_eq!(laptop.proof(), before);
        assert_eq!(read(disk.proof()).unwrap(), stored);
    }

    #[tokio::test]
    async fn a_device_without_a_new_certificate_in_the_bundle_is_not_reissued() {
        let other = Identity::generate().id();

        let without = Some(bundle_with(ALICE, &[ROTATED], &[other]));

        not_reissued("hello-not-reissued-other", without).await;
        not_reissued("hello-not-reissued-none", None).await;
    }

    #[tokio::test]
    async fn a_bundle_of_an_older_rotation_gives_no_certificate() {
        let directory = LocalDirectory::new();
        let identity = Identity::generate();
        let own = identity.id();
        let setup = Setup {
            branch: &[ROTATED, SECOND],
            ..Setup::default()
        };
        let root = start(&directory, Identity::generate(), setup).await;
        let stale = bundle_with(ALICE, &[ROTATED], &[own]);
        let hello = Hello::new(
            std::sync::Arc::new(crate::own::Own::new(
                root.id(),
                root.proof(),
                None,
                crate::own::Files::default(),
            )),
            std::sync::Arc::default(),
        )
        .0;
        let laptop = old(&directory, identity).await;

        assert!(
            !hello
                .own
                .keep(stale, crate::own::Origin::File)
                .await
                .unwrap()
        );
        let error = laptop.dial(root.id()).await.unwrap_err();

        assert!(matches!(error, Error::NotReissued), "{error}");
    }

    #[tokio::test]
    async fn catching_up_replaces_the_proof_file_and_removes_the_outdated_list() {
        let directory = LocalDirectory::new();
        let disk = Disk::new("hello-catch-up-files");
        let identity = Identity::generate();
        let own = identity.id();
        let revoked = Identity::generate().id();
        let setup = Setup {
            list: Some(list_with(ALICE, &[], 1, &[revoked])),
            disk: Some(&disk),
            ..Setup::default()
        };
        let laptop = start(&directory, identity, setup).await;
        let (root, bundle) = root_with(&directory, &[own]).await;

        let conn = laptop.dial(root.id()).await.unwrap();

        assert_eq!(
            DeviceProof::load(&disk.proof()).unwrap(),
            bundle.proof_for(own).unwrap()
        );
        assert!(!disk.revoked().exists());
        assert!(laptop.revocation_list().unwrap().contains(&revoked));
        eventually("the bundle was not stored", || {
            RotationBundle::load(&disk.bundle()).ok().flatten() == Some(bundle.clone())
        })
        .await;
        drop(conn);
    }

    #[tokio::test]
    async fn a_list_of_the_new_root_key_stays_in_its_file_after_a_catch_up() {
        let directory = LocalDirectory::new();
        let disk = Disk::new("hello-catch-up-list");
        let identity = Identity::generate();
        let own = identity.id();
        let laptop = start(
            &directory,
            identity,
            Setup {
                disk: Some(&disk),
                ..Setup::default()
            },
        )
        .await;
        let (root, _bundle) = root_with(&directory, &[own]).await;
        let current = list_with(ALICE, &[ROTATED], 2, &[Identity::generate().id()]);
        write(disk.revoked(), current.to_canonical_bytes()).unwrap();

        let error = laptop.dial(root.id()).await;

        assert!(error.is_ok());
        assert_eq!(RevocationList::load(&disk.revoked()).unwrap(), current);
    }

    #[tokio::test]
    async fn a_new_proof_that_cannot_be_stored_is_not_taken() {
        let directory = LocalDirectory::new();
        let disk = Disk::new("hello-catch-up-not-stored");
        let identity = Identity::generate();
        let own = identity.id();
        let laptop = start(
            &directory,
            identity,
            Setup {
                disk: Some(&disk),
                ..Setup::default()
            },
        )
        .await;
        let (root, _bundle) = root_with(&directory, &[own]).await;
        std::fs::remove_file(disk.proof()).unwrap();
        let mut heard = root.events();

        let error = laptop.dial(root.id()).await.unwrap_err();

        assert!(
            matches!(error, Error::HelloFailed(reason) if reason == PROOF_NOT_STORED),
            "{error}"
        );
        assert_eq!(seq(&laptop), 0);
        assert!(!disk.proof().exists());
        assert_eq!(
            hello_event(&mut heard).await,
            NetEvent::HelloFailed {
                peer: own,
                reason: CLOSED,
                direction: Direction::Incoming
            }
        );
    }

    async fn lagging(reply: impl FnOnce(NodeId, NodeId) -> Vec<u8>) -> Refusal {
        let directory = LocalDirectory::new();
        let laptop = old(&directory, Identity::generate()).await;
        let own = laptop.id();
        let (peer, _closed) = recording(&directory, move |peer| reply(own, peer), None).await;
        let conn = laptop.connect(peer).await.unwrap();

        let refusal = greet(&conn, laptop.hello()).await.unwrap_err();

        assert_eq!(seq(&laptop), 0);
        refusal
    }

    fn leading(branch: &[u8], records: Vec<u8>, reissued: Vec<u8>) -> Vec<u8> {
        let head = head_frame(Some(&Head::of(&rotated(ALICE, branch).0)));
        [head, records, reissued].concat()
    }

    fn records_of(branch: &[u8]) -> Vec<u8> {
        records_frame(rotated(ALICE, branch).0.rotations())
    }

    #[tokio::test]
    async fn the_lagging_side_takes_one_or_more_rotations_and_closes_with_the_code_4() {
        for branch in [&[ROTATED][..], &[ROTATED, SECOND]] {
            let directory = LocalDirectory::new();
            let laptop = old(&directory, Identity::generate()).await;
            let own = laptop.id();
            let reply = move |_| {
                let cert = cert_with(ALICE, branch, own);
                leading(branch, records_of(branch), reissued_frame(Some(&cert)))
            };
            let (peer, recorded) = recording(&directory, reply, None).await;
            let conn = laptop.connect(peer).await.unwrap();

            let refusal = greet(&conn, laptop.hello()).await.unwrap_err();

            let root_seq = branch.len() as u32;
            assert_eq!(refusal, Refusal::CaughtUp { root_seq });
            assert_eq!(laptop.proof(), Some(proof_with(ALICE, branch, own)));
            let (_, closed) = recorded.await.unwrap();
            assert!(
                matches!(
                    &closed,
                    ConnectionError::ApplicationClosed(close) if close.error_code == 4u32.into()
                ),
                "{closed:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_lagging_side_refuses_records_that_do_not_continue_its_log() {
        let other_branch = |own, _| {
            let cert = cert_with(ALICE, &[ROTATED], own);
            leading(&[ROTATED], records_of(&[FORK]), reissued_frame(Some(&cert)))
        };
        let another_person = |own, _| {
            let cert = cert_with(ALICE, &[ROTATED], own);
            let records = records_frame(rotated(BOB, &[ROTATED]).0.rotations());
            leading(&[ROTATED], records, reissued_frame(Some(&cert)))
        };
        let too_few = |_, _| leading(&[ROTATED, SECOND], records_of(&[ROTATED]), vec![0x00]);
        let too_many = |_, _| leading(&[ROTATED], records_of(&[ROTATED, SECOND]), vec![0x00]);
        let none = |_, _| leading(&[ROTATED], vec![0x00], vec![0x00]);
        let garbage = |_, _| leading(&[ROTATED], vec![0x01, 0, 3, 1, 2, 3], vec![0x00]);
        let too_large = |_, _| {
            leading(
                &[ROTATED],
                [&[0x01][..], &(8 * 1024 + 1u16).to_be_bytes()].concat(),
                Vec::new(),
            )
        };
        let wrong_tip = |_, _| {
            let mut frame = leading(&[ROTATED], records_of(&[ROTATED]), vec![0x00]);
            frame[69] ^= 0x01;
            frame
        };

        assert_eq!(lagging(other_branch).await, Refusal::Failed(NOT_CONTINUED));
        assert_eq!(
            lagging(another_person).await,
            Refusal::Failed(NOT_CONTINUED)
        );
        assert_eq!(lagging(wrong_tip).await, Refusal::Failed(NOT_CONTINUED));
        assert_eq!(lagging(too_few).await, Refusal::Failed(NOT_RECORDS));
        assert_eq!(lagging(too_many).await, Refusal::Failed(NOT_RECORDS));
        assert_eq!(lagging(none).await, Refusal::Failed(NOT_RECORDS));
        assert_eq!(lagging(garbage).await, Refusal::Failed(NOT_RECORDS));
        assert_eq!(lagging(too_large).await, Refusal::Failed(RECORD_TOO_LARGE));
    }

    #[tokio::test]
    async fn the_lagging_side_refuses_a_new_certificate_that_is_not_its_own_valid_one() {
        let with = |reissued: fn(NodeId, NodeId) -> Vec<u8>| {
            move |own, peer| leading(&[ROTATED], records_of(&[ROTATED]), reissued(own, peer))
        };
        let foreign = with(|_, peer| reissued_frame(Some(&cert_with(ALICE, &[ROTATED], peer))));
        let outdated = with(|own, _| reissued_frame(Some(&cert_with(ALICE, &[], own))));
        let unknown = with(|own, _| {
            let mut frame = reissued_frame(Some(&cert_with(ALICE, &[ROTATED], own)));
            frame[0] = 0x02;
            frame
        });
        let trailing = with(|own, _| {
            let cert = cert_with(ALICE, &[ROTATED], own);
            [reissued_frame(Some(&cert)), vec![0]].concat()
        });
        let trailing_refusal = with(|_, _| vec![0x00, 0x00]);
        let garbage = with(|_, _| vec![0x01, 0, 3, 1, 2, 3]);
        let too_large = with(|_, _| [&[0x01][..], &(8 * 1024 + 1u16).to_be_bytes()].concat());
        let cut = with(|_, _| Vec::new());

        assert_eq!(lagging(foreign).await, Refusal::Failed(FOREIGN));
        assert_eq!(lagging(outdated).await, Refusal::Failed(NOT_VALID));
        assert_eq!(lagging(unknown).await, Refusal::Failed(MALFORMED));
        assert_eq!(lagging(trailing).await, Refusal::Failed(MALFORMED));
        assert_eq!(lagging(trailing_refusal).await, Refusal::Failed(MALFORMED));
        assert_eq!(lagging(garbage).await, Refusal::Failed(NOT_A_CERT));
        assert_eq!(lagging(too_large).await, Refusal::Failed(TOO_LARGE));
        assert_eq!(lagging(cut).await, Refusal::Failed(MALFORMED));
        assert_eq!(lagging(with(|_, _| vec![0x00])).await, Refusal::NotReissued);
    }

    async fn shown_after(records: Vec<u8>) -> (Vec<u8>, ConnectionError, DeviceProof) {
        let directory = LocalDirectory::new();
        let laptop = old(&directory, Identity::generate()).await;
        let endpoint = bind_local(SecretKey::generate(), &directory, None)
            .await
            .unwrap();
        let peer = NodeId::new(endpoint.id());
        let leading = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut head = [0u8; 70];
            recv.read_exact(&mut head).await.unwrap();
            let sent = leading(&[ROTATED], records, Vec::new());
            send.write_all(&sent).await.unwrap();
            let shown = drain(&mut recv).await;
            let _ = send.write_all(&[0x00]).await;
            let _ = send.finish();
            ([&head[..], &shown].concat(), conn.closed().await)
        });

        let conn = laptop.connect(peer).await.unwrap();
        greet(&conn, laptop.hello()).await.unwrap_err();
        let (sent, closed) = leading.await.unwrap();
        (sent, closed, laptop.proof().unwrap())
    }

    #[tokio::test]
    async fn the_lagging_side_says_that_it_is_ready_only_after_good_records() {
        let (sent, closed, proof) = shown_after(records_of(&[FORK])).await;
        assert_eq!(sent, head_frame(Some(&Head::of(proof.log()))));
        assert!(
            matches!(
                &closed,
                ConnectionError::ApplicationClosed(close) if close.error_code == 1u32.into()
            ),
            "{closed:?}"
        );

        let (sent, closed, proof) = shown_after(records_of(&[ROTATED])).await;
        assert_eq!(sent, behind(&proof));
        assert!(
            matches!(
                &closed,
                ConnectionError::ApplicationClosed(close) if close.error_code == 4u32.into()
            ),
            "{closed:?}"
        );
    }

    #[tokio::test]
    async fn the_lagging_side_sends_no_certificate_and_no_name_in_a_catch_up() {
        let (sent, _closed, proof) = shown_after(records_of(&[ROTATED])).await;
        let cert = proof.cert();
        let name = cert.name().as_str().as_bytes();

        assert_eq!(sent.len(), 71);
        assert_eq!(sent[70], READY);
        assert!(!name.is_empty());
        assert!(!holds(&sent, name));
        assert!(!holds(&sent, &cert.to_canonical_bytes()));
        assert!(!holds(&sent, cert.node().endpoint_id().as_bytes()));
    }

    #[tokio::test]
    async fn a_node_without_a_proof_that_names_an_older_head_gets_the_records_and_nothing_else() {
        let directory = LocalDirectory::new();
        let device = Identity::generate().id();
        let (root, bundle) = root_with(&directory, &[device]).await;
        let stranger = node(&directory, None).await;
        let mut events = root.events();
        let conn = stranger.connect(root.id()).await.unwrap();

        let named = behind(&proof_for(stranger.id()));
        let (_send, mut recv) = send(&conn, &named, true).await;
        let got = recv.read_to_end(256 * 1024).await.unwrap();
        conn.close(4u32.into(), b"test");

        assert_eq!(
            got,
            [
                head_frame(Some(&Head::of(bundle.log()))),
                records_frame(bundle.log().rotations()),
                reissued_frame(None),
            ]
            .concat()
        );
        for node in [root.id(), device] {
            let cert = bundle.cert_for(node).unwrap();
            assert!(!holds(&got, &cert.to_canonical_bytes()));
            assert!(!holds(&got, cert.name().as_str().as_bytes()));
            assert!(!holds(&got, node.endpoint_id().as_bytes()));
        }
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerRejected {
                peer: stranger.id(),
                person: Some(person(ALICE)),
                reason: "the peer has an older key log and the rotation bundle has no certificate for it; \
                         if it is your device, pair it again",
                direction: Direction::Incoming
            }
        );
        assert!(ping(&conn, 1).await.is_err());
    }

    async fn leading_refuses(shown: impl FnOnce(NodeId) -> Vec<u8>) -> (NetEvent, Vec<u8>) {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, None).await;
        let (root, _bundle) = root_with(&directory, &[dialer.id()]).await;
        let mut events = root.events();
        let conn = dialer.connect(root.id()).await.unwrap();
        let shown = shown(dialer.id());
        let mut before = vec![0u8; 70 + records_of(&[ROTATED]).len()];

        let (mut send, mut recv) = send(&conn, &shown[..70], false).await;
        recv.read_exact(&mut before).await.unwrap();
        send.write_all(&shown[70..]).await.unwrap();
        send.finish().unwrap();
        let event = hello_event(&mut events).await;

        (event, [before, drain(&mut recv).await].concat())
    }

    #[tokio::test]
    async fn the_leading_side_answers_only_the_one_byte_that_says_ready() {
        let old_head = |own| behind(&proof_for(own))[..70].to_vec();
        let with = move |rest: Vec<u8>| move |own| [old_head(own), rest].concat();
        let records = records_of(&[ROTATED]);

        for rest in [
            Vec::new(),
            vec![0x00],
            vec![0x02],
            vec![READY, 0x00],
            cert_frame(&proof_for(Identity::generate().id()).cert().clone()),
        ] {
            let (event, got) = leading_refuses(with(rest.clone())).await;

            assert!(
                matches!(event, NetEvent::HelloFailed { reason, .. } if reason == MALFORMED),
                "{event:?} after {rest:?}"
            );
            assert_eq!(got.len(), 70 + records.len(), "{rest:?}");
            assert_eq!(got[70..], records);
        }
    }
}
