use std::{future::Future, sync::Arc};

use iroh::endpoint::{
    Connection, ConnectionError, ReadExactError, ReadToEndError, RecvStream, SendStream,
};

use crate::{
    access::admit,
    device_proof::DeviceProof,
    error::Error,
    event::Direction,
    id::NodeId,
    peer::Peer,
    person::PersonId,
    ping::PEER_TIMEOUT,
    registry::{Entry, REVOKED, Registry},
    rotation::KeyLog,
};

pub(crate) const ALPN: &[u8] = b"thenet/0";
pub(crate) const CLOSED_NORMALLY: u32 = 0;
pub(crate) const CLOSED_AFTER_HELLO_FAILED: u32 = 1;
pub(crate) const CLOSED_AFTER_REJECTION: u32 = 2;

const VERSION: u8 = 0x01;
const NO_PROOF: u8 = 0x00;
const HAS_PROOF: u8 = 0x01;
const MAX_PROOF: usize = crate::device_proof::MAX_BYTES;

pub(crate) const NO_HELLO: &str = "the peer sent no hello in time";
pub(crate) const CLOSED: &str = "the peer closed the connection during the hello";
pub(crate) const UNKNOWN_VERSION: &str = "the version of the hello is not known";
pub(crate) const MALFORMED: &str = "the hello is not well formed";
pub(crate) const TOO_LARGE: &str = "the proof is larger than 128 KiB";
pub(crate) const NOT_A_PROOF: &str = "the proof is not a device proof";
pub(crate) const NOT_VALID: &str = "the proof is not valid";
pub(crate) const FOREIGN: &str = "the proof is for another node";
const NOT_CHECKED: &str = "the proof could not be checked";
pub(crate) const OUTDATED_ROOT: &str =
    "the certificate of the peer is of a root key that the person rotated away from";
pub(crate) const NEWER_ROOT: &str =
    "the certificate of the peer is of a newer root key: this device missed a rotation";
pub(crate) const OTHER_ROOT: &str =
    "the certificate of the peer is not signed by the root key that this device knows";

type Outcome<T> = Result<T, &'static str>;
type Standing = Result<(), &'static str>;

#[derive(Debug)]
pub(crate) struct Hello {
    frame: Vec<u8>,
    person: Option<PersonId>,
    log: Option<Arc<KeyLog>>,
    registry: Arc<Registry>,
}

impl Hello {
    pub(crate) fn new(proof: Option<&DeviceProof>, registry: Arc<Registry>) -> Self {
        Self {
            frame: frame(proof),
            person: proof.map(|proof| proof.cert().person_id()),
            log: proof.map(|proof| Arc::new(proof.log().clone())),
            registry,
        }
    }

    fn admitted(
        &self,
        conn: &Connection,
        (peer, standing): &(Peer, Standing),
        direction: Direction,
    ) -> Result<Entry, Refusal> {
        let person = peer.person();
        let rejected = |reason| Refusal::Rejected { person, reason };

        admit(self.person, person).map_err(rejected)?;
        standing.map_err(rejected)?;
        self.registry
            .enter(conn, peer.node(), person, direction)
            .ok_or_else(|| rejected(REVOKED))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Failed(&'static str),
    Rejected {
        person: Option<PersonId>,
        reason: &'static str,
    },
    RejectedByPeer,
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Self {
        Self::Failed(reason)
    }
}

pub(crate) fn frame(proof: Option<&DeviceProof>) -> Vec<u8> {
    let Some(proof) = proof else {
        return vec![VERSION, NO_PROOF];
    };
    let proof = proof.to_canonical_bytes();

    let mut bytes = Vec::with_capacity(2 + 4 + proof.len());
    bytes.push(VERSION);
    bytes.push(HAS_PROOF);
    bytes.extend_from_slice(&(proof.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&proof);
    bytes
}

pub(crate) type Admitted = (Peer, Entry);

pub(crate) async fn greet(conn: &Connection, own: &Hello) -> Result<Admitted, Refusal> {
    let remote = NodeId::new(conn.remote_id());
    let outcome = within(async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| CLOSED)?;
        write(&mut send, &own.frame).await?;
        let seen = read(&mut recv, remote, own.log.clone()).await?;
        let entry = own.admitted(conn, &seen, Direction::Outgoing)?;
        Ok((seen.0, entry))
    })
    .await;
    settle(conn, outcome.map_err(|refusal| heard(conn, refusal)))
}

pub(crate) async fn answer(conn: &Connection, own: &Hello) -> Result<Admitted, Refusal> {
    let remote = NodeId::new(conn.remote_id());
    let outcome = within(async {
        let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| CLOSED)?;
        let seen = read(&mut recv, remote, own.log.clone()).await?;
        let entry = own.admitted(conn, &seen, Direction::Incoming)?;
        write(&mut send, &own.frame).await?;
        Ok((seen.0, entry))
    })
    .await;
    settle(conn, outcome)
}

async fn within(
    exchange: impl Future<Output = Result<Admitted, Refusal>>,
) -> Result<Admitted, Refusal> {
    tokio::time::timeout(PEER_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(Refusal::Failed(NO_HELLO)))
}

pub(crate) fn rejected_by_peer(conn: &Connection) -> bool {
    matches!(
        conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(close))
            if close.error_code == CLOSED_AFTER_REJECTION.into()
    )
}

fn heard(conn: &Connection, refusal: Refusal) -> Refusal {
    if rejected_by_peer(conn) && refusal == Refusal::Failed(CLOSED) {
        Refusal::RejectedByPeer
    } else {
        refusal
    }
}

fn settle(conn: &Connection, outcome: Result<Admitted, Refusal>) -> Result<Admitted, Refusal> {
    match &outcome {
        Ok(_) | Err(Refusal::RejectedByPeer) => {}
        Err(Refusal::Failed(_)) => conn.close(CLOSED_AFTER_HELLO_FAILED.into(), b"hello"),
        Err(Refusal::Rejected { .. }) => conn.close(CLOSED_AFTER_REJECTION.into(), b"rejected"),
    }
    outcome
}

async fn write(send: &mut SendStream, frame: &[u8]) -> Outcome<()> {
    send.write_all(frame).await.map_err(|_| CLOSED)?;
    send.finish().map_err(|_| CLOSED)
}

async fn read(
    recv: &mut RecvStream,
    remote: NodeId,
    own: Option<Arc<KeyLog>>,
) -> Outcome<(Peer, Standing)> {
    let [version, has_proof] = array(recv).await?;
    if version != VERSION {
        return Err(UNKNOWN_VERSION);
    }

    let proof = match has_proof {
        NO_PROOF => None,
        HAS_PROOF => {
            let length = u32::from_be_bytes(array(recv).await?) as usize;
            if length > MAX_PROOF {
                return Err(TOO_LARGE);
            }
            let mut bytes = vec![0u8; length];
            recv.read_exact(&mut bytes).await.map_err(cut_short)?;
            Some(bytes)
        }
        _ => return Err(MALFORMED),
    };
    match recv.read_to_end(0).await {
        Ok(_) => {}
        Err(ReadToEndError::TooLong) => return Err(MALFORMED),
        Err(ReadToEndError::Read(_)) => return Err(CLOSED),
    }

    let Some(bytes) = proof else {
        return Ok((Peer::new(remote, None), Ok(())));
    };
    let (proof, standing) =
        tokio::task::spawn_blocking(move || check(&bytes, remote, own.as_deref()))
            .await
            .map_err(|_| NOT_CHECKED)??;
    Ok((Peer::new(remote, Some(proof)), standing))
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

fn check(bytes: &[u8], remote: NodeId, own: Option<&KeyLog>) -> Outcome<(DeviceProof, Standing)> {
    let proof = DeviceProof::from_canonical_bytes(bytes).map_err(|_| NOT_A_PROOF)?;
    proof.verify().map_err(|_| NOT_VALID)?;
    if proof.cert().node() != remote {
        return Err(FOREIGN);
    }
    let standing = standing(&proof, own);
    Ok((proof, standing))
}

fn standing(proof: &DeviceProof, own: Option<&KeyLog>) -> Standing {
    let Some(own) = own.filter(|own| own.person_id() == proof.cert().person_id()) else {
        return Ok(());
    };
    match proof.cert().verify(own) {
        Ok(()) => Ok(()),
        Err(Error::OutdatedRootSeq { .. }) => Err(OUTDATED_ROOT),
        Err(Error::UnknownRootSeq(_)) => Err(NEWER_ROOT),
        Err(_) => Err(OTHER_ROOT),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    use iroh::{
        SecretKey,
        endpoint::{Connection, ConnectionError, RecvStream, SendStream},
    };

    use super::{
        ALPN, CLOSED, FOREIGN, Hello, MALFORMED, NEWER_ROOT, NO_HELLO, NOT_A_PROOF, NOT_VALID,
        OTHER_ROOT, OUTDATED_ROOT, Refusal, TOO_LARGE, UNKNOWN_VERSION, check, frame, greet,
        standing,
    };
    use crate::{
        access::{ANOTHER_PERSON, Access, NO_PROOF},
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::{
            DeviceProof,
            testing::{proof_after_rotation, proof_for, proof_of},
        },
        error::Error,
        event::{Direction, Events, NetEvent},
        id::NodeId,
        identity::Identity,
        node::{Node, bind_local},
        person::PersonId,
        ping::ping,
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
                        | NetEvent::RejectedByPeer { .. }),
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
        assert_eq!(conn.peer().proof(), listening.proof());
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
    fn a_hello_without_a_proof_is_the_version_and_a_zero() {
        assert_eq!(frame(None), [0x01, 0x00]);
    }

    #[test]
    fn a_hello_with_a_proof_is_the_version_a_one_the_length_and_the_proof() {
        let proof = proof_for(Identity::generate().id());
        let bytes = proof.to_canonical_bytes();

        let hello = frame(Some(&proof));

        assert_eq!(hello[..2], [0x01, 0x01]);
        assert_eq!(hello[2..6], (bytes.len() as u32).to_be_bytes());
        assert_eq!(hello[6..], bytes);
    }

    #[test]
    fn a_received_proof_must_parse_verify_and_name_the_peer() {
        let peer = Identity::generate().id();
        let proof = proof_for(peer);
        let bytes = proof.to_canonical_bytes();
        let mut changed = bytes.clone();
        changed[3 + 69 + 2 + 85] ^= 0x01;

        assert_eq!(check(&bytes, peer, None), Ok((proof, Ok(()))));
        assert_eq!(check(&bytes, Identity::generate().id(), None), Err(FOREIGN));
        assert_eq!(check(&changed, peer, None), Err(NOT_VALID));
        assert_eq!(
            check(&bytes[..bytes.len() - 1], peer, None),
            Err(NOT_A_PROOF)
        );
        assert_eq!(check(&[], peer, None), Err(NOT_A_PROOF));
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
        let (peer, _closed) = acceptor(&directory, |_| vec![0x02, 0x00]).await;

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
        let hello = frame(dialing.proof());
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
    async fn an_acceptor_rejects_a_device_of_another_person_and_sends_no_hello() {
        turned_away(Some(BOB), ALICE, ANOTHER_PERSON).await;
    }

    #[tokio::test]
    async fn an_acceptor_with_a_proof_rejects_a_dialer_without_a_proof_and_sends_no_hello() {
        turned_away(None, ALICE, NO_PROOF).await;
    }

    #[tokio::test]
    async fn a_dialer_with_a_proof_rejects_an_acceptor_without_a_proof() {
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
            NetEvent::PeerIdentified {
                peer: dialer.id(),
                person: Some(person(ALICE)),
                direction: Direction::Incoming
            }
        );
        listener.close().await;
        while let Some(event) = heard.next().await {
            assert!(!matches!(event, NetEvent::PeerRejected { .. }), "{event:?}");
        }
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

    #[tokio::test]
    async fn a_broken_proof_of_another_person_is_a_failed_hello_and_not_a_rejection() {
        let tampered = |own| {
            let mut hello = frame(Some(&proof_of(BOB, own)));
            hello[6 + 3 + 69 + 2 + 85] ^= 0x01;
            hello
        };
        let foreign = |_| frame(Some(&proof_of(BOB, Identity::generate().id())));

        assert_eq!(refused_by(Some(ALICE), tampered, true).await, NOT_VALID);
        assert_eq!(refused_by(Some(ALICE), foreign, true).await, FOREIGN);
        assert_eq!(
            refused_by(Some(ALICE), |_| vec![0x02, 0x00], true).await,
            UNKNOWN_VERSION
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
        refused_by(None, bytes_for, finish).await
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
        assert!(
            !matches!(&reply, Ok(bytes) if !bytes.is_empty()),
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

    #[tokio::test]
    async fn a_proof_for_another_node_closes_the_connection() {
        let foreign = |_| frame(Some(&proof_for(Identity::generate().id())));

        assert_eq!(refused(foreign, true).await, FOREIGN);
    }

    #[tokio::test]
    async fn a_proof_with_a_changed_byte_closes_the_connection() {
        let tampered = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            hello[6 + 3 + 69 + 2 + 85] ^= 0x01;
            hello
        };

        assert_eq!(refused(tampered, true).await, NOT_VALID);
    }

    #[tokio::test]
    async fn bytes_that_are_not_a_proof_close_the_connection() {
        let garbage = |_| [&[0x01, 0x01, 0, 0, 0, 3][..], b"abc"].concat();

        assert_eq!(refused(garbage, true).await, NOT_A_PROOF);
    }

    #[tokio::test]
    async fn a_proof_longer_than_128_kib_closes_the_connection_before_it_is_read() {
        let announced = |_| [&[0x01, 0x01][..], &(128 * 1024 + 1u32).to_be_bytes()].concat();

        assert_eq!(refused(announced, false).await, TOO_LARGE);
    }

    #[tokio::test]
    async fn a_proof_of_128_kib_is_read_and_then_checked() {
        let largest = |_| {
            [
                &[0x01, 0x01][..],
                &(128 * 1024u32).to_be_bytes(),
                &vec![0u8; 128 * 1024],
            ]
            .concat()
        };

        assert_eq!(refused(largest, true).await, NOT_A_PROOF);
    }

    #[tokio::test]
    async fn a_proof_of_version_1_from_an_older_node_is_accepted() {
        let (dialer, listener) = pair(None, Some(ALICE)).await;
        let mut events = listener.events();
        let proof = proof_for(dialer.id());
        let record = proof.log().inception().to_canonical_bytes();
        let cert = proof.cert().to_canonical_bytes();
        let older = [
            &[0x01][..],
            &(record.len() as u16).to_be_bytes(),
            &record,
            &(cert.len() as u16).to_be_bytes(),
            &cert,
        ]
        .concat();
        let hello = [
            &[0x01, 0x01][..],
            &(older.len() as u32).to_be_bytes(),
            &older,
        ]
        .concat();
        let conn = dialer.connect(listener.id()).await.unwrap();

        let _streams = send(&conn, &hello, true).await;

        assert_ne!(hello, frame(Some(&proof)));
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerIdentified {
                peer: dialer.id(),
                person: Some(person(ALICE)),
                direction: Direction::Incoming
            }
        );
    }

    #[tokio::test]
    async fn an_unknown_version_closes_the_connection() {
        assert_eq!(refused(|_| vec![0x02, 0x00], true).await, UNKNOWN_VERSION);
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

        assert_eq!(refused(|_| vec![0x01, 0x02], true).await, MALFORMED);
        assert_eq!(refused(|_| vec![0x01], true).await, MALFORMED);
        assert_eq!(refused(|_| vec![0x01, 0x00, 0x00], true).await, MALFORMED);
        assert_eq!(refused(|_| vec![0x01, 0x01, 0, 0], true).await, MALFORMED);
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
                reason: MALFORMED,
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
        send(&conn, &[0x02, 0x00], true).await;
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
                NetEvent::Online { .. }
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
        let endpoint = bind_local(SecretKey::generate(), directory, None)
            .await
            .unwrap();
        let id = NodeId::new(endpoint.id());
        let reply = reply(id);
        let closed = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(conn.alpn(), ALPN);
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            recv.read_to_end(64 * 1024).await.unwrap();
            send.write_all(&reply).await.unwrap();
            send.finish().unwrap();
            conn.closed().await
        });
        (id, closed)
    }

    async fn dial(reply: impl FnOnce(NodeId) -> Vec<u8>) -> crate::error::Result<Option<PersonId>> {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, None).await;
        let (id, _closed) = acceptor(&directory, reply).await;

        let conn = dialer.dial(id).await?;
        assert_eq!(conn.peer().node(), id);
        Ok(conn.peer().person())
    }

    #[tokio::test]
    async fn the_dialer_accepts_a_good_hello_of_the_acceptor() {
        assert_eq!(dial(|_| frame(None)).await.unwrap(), None);
        assert_eq!(
            dial(|own| frame(Some(&proof_of(BOB, own)))).await.unwrap(),
            Some(person(BOB))
        );
    }

    #[tokio::test]
    async fn the_dialer_refuses_a_bad_hello_of_the_acceptor() {
        let foreign = |_| frame(Some(&proof_for(Identity::generate().id())));
        let tampered = |own| {
            let mut hello = frame(Some(&proof_for(own)));
            hello[6 + 3 + 69 + 2 + 85] ^= 0x01;
            hello
        };

        for (reply, reason) in [
            (
                Box::new(foreign) as Box<dyn FnOnce(NodeId) -> Vec<u8>>,
                FOREIGN,
            ),
            (Box::new(tampered), NOT_VALID),
            (Box::new(|_| vec![0x02, 0x00]), UNKNOWN_VERSION),
            (Box::new(|_| vec![]), MALFORMED),
        ] {
            let error = dial(reply).await.unwrap_err();

            assert!(
                matches!(error, Error::HelloFailed(found) if found == reason),
                "{error}"
            );
            assert_eq!(error.to_string(), format!("the hello failed: {reason}"));
        }
    }

    #[tokio::test]
    async fn a_dialer_whose_hello_is_refused_learns_that_the_peer_closed() {
        let (dialer, listener) = pair(None, None).await;
        let conn = dialer.connect(listener.id()).await.unwrap();
        let foreign = frame(Some(&proof_for(Identity::generate().id())));

        let hello = Hello {
            frame: foreign,
            person: None,
            log: None,
            registry: Arc::default(),
        };

        assert_eq!(
            greet(&conn, &hello).await.unwrap_err(),
            Refusal::Failed(CLOSED)
        );
    }

    #[test]
    fn a_certificate_is_checked_against_the_log_of_this_device_only_for_its_own_person() {
        let peer = Identity::generate().id();
        let (old, new) = (proof_of(ALICE, peer), proof_after_rotation(ALICE, peer));

        assert_eq!(standing(&old, None), Ok(()));
        assert_eq!(standing(&old, Some(old.log())), Ok(()));
        assert_eq!(standing(&new, Some(new.log())), Ok(()));
        assert_eq!(standing(&old, Some(new.log())), Err(OUTDATED_ROOT));
        assert_eq!(standing(&new, Some(old.log())), Err(NEWER_ROOT));
        assert_eq!(standing(&proof_of(BOB, peer), Some(new.log())), Ok(()));
        assert_eq!(
            check(&old.to_canonical_bytes(), peer, Some(new.log())),
            Ok((old, Err(OUTDATED_ROOT)))
        );
    }

    #[test]
    fn a_certificate_of_another_branch_of_the_log_is_not_of_the_root_key_that_is_known() {
        use crate::{
            device_cert::{DeviceCert, DeviceRole},
            person::InceptionRecord,
            root::RootKey,
            rotation::KeyLog,
        };
        let key = |seed: u8| RootKey::from_seed([seed; 32]);
        let start = KeyLog::from(InceptionRecord::new(&key(1).public(), &key(2).public()));
        let branch = |second: u8| {
            let log = start.rotate_to(&key(2), &key(second).public()).unwrap();
            log.rotate_to(&key(second), &key(second + 1).public())
                .unwrap()
        };
        let (own, other) = (branch(10), branch(20));
        let peer = Identity::generate().id();
        let name = "laptop".parse().unwrap();
        let cert = DeviceCert::issue(&key(20), &other, peer, DeviceRole::Full, name, 1).unwrap();
        let proof = DeviceProof::new(other, cert);
        proof.verify().unwrap();

        assert_eq!(standing(&proof, Some(&own)), Err(OTHER_ROOT));
    }

    async fn device(directory: &LocalDirectory, proof: fn(u8, NodeId) -> DeviceProof) -> Node {
        let identity = Identity::generate();
        let proof = Some(proof(ALICE, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn after_a_rotation_a_node_accepts_a_new_proof_and_rejects_an_old_one() {
        let directory = LocalDirectory::new();
        let root = device(&directory, proof_after_rotation).await;
        let updated = device(&directory, proof_after_rotation).await;
        let behind = device(&directory, proof_of).await;
        let mut events = root.events();

        let mut conn = updated.dial(root.id()).await.unwrap();
        conn.ping().await.unwrap();
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerIdentified {
                peer: updated.id(),
                person: Some(person(ALICE)),
                direction: Direction::Incoming
            }
        );

        let error = behind.dial(root.id()).await.unwrap_err();
        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerRejected {
                peer: behind.id(),
                person: Some(person(ALICE)),
                reason: OUTDATED_ROOT,
                direction: Direction::Incoming
            }
        );
    }

    #[tokio::test]
    async fn a_node_that_missed_a_rotation_rejects_a_peer_with_a_newer_proof() {
        let directory = LocalDirectory::new();
        let root = device(&directory, proof_after_rotation).await;
        let behind = device(&directory, proof_of).await;
        let mut events = behind.events();

        let error = root.dial(behind.id()).await.unwrap_err();

        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        assert_eq!(
            hello_event(&mut events).await,
            NetEvent::PeerRejected {
                peer: root.id(),
                person: Some(person(ALICE)),
                reason: NEWER_ROOT,
                direction: Direction::Incoming
            }
        );
    }

    #[tokio::test]
    async fn a_dialer_rejects_an_acceptor_whose_proof_is_older_or_newer_than_its_log() {
        for (own, theirs, reason) in [
            (
                proof_after_rotation as fn(u8, NodeId) -> DeviceProof,
                proof_of as fn(u8, NodeId) -> DeviceProof,
                OUTDATED_ROOT,
            ),
            (proof_of, proof_after_rotation, NEWER_ROOT),
        ] {
            let directory = LocalDirectory::new();
            let dialer = device(&directory, own).await;
            let (id, _closed) =
                acceptor(&directory, move |own| frame(Some(&theirs(ALICE, own)))).await;

            let error = dialer.dial(id).await.unwrap_err();

            assert!(
                matches!(error, Error::PeerRejected(found) if found == reason),
                "{error}"
            );
        }
    }
}
