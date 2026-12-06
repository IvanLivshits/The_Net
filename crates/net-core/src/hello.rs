use std::future::Future;

use iroh::endpoint::{Connection, ReadExactError, ReadToEndError, RecvStream, SendStream};

use crate::{device_proof::DeviceProof, id::NodeId, peer::Peer, ping::PEER_TIMEOUT};

pub(crate) const ALPN: &[u8] = b"thenet/0";
pub(crate) const CLOSED_NORMALLY: u32 = 0;
pub(crate) const CLOSED_AFTER_HELLO_FAILED: u32 = 1;

const VERSION: u8 = 0x01;
const NO_PROOF: u8 = 0x00;
const HAS_PROOF: u8 = 0x01;
const MAX_PROOF: usize = 16 * 1024;

pub(crate) const NO_HELLO: &str = "the peer sent no hello in time";
pub(crate) const CLOSED: &str = "the peer closed the connection during the hello";
pub(crate) const UNKNOWN_VERSION: &str = "the version of the hello is not known";
pub(crate) const MALFORMED: &str = "the hello is not well formed";
pub(crate) const TOO_LARGE: &str = "the proof is larger than 16 KiB";
pub(crate) const NOT_A_PROOF: &str = "the proof is not a device proof";
pub(crate) const NOT_VALID: &str = "the proof is not valid";
pub(crate) const FOREIGN: &str = "the proof is for another node";
const NOT_CHECKED: &str = "the proof could not be checked";

type Outcome<T> = Result<T, &'static str>;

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

pub(crate) async fn greet(conn: &Connection, own: &[u8]) -> Outcome<Peer> {
    let remote = NodeId::new(conn.remote_id());
    within(conn, async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| CLOSED)?;
        write(&mut send, own).await?;
        read(&mut recv, remote).await
    })
    .await
}

pub(crate) async fn answer(conn: &Connection, own: &[u8]) -> Outcome<Peer> {
    let remote = NodeId::new(conn.remote_id());
    within(conn, async {
        let (mut send, mut recv) = conn.accept_bi().await.map_err(|_| CLOSED)?;
        let peer = read(&mut recv, remote).await?;
        write(&mut send, own).await?;
        Ok(peer)
    })
    .await
}

async fn within(conn: &Connection, exchange: impl Future<Output = Outcome<Peer>>) -> Outcome<Peer> {
    let outcome = tokio::time::timeout(PEER_TIMEOUT, exchange)
        .await
        .unwrap_or(Err(NO_HELLO));
    if outcome.is_err() {
        conn.close(CLOSED_AFTER_HELLO_FAILED.into(), b"hello");
    }
    outcome
}

async fn write(send: &mut SendStream, frame: &[u8]) -> Outcome<()> {
    send.write_all(frame).await.map_err(|_| CLOSED)?;
    send.finish().map_err(|_| CLOSED)
}

async fn read(recv: &mut RecvStream, remote: NodeId) -> Outcome<Peer> {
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

    let proof = match proof {
        Some(bytes) => Some(
            tokio::task::spawn_blocking(move || check(&bytes, remote))
                .await
                .map_err(|_| NOT_CHECKED)??,
        ),
        None => None,
    };
    Ok(Peer::new(remote, proof))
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

fn check(bytes: &[u8], remote: NodeId) -> Outcome<DeviceProof> {
    let proof = DeviceProof::from_canonical_bytes(bytes).map_err(|_| NOT_A_PROOF)?;
    proof.verify().map_err(|_| NOT_VALID)?;
    if proof.cert().node() != remote {
        return Err(FOREIGN);
    }
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use iroh::{
        SecretKey,
        endpoint::{Connection, ConnectionError, RecvStream, SendStream},
    };

    use super::{
        ALPN, CLOSED, FOREIGN, MALFORMED, NO_HELLO, NOT_A_PROOF, NOT_VALID, TOO_LARGE,
        UNKNOWN_VERSION, check, frame, greet,
    };
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::testing::{proof_for, proof_of},
        error::Error,
        event::{Events, NetEvent},
        id::NodeId,
        identity::Identity,
        node::{Node, bind_local},
        person::PersonId,
        ping::ping,
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;

    fn person(seed: u8) -> PersonId {
        proof_of(seed, Identity::generate().id())
            .record()
            .person_id()
    }

    async fn node(directory: &LocalDirectory, person: Option<u8>) -> Node {
        let identity = Identity::generate();
        let proof = person.map(|seed| proof_of(seed, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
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
                        event @ (NetEvent::PeerIdentified { .. } | NetEvent::HelloFailed { .. }),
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
            }
        );
        conn.ping().await.unwrap();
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

        assert_eq!(check(&bytes, peer), Ok(proof));
        assert_eq!(check(&bytes, Identity::generate().id()), Err(FOREIGN));
        assert_eq!(check(&changed, peer), Err(NOT_VALID));
        assert_eq!(check(&bytes[..bytes.len() - 1], peer), Err(NOT_A_PROOF));
        assert_eq!(check(&[], peer), Err(NOT_A_PROOF));
    }

    #[tokio::test]
    async fn two_devices_of_one_person_see_the_person_of_each_other() {
        sees(Some(ALICE), Some(ALICE)).await;
    }

    #[tokio::test]
    async fn devices_of_two_persons_connect_and_each_sees_the_person_of_the_other() {
        sees(Some(ALICE), Some(BOB)).await;
    }

    #[tokio::test]
    async fn a_node_without_a_proof_connects_and_has_no_person() {
        sees(Some(ALICE), None).await;
        sees(None, Some(ALICE)).await;
        sees(None, None).await;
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
        let (dialer, listener) = pair(None, None).await;
        let mut events = listener.events();
        let conn = dialer.connect(listener.id()).await.unwrap();
        let started = Instant::now();

        let (_send, mut recv) = send(&conn, &bytes_for(dialer.id()), finish).await;

        let NetEvent::HelloFailed { peer, reason } = hello_event(&mut events).await else {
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
    async fn a_proof_longer_than_16_kib_closes_the_connection_before_it_is_read() {
        let announced = |_| [&[0x01, 0x01][..], &(16 * 1024 + 1u32).to_be_bytes()].concat();

        assert_eq!(refused(announced, false).await, TOO_LARGE);
    }

    #[tokio::test]
    async fn a_proof_of_16_kib_is_read_and_then_checked() {
        let largest = |_| {
            [
                &[0x01, 0x01][..],
                &(16 * 1024u32).to_be_bytes(),
                &vec![0u8; 16 * 1024],
            ]
            .concat()
        };

        assert_eq!(refused(largest, true).await, NOT_A_PROOF);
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
                reason: UNKNOWN_VERSION,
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
            }
        );
        assert!(started.elapsed() >= Duration::from_millis(4500));
        assert!(ping(&conn, 1).await.is_err());
    }

    #[tokio::test]
    async fn the_events_of_a_good_and_of_a_failed_hello_are_in_order() {
        let (dialer, listener) = pair(Some(ALICE), None).await;
        let mut events = listener.events();
        let peer = dialer.id();

        dialer.dial(listener.id()).await.unwrap().close();
        let conn = dialer.connect(listener.id()).await.unwrap();
        send(&conn, &[0x02, 0x00], true).await;

        let mut seen = Vec::new();
        while seen.len() < 6 {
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
                NetEvent::Connected { peer },
                NetEvent::PeerIdentified {
                    peer,
                    person: Some(person(ALICE)),
                },
                NetEvent::Disconnected { peer },
                NetEvent::Connected { peer },
                NetEvent::HelloFailed {
                    peer,
                    reason: UNKNOWN_VERSION,
                },
                NetEvent::Disconnected { peer },
            ]
        );
    }

    async fn acceptor(directory: &LocalDirectory, reply: impl FnOnce(NodeId) -> Vec<u8>) -> NodeId {
        let endpoint = bind_local(SecretKey::generate(), directory, None)
            .await
            .unwrap();
        let id = NodeId::new(endpoint.id());
        let reply = reply(id);
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(conn.alpn(), ALPN);
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            recv.read_to_end(64 * 1024).await.unwrap();
            send.write_all(&reply).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
        id
    }

    async fn dial(reply: impl FnOnce(NodeId) -> Vec<u8>) -> crate::error::Result<Option<PersonId>> {
        let directory = LocalDirectory::new();
        let dialer = node(&directory, Some(ALICE)).await;
        let id = acceptor(&directory, reply).await;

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

        assert_eq!(greet(&conn, &foreign).await, Err(CLOSED));
    }
}
