use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};

use crate::{
    error::{Error, Result},
    service::PING,
};

pub(crate) const PEER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PAYLOAD: usize = 64;

pub(crate) async fn echo(mut send: SendStream, mut recv: RecvStream) -> Result<()> {
    let payload = tokio::time::timeout(PEER_TIMEOUT, recv.read_to_end(MAX_PAYLOAD))
        .await
        .map_err(|_| Error::PeerTimeout(PEER_TIMEOUT))?
        .map_err(Error::stream)?;
    send.write_all(&payload).await.map_err(Error::stream)?;
    send.finish().map_err(Error::stream)
}

pub(crate) async fn ping(conn: &Connection, seq: u32) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(Error::stream)?;
    let msg = seq.to_be_bytes();
    send.write_all(&[PING]).await.map_err(Error::stream)?;
    send.write_all(&msg).await.map_err(Error::stream)?;
    send.finish().map_err(Error::stream)?;
    let reply = tokio::time::timeout(PEER_TIMEOUT, recv.read_to_end(MAX_PAYLOAD))
        .await
        .map_err(|_| Error::PeerTimeout(PEER_TIMEOUT))?
        .map_err(Error::stream)?;
    if reply != msg {
        return Err(Error::EchoMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{MAX_PAYLOAD, PING, ping};
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        error::Error,
        event::{Events, NetEvent},
        hello::{Hello, greet},
        identity::Identity,
        node::Node,
    };

    async fn connect(dialer: &Node, listener: &Node) -> iroh::endpoint::Connection {
        let conn = dialer.connect(listener.id()).await.unwrap();
        greet(&conn, &Hello::of(dialer.id(), None)).await.unwrap();
        conn
    }

    async fn node(directory: &LocalDirectory) -> Node {
        let config = NodeConfig {
            identity: Identity::generate(),
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: None,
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
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        };
        Node::bind(config).await.unwrap()
    }

    async fn stream_failure(events: &mut Events) -> NetEvent {
        let waiting = async {
            loop {
                match events.next().await {
                    Some(event @ NetEvent::StreamFailed { .. }) => return event,
                    Some(_) => continue,
                    None => panic!("the node closed"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("no stream failure within 5 s")
    }

    #[tokio::test]
    async fn a_request_that_is_too_long_fails_alone_and_the_connection_keeps_working() {
        let directory = LocalDirectory::new();
        let (dialer, listener) = (node(&directory).await, node(&directory).await);
        let mut events = listener.events();
        let conn = connect(&dialer, &listener).await;

        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[PING]).await.unwrap();
        send.write_all(&[0u8; MAX_PAYLOAD + 1]).await.unwrap();
        send.finish().unwrap();

        let failure = stream_failure(&mut events).await;
        assert!(
            matches!(failure, NetEvent::StreamFailed { peer, .. } if peer == dialer.id()),
            "{failure:?}"
        );
        ping(&conn, 1).await.unwrap();
    }

    #[tokio::test]
    async fn a_stalled_request_does_not_hold_up_the_next_one() {
        let directory = LocalDirectory::new();
        let (dialer, listener) = (node(&directory).await, node(&directory).await);
        let conn = connect(&dialer, &listener).await;

        let (mut stalled, _recv) = conn.open_bi().await.unwrap();
        stalled.write_all(&[PING, b'h', b'a']).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), ping(&conn, 1))
            .await
            .expect("the ping waited for the stalled request")
            .unwrap();
    }

    #[tokio::test]
    async fn ping_fails_once_the_peer_is_gone() {
        let directory = LocalDirectory::new();
        let (dialer, listener) = (node(&directory).await, node(&directory).await);
        let conn = connect(&dialer, &listener).await;
        ping(&conn, 1).await.unwrap();

        listener.close().await;

        let error = ping(&conn, 2).await.unwrap_err();
        assert!(matches!(error, Error::Stream(_)), "{error}");
    }
}
