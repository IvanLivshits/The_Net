use std::time::Duration;

use anyhow::{Result, bail};
use iroh::endpoint::Connection;

use crate::paths::watch_paths;

pub(crate) const ALPN: &[u8] = b"thenet/ping/0";

pub(crate) async fn serve(conn: Connection) -> Result<()> {
    let peer = conn.remote_id();
    println!("[+] {} connected", peer.fmt_short());
    watch_paths(&conn, peer.fmt_short().to_string());

    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let payload = recv.read_to_end(64).await?;
        send.write_all(&payload).await?;
        send.finish()?;
    }
    println!("[-] {} disconnected", peer.fmt_short());
    Ok(())
}

pub(crate) async fn ping(conn: &Connection, seq: u32) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let msg = seq.to_be_bytes();
    send.write_all(&msg).await?;
    send.finish()?;
    let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64)).await??;
    if reply != msg {
        bail!("echo mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::endpoint::Connection;

    use super::{ping, serve};
    use crate::testing::connected_pair;

    async fn request(conn: &Connection, payload: &[u8]) -> Vec<u8> {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(payload).await.unwrap();
        send.finish().unwrap();

        tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(64))
            .await
            .expect("no reply within 5 s")
            .unwrap()
    }

    #[tokio::test]
    async fn serve_echoes_the_payload_back() {
        let pair = connected_pair().await;
        tokio::spawn(serve(pair.incoming.clone()));

        assert_eq!(request(&pair.outgoing, b"hello").await, b"hello");
    }

    #[tokio::test]
    async fn serve_answers_every_stream_of_a_connection() {
        let pair = connected_pair().await;
        tokio::spawn(serve(pair.incoming.clone()));

        assert_eq!(request(&pair.outgoing, b"one").await, b"one");
        assert_eq!(request(&pair.outgoing, b"two").await, b"two");
    }

    #[tokio::test]
    async fn ping_succeeds_when_the_peer_echoes() {
        let pair = connected_pair().await;
        tokio::spawn(serve(pair.incoming.clone()));

        ping(&pair.outgoing, 7).await.unwrap();
    }

    #[tokio::test]
    async fn ping_fails_when_the_reply_differs_from_the_request() {
        let pair = connected_pair().await;
        let incoming = pair.incoming.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = incoming.accept_bi().await.unwrap();
            recv.read_to_end(64).await.unwrap();
            send.write_all(b"nope").await.unwrap();
            send.finish().unwrap();
            incoming.closed().await;
        });

        let error = ping(&pair.outgoing, 7).await.unwrap_err();

        assert!(format!("{error:#}").contains("echo mismatch"), "{error:#}");
    }

    #[tokio::test]
    async fn ping_fails_when_the_peer_closes_without_replying() {
        let pair = connected_pair().await;
        let incoming = pair.incoming.clone();
        tokio::spawn(async move {
            let (mut send, mut recv) = incoming.accept_bi().await.unwrap();
            recv.read_to_end(64).await.unwrap();
            send.finish().unwrap();
            incoming.closed().await;
        });

        assert!(ping(&pair.outgoing, 7).await.is_err());
    }
}
