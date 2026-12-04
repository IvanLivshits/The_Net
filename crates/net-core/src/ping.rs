use std::time::Duration;

use iroh::endpoint::Connection;
use tokio::sync::broadcast;

use crate::{
    error::{Error, Result},
    event::NetEvent,
    id::NodeId,
    paths::watch_paths,
};

pub(crate) const ALPN: &[u8] = b"thenet/ping/0";

const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn serve(conn: Connection, events: broadcast::Sender<NetEvent>) -> Result<()> {
    let peer = NodeId::new(conn.remote_id());
    let _ = events.send(NetEvent::Connected { peer });
    watch_paths(&conn, peer, events.clone());

    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let payload = recv.read_to_end(64).await.map_err(Error::stream)?;
        send.write_all(&payload).await.map_err(Error::stream)?;
        send.finish().map_err(Error::stream)?;
    }
    let _ = events.send(NetEvent::Disconnected { peer });
    Ok(())
}

pub(crate) async fn ping(conn: &Connection, seq: u32) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(Error::stream)?;
    let msg = seq.to_be_bytes();
    send.write_all(&msg).await.map_err(Error::stream)?;
    send.finish().map_err(Error::stream)?;
    let reply = tokio::time::timeout(REPLY_TIMEOUT, recv.read_to_end(64))
        .await
        .map_err(|_| Error::ReplyTimeout(REPLY_TIMEOUT))?
        .map_err(Error::stream)?;
    if reply != msg {
        return Err(Error::EchoMismatch);
    }
    Ok(())
}
