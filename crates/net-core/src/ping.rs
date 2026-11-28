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
