use std::sync::Arc;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::broadcast;

use crate::{
    error::{Error, Result, report},
    event::NetEvent,
    id::NodeId,
    ping::{PEER_TIMEOUT, echo},
    sync::Syncer,
};

pub(crate) const PING: u8 = 0x01;
pub(crate) const SYNC: u8 = 0x02;
pub(crate) const BUNDLE: u8 = 0x03;
pub(crate) const SHARE: u8 = 0x04;
pub(crate) const SHARE_REQUEST: u8 = 0x05;
pub(crate) const RELAYS: u8 = 0x06;
pub(crate) const REACH: u8 = 0x08;
pub(crate) const CLOSED_STREAM: u32 = 1;
pub(crate) const UNKNOWN_SERVICE: u32 = 2;

pub(crate) async fn serve(
    conn: &Connection,
    peer: NodeId,
    syncer: &Arc<Syncer>,
    events: &broadcast::Sender<NetEvent>,
) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        let (syncer, events) = (syncer.clone(), events.clone());
        tokio::spawn(async move {
            if let Err(error) = dispatch(send, recv, peer, &syncer).await {
                let _ = events.send(NetEvent::StreamFailed {
                    peer,
                    reason: report(&error),
                });
            }
        });
    }
}

async fn dispatch(
    mut send: SendStream,
    mut recv: RecvStream,
    peer: NodeId,
    syncer: &Arc<Syncer>,
) -> Result<()> {
    let mut service = [0u8; 1];
    tokio::time::timeout(PEER_TIMEOUT, recv.read_exact(&mut service))
        .await
        .map_err(|_| Error::PeerTimeout(PEER_TIMEOUT))?
        .map_err(Error::stream)?;

    match service {
        [PING] => echo(send, recv).await,
        [SYNC] if syncer.own.person().is_some() => {
            syncer.answer(send, recv, peer).await;
            Ok(())
        }
        [BUNDLE] if syncer.own.person().is_some() => {
            syncer.answer_bundle(send, recv, peer).await;
            Ok(())
        }
        [SHARE] if syncer.own.person().is_some() => {
            syncer.answer_share(send, recv, peer).await;
            Ok(())
        }
        [SHARE_REQUEST] if syncer.own.person().is_some() => {
            syncer.answer_share_request(send, recv, peer).await;
            Ok(())
        }
        [RELAYS] if syncer.own.person().is_some() => {
            syncer.answer_relays(send, recv, peer).await;
            Ok(())
        }
        [REACH] if syncer.own.person().is_some() => {
            syncer.answer_reach(send, recv, peer).await;
            Ok(())
        }
        _ => {
            let _ = send.reset(UNKNOWN_SERVICE.into());
            let _ = recv.stop(UNKNOWN_SERVICE.into());
            Ok(())
        }
    }
}
