use std::sync::Arc;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::broadcast;

use crate::{
    access::{Audience, Kin},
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
pub(crate) const FRIENDS: u8 = 0x0B;
pub(crate) const CLOSED_STREAM: u32 = 1;
pub(crate) const UNKNOWN_SERVICE: u32 = 2;

pub(crate) fn audience(service: u8) -> Option<Audience> {
    match service {
        PING => Some(Audience::Everyone),
        SYNC | BUNDLE | SHARE | SHARE_REQUEST | RELAYS | REACH | FRIENDS => {
            Some(Audience::OwnDevices)
        }
        _ => None,
    }
}

pub(crate) async fn serve(
    conn: &Connection,
    peer: NodeId,
    kin: Kin,
    syncer: &Arc<Syncer>,
    events: &broadcast::Sender<NetEvent>,
) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        let (syncer, events) = (syncer.clone(), events.clone());
        tokio::spawn(async move {
            if let Err(error) = dispatch(send, recv, peer, kin, &syncer).await {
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
    kin: Kin,
    syncer: &Arc<Syncer>,
) -> Result<()> {
    let mut service = [0u8; 1];
    tokio::time::timeout(PEER_TIMEOUT, recv.read_exact(&mut service))
        .await
        .map_err(|_| Error::PeerTimeout(PEER_TIMEOUT))?
        .map_err(Error::stream)?;

    let [service] = service;
    let admitted = audience(service)
        .is_some_and(|audience| audience.admits(syncer.own.person().is_some(), kin));
    if !admitted {
        let _ = send.reset(UNKNOWN_SERVICE.into());
        let _ = recv.stop(UNKNOWN_SERVICE.into());
        return Ok(());
    }
    match service {
        PING => return echo(send, recv).await,
        SYNC => syncer.answer(send, recv, peer).await,
        BUNDLE => syncer.answer_bundle(send, recv, peer).await,
        SHARE => syncer.answer_share(send, recv, peer).await,
        SHARE_REQUEST => syncer.answer_share_request(send, recv, peer).await,
        RELAYS => syncer.answer_relays(send, recv, peer).await,
        REACH => syncer.answer_reach(send, recv, peer).await,
        FRIENDS => syncer.answer_friends(send, recv, peer).await,
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BUNDLE, FRIENDS, PING, REACH, RELAYS, SHARE, SHARE_REQUEST, SYNC, audience};
    use crate::access::Audience;

    #[test]
    fn the_ping_is_the_one_service_that_is_open_to_a_peer_that_is_not_an_own_device() {
        let open: Vec<u8> = (0..=u8::MAX)
            .filter(|service| audience(*service) == Some(Audience::Everyone))
            .collect();

        assert_eq!(open, [PING]);
    }

    #[test]
    fn each_sync_between_own_devices_is_for_own_devices_only() {
        for service in [SYNC, BUNDLE, SHARE, SHARE_REQUEST, RELAYS, REACH, FRIENDS] {
            assert_eq!(audience(service), Some(Audience::OwnDevices), "{service}");
        }
    }

    #[test]
    fn a_number_that_no_service_has_is_open_to_nobody() {
        for service in [0x00, 0x07, 0x09, 0x0A, 0x0C, 0xFF] {
            assert_eq!(audience(service), None, "{service}");
        }
    }
}
