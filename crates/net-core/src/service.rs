use std::sync::Arc;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::sync::broadcast;

use crate::{
    access::{Audience, Kin},
    call::{CallEnd, Still, Switchboard},
    error::{Error, Result, report},
    event::NetEvent,
    friend::book::FriendBook,
    id::NodeId,
    peer::Peer,
    person::PersonId,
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
pub(crate) const CALL: u8 = 0x0C;
pub(crate) const CLOSED_STREAM: u32 = 1;
pub(crate) const UNKNOWN_SERVICE: u32 = 2;

pub(crate) fn audience(service: u8) -> Option<Audience> {
    match service {
        PING => Some(Audience::Everyone),
        SYNC | BUNDLE | SHARE | SHARE_REQUEST | RELAYS | REACH | FRIENDS => {
            Some(Audience::OwnDevices)
        }
        CALL => Some(Audience::Friends),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Remote {
    pub(crate) node: NodeId,
    pub(crate) kin: Kin,
    pub(crate) person: Option<PersonId>,
}

impl Remote {
    pub(crate) fn of(peer: &Peer) -> Self {
        Self {
            node: peer.node(),
            kin: peer.kin(),
            person: peer.person(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Desks {
    pub(crate) syncer: Arc<Syncer>,
    pub(crate) calls: Arc<Switchboard>,
}

pub(crate) async fn serve(
    conn: &Connection,
    remote: Remote,
    desks: &Desks,
    events: &broadcast::Sender<NetEvent>,
) {
    let peer = remote.node;
    while let Ok((send, recv)) = conn.accept_bi().await {
        let (desks, events, conn) = (desks.clone(), events.clone(), conn.clone());
        tokio::spawn(async move {
            if let Err(error) = dispatch(send, recv, conn, remote, &desks).await {
                let _ = events.send(NetEvent::StreamFailed {
                    peer,
                    reason: report(&error),
                });
            }
        });
    }
}

pub(crate) fn standing(friends: Arc<FriendBook>, person: PersonId, device: NodeId) -> Still {
    Arc::new(move || match friends.friend(person) {
        None => Some(CallEnd::NotAFriend),
        Some(_) if friends.revoked(person, &device) => Some(CallEnd::Revoked),
        Some(_) => None,
    })
}

async fn dispatch(
    mut send: SendStream,
    mut recv: RecvStream,
    conn: Connection,
    remote: Remote,
    desks: &Desks,
) -> Result<()> {
    let (peer, kin, syncer) = (remote.node, remote.kin, &desks.syncer);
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
        CALL => {
            if let Some(person) = remote.person {
                let still = standing(syncer.friends.clone(), person, peer);
                let calls = &desks.calls;
                return calls.answer(send, recv, conn, (person, peer), still).await;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{BUNDLE, CALL, FRIENDS, PING, REACH, RELAYS, SHARE, SHARE_REQUEST, SYNC, audience};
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
    fn the_call_is_the_one_service_that_is_for_friends_only() {
        let for_friends: Vec<u8> = (0..=u8::MAX)
            .filter(|service| audience(*service) == Some(Audience::Friends))
            .collect();

        assert_eq!(for_friends, [CALL]);
    }

    #[test]
    fn a_number_that_no_service_has_is_open_to_nobody() {
        for service in [0x00, 0x07, 0x09, 0x0A, 0x0D, 0xFF] {
            assert_eq!(audience(service), None, "{service}");
        }
    }
}
