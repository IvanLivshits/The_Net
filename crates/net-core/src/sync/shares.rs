use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use ed25519_dalek::SigningKey;
use iroh::endpoint::{Connection, RecvStream, SendStream};

use super::{CLOSED, Outcome, Syncer, TIMED_OUT};
use crate::{
    error::Error,
    event::NetEvent,
    id::NodeId,
    own::NO_PROOF,
    ping::PEER_TIMEOUT,
    rotation::KeyLog,
    service::SHARE,
    share::{self, ANOTHER_DEVICE, MAX_BYTES, ShareMessage},
};

const REFUSED: u8 = 0x00;
const STORED: u8 = 0x01;
const KEPT: u8 = 0x02;

pub(crate) const PENDING_BROKEN: &str = "the share that waits for the peer cannot be read";
pub(crate) const PEER_REFUSED: &str = "the peer did not take its share";
pub(crate) const BAD_ANSWER: &str = "the peer sent an answer that is not known";
pub(crate) const NOT_REMOVED: &str =
    "the peer has its share, but the copy of this node could not be removed";
pub(crate) const SHARE_TOO_LARGE: &str = "the share is too large";
pub(crate) const SHARE_MALFORMED: &str = "the share is not well formed";
pub(crate) const NO_SHARE_FILE: &str = "this node has no file for its share";
pub(crate) const SHARE_NOT_STORED: &str = "the share could not be stored in its file";
pub(crate) const SHARE_NOT_CHECKED: &str = "the share could not be checked";

pub(super) struct Taken {
    pub(super) stored: bool,
    root_seq: u32,
    set: u32,
}

fn reason(error: Error) -> &'static str {
    match error {
        Error::InvalidShare(reason) => reason,
        _ => SHARE_MALFORMED,
    }
}

pub(super) fn take(
    message: &ShareMessage,
    log: &KeyLog,
    own: &SigningKey,
    path: &Path,
) -> Outcome<Taken> {
    message.verify(log).map_err(reason)?;
    drop(message.open(own).map_err(reason)?);
    let (root_seq, set) = (message.root_seq(), message.set());
    let kept = ShareMessage::load(path)
        .ok()
        .flatten()
        .filter(|kept| kept.node() == message.node());
    if kept.is_some_and(|kept| !message.is_newer_than(&kept)) {
        return Ok(Taken {
            stored: false,
            root_seq,
            set,
        });
    }
    message.store(path).map_err(|_| SHARE_NOT_STORED)?;
    Ok(Taken {
        stored: true,
        root_seq,
        set,
    })
}

fn delivered(dir: &Path, message: &ShareMessage) -> Outcome<()> {
    let waiting = share::load_pending(dir, message.node()).map_err(|_| NOT_REMOVED)?;
    if waiting.as_ref() == Some(message) {
        share::remove_pending(dir, message.node()).map_err(|_| NOT_REMOVED)?;
    }
    Ok(())
}

impl Syncer {
    pub(crate) async fn offer_share(self: Arc<Self>, conn: Connection, peer: NodeId) {
        let Some(dir) = self.own.files().pending.clone() else {
            return;
        };
        if self.own.person().is_none() {
            return;
        }
        let event = match self.deliver(&conn, peer, dir).await {
            Ok(None) => return,
            Ok(Some((root_seq, set))) => NetEvent::ShareDelivered {
                peer,
                root_seq,
                set,
            },
            Err(reason) => NetEvent::ShareSyncFailed { peer, reason },
        };
        let _ = self.events.send(event);
    }

    async fn deliver(
        &self,
        conn: &Connection,
        peer: NodeId,
        dir: PathBuf,
    ) -> Outcome<Option<(u32, u32)>> {
        let from = dir.clone();
        let waiting = tokio::task::spawn_blocking(move || share::load_pending(&from, peer))
            .await
            .map_err(|_| SHARE_NOT_CHECKED)?
            .map_err(|_| PENDING_BROKEN)?;
        let Some(message) = waiting else {
            return Ok(None);
        };
        if message.node() != peer {
            return Err(ANOTHER_DEVICE);
        }

        let bytes = message.to_bytes();
        let exchange = async {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|_| CLOSED)?;
            let mut frame = vec![SHARE];
            let length = u16::try_from(bytes.len()).map_err(|_| SHARE_TOO_LARGE)?;
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&bytes);
            send.write_all(&frame).await.map_err(|_| CLOSED)?;
            send.finish().map_err(|_| CLOSED)?;
            let mut answer = [0u8; 1];
            recv.read_exact(&mut answer).await.map_err(|_| CLOSED)?;
            Outcome::Ok(answer[0])
        };
        let answer = tokio::time::timeout(PEER_TIMEOUT, exchange)
            .await
            .map_err(|_| TIMED_OUT)??;
        match answer {
            STORED | KEPT => {}
            REFUSED => return Err(PEER_REFUSED),
            _ => return Err(BAD_ANSWER),
        }

        let numbers = (message.root_seq(), message.set());
        tokio::task::spawn_blocking(move || delivered(&dir, &message))
            .await
            .map_err(|_| NOT_REMOVED)??;
        Ok(Some(numbers))
    }

    pub(crate) async fn answer_share(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
    ) {
        let outcome = tokio::time::timeout(PEER_TIMEOUT, self.receive(&mut recv))
            .await
            .unwrap_or(Err(TIMED_OUT));
        let (answer, event) = match outcome {
            Ok(Taken {
                stored: true,
                root_seq,
                set,
            }) => (
                STORED,
                Some(NetEvent::ShareStored {
                    from: peer,
                    root_seq,
                    set,
                }),
            ),
            Ok(_) => (KEPT, None),
            Err(reason) => (REFUSED, Some(NetEvent::ShareSyncFailed { peer, reason })),
        };
        let reply = async {
            send.write_all(&[answer]).await.ok()?;
            send.finish().ok()
        };
        let _ = tokio::time::timeout(PEER_TIMEOUT, reply).await;
        if let Some(event) = event {
            let _ = self.events.send(event);
        }
    }

    async fn receive(&self, recv: &mut RecvStream) -> Outcome<Taken> {
        let mut length = [0u8; 2];
        recv.read_exact(&mut length).await.map_err(|_| CLOSED)?;
        let length = usize::from(u16::from_be_bytes(length));
        if length > MAX_BYTES {
            return Err(SHARE_TOO_LARGE);
        }
        let mut bytes = vec![0u8; length];
        recv.read_exact(&mut bytes).await.map_err(|_| CLOSED)?;
        if !matches!(recv.read_to_end(0).await, Ok(rest) if rest.is_empty()) {
            return Err(SHARE_MALFORMED);
        }
        let message = ShareMessage::from_bytes(&bytes).map_err(reason)?;

        let proof = self.own.proof().ok_or(NO_PROOF)?;
        let path = self.own.files().share.clone().ok_or(NO_SHARE_FILE)?;
        let secret = self.endpoint.secret_key().clone();
        tokio::task::spawn_blocking(move || {
            take(&message, proof.log(), secret.as_signing_key(), &path)
        })
        .await
        .map_err(|_| SHARE_NOT_CHECKED)?
    }
}
