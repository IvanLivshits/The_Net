use std::{future::Future, pin::Pin, sync::Arc};

use iroh::endpoint::{Connection, ReadError, ReadToEndError, RecvStream, SendStream};

use super::{CLOSED, FILE_POLL, Outcome, Stamp, Syncer, TIMED_OUT};
use crate::{
    event::NetEvent,
    fs::in_memory,
    id::NodeId,
    ping::PEER_TIMEOUT,
    relay::{
        AddressRecord, MAX_KEYS, MAX_LIST_BYTES, MAX_RECORD_BYTES, RelayList, net::NOT_CHECKED,
    },
    service::{CLOSED_STREAM, RELAYS, UNKNOWN_SERVICE},
};

pub(crate) const TOO_LARGE: &str = "the relay list and the address records are too large";
pub(crate) const MALFORMED: &str = "the relay list or an address record is not well formed";

pub(crate) const LIMIT: usize =
    2 + in_memory(MAX_LIST_BYTES) + 1 + MAX_KEYS * (1 + MAX_RECORD_BYTES);

type Sent = (Option<RelayList>, Vec<AddressRecord>);

pub(crate) fn encode(list: Option<&RelayList>, records: &[AddressRecord]) -> Outcome<Vec<u8>> {
    let list = list.map(RelayList::to_canonical_bytes).unwrap_or_default();
    let length = u16::try_from(list.len()).map_err(|_| TOO_LARGE)?;
    let mut bytes = length.to_be_bytes().to_vec();
    bytes.extend_from_slice(&list);
    bytes.push(u8::try_from(records.len()).map_err(|_| TOO_LARGE)?);
    for record in records {
        let record = record.to_canonical_bytes();
        bytes.push(u8::try_from(record.len()).map_err(|_| TOO_LARGE)?);
        bytes.extend_from_slice(&record);
    }
    Ok(bytes)
}

pub(crate) fn decode(bytes: &[u8]) -> Outcome<Sent> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or(MALFORMED)?;
    let (list, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or(MALFORMED)?;
    let list = match list {
        [] => None,
        list => Some(RelayList::from_canonical_bytes(list).map_err(|_| MALFORMED)?),
    };
    let (count, mut rest) = rest.split_first().ok_or(MALFORMED)?;
    if usize::from(*count) > MAX_KEYS {
        return Err(MALFORMED);
    }
    let mut records = Vec::with_capacity(usize::from(*count));
    for _ in 0..*count {
        let (length, after) = rest.split_first().ok_or(MALFORMED)?;
        let (record, after) = after
            .split_at_checked(usize::from(*length))
            .ok_or(MALFORMED)?;
        rest = after;
        records.push(AddressRecord::from_canonical_bytes(record).map_err(|_| MALFORMED)?);
    }
    if !rest.is_empty() {
        return Err(MALFORMED);
    }
    Ok((list, records))
}

async fn received(recv: &mut RecvStream) -> Outcome<Option<Vec<u8>>> {
    match recv.read_to_end(LIMIT).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(ReadToEndError::TooLong) => Err(TOO_LARGE),
        Err(ReadToEndError::Read(ReadError::Reset(code))) if code == UNKNOWN_SERVICE.into() => {
            Ok(None)
        }
        Err(ReadToEndError::Read(_)) => Err(CLOSED),
    }
}

impl Syncer {
    pub(crate) fn offer_relays(
        self: Arc<Self>,
        conn: Connection,
        peer: NodeId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            if self.own.person().is_none() {
                return;
            }
            let opened = tokio::time::timeout(PEER_TIMEOUT, conn.open_bi()).await;
            let outcome = match opened {
                Ok(Ok((send, recv))) => self.exchange_relays(send, recv, peer, true).await,
                Ok(Err(_)) => Err(CLOSED),
                Err(_) => Err(TIMED_OUT),
            };
            self.report_relays(peer, outcome);
        })
    }

    pub(crate) async fn answer_relays(
        self: &Arc<Self>,
        send: SendStream,
        recv: RecvStream,
        peer: NodeId,
    ) {
        let outcome = self.exchange_relays(send, recv, peer, false).await;
        self.report_relays(peer, outcome);
    }

    fn report_relays(&self, peer: NodeId, outcome: Outcome<()>) {
        if let Err(reason) = outcome {
            let _ = self
                .events
                .send(NetEvent::OwnRelaySyncFailed { peer, reason });
        }
    }

    async fn exchange_relays(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
        opener: bool,
    ) -> Outcome<()> {
        let known = self.relays.known();
        let mine = encode(known.list(), known.records())?;
        let talking = async {
            let theirs = if opener {
                let mut bytes = vec![RELAYS];
                bytes.extend_from_slice(&mine);
                send.write_all(&bytes).await.map_err(|_| CLOSED)?;
                send.finish().map_err(|_| CLOSED)?;
                received(&mut recv).await?
            } else {
                let theirs = received(&mut recv).await?;
                send.write_all(&mine).await.map_err(|_| CLOSED)?;
                send.finish().map_err(|_| CLOSED)?;
                theirs
            };
            Ok(theirs)
        };
        let theirs = match tokio::time::timeout(PEER_TIMEOUT, talking).await {
            Ok(Ok(theirs)) => theirs,
            failed => {
                let _ = send.reset(CLOSED_STREAM.into());
                let _ = recv.stop(CLOSED_STREAM.into());
                return Err(match failed {
                    Ok(Err(reason)) => reason,
                    _ => TIMED_OUT,
                });
            }
        };
        let Some(theirs) = theirs else {
            return Ok(());
        };
        let (list, records) = decode(&theirs)?;
        self.take_relays(list, records, Some(peer))
            .await
            .map(|_| ())
    }

    async fn take_relays(
        self: &Arc<Self>,
        list: Option<RelayList>,
        records: Vec<AddressRecord>,
        from: Option<NodeId>,
    ) -> Outcome<bool> {
        let proof = self.own.proof().ok_or(NOT_CHECKED)?;
        let relays = self.relays.clone();
        let taken = tokio::task::spawn_blocking(move || relays.take(list, records, proof.log()))
            .await
            .map_err(|_| NOT_CHECKED)?;
        for from in taken.sources(from) {
            let _ = self.events.send(NetEvent::OwnRelaysUpdated { from });
        }
        if taken.changed() {
            for (peer, conn) in self.registry.connections() {
                if taken.offered_to(peer, from) {
                    tokio::spawn(self.clone().offer_relays(conn, peer));
                }
            }
        }
        match taken.refused {
            Some(reason) => Err(reason),
            None => Ok(taken.unread),
        }
    }

    pub(crate) async fn watch_relays(self: Arc<Self>) {
        let Some((list_file, records_file)) = self.relays.files().cloned() else {
            return;
        };
        if self.own.person().is_none() {
            return;
        }
        let mut seen = None;
        while !self.endpoint.is_closed() {
            let (list, records) = (list_file.clone(), records_file.clone());
            let stamp =
                tokio::task::spawn_blocking(move || (Stamp::of(&list), Stamp::of(&records)))
                    .await
                    .ok();
            if stamp != seen {
                let unread = self.take_relays(None, Vec::new(), None).await;
                seen = match unread {
                    Ok(false) => stamp,
                    _ => None,
                };
            }
            tokio::time::sleep(FILE_POLL).await;
        }
    }
}
