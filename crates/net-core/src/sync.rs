use std::{
    cmp::Ordering,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize},
    },
    time::{Duration, SystemTime},
};

use iroh::{
    Endpoint,
    endpoint::{Connection, ReadToEndError, RecvStream, SendStream},
};
use tokio::sync::broadcast;

use crate::{
    bundle::{self, RotationBundle},
    config::LocalDirectory,
    device_proof::DeviceProof,
    error::{Error, Result},
    event::NetEvent,
    friend::book::FriendBook,
    hello::{Handed, Hello},
    id::NodeId,
    own::{Origin, Own},
    pair::Pairing,
    ping::PEER_TIMEOUT,
    registry::{REVOKED, Registry, Replaced},
    relay::{RelayKey, net::Relays},
    revocation::{MAX_BYTES, RevocationList},
    service::{BUNDLE, CLOSED_STREAM, SYNC},
};

pub(crate) const TIMED_OUT: &str = "the peer did not answer in time";
pub(crate) const CLOSED: &str = "the peer closed the stream";
pub(crate) const NO_LIST: &str = "the peer sent no list";
pub(crate) const UNEXPECTED: &str = "the peer sent a list that this node did not ask for";
pub(crate) const TOO_LARGE: &str = "the list is too large";
pub(crate) const MALFORMED: &str = "the list is not well formed";
pub(crate) const NOT_VALID: &str = "the list is not valid";
pub(crate) const ANOTHER_PERSON: &str = "the list belongs to another person";
pub(crate) const DROPS: &str = "the list leaves out a device that this node knows as revoked";
pub(crate) const NOT_NEWER: &str = "the list is not newer than the list of this node";
pub(crate) const NOT_STORED: &str = "the list is in use, but it could not be stored in its file";
pub(crate) const NOT_CHECKED: &str = "the list could not be checked";
pub(crate) const FILE_BROKEN: &str = "the file does not hold a revocation list";
pub(crate) const FILE_OLDER: &str = "the list in the file is older than the list of this node";
pub(crate) const NO_BUNDLE: &str = "the peer sent no bundle";
pub(crate) const UNEXPECTED_BUNDLE: &str = "the peer sent a bundle that this node did not ask for";
pub(crate) const BUNDLE_TOO_LARGE: &str = "the bundle is too large";
pub(crate) const BUNDLE_MALFORMED: &str = "the bundle is not well formed";
pub(crate) const BUNDLE_FILE_BROKEN: &str = "the file does not hold a rotation bundle";
pub(crate) const PROOF_FILE_BROKEN: &str = "the file does not hold a valid device proof";

const BUNDLE_TIMEOUT: Duration = Duration::from_secs(30);

struct Kind {
    service: u8,
    limit: usize,
    limit_time: Duration,
    nothing: &'static str,
    unexpected: &'static str,
    too_large: &'static str,
}

const LIST: Kind = Kind {
    service: SYNC,
    limit: crate::fs::in_memory(MAX_BYTES),
    limit_time: PEER_TIMEOUT,
    nothing: NO_LIST,
    unexpected: UNEXPECTED,
    too_large: TOO_LARGE,
};

const BUNDLES: Kind = Kind {
    service: BUNDLE,
    limit: crate::fs::in_memory(bundle::MAX_BYTES),
    limit_time: BUNDLE_TIMEOUT,
    nothing: NO_BUNDLE,
    unexpected: UNEXPECTED_BUNDLE,
    too_large: BUNDLE_TOO_LARGE,
};

#[cfg(not(test))]
pub(crate) const FILE_POLL: Duration = Duration::from_secs(2);
#[cfg(test)]
pub(crate) const FILE_POLL: Duration = Duration::from_millis(50);

type Outcome<T> = std::result::Result<T, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Peer(NodeId),
    File,
    Caller,
}

impl Source {
    fn peer(self) -> Option<NodeId> {
        match self {
            Self::Peer(peer) => Some(peer),
            Self::File | Self::Caller => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Syncer {
    pub(crate) registry: Arc<Registry>,
    pub(crate) own: Arc<Own>,
    pub(crate) endpoint: Endpoint,
    pub(crate) directory: Option<LocalDirectory>,
    pub(crate) pairing: Arc<Pairing>,
    pub(crate) events: broadcast::Sender<NetEvent>,
    pub(crate) approver: lend::Approver,
    pub(crate) relays: Arc<Relays>,
    pub(crate) own_relay: Option<(RelayKey, PathBuf)>,
    pub(crate) friends: Arc<FriendBook>,
    pub(crate) hello: Arc<Hello>,
    pub(crate) paused: Arc<AtomicBool>,
    pub(crate) spreading: AtomicUsize,
}

impl Syncer {
    fn version(&self) -> u64 {
        self.registry.list().map_or(0, |list| list.version())
    }

    pub(crate) async fn halt(&self) {
        if let Some(directory) = &self.directory {
            directory.remove(self.endpoint.id());
        }
        self.pairing.clear();
        self.endpoint.close().await;
    }

    pub(crate) async fn take_handed(self: Arc<Self>, mut handed: Handed) {
        while let Some((peer, bytes)) = handed.recv().await {
            let outcome = match RevocationList::from_canonical_bytes(&bytes) {
                Ok(list) => match self.apply(list, Source::Peer(peer)).await {
                    Ok(_) | Err(Error::ThisDeviceIsRevoked) => Ok(()),
                    Err(error) => Err(refusal(&error)),
                },
                Err(_) => Err(MALFORMED),
            };
            self.report(peer, outcome);
        }
    }

    pub(crate) async fn apply(
        self: &Arc<Self>,
        list: RevocationList,
        source: Source,
    ) -> Result<bool> {
        let proof = self.own.proof().ok_or(Error::RevocationNeedsProof)?;
        let list = tokio::task::spawn_blocking(move || list.verify(proof.log()).map(|()| list))
            .await
            .map_err(|_| Error::RevocationNotChecked)??;

        let version = list.version();
        let names_this_node = list.contains(&NodeId::new(self.endpoint.id()));
        let revoked = match self.registry.replace(list) {
            Replaced::Done(revoked) => revoked,
            Replaced::NotNewer => return Ok(false),
            Replaced::Drops => return Err(Error::RevocationDropsDevice),
        };
        for open in revoked {
            open.reject();
            let _ = self.events.send(NetEvent::PeerRejected {
                peer: open.peer,
                person: open.person,
                reason: REVOKED,
                direction: open.direction,
            });
        }
        if source != Source::Caller {
            let _ = self.events.send(NetEvent::RevocationListUpdated {
                from: source.peer(),
                version,
            });
        }
        if source != Source::File && !self.stored().await {
            let _ = self.events.send(NetEvent::RevocationSyncFailed {
                peer: source.peer(),
                reason: NOT_STORED,
            });
        }

        if names_this_node {
            self.halt().await;
            let _ = self.events.send(NetEvent::ThisDeviceRevoked { version });
            return Err(Error::ThisDeviceIsRevoked);
        }
        for (peer, conn) in self.registry.connections() {
            if Some(peer) != source.peer() {
                tokio::spawn(self.clone().offer(conn, peer));
            }
        }
        Ok(true)
    }

    async fn stored(&self) -> bool {
        let (Some(path), Some(list)) = (self.own.files().revoked.clone(), self.registry.list())
        else {
            return true;
        };
        tokio::task::spawn_blocking(move || list.store(&path))
            .await
            .is_ok_and(|stored| stored.is_ok())
    }

    pub(crate) fn offer(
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
                Ok(Ok((send, recv))) => self.exchange(send, recv, peer, true).await,
                Ok(Err(_)) => Err(CLOSED),
                Err(_) => Err(TIMED_OUT),
            };
            self.report(peer, outcome);
        })
    }

    pub(crate) fn offer_bundle(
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
                Ok(Ok((send, recv))) => self.exchange_bundle(send, recv, peer, true).await,
                Ok(Err(_)) => Err(CLOSED),
                Err(_) => Err(TIMED_OUT),
            };
            self.report_bundle(Some(peer), outcome);
        })
    }

    pub(crate) async fn greeted(self: Arc<Self>, conn: Connection, peer: NodeId) {
        self.clone().offer(conn.clone(), peer).await;
        self.clone().offer_bundle(conn.clone(), peer).await;
        self.clone().offer_relays(conn.clone(), peer).await;
        self.clone().offer_friends(conn.clone(), peer).await;
        tokio::spawn(self.clone().offer_reach(conn.clone()));
        self.offer_share(conn, peer).await;
    }

    pub(crate) async fn answer_bundle(
        self: &Arc<Self>,
        send: SendStream,
        recv: RecvStream,
        peer: NodeId,
    ) {
        let outcome = self.exchange_bundle(send, recv, peer, false).await;
        self.report_bundle(Some(peer), outcome);
    }

    fn report_bundle(&self, peer: Option<NodeId>, outcome: Outcome<()>) {
        if let Err(reason) = outcome {
            let _ = self
                .events
                .send(NetEvent::RotationSyncFailed { peer, reason });
        }
    }

    async fn exchange_bundle(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
        opener: bool,
    ) -> Outcome<()> {
        let own = self.own.bundle();
        let mine = u64::from(own.as_ref().map_or(0, |bundle| bundle.root_seq()));
        let bytes = || own.as_ref().and_then(|bundle| bundle.encode().ok());
        let Some(bytes) = talked(&mut send, &mut recv, &BUNDLES, mine, bytes, opener).await? else {
            return Ok(());
        };

        let bundle = tokio::task::spawn_blocking(move || RotationBundle::decode(&bytes))
            .await
            .map_err(|_| crate::own::NOT_CHECKED)?
            .map_err(|_| BUNDLE_MALFORMED)?;
        self.take_bundle(bundle, Some(peer)).await.map(|_| ())
    }

    async fn take_bundle(
        self: &Arc<Self>,
        bundle: RotationBundle,
        from: Option<NodeId>,
    ) -> Outcome<bool> {
        let root_seq = bundle.root_seq();
        let origin = match from {
            Some(_) => Origin::Peer,
            None => Origin::File,
        };
        if !self.own.keep(bundle, origin).await? {
            return Ok(false);
        }
        let _ = self
            .events
            .send(NetEvent::RotationBundleUpdated { from, root_seq });
        for (peer, conn) in self.registry.connections() {
            if Some(peer) != from {
                tokio::spawn(self.clone().offer_bundle(conn, peer));
            }
        }
        Ok(true)
    }

    pub(crate) async fn answer(self: &Arc<Self>, send: SendStream, recv: RecvStream, peer: NodeId) {
        let outcome = self.exchange(send, recv, peer, false).await;
        self.report(peer, outcome);
    }

    fn report(&self, peer: NodeId, outcome: Outcome<()>) {
        if let Err(reason) = outcome {
            let _ = self.events.send(NetEvent::RevocationSyncFailed {
                peer: Some(peer),
                reason,
            });
        }
    }

    async fn exchange(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
        opener: bool,
    ) -> Outcome<()> {
        let own = self.offered();
        let mine = own.as_ref().map_or(0, |list| list.version());
        let bytes = || own.as_ref().map(|list| list.to_canonical_bytes());
        let Some(bytes) = talked(&mut send, &mut recv, &LIST, mine, bytes, opener).await? else {
            return Ok(());
        };

        let list = RevocationList::from_canonical_bytes(&bytes).map_err(|_| MALFORMED)?;
        match self.apply(list, Source::Peer(peer)).await {
            Ok(true) | Err(Error::ThisDeviceIsRevoked) => Ok(()),
            Ok(false) => Err(NOT_NEWER),
            Err(error) => Err(refusal(&error)),
        }
    }

    fn offered(&self) -> Option<Arc<RevocationList>> {
        let current = self.own.proof()?.log().root_seq();
        self.registry
            .list()
            .filter(|list| list.root_seq() == current)
    }

    pub(crate) async fn watch_files(self: Arc<Self>) {
        let files = self.own.files();
        let watched = [&files.proof, &files.bundle, &files.revoked];
        if self.own.person().is_none() || watched.iter().all(|file| file.is_none()) {
            return;
        }
        let mut seen = [None; 3];
        while !self.endpoint.is_closed() {
            for (index, path) in watched.iter().enumerate() {
                let Some(path) = path else {
                    continue;
                };
                let target = path.clone();
                let stamp = tokio::task::spawn_blocking(move || Stamp::of(&target))
                    .await
                    .ok();
                #[expect(
                    clippy::indexing_slicing,
                    reason = "the index comes from the enumeration of the three watched files, and `seen` has three places"
                )]
                let last = &mut seen[index];
                if stamp == *last {
                    continue;
                }
                *last = stamp;
                if self.read(index, path).await {
                    seen[1] = None;
                    seen[2] = None;
                }
            }
            tokio::time::sleep(FILE_POLL).await;
        }
    }

    async fn read(self: &Arc<Self>, index: usize, path: &Path) -> bool {
        match index {
            0 => match self.read_proof(path).await {
                Ok(taken) => return taken,
                Err(reason) => self.report_bundle(None, Err(reason)),
            },
            1 => {
                let outcome = self.read_bundle(path).await;
                self.report_bundle(None, outcome);
            }
            _ => {
                if let Err(reason) = self.read_file(path).await {
                    let _ = self
                        .events
                        .send(NetEvent::RevocationSyncFailed { peer: None, reason });
                }
            }
        }
        false
    }

    async fn read_proof(self: &Arc<Self>, path: &Path) -> Outcome<bool> {
        let target = path.to_path_buf();
        let loaded = tokio::task::spawn_blocking(move || DeviceProof::load(&target))
            .await
            .map_err(|_| crate::own::NOT_CHECKED)?;
        let proof = match loaded {
            Ok(proof) => proof,
            Err(Error::ProofMissing { .. }) => return Ok(false),
            Err(_) => return Err(PROOF_FILE_BROKEN),
        };
        let root_seq = proof.log().root_seq();
        let taken = self.own.adopt(proof, Origin::File).await?;
        if taken {
            let _ = self.events.send(NetEvent::ProofUpdated { root_seq });
        }
        Ok(taken)
    }

    async fn read_bundle(self: &Arc<Self>, path: &Path) -> Outcome<()> {
        let target = path.to_path_buf();
        let loaded = tokio::task::spawn_blocking(move || RotationBundle::load(&target))
            .await
            .map_err(|_| crate::own::NOT_CHECKED)?;
        match loaded {
            Ok(Some(bundle)) => self.take_bundle(bundle, None).await.map(|_| ()),
            Ok(None) => Ok(()),
            Err(_) => Err(BUNDLE_FILE_BROKEN),
        }
    }

    async fn read_file(self: &Arc<Self>, path: &Path) -> Outcome<()> {
        let target = path.to_path_buf();
        let loaded = tokio::task::spawn_blocking(move || RevocationList::load(&target))
            .await
            .map_err(|_| NOT_CHECKED)?;
        let list = match loaded {
            Ok(list) => list,
            Err(Error::RevocationListMissing { .. }) => return Ok(()),
            Err(_) => return Err(FILE_BROKEN),
        };
        match list.version().cmp(&self.version()) {
            Ordering::Equal => Ok(()),
            Ordering::Less => Err(FILE_OLDER),
            Ordering::Greater => match self.apply(list, Source::File).await {
                Ok(_) | Err(Error::ThisDeviceIsRevoked) => Ok(()),
                Err(error) => Err(refusal(&error)),
            },
        }
    }
}

fn failed_reason<T>(
    failed: &std::result::Result<Outcome<T>, tokio::time::error::Elapsed>,
) -> &'static str {
    match failed {
        Ok(Err(reason)) => reason,
        _ => TIMED_OUT,
    }
}

fn refusal(error: &Error) -> &'static str {
    match error {
        Error::RevocationPersonMismatch { .. } => ANOTHER_PERSON,
        Error::BadSignature | Error::UnknownRootSeq(_) | Error::OutdatedRootSeq { .. } => NOT_VALID,
        Error::RevocationDropsDevice => DROPS,
        _ => NOT_CHECKED,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp(Option<(Option<SystemTime>, u64)>);

impl Stamp {
    fn of(path: &Path) -> Self {
        Self(
            std::fs::metadata(path)
                .ok()
                .map(|file| (file.modified().ok(), file.len())),
        )
    }
}

async fn talked(
    send: &mut SendStream,
    recv: &mut RecvStream,
    kind: &Kind,
    mine: u64,
    bytes: impl FnOnce() -> Option<Vec<u8>>,
    opener: bool,
) -> Outcome<Option<Vec<u8>>> {
    let talking = talk(send, recv, kind, mine, bytes, opener);
    match tokio::time::timeout(kind.limit_time, talking).await {
        Ok(Ok(received)) => Ok(received),
        failed => {
            let _ = send.reset(CLOSED_STREAM.into());
            let _ = recv.stop(CLOSED_STREAM.into());
            Err(failed_reason(&failed))
        }
    }
}

async fn talk(
    send: &mut SendStream,
    recv: &mut RecvStream,
    kind: &Kind,
    mine: u64,
    bytes: impl FnOnce() -> Option<Vec<u8>>,
    opener: bool,
) -> Outcome<Option<Vec<u8>>> {
    let theirs = if opener {
        let mut head = vec![kind.service];
        head.extend_from_slice(&mine.to_be_bytes());
        send.write_all(&head).await.map_err(|_| CLOSED)?;
        version(recv).await?
    } else {
        let theirs = version(recv).await?;
        send.write_all(&mine.to_be_bytes())
            .await
            .map_err(|_| CLOSED)?;
        theirs
    };

    let offered = if mine > theirs { bytes() } else { None };
    if let Some(bytes) = offered {
        send.write_all(&bytes).await.map_err(|_| CLOSED)?;
    }
    send.finish().map_err(|_| CLOSED)?;

    let bytes = match recv.read_to_end(kind.limit).await {
        Ok(bytes) => bytes,
        Err(ReadToEndError::TooLong) => return Err(kind.too_large),
        Err(ReadToEndError::Read(_)) => return Err(CLOSED),
    };
    match (theirs > mine, bytes.is_empty()) {
        (true, false) => Ok(Some(bytes)),
        (true, true) => Err(kind.nothing),
        (false, true) => Ok(None),
        (false, false) => Err(kind.unexpected),
    }
}

async fn version(recv: &mut RecvStream) -> Outcome<u64> {
    let mut bytes = [0u8; 8];
    recv.read_exact(&mut bytes).await.map_err(|_| CLOSED)?;
    Ok(u64::from_be_bytes(bytes))
}

pub(crate) mod friends;
pub(crate) mod lend;
pub(crate) mod packs;
pub(crate) mod reach;
pub(crate) mod relays;
mod shares;

#[cfg(test)]
mod lend_tests;

#[cfg(test)]
mod share_tests;

#[cfg(test)]
mod spread_tests;

#[cfg(test)]
mod tests;
