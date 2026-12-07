use std::{
    cmp::Ordering,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};

use iroh::{
    Endpoint,
    endpoint::{Connection, ReadToEndError, RecvStream, SendStream},
};
use tokio::sync::broadcast;

use crate::{
    config::LocalDirectory,
    error::{Error, Result},
    event::NetEvent,
    id::NodeId,
    pair::Pairing,
    ping::PEER_TIMEOUT,
    registry::{REVOKED, Registry, Replaced},
    revocation::{MAX_BYTES, RevocationList},
    rotation::KeyLog,
    service::{CLOSED_STREAM, SYNC},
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

#[cfg(not(test))]
const FILE_POLL: Duration = Duration::from_secs(2);
#[cfg(test)]
const FILE_POLL: Duration = Duration::from_millis(50);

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
    pub(crate) log: Option<Arc<KeyLog>>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) endpoint: Endpoint,
    pub(crate) directory: Option<LocalDirectory>,
    pub(crate) pairing: Arc<Pairing>,
    pub(crate) events: broadcast::Sender<NetEvent>,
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

    pub(crate) async fn apply(
        self: &Arc<Self>,
        list: RevocationList,
        source: Source,
    ) -> Result<bool> {
        let log = self.log.clone().ok_or(Error::RevocationNeedsProof)?;
        let list = tokio::task::spawn_blocking(move || list.verify(&log).map(|()| list))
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
        let (Some(path), Some(list)) = (self.file.clone(), self.registry.list()) else {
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
            if self.log.is_none() {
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
        let own = self.registry.list();
        let talking = talk(&mut send, &mut recv, own.as_deref(), opener);
        let received = match tokio::time::timeout(PEER_TIMEOUT, talking).await {
            Ok(Ok(received)) => received,
            failed => {
                let _ = send.reset(CLOSED_STREAM.into());
                let _ = recv.stop(CLOSED_STREAM.into());
                return Err(failed_reason(&failed));
            }
        };
        let Some(bytes) = received else {
            return Ok(());
        };

        let list = RevocationList::from_canonical_bytes(&bytes).map_err(|_| MALFORMED)?;
        match self.apply(list, Source::Peer(peer)).await {
            Ok(true) | Err(Error::ThisDeviceIsRevoked) => Ok(()),
            Ok(false) => Err(NOT_NEWER),
            Err(error) => Err(refusal(&error)),
        }
    }

    pub(crate) async fn watch_file(self: Arc<Self>) {
        let Some(path) = self.file.clone() else {
            return;
        };
        if self.log.is_none() {
            return;
        }
        let mut seen = None;
        while !self.endpoint.is_closed() {
            let target = path.clone();
            let stamp = tokio::task::spawn_blocking(move || Stamp::of(&target))
                .await
                .ok();
            if stamp != seen {
                seen = stamp;
                if let Err(reason) = self.read_file(&path).await {
                    let _ = self
                        .events
                        .send(NetEvent::RevocationSyncFailed { peer: None, reason });
                }
            }
            tokio::time::sleep(FILE_POLL).await;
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

async fn talk(
    send: &mut SendStream,
    recv: &mut RecvStream,
    own: Option<&RevocationList>,
    opener: bool,
) -> Outcome<Option<Vec<u8>>> {
    let mine = own.map_or(0, RevocationList::version);
    let theirs = if opener {
        let mut head = vec![SYNC];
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

    if let Some(list) = own.filter(|_| mine > theirs) {
        send.write_all(&list.to_canonical_bytes())
            .await
            .map_err(|_| CLOSED)?;
    }
    send.finish().map_err(|_| CLOSED)?;

    let bytes = match recv.read_to_end(MAX_BYTES as usize).await {
        Ok(bytes) => bytes,
        Err(ReadToEndError::TooLong) => return Err(TOO_LARGE),
        Err(ReadToEndError::Read(_)) => return Err(CLOSED),
    };
    match (theirs > mine, bytes.is_empty()) {
        (true, false) => Ok(Some(bytes)),
        (true, true) => Err(NO_LIST),
        (false, true) => Ok(None),
        (false, false) => Err(UNEXPECTED),
    }
}

async fn version(recv: &mut RecvStream) -> Outcome<u64> {
    let mut bytes = [0u8; 8];
    recv.read_exact(&mut bytes).await.map_err(|_| CLOSED)?;
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use std::{fs::write, future::Future, sync::Arc, time::Duration};

    use iroh::endpoint::{Connection, ReadError, ReadToEndError};

    use super::{
        ANOTHER_PERSON, CLOSED, DROPS, FILE_BROKEN, FILE_OLDER, MALFORMED, NO_LIST, NOT_NEWER,
        NOT_STORED, NOT_VALID, TOO_LARGE, UNEXPECTED,
    };
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::testing::proof_of,
        error::Error,
        event::{Direction, Events, NetEvent},
        fs::testing::TempDir,
        hello::{Hello, greet},
        id::NodeId,
        identity::Identity,
        node::Node,
        person::InceptionRecord,
        ping::ping,
        registry::REVOKED,
        revocation::{MAX_BYTES, RevocationList},
        root::RootKey,
        rotation::KeyLog,
        service::{PING, SYNC, UNKNOWN_SERVICE},
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;

    fn list(person: u8, version: u64, nodes: &[NodeId]) -> RevocationList {
        let root = RootKey::from_seed([person; 32]);
        let next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        RevocationList::sign(&root, &record, version, nodes.to_vec()).unwrap()
    }

    fn stranger() -> NodeId {
        Identity::generate().id()
    }

    struct World {
        directory: LocalDirectory,
        dir: TempDir,
    }

    impl World {
        fn new(name: &str) -> Self {
            Self {
                directory: LocalDirectory::new(),
                dir: TempDir::new(name),
            }
        }

        async fn node(&self, list: Option<RevocationList>, file: Option<&str>) -> Node {
            self.node_of(Identity::generate(), Some(ALICE), list, file)
                .await
        }

        async fn node_of(
            &self,
            identity: Identity,
            person: Option<u8>,
            list: Option<RevocationList>,
            file: Option<&str>,
        ) -> Node {
            let proof = person.map(|seed| proof_of(seed, identity.id()));
            Node::bind(NodeConfig {
                identity,
                discovery: Discovery::Local(self.directory.clone()),
                port: None,
                proof,
                revocation: list,
                revocation_file: file.map(|name| self.dir.file(name)),
            })
            .await
            .unwrap()
        }

        fn stored(&self, name: &str) -> Option<RevocationList> {
            RevocationList::load(&self.dir.file(name)).ok()
        }
    }

    async fn eventually(what: &str, check: impl Fn() -> bool) {
        let waiting = async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap_or_else(|_| panic!("{what}"));
    }

    fn version(node: &Node) -> u64 {
        node.revocation_list().map_or(0, |list| list.version())
    }

    async fn has(node: &Node, wanted: u64) {
        eventually("the node did not get the list", || version(node) == wanted).await;
    }

    fn is_sync(event: &NetEvent) -> bool {
        matches!(
            event,
            NetEvent::RevocationListUpdated { .. }
                | NetEvent::RevocationSyncFailed { .. }
                | NetEvent::ThisDeviceRevoked { .. }
        )
    }

    async fn sync_event(events: &mut Events) -> NetEvent {
        let waiting = async {
            loop {
                match events.next().await {
                    Some(event) if is_sync(&event) => return event,
                    Some(_) => continue,
                    None => panic!("the node closed"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("no event of the revocation list within 5 s")
    }

    async fn no_sync_event_for(events: &mut Events, time: Duration) {
        let waiting = async {
            loop {
                match events.next().await {
                    Some(event) if is_sync(&event) => return event,
                    Some(_) => continue,
                    None => std::future::pending().await,
                }
            }
        };
        if let Ok(event) = tokio::time::timeout(time, waiting).await {
            panic!("{event:?}");
        }
    }

    async fn raw(from: &Node, to: &Node) -> Connection {
        let conn = from.connect(to.id()).await.unwrap();
        greet(&conn, &Hello::new(from.proof(), Arc::default()))
            .await
            .unwrap();
        conn
    }

    struct Reply {
        version: u64,
        rest: Result<Vec<u8>, ReadToEndError>,
    }

    async fn offer(conn: &Connection, claimed: u64, bytes: &[u8]) -> Reply {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&[SYNC]).await.unwrap();
        send.write_all(&claimed.to_be_bytes()).await.unwrap();
        let mut version = [0u8; 8];
        recv.read_exact(&mut version).await.unwrap();
        let _ = send.write_all(bytes).await;
        let _ = send.finish();
        Reply {
            version: u64::from_be_bytes(version),
            rest: recv.read_to_end(1 << 20).await,
        }
    }

    async fn within<T>(what: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), what)
            .await
            .expect("not done within 5 s")
    }

    #[tokio::test]
    async fn the_newer_list_goes_to_the_node_with_the_older_one_in_both_directions() {
        let world = World::new("sync-newer");
        let first = stranger();
        let old = list(ALICE, 1, &[first]);
        let new = list(ALICE, 2, &[first, stranger()]);
        let ahead = world.node(Some(new.clone()), Some("ahead")).await;
        let behind = world.node(Some(old.clone()), Some("behind")).await;
        let late = world.node(Some(old), Some("late")).await;
        let mut events = behind.events();
        let mut own = ahead.events();

        let _out = ahead.dial(behind.id()).await.unwrap();
        let _back = late.dial(ahead.id()).await.unwrap();

        has(&behind, 2).await;
        has(&late, 2).await;
        assert_eq!(behind.revocation_list(), Some(new.clone()));
        assert_eq!(ahead.revocation_list(), Some(new.clone()));
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: Some(ahead.id()),
                version: 2
            }
        );
        eventually("the list was not stored", || {
            world.stored("behind") == Some(new.clone()) && world.stored("late") == Some(new.clone())
        })
        .await;
        assert_eq!(world.stored("ahead"), None);
        no_sync_event_for(&mut own, Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn a_node_without_a_list_gets_the_list_of_its_peer() {
        let world = World::new("sync-none");
        let new = list(ALICE, 2, &[stranger()]);
        let ahead = world.node(Some(new.clone()), None).await;
        let empty = world.node(None, Some("empty")).await;

        let _conn = empty.dial(ahead.id()).await.unwrap();

        has(&empty, 2).await;
        eventually("the list was not stored", || {
            world.stored("empty") == Some(new.clone())
        })
        .await;
    }

    #[tokio::test]
    async fn a_node_sends_its_list_only_to_a_peer_with_a_lower_version() {
        let world = World::new("sync-bytes");
        let current = list(ALICE, 2, &[stranger()]);
        let node = world.node(Some(current.clone()), None).await;
        let peer = world.node(None, None).await;
        let empty = world.node(None, None).await;
        let conn = raw(&peer, &node).await;
        let mut events = node.events();

        let lower = within(offer(&conn, 1, &[])).await;
        let none = within(offer(&conn, 0, &[])).await;
        let equal = within(offer(&conn, 2, &[])).await;

        assert_eq!(lower.version, 2);
        assert_eq!(lower.rest.unwrap(), current.to_canonical_bytes());
        assert_eq!(none.rest.unwrap(), current.to_canonical_bytes());
        assert_eq!(equal.version, 2);
        assert_eq!(equal.rest.unwrap(), b"");
        no_sync_event_for(&mut events, Duration::from_millis(200)).await;

        let higher = within(offer(&conn, 3, &[])).await;
        assert_eq!(higher.version, 2);
        assert_eq!(higher.rest.unwrap(), b"");
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationSyncFailed {
                peer: Some(peer.id()),
                reason: NO_LIST
            }
        );

        let conn = raw(&peer, &empty).await;
        let nothing = within(offer(&conn, 0, &[])).await;
        assert_eq!(nothing.version, 0);
        assert_eq!(nothing.rest.unwrap(), b"");
    }

    #[tokio::test]
    async fn a_list_from_a_peer_closes_the_connection_to_a_device_that_it_revokes() {
        let world = World::new("sync-closes");
        let receiver = world.node(None, None).await;
        let lost = world.node(None, None).await;
        let kept = world.node(None, None).await;
        let mut to_lost = receiver.dial(lost.id()).await.unwrap();
        let mut to_kept = receiver.dial(kept.id()).await.unwrap();
        to_lost.ping().await.unwrap();
        let sender = world.node(Some(list(ALICE, 2, &[lost.id()])), None).await;
        let mut events = receiver.events();

        let _conn = sender.dial(receiver.id()).await.unwrap();

        has(&receiver, 2).await;
        let rejected = async {
            loop {
                if let Some(event @ NetEvent::PeerRejected { .. }) = events.next().await {
                    return event;
                }
            }
        };
        assert_eq!(
            within(rejected).await,
            NetEvent::PeerRejected {
                peer: lost.id(),
                person: to_lost.peer().person(),
                reason: REVOKED,
                direction: Direction::Outgoing
            }
        );
        assert!(to_lost.ping().await.is_err());
        to_kept.ping().await.unwrap();
        has(&kept, 2).await;
        assert_eq!(version(&lost), 0);
    }

    #[tokio::test]
    async fn the_list_goes_on_to_a_device_that_connects_later() {
        let world = World::new("sync-chain");
        let new = list(ALICE, 2, &[stranger()]);
        let root = world.node(Some(new.clone()), None).await;
        let laptop = world.node(None, Some("laptop")).await;
        let tablet = world.node(None, Some("tablet")).await;

        let conn = laptop.dial(root.id()).await.unwrap();
        has(&laptop, 2).await;
        drop(conn);
        root.close().await;
        let _conn = tablet.dial(laptop.id()).await.unwrap();

        has(&tablet, 2).await;
        assert_eq!(tablet.revocation_list(), Some(new.clone()));
        eventually("the list was not stored", || {
            world.stored("tablet") == Some(new.clone())
        })
        .await;
    }

    #[tokio::test]
    async fn a_node_that_takes_a_list_offers_it_on_its_open_connections() {
        let world = World::new("sync-push");
        let hub = world.node(None, Some("hub")).await;
        let dialed = world.node(None, None).await;
        let dialing = world.node(None, None).await;
        let mut to_dialed = hub.dial(dialed.id()).await.unwrap();
        let mut from_dialing = dialing.dial(hub.id()).await.unwrap();
        let mut events = dialing.events();
        let mut own = hub.events();
        let new = list(ALICE, 4, &[stranger()]);

        assert!(hub.update_revocation_list(new.clone()).await.unwrap());

        has(&dialed, 4).await;
        has(&dialing, 4).await;
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: Some(hub.id()),
                version: 4
            }
        );
        assert_eq!(world.stored("hub"), Some(new));
        to_dialed.ping().await.unwrap();
        from_dialing.ping().await.unwrap();
        no_sync_event_for(&mut own, Duration::from_millis(200)).await;
    }

    #[tokio::test]
    async fn a_list_that_names_the_receiver_stops_it() {
        let world = World::new("sync-self");
        let receiver = world.node(None, Some("receiver")).await;
        let sender = world.node(None, None).await;
        let mut other = world
            .node(None, None)
            .await
            .dial(receiver.id())
            .await
            .unwrap();
        let mut events = receiver.events();
        let fatal = list(ALICE, 7, &[receiver.id()]);
        let conn = raw(&sender, &receiver).await;

        let _ = within(offer(&conn, 7, &fatal.to_canonical_bytes())).await;

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: Some(sender.id()),
                version: 7
            }
        );
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::ThisDeviceRevoked { version: 7 }
        );
        assert_eq!(receiver.revocation_list(), Some(fatal.clone()));
        assert_eq!(world.stored("receiver"), Some(fatal));
        assert!(other.ping().await.is_err());
        assert!(ping(&conn, 1).await.is_err());
        assert!(receiver.dial(sender.id()).await.is_err());
        receiver.close().await;
    }

    #[tokio::test]
    async fn a_list_that_the_receiver_cannot_take_is_refused_and_the_connection_stays() {
        let world = World::new("sync-refused");
        let current = list(ALICE, 2, &[stranger()]);
        let receiver = world.node(Some(current.clone()), Some("receiver")).await;
        let sender = world.node(None, None).await;
        let conn = raw(&sender, &receiver).await;
        let mut events = receiver.events();
        let mut forged = list(ALICE, 3, &[sender.id()]).to_canonical_bytes();
        *forged.last_mut().unwrap() ^= 0x01;
        let foreign = list(BOB, 3, &[sender.id()]).to_canonical_bytes();
        let older = list(ALICE, 1, &[sender.id()]).to_canonical_bytes();
        let same = list(ALICE, 2, &[sender.id()]).to_canonical_bytes();
        let newer = list(ALICE, 3, &[stranger()]).to_canonical_bytes();
        let large = vec![1u8; MAX_BYTES as usize + 1];

        for (claimed, bytes, reason) in [
            (3, &forged, NOT_VALID),
            (3, &foreign, ANOTHER_PERSON),
            (3, &older, NOT_NEWER),
            (3, &same, NOT_NEWER),
            (3, &b"not a list".to_vec(), MALFORMED),
            (3, &large, TOO_LARGE),
            (3, &newer, DROPS),
            (2, &newer, UNEXPECTED),
            (1, &newer, UNEXPECTED),
        ] {
            let reply = within(offer(&conn, claimed, bytes)).await;

            assert_eq!(reply.version, 2, "{reason}");
            assert_eq!(
                sync_event(&mut events).await,
                NetEvent::RevocationSyncFailed {
                    peer: Some(sender.id()),
                    reason
                },
                "{reason}"
            );
            assert_eq!(
                receiver.revocation_list(),
                Some(current.clone()),
                "{reason}"
            );
            ping(&conn, 1).await.unwrap();
        }
        assert_eq!(world.stored("receiver"), None);
        assert_eq!(receiver.registry_open(), 1);
    }

    #[tokio::test]
    async fn a_newer_list_is_taken_only_if_it_keeps_every_revoked_device() {
        let world = World::new("sync-append-only");
        let (first, second) = (stranger(), stranger());
        let current = list(ALICE, 2, &[first, second]);
        let node = world.node(Some(current.clone()), Some("node")).await;
        let ahead = world
            .node(Some(list(ALICE, 5, &[second, stranger()])), None)
            .await;
        let mut events = node.events();

        for dropping in [
            list(ALICE, 3, &[first]),
            list(ALICE, 3, &[]),
            list(ALICE, 9, &[second, stranger(), stranger()]),
        ] {
            let error = node.update_revocation_list(dropping).await.unwrap_err();

            assert!(matches!(error, Error::RevocationDropsDevice), "{error}");
            assert_eq!(node.revocation_list(), Some(current.clone()));
        }
        assert_eq!(world.stored("node"), None);

        let _conn = node.dial(ahead.id()).await.unwrap();
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationSyncFailed {
                peer: Some(ahead.id()),
                reason: DROPS
            }
        );
        assert_eq!(node.revocation_list(), Some(current.clone()));
        assert_eq!(
            DROPS,
            "the list leaves out a device that this node knows as revoked"
        );

        let grown = list(ALICE, 3, &[second, stranger(), first]);
        assert!(node.update_revocation_list(grown.clone()).await.unwrap());
        assert_eq!(node.revocation_list(), Some(grown.clone()));
        assert_eq!(world.stored("node"), Some(grown));
    }

    #[tokio::test]
    async fn a_sync_that_stops_in_the_middle_fails_alone() {
        let world = World::new("sync-cut");
        let receiver = world.node(None, None).await;
        let sender = world.node(None, None).await;
        let conn = raw(&sender, &receiver).await;
        let mut events = receiver.events();

        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[SYNC, 0, 0]).await.unwrap();
        send.finish().unwrap();

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationSyncFailed {
                peer: Some(sender.id()),
                reason: CLOSED
            }
        );
        ping(&conn, 1).await.unwrap();
    }

    #[tokio::test]
    async fn an_unknown_service_resets_only_its_stream() {
        let world = World::new("service");
        let listener = world.node(None, None).await;
        let open = world.node_of(Identity::generate(), None, None, None).await;
        let dialer = world.node(None, None).await;
        let mut events = listener.events();
        let was_reset = |rest: Result<Vec<u8>, ReadToEndError>| {
            matches!(
                rest,
                Err(ReadToEndError::Read(ReadError::Reset(code))) if code == UNKNOWN_SERVICE.into()
            )
        };

        let conn = raw(&dialer, &listener).await;
        for service in [0x00, 0x03, 0xff] {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&[service, 1, 2, 3]).await.unwrap();
            let rest = within(recv.read_to_end(64)).await;
            assert!(was_reset(rest), "{service}");
            ping(&conn, u32::from(service)).await.unwrap();
        }
        assert_eq!([PING, SYNC], [0x01, 0x02]);

        let plain = world.node_of(Identity::generate(), None, None, None).await;
        let conn = raw(&plain, &open).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&[SYNC]).await.unwrap();
        send.write_all(&0u64.to_be_bytes()).await.unwrap();
        assert!(was_reset(within(recv.read_to_end(64)).await));
        ping(&conn, 1).await.unwrap();

        listener.close().await;
        while let Some(event) = events.next().await {
            assert!(
                !matches!(event, NetEvent::StreamFailed { .. }) && !is_sync(&event),
                "{event:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_list_that_cannot_be_stored_is_still_in_use() {
        let world = World::new("sync-not-stored");
        let new = list(ALICE, 2, &[stranger()]);
        let ahead = world.node(Some(new.clone()), None).await;
        let behind = world.node(None, Some("absent/behind")).await;
        let mut events = behind.events();

        let _conn = behind.dial(ahead.id()).await.unwrap();

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: Some(ahead.id()),
                version: 2
            }
        );
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationSyncFailed {
                peer: Some(ahead.id()),
                reason: NOT_STORED
            }
        );
        assert_eq!(behind.revocation_list(), Some(new));
    }

    #[tokio::test]
    async fn a_running_node_takes_a_newer_list_from_its_file() {
        let world = World::new("file-newer");
        let first = stranger();
        let old = list(ALICE, 1, &[first]);
        let path = world.dir.file("node");
        old.store(&path).unwrap();
        let node = world.node(Some(old), Some("node")).await;
        let peer = world.node(None, None).await;
        let mut conn = peer.dial(node.id()).await.unwrap();
        let mut events = node.events();
        no_sync_event_for(&mut events, Duration::from_millis(300)).await;
        let new = list(ALICE, 2, &[first, stranger()]);

        new.store(&path).unwrap();

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: None,
                version: 2
            }
        );
        assert_eq!(node.revocation_list(), Some(new.clone()));
        has(&peer, 2).await;
        conn.ping().await.unwrap();
        assert_eq!(world.stored("node"), Some(new));
        no_sync_event_for(&mut events, Duration::from_millis(300)).await;
    }

    #[tokio::test]
    async fn a_running_node_takes_a_list_from_a_file_that_appears() {
        let world = World::new("file-appears");
        let node = world.node(None, Some("node")).await;
        let mut events = node.events();
        no_sync_event_for(&mut events, Duration::from_millis(300)).await;

        let new = list(ALICE, 3, &[stranger()]);
        new.store(&world.dir.file("node")).unwrap();

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: None,
                version: 3
            }
        );
        std::fs::remove_file(world.dir.file("node")).unwrap();
        no_sync_event_for(&mut events, Duration::from_millis(300)).await;
        assert_eq!(node.revocation_list(), Some(new));
    }

    #[tokio::test]
    async fn an_older_or_a_broken_file_is_ignored_with_one_event() {
        let world = World::new("file-ignored");
        let current = list(ALICE, 2, &[stranger()]);
        let path = world.dir.file("node");
        current.store(&path).unwrap();
        let node = world.node(Some(current.clone()), Some("node")).await;
        let mut events = node.events();
        let mut forged = list(ALICE, 3, &[stranger()]).to_canonical_bytes();
        *forged.last_mut().unwrap() ^= 0x01;

        for (bytes, reason) in [
            (
                list(ALICE, 1, &[stranger()]).to_canonical_bytes(),
                FILE_OLDER,
            ),
            (b"not a list".to_vec(), FILE_BROKEN),
            (list(ALICE, 3, &[stranger()]).to_canonical_bytes(), DROPS),
            (forged, NOT_VALID),
            (
                list(BOB, 3, &[stranger()]).to_canonical_bytes(),
                ANOTHER_PERSON,
            ),
        ] {
            write(&path, bytes).unwrap();

            assert_eq!(
                sync_event(&mut events).await,
                NetEvent::RevocationSyncFailed { peer: None, reason },
                "{reason}"
            );
            no_sync_event_for(&mut events, Duration::from_millis(300)).await;
            assert_eq!(node.revocation_list(), Some(current.clone()), "{reason}");
        }
    }

    #[tokio::test]
    async fn a_file_that_names_the_node_stops_it() {
        let world = World::new("file-self");
        let node = world.node(None, Some("node")).await;
        let mut events = node.events();
        let mut conn = world.node(None, None).await.dial(node.id()).await.unwrap();

        list(ALICE, 1, &[node.id()])
            .store(&world.dir.file("node"))
            .unwrap();

        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::RevocationListUpdated {
                from: None,
                version: 1
            }
        );
        assert_eq!(
            sync_event(&mut events).await,
            NetEvent::ThisDeviceRevoked { version: 1 }
        );
        assert!(conn.ping().await.is_err());
        node.close().await;
    }

    #[tokio::test]
    async fn a_node_without_a_proof_or_without_a_file_watches_nothing() {
        let world = World::new("file-none");
        let listed = list(ALICE, 1, &[stranger()]);
        listed.store(&world.dir.file("open")).unwrap();
        let open = world
            .node_of(Identity::generate(), None, None, Some("open"))
            .await;
        let mut events = open.events();

        no_sync_event_for(&mut events, Duration::from_millis(300)).await;
        assert_eq!(open.revocation_list(), None);
        let error = open.update_revocation_list(listed).await.unwrap_err();
        assert!(matches!(error, Error::RevocationNeedsProof), "{error}");
    }

    #[test]
    fn a_list_of_another_root_key_number_is_not_valid() {
        for error in [
            Error::BadSignature,
            Error::UnknownRootSeq(2),
            Error::OutdatedRootSeq {
                found: 0,
                current: 1,
            },
        ] {
            assert_eq!(super::refusal(&error), NOT_VALID, "{error}");
        }
    }
}
