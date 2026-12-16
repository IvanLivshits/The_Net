use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use iroh::endpoint::Connection;

use crate::{
    event::Direction, hello::CLOSED_AFTER_REJECTION, id::NodeId, person::PersonId,
    revocation::RevocationList,
};

pub(crate) const REVOKED: &str = "the peer is a revoked device";

#[derive(Debug, Default)]
pub(crate) struct Registry {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    list: Option<Arc<RevocationList>>,
    last_id: u64,
    open: HashMap<u64, Open>,
}

#[derive(Debug)]
pub(crate) enum Replaced {
    Done(Vec<Open>),
    NotNewer,
    Drops,
}

#[derive(Debug)]
pub(crate) struct Open {
    pub(crate) peer: NodeId,
    pub(crate) person: Option<PersonId>,
    pub(crate) direction: Direction,
    conn: Connection,
}

impl Open {
    pub(crate) fn reject(&self) {
        self.conn.close(CLOSED_AFTER_REJECTION.into(), b"rejected");
    }
}

#[derive(Debug)]
pub(crate) struct Entry {
    registry: Arc<Registry>,
    id: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.registry.state().open.remove(&self.id);
    }
}

impl Registry {
    pub(crate) fn new(list: Option<RevocationList>) -> Self {
        Self {
            state: Mutex::new(State {
                list: list.map(Arc::new),
                ..State::default()
            }),
        }
    }

    pub(crate) fn list(&self) -> Option<Arc<RevocationList>> {
        self.state().list.clone()
    }

    pub(crate) fn revokes(&self, node: &NodeId) -> bool {
        self.state()
            .list
            .as_ref()
            .is_some_and(|list| list.contains(node))
    }

    pub(crate) fn enter(
        self: &Arc<Self>,
        conn: &Connection,
        peer: NodeId,
        person: Option<PersonId>,
        direction: Direction,
    ) -> Option<Entry> {
        let mut state = self.state();
        if state.list.as_ref().is_some_and(|list| list.contains(&peer)) {
            return None;
        }
        state.last_id += 1;
        let id = state.last_id;
        state.open.insert(
            id,
            Open {
                peer,
                person,
                direction,
                conn: conn.clone(),
            },
        );
        Some(Entry {
            registry: self.clone(),
            id,
        })
    }

    pub(crate) fn replace(&self, list: RevocationList) -> Replaced {
        let mut state = self.state();
        if let Some(current) = &state.list {
            if !list.is_newer_than(current) {
                return Replaced::NotNewer;
            }
            if list.drops_from(current) {
                return Replaced::Drops;
            }
        }

        let revoked: Vec<u64> = state
            .open
            .iter()
            .filter(|(_, open)| list.contains(&open.peer))
            .map(|(id, _)| *id)
            .collect();
        let closed = revoked
            .into_iter()
            .filter_map(|id| state.open.remove(&id))
            .collect();
        state.list = Some(Arc::new(list));
        Replaced::Done(closed)
    }

    pub(crate) fn connections(&self) -> Vec<(NodeId, Connection)> {
        let state = self.state();
        state
            .open
            .values()
            .map(|open| (open.peer, open.conn.clone()))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn open(&self) -> usize {
        self.state().open.len()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh::endpoint::ConnectionError;

    use super::{REVOKED, Registry};
    use crate::{
        access::ANOTHER_PERSON,
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::testing::proof_of,
        error::Error,
        event::{Direction, Events, NetEvent},
        hello::frame,
        id::NodeId,
        identity::Identity,
        node::Node,
        person::{InceptionRecord, PersonId},
        ping::ping,
        revocation::RevocationList,
        root::RootKey,
        rotation::KeyLog,
    };

    const ALICE: u8 = 1;
    const BOB: u8 = 5;
    const IN: Direction = Direction::Incoming;
    const OUT: Direction = Direction::Outgoing;

    fn person(seed: u8) -> PersonId {
        proof_of(seed, Identity::generate().id()).log().person_id()
    }

    fn list(person: u8, version: u64, nodes: &[NodeId]) -> RevocationList {
        let root = RootKey::from_seed([person; 32]);
        let next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        RevocationList::sign(&root, &record, version, nodes.to_vec()).unwrap()
    }

    async fn bind(
        directory: &LocalDirectory,
        identity: Identity,
        person: Option<u8>,
        revocation: Option<RevocationList>,
    ) -> crate::error::Result<Node> {
        let proof = person.map(|seed| proof_of(seed, identity.id()));
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof,
            revocation,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
        })
        .await
    }

    async fn node(directory: &LocalDirectory, person: Option<u8>) -> Node {
        bind(directory, Identity::generate(), person, None)
            .await
            .unwrap()
    }

    const HEAD: usize = 2 + 32 + 4 + 32;

    fn is_lifecycle(event: &NetEvent) -> bool {
        matches!(
            event,
            NetEvent::Connected { .. }
                | NetEvent::PeerIdentified { .. }
                | NetEvent::HelloFailed { .. }
                | NetEvent::PeerRejected { .. }
                | NetEvent::RejectedByPeer { .. }
                | NetEvent::Disconnected { .. }
        )
    }

    async fn lifecycle(events: &mut Events, count: usize) -> Vec<NetEvent> {
        let mut seen = Vec::new();
        while seen.len() < count {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .expect("the node closed");
            if is_lifecycle(&event) {
                seen.push(event);
            }
        }
        seen
    }

    async fn nothing_more(node: Node, mut events: Events) {
        node.close().await;
        while let Some(event) = events.next().await {
            assert!(!is_lifecycle(&event), "{event:?}");
        }
    }

    async fn no_reply_and_code_2(conn: &iroh::endpoint::Connection, hello: &[u8]) {
        let reply = reply_and_code_2(conn, hello).await;
        assert!(reply.is_empty(), "{reply:?}");
    }

    fn head_and_list(hello: &[u8], list: &RevocationList) -> Vec<u8> {
        let list = list.to_canonical_bytes();
        [
            &hello[..HEAD],
            &[0xff, 0xff],
            &(list.len() as u32).to_be_bytes(),
            &list,
        ]
        .concat()
    }

    async fn revoked_notice(events: &mut Events) -> NetEvent {
        loop {
            let event = tokio::time::timeout(Duration::from_secs(8), events.next())
                .await
                .expect("no event within 8 s")
                .expect("the node closed");
            if matches!(event, NetEvent::ThisDeviceRevoked { .. }) {
                return event;
            }
        }
    }

    async fn reply_and_code_2(conn: &iroh::endpoint::Connection, hello: &[u8]) -> Vec<u8> {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(hello).await.unwrap();
        send.finish().unwrap();

        let reply = recv.read_to_end(64 * 1024).await.unwrap_or_default();
        assert!(
            matches!(
                conn.closed().await,
                ConnectionError::ApplicationClosed(close) if close.error_code == 2u32.into()
            ),
            "{:?}",
            conn.close_reason()
        );
        assert!(ping(conn, 1).await.is_err());
        reply
    }

    #[test]
    fn a_registry_tells_if_its_list_revokes_a_node() {
        let (revoked, other) = (Identity::generate().id(), Identity::generate().id());
        let with = Registry::new(Some(list(ALICE, 1, &[revoked])));

        assert!(with.revokes(&revoked));
        assert!(!with.revokes(&other));
        assert!(!Registry::new(None).revokes(&revoked));
    }

    #[test]
    fn the_reason_is_the_fixed_text() {
        assert_eq!(REVOKED, "the peer is a revoked device");
    }

    #[tokio::test]
    async fn a_revoked_device_that_dials_is_rejected_and_gets_only_the_list() {
        let directory = LocalDirectory::new();
        let revoked = node(&directory, Some(ALICE)).await;
        let listed = list(ALICE, 1, &[revoked.id()]);
        let listener = bind(
            &directory,
            Identity::generate(),
            Some(ALICE),
            Some(listed.clone()),
        )
        .await
        .unwrap();
        let mut events = listener.events();
        let mut theirs = revoked.events();
        let rejected = NetEvent::PeerRejected {
            peer: revoked.id(),
            person: Some(person(ALICE)),
            reason: REVOKED,
            direction: IN,
        };

        let hello = frame(revoked.proof().as_ref());
        let conn = revoked.connect(listener.id()).await.unwrap();
        let reply = reply_and_code_2(&conn, &hello).await;
        assert_eq!(reply, head_and_list(&hello, &listed));
        assert_eq!(lifecycle(&mut events, 3).await[1], rejected);

        let error = revoked.dial(listener.id()).await.unwrap_err();

        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        let seen = lifecycle(&mut events, 3).await;
        assert_eq!(seen[1], rejected);
        assert!(matches!(seen[2], NetEvent::Disconnected { .. }));
        assert_eq!(
            revoked_notice(&mut theirs).await,
            NetEvent::ThisDeviceRevoked { version: 1 }
        );
        assert_eq!(revoked.revocation_list(), Some(listed));
        assert_eq!(listener.registry_open(), 0);
    }

    #[tokio::test]
    async fn a_revoked_key_without_a_certificate_of_the_same_key_log_gets_nothing() {
        let directory = LocalDirectory::new();
        let revoked = node(&directory, Some(ALICE)).await;
        let other = Identity::generate().id();
        let listed = list(ALICE, 1, &[revoked.id()]);
        let listener = bind(&directory, Identity::generate(), Some(ALICE), Some(listed))
            .await
            .unwrap();
        let good = frame(revoked.proof().as_ref());

        let mut another_tip = good.clone();
        another_tip[HEAD - 1] ^= 0x01;
        let conn = revoked.connect(listener.id()).await.unwrap();
        no_reply_and_code_2(&conn, &another_tip).await;

        let conn = revoked.connect(listener.id()).await.unwrap();
        no_reply_and_code_2(&conn, &frame(None)).await;

        let foreign = frame(Some(&proof_of(ALICE, other)));
        let conn = revoked.connect(listener.id()).await.unwrap();
        let reply = reply_and_code_2(&conn, &foreign).await;
        assert!(good[..HEAD].starts_with(&reply), "{reply:?}");

        let conn = revoked.connect(listener.id()).await.unwrap();
        let reply = reply_and_code_2(&conn, &good[..HEAD]).await;
        assert!(good[..HEAD].starts_with(&reply), "{reply:?}");
        assert_eq!(revoked.revocation_list(), None);
    }

    #[tokio::test]
    async fn a_device_with_the_list_that_dials_a_revoked_device_rejects_it() {
        let directory = LocalDirectory::new();
        let revoked = node(&directory, Some(ALICE)).await;
        let listed = list(ALICE, 1, &[revoked.id()]);
        let dialer = bind(&directory, Identity::generate(), Some(ALICE), Some(listed))
            .await
            .unwrap();
        let mut events = dialer.events();
        let mut theirs = revoked.events();

        let error = dialer.dial(revoked.id()).await.unwrap_err();

        assert!(matches!(error, Error::PeerRejected(REVOKED)), "{error}");
        assert_eq!(
            lifecycle(&mut events, 3).await,
            [
                NetEvent::Connected {
                    peer: revoked.id(),
                    direction: OUT
                },
                NetEvent::PeerRejected {
                    peer: revoked.id(),
                    person: Some(person(ALICE)),
                    reason: REVOKED,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer: revoked.id(),
                    direction: OUT
                },
            ]
        );
        let seen = lifecycle(&mut theirs, 3).await;
        assert!(
            seen.contains(&NetEvent::RejectedByPeer {
                peer: dialer.id(),
                direction: IN
            }),
            "{seen:?}"
        );
        assert_eq!(dialer.registry_open(), 0);
        assert_eq!(
            revoked_notice(&mut theirs).await,
            NetEvent::ThisDeviceRevoked { version: 1 }
        );
        assert_eq!(revoked.revocation_list(), dialer.revocation_list());
        nothing_more(dialer, events).await;
    }

    #[tokio::test]
    async fn devices_that_are_not_revoked_connect_both_ways_with_the_list_present() {
        let directory = LocalDirectory::new();
        let stranger = Identity::generate().id();
        let listed = list(ALICE, 3, &[stranger]);
        let with_list = bind(
            &directory,
            Identity::generate(),
            Some(ALICE),
            Some(listed.clone()),
        )
        .await
        .unwrap();
        let plain = node(&directory, Some(ALICE)).await;

        let mut out = with_list.dial(plain.id()).await.unwrap();
        let mut back = plain.dial(with_list.id()).await.unwrap();

        out.ping().await.unwrap();
        back.ping().await.unwrap();
        assert_eq!(with_list.revocation_list(), Some(listed));
        assert_eq!(with_list.registry_open(), 2);
        assert_eq!(plain.registry_open(), 2);

        drop(out);
        drop(back);
        let closed = async {
            while with_list.registry_open() + plain.registry_open() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), closed)
            .await
            .expect("the closed connections stay in the registry");
    }

    #[tokio::test]
    async fn a_device_of_another_person_on_the_list_keeps_the_reason_of_another_person() {
        let directory = LocalDirectory::new();
        let foreign = node(&directory, Some(BOB)).await;
        let listed = list(ALICE, 1, &[foreign.id()]);
        let own = bind(&directory, Identity::generate(), Some(ALICE), Some(listed))
            .await
            .unwrap();

        let mut events = own.events();

        let error = foreign.dial(own.id()).await.unwrap_err();

        assert!(matches!(error, Error::RejectedByPeer), "{error}");
        assert_eq!(
            lifecycle(&mut events, 2).await[1],
            NetEvent::PeerRejected {
                peer: foreign.id(),
                person: Some(person(BOB)),
                reason: ANOTHER_PERSON,
                direction: IN
            }
        );
    }

    #[tokio::test]
    async fn a_newer_list_closes_the_connections_to_the_devices_that_it_revokes() {
        let directory = LocalDirectory::new();
        let own = node(&directory, Some(ALICE)).await;
        let dialed = node(&directory, Some(ALICE)).await;
        let dialing = node(&directory, Some(ALICE)).await;
        let kept = node(&directory, Some(ALICE)).await;
        let mut to_dialed = own.dial(dialed.id()).await.unwrap();
        let mut from_dialing = dialing.dial(own.id()).await.unwrap();
        let mut to_kept = own.dial(kept.id()).await.unwrap();
        let mut events = own.events();
        let mut theirs = dialed.events();
        lifecycle(&mut events, 6).await;
        lifecycle(&mut theirs, 2).await;
        assert_eq!(own.registry_open(), 3);

        let first = list(ALICE, 1, &[dialed.id()]);
        assert!(own.update_revocation_list(first.clone()).await.unwrap());

        assert_eq!(own.revocation_list(), Some(first));
        assert_eq!(
            lifecycle(&mut events, 2).await,
            [
                NetEvent::PeerRejected {
                    peer: dialed.id(),
                    person: Some(person(ALICE)),
                    reason: REVOKED,
                    direction: OUT
                },
                NetEvent::Disconnected {
                    peer: dialed.id(),
                    direction: OUT
                },
            ]
        );
        assert_eq!(
            lifecycle(&mut theirs, 2).await,
            [
                NetEvent::RejectedByPeer {
                    peer: own.id(),
                    direction: IN
                },
                NetEvent::Disconnected {
                    peer: own.id(),
                    direction: IN
                },
            ]
        );
        assert!(to_dialed.ping().await.is_err());
        from_dialing.ping().await.unwrap();
        to_kept.ping().await.unwrap();
        assert_eq!(own.registry_open(), 2);

        let second = list(ALICE, 2, &[dialed.id(), dialing.id()]);
        assert!(own.update_revocation_list(second).await.unwrap());

        assert_eq!(
            lifecycle(&mut events, 2).await,
            [
                NetEvent::PeerRejected {
                    peer: dialing.id(),
                    person: Some(person(ALICE)),
                    reason: REVOKED,
                    direction: IN
                },
                NetEvent::Disconnected {
                    peer: dialing.id(),
                    direction: IN
                },
            ]
        );
        assert!(from_dialing.ping().await.is_err());
        to_kept.ping().await.unwrap();
        assert_eq!(own.registry_open(), 1);
        assert!(matches!(
            own.dial(dialed.id()).await,
            Err(Error::PeerRejected(REVOKED))
        ));
        drop(to_kept);
        lifecycle(&mut events, 4).await;
        nothing_more(own, events).await;
    }

    #[tokio::test]
    async fn a_list_that_comes_during_a_hello_is_used_before_the_acceptor_answers() {
        let directory = LocalDirectory::new();
        let acceptor = node(&directory, Some(ALICE)).await;
        let dialer = node(&directory, Some(ALICE)).await;
        let conn = dialer.connect(acceptor.id()).await.unwrap();

        let listed = list(ALICE, 1, &[dialer.id()]);
        assert!(
            acceptor
                .update_revocation_list(listed.clone())
                .await
                .unwrap()
        );

        let hello = frame(dialer.proof().as_ref());
        let reply = reply_and_code_2(&conn, &hello).await;
        assert_eq!(reply, head_and_list(&hello, &listed));
        assert_eq!(acceptor.registry_open(), 0);
    }

    #[tokio::test]
    async fn an_equal_or_older_list_changes_nothing() {
        let directory = LocalDirectory::new();
        let own = node(&directory, Some(ALICE)).await;
        let peer = node(&directory, Some(ALICE)).await;
        let stranger = Identity::generate().id();
        let current = list(ALICE, 2, &[stranger]);
        assert!(own.update_revocation_list(current.clone()).await.unwrap());
        let mut conn = own.dial(peer.id()).await.unwrap();

        for version in [2, 1] {
            let stale = list(ALICE, version, &[stranger, peer.id()]);

            assert!(!own.update_revocation_list(stale).await.unwrap());

            assert_eq!(own.revocation_list(), Some(current.clone()));
            conn.ping().await.unwrap();
        }
        assert_eq!(own.registry_open(), 1);
    }

    #[tokio::test]
    async fn a_list_that_does_not_verify_is_refused_and_changes_nothing() {
        let directory = LocalDirectory::new();
        let own = node(&directory, Some(ALICE)).await;
        let peer = node(&directory, Some(ALICE)).await;
        let open = node(&directory, None).await;
        let mut conn = own.dial(peer.id()).await.unwrap();
        let mut forged = list(ALICE, 1, &[peer.id()]).to_canonical_bytes();
        *forged.last_mut().unwrap() ^= 0x01;
        let forged = RevocationList::from_canonical_bytes(&forged).unwrap();

        let foreign = own
            .update_revocation_list(list(BOB, 9, &[peer.id()]))
            .await
            .unwrap_err();
        let unsigned = own.update_revocation_list(forged).await.unwrap_err();
        let proofless = open
            .update_revocation_list(list(ALICE, 1, &[peer.id()]))
            .await
            .unwrap_err();

        assert!(
            matches!(foreign, Error::RevocationPersonMismatch { .. }),
            "{foreign}"
        );
        assert!(matches!(unsigned, Error::BadSignature), "{unsigned}");
        assert!(
            matches!(proofless, Error::RevocationNeedsProof),
            "{proofless}"
        );
        assert_eq!(own.revocation_list(), None);
        assert_eq!(open.revocation_list(), None);
        conn.ping().await.unwrap();
    }

    #[tokio::test]
    async fn a_list_that_names_this_node_is_taken_and_the_node_stops() {
        let directory = LocalDirectory::new();
        let own = node(&directory, Some(ALICE)).await;
        let peer = node(&directory, Some(ALICE)).await;
        let mut out = own.dial(peer.id()).await.unwrap();
        let mut back = peer.dial(own.id()).await.unwrap();
        let listed = list(ALICE, 1, &[own.id()]);

        let error = own
            .update_revocation_list(listed.clone())
            .await
            .unwrap_err();

        assert!(matches!(error, Error::ThisDeviceIsRevoked), "{error}");
        assert_eq!(error.to_string(), "this device is revoked");
        assert_eq!(own.revocation_list(), Some(listed.clone()));
        assert!(out.ping().await.is_err());
        assert!(back.ping().await.is_err());
        assert!(own.dial(peer.id()).await.is_err());
        let redial = tokio::time::timeout(Duration::from_secs(1), peer.dial(own.id())).await;
        assert!(!matches!(redial, Ok(Ok(_))), "{redial:?}");
        assert!(!own.update_revocation_list(listed).await.unwrap());
        own.close().await;
    }

    fn stranger() -> NodeId {
        Identity::generate().id()
    }

    #[tokio::test]
    async fn a_node_does_not_start_with_a_list_that_names_it_or_that_it_cannot_check() {
        let directory = LocalDirectory::new();
        let start = |person: Option<u8>, listed: fn(NodeId) -> RevocationList| {
            let identity = Identity::generate();
            let revocation = Some(listed(identity.id()));
            let directory = directory.clone();
            async move {
                bind(&directory, identity, person, revocation)
                    .await
                    .unwrap_err()
            }
        };

        let named = start(Some(ALICE), |own| list(ALICE, 1, &[stranger(), own])).await;
        let proofless = start(None, |_| list(ALICE, 1, &[stranger()])).await;
        let foreign = start(Some(ALICE), |_| list(BOB, 1, &[stranger()])).await;
        let forged = start(Some(ALICE), |_| {
            let mut bytes = list(ALICE, 1, &[stranger()]).to_canonical_bytes();
            *bytes.last_mut().unwrap() ^= 0x01;
            RevocationList::from_canonical_bytes(&bytes).unwrap()
        })
        .await;

        assert!(matches!(named, Error::ThisDeviceIsRevoked), "{named}");
        assert!(
            matches!(proofless, Error::RevocationNeedsProof),
            "{proofless}"
        );
        assert!(
            matches!(foreign, Error::RevocationPersonMismatch { .. }),
            "{foreign}"
        );
        assert!(matches!(forged, Error::BadSignature), "{forged}");
    }
}
