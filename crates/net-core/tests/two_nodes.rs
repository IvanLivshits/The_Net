#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a file of tests and their helpers: a failed step must stop the test at once, and the setting that allows this in tests does not cover a helper outside a test function"
)]

use std::time::Duration;

use net_core::{
    DeviceProof, DeviceRole, Direction, Discovery, Error, Events, Identity, Invite, LocalDirectory,
    NetEvent, Node, NodeConfig, NodeId, Passphrase, RootStore, RotationBundle, Route,
};

async fn node(directory: &LocalDirectory) -> Node {
    let config = NodeConfig {
        identity: Identity::generate(),
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: None,
        revocation: None,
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
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    };
    Node::bind(config).await.unwrap()
}

async fn wait_for(events: &mut Events, wanted: NetEvent) {
    let waiting = async {
        while let Some(event) = events.next().await {
            if event == wanted {
                return;
            }
        }
        panic!("the node closed before {wanted:?}");
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap_or_else(|_| panic!("no {wanted:?} within 5 s"));
}

async fn pairing_ended(events: &mut Events, device: NodeId) {
    let waiting = async {
        while let Some(event) = events.next().await {
            match event {
                NetEvent::Paired { peer, .. } | NetEvent::PairFailed { peer, .. }
                    if peer == device =>
                {
                    return;
                }
                _ => {}
            }
        }
        panic!("the node closed before the pairing ended");
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the pairing did not end within 10 s");
}

#[tokio::test]
async fn a_node_has_the_id_of_its_identity() {
    let identity = Identity::generate();
    let id = identity.id();

    let node = Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(LocalDirectory::new()),
        port: None,
        proof: None,
        revocation: None,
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
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    })
    .await
    .unwrap();

    assert_eq!(node.id(), id);
}

#[tokio::test]
async fn a_local_node_says_at_once_that_it_runs_in_local_mode() {
    let node = node(&LocalDirectory::new()).await;
    let mut events = node.events();

    let first = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .expect("no event within 5 s");

    assert_eq!(first, Some(NetEvent::LocalMode));
}

#[tokio::test]
async fn a_node_dials_another_by_key_and_gets_its_ping_answered() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut events = listener.events();

    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    assert_eq!(conn.peer().node(), listener.id());
    assert_eq!(conn.peer().person(), None);
    assert_eq!(conn.peer().proof(), None);
    assert!(
        matches!(conn.route(), Some(Route::Direct(addr)) if addr.ip().is_loopback()),
        "{:?}",
        conn.route()
    );
    wait_for(
        &mut events,
        NetEvent::Connected {
            peer: dialer.id(),
            direction: Direction::Incoming,
        },
    )
    .await;
    wait_for(
        &mut events,
        NetEvent::PeerIdentified {
            peer: dialer.id(),
            person: None,
            direction: Direction::Incoming,
        },
    )
    .await;
}

#[tokio::test]
async fn closing_a_connection_is_reported_to_the_other_node() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut events = listener.events();
    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    conn.close();

    wait_for(
        &mut events,
        NetEvent::Disconnected {
            peer: dialer.id(),
            direction: Direction::Incoming,
        },
    )
    .await;
}

#[tokio::test]
async fn a_ping_fails_after_the_other_node_closed() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let mut conn = dialer.dial(listener.id()).await.unwrap();
    conn.ping().await.unwrap();

    listener.close().await;

    assert!(conn.ping().await.is_err());
}

#[tokio::test]
async fn dialing_a_key_nobody_registered_fails_quickly() {
    let dialer = node(&LocalDirectory::new()).await;
    let stranger = Identity::generate().id();

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(stranger)).await;

    let error = dialing
        .expect("the dial did not fail within 5 s")
        .unwrap_err();
    assert!(matches!(error, Error::Connect(_)), "{error}");
}

#[tokio::test]
async fn a_closed_node_can_no_longer_be_dialed() {
    let directory = LocalDirectory::new();
    let (dialer, listener) = (node(&directory).await, node(&directory).await);
    let listener_id = listener.id();

    listener.close().await;

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(listener_id)).await;
    assert!(dialing.expect("the dial did not fail within 5 s").is_err());
}

#[tokio::test]
async fn nodes_of_different_directories_do_not_find_each_other() {
    let dialer = node(&LocalDirectory::new()).await;
    let listener = node(&LocalDirectory::new()).await;

    let dialing = tokio::time::timeout(Duration::from_secs(5), dialer.dial(listener.id())).await;

    assert!(dialing.expect("the dial did not fail within 5 s").is_err());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one life of a device: a pairing, a reset and a second pairing with the new key against the same root machine"
)]
async fn a_device_that_was_reset_joins_again_with_its_new_key() {
    let dir = std::env::temp_dir().join(format!("the-net-reset-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("device")).unwrap();
    let (key, stored, listed) = (
        dir.join("device/node.key"),
        dir.join("device/node.proof"),
        dir.join("device/node.revoked"),
    );
    let store = RootStore::new(&dir.join("root"));
    let passphrase = Passphrase::new("correct horse battery".to_string());
    store.init(&passphrase).unwrap();

    let directory = LocalDirectory::new();
    let identity = Identity::generate();
    let own = store
        .issue_device(
            identity.id(),
            DeviceRole::Full,
            "desktop".parse().unwrap(),
            1_765_000_000,
            Some(&passphrase),
        )
        .unwrap();
    let root = Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: Some(own),
        revocation: None,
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
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    })
    .await
    .unwrap();
    let pair = async |name: &str| {
        let device = Node::bind(NodeConfig {
            identity: Identity::load_or_create(&key).unwrap(),
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: None,
            revocation: None,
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
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        })
        .await
        .unwrap();
        let (issuing, checking, recording) = (
            RootStore::new(&dir.join("root")),
            RootStore::new(&dir.join("root")),
            RootStore::new(&dir.join("root")),
        );
        let secret = Passphrase::new("correct horse battery".to_string());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                move |node| match checking.revocation_list()? {
                    Some(list) if list.contains(&node) => {
                        Err(net_core::Error::DeviceIsRevoked { node })
                    }
                    _ => Ok(()),
                },
                move |node, role, name| {
                    issuing.sign_device(node, role, name, 1_765_000_001, Some(&secret))
                },
                move |proof| recording.record_device(proof).map(drop),
            )
            .unwrap();
        let invite = Invite::parse(&hosting.invite().to_text()).unwrap();
        let mut events = root.events();
        let joining = device.join(&invite, name.parse().unwrap(), |_| {});
        let approving = async {
            if let Ok(request) = hosting.request().await {
                let name = request.name().clone();
                request.approve(name);
            }
        };
        let (proof, ()) = tokio::join!(joining, approving);
        let id = device.id();
        pairing_ended(&mut events, id).await;
        device.close().await;
        (id, proof)
    };

    let (first, proof) = pair("tablet").await;
    proof.unwrap().install(&stored, &first).unwrap();
    std::fs::write(&listed, b"a list").unwrap();

    let reset = Identity::reset(&key, &stored, &listed).unwrap();
    store.revoke(first, root.id(), Some(&passphrase)).unwrap();
    let (second, proof) = pair("tablet again").await;
    let proof = proof.unwrap();

    assert_eq!(reset.old_node(), Some(first));
    assert_eq!(reset.new_node(), second);
    assert!(!stored.exists() && !listed.exists());
    proof.verify().unwrap();
    assert_eq!(proof.cert().node(), second);
    proof.install(&stored, &second).unwrap();
    let names: Vec<String> = store
        .devices()
        .unwrap()
        .iter()
        .map(|device| device.name().to_string())
        .collect();
    assert_eq!(names, ["desktop", "tablet", "tablet again"]);
    assert!(store.revocation_list().unwrap().unwrap().contains(&first));

    root.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one device and two persons: the test needs both identities and the reset between them in one sequence"
)]
async fn a_device_of_one_person_moves_to_another_person_after_a_reset() {
    let dir = std::env::temp_dir().join(format!("the-net-move-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("device")).unwrap();
    let (key, stored, listed) = (
        dir.join("device/node.key"),
        dir.join("device/node.proof"),
        dir.join("device/node.revoked"),
    );
    let directory = LocalDirectory::new();
    let owner = async |name: &str| {
        let store = RootStore::new(&dir.join(name));
        let passphrase = Passphrase::new("correct horse battery".to_string());
        let person = store.init(&passphrase).unwrap();
        let identity = Identity::generate();
        let own = store
            .issue_device(
                identity.id(),
                DeviceRole::Full,
                "desktop".parse().unwrap(),
                1_765_000_000,
                Some(&passphrase),
            )
            .unwrap();
        let node = Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: Some(own),
            revocation: None,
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
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        })
        .await
        .unwrap();
        (node, person)
    };
    let pair = async |root: &Node, name: &str, approve: bool| {
        let device = Node::bind(NodeConfig {
            identity: Identity::load_or_create(&key).unwrap(),
            discovery: Discovery::Local(directory.clone()),
            port: None,
            proof: None,
            revocation: None,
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
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        })
        .await
        .unwrap();
        let issuing = RootStore::new(&dir.join(name));
        let recording = issuing.clone();
        let secret = Passphrase::new("correct horse battery".to_string());
        let mut hosting = root
            .host_invite(
                DeviceRole::Full,
                |_| Ok(()),
                move |node, role, name| {
                    issuing.sign_device(node, role, name, 1_765_000_001, Some(&secret))
                },
                move |proof| recording.record_device(proof).map(drop),
            )
            .unwrap();
        let invite = Invite::parse(&hosting.invite().to_text()).unwrap();
        let mut events = root.events();
        let joining = device.join(&invite, "tablet".parse().unwrap(), |_| {});
        let answering = async {
            if let Ok(request) = hosting.request().await {
                if approve {
                    let name = request.name().clone();
                    request.approve(name);
                } else {
                    request.reject();
                }
            }
        };
        let (proof, ()) = tokio::join!(joining, answering);
        let id = device.id();
        pairing_ended(&mut events, id).await;
        device.close().await;
        (id, proof)
    };
    let (first, alice) = owner("alice").await;
    let (second, bob) = owner("bob").await;

    let (old, proof) = pair(&first, "alice", true).await;
    proof.unwrap().install(&stored, &old).unwrap();
    std::fs::write(&listed, b"a list").unwrap();
    let reset = Identity::reset(&key, &stored, &listed).unwrap();
    let (rejected, refused) = pair(&second, "bob", false).await;

    assert!(refused.is_err());
    assert_eq!(rejected, reset.new_node());
    assert_eq!(Identity::load_or_create(&key).unwrap().id(), rejected);
    assert!(!stored.exists() && !listed.exists());

    let (new, proof) = pair(&second, "bob", true).await;
    let proof = proof.unwrap();

    assert_eq!(reset.old_node(), Some(old));
    assert_eq!(new, reset.new_node());
    assert_ne!(new, old);
    assert_ne!(alice, bob);
    proof.verify().unwrap();
    assert_eq!(proof.cert().person_id(), bob);
    assert_eq!(proof.cert().node(), new);
    proof.install(&stored, &new).unwrap();
    let names = |name: &str| -> Vec<net_core::NodeId> {
        RootStore::new(&dir.join(name))
            .devices()
            .unwrap()
            .iter()
            .map(|device| device.node())
            .collect()
    };
    assert_eq!(names("alice"), [first.id(), old]);
    assert_eq!(names("bob"), [second.id(), new]);

    first.close().await;
    second.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_new_device_joins_a_person_through_an_invite_of_the_root_store() {
    let dir = std::env::temp_dir().join(format!("the-net-pairing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = RootStore::new(&dir);
    let passphrase = Passphrase::new("correct horse battery".to_string());
    let person = store.init(&passphrase).unwrap();

    let directory = LocalDirectory::new();
    let identity = Identity::generate();
    let own = store
        .issue_device(
            identity.id(),
            DeviceRole::Full,
            "desktop".parse().unwrap(),
            1_765_000_000,
            Some(&passphrase),
        )
        .unwrap();
    let root = Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: Some(own),
        revocation: None,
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
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    })
    .await
    .unwrap();
    let joiner = node(&directory).await;
    let recording = store.clone();

    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            |_| Ok(()),
            move |node, role, name| {
                store.sign_device(node, role, name, 1_765_000_001, Some(&passphrase))
            },
            move |proof| recording.record_device(proof).map(drop),
        )
        .unwrap();
    let invite = Invite::parse(&hosting.invite().to_text()).unwrap();
    let shown = std::sync::Mutex::new(None);
    let mut events = root.events();

    let joining = joiner.join(&invite, "laptop".parse().unwrap(), |code| {
        *shown.lock().unwrap() = Some(code.to_string());
    });
    let approving = async {
        let request = hosting.request().await.unwrap();
        let code = request.code().to_string();
        let name = request.name().clone();
        request.approve(name);
        code
    };
    let (proof, code) = tokio::join!(joining, approving);
    let proof = proof.unwrap();
    wait_for(
        &mut events,
        NetEvent::Paired {
            peer: joiner.id(),
            name: "laptop".parse().unwrap(),
        },
    )
    .await;
    let devices = RootStore::new(&dir).devices().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(shown.lock().unwrap().as_deref(), Some(code.as_str()));
    assert_eq!(code.len(), 6);
    proof.verify().unwrap();
    assert_eq!(proof.cert().person_id(), person);
    assert_eq!(proof.cert().node(), joiner.id());
    assert_eq!(proof.cert().name().as_str(), "laptop");
    assert_eq!(proof.cert().issued_at(), 1_765_000_001);
    let listed: Vec<_> = devices
        .iter()
        .map(|device| (device.node(), device.name().as_str(), device.issued_at()))
        .collect();
    assert_eq!(
        listed,
        [
            (root.id(), "desktop", 1_765_000_000),
            (joiner.id(), "laptop", 1_765_000_001),
        ]
    );

    joiner.close().await;
    root.close().await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one chain: a pairing, a rotation and the catch-up of the device with the old proof, each on the state of the step before"
)]
async fn after_a_rotation_a_device_with_its_old_proof_catches_up_from_the_root_machine() {
    let dir = std::env::temp_dir().join(format!("the-net-rotate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("device.key");
    let store = RootStore::new(&dir.join("root"));
    let passphrase = Passphrase::new("correct horse battery".to_string());
    store.init(&passphrase).unwrap();

    let identity = Identity::generate();
    let (own, device, lost) = (
        identity.id(),
        Identity::load_or_create(&key).unwrap().id(),
        Identity::generate().id(),
    );
    let issue = |node, name: &str| {
        store
            .issue_device(
                node,
                DeviceRole::Full,
                name.parse().unwrap(),
                1_765_000_000,
                Some(&passphrase),
            )
            .unwrap()
    };
    issue(own, "desktop");
    let old = issue(device, "laptop");
    issue(lost, "lost");
    store.revoke(lost, own, Some(&passphrase)).unwrap();

    let report = store.rotate(own, 1_770_000_000, &passphrase).unwrap();
    let bundle = store.rotation_bundle().unwrap().unwrap();
    let list = store.revocation_list().unwrap().unwrap();
    assert_eq!(
        (report.root_seq(), report.reissued(), report.own_reissued()),
        (1, 2, true)
    );
    assert_eq!(list.nodes(), [lost]);
    assert_eq!(bundle.proof_for(lost), None);

    let directory = LocalDirectory::new();
    let root = Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: bundle.proof_for(own),
        revocation: Some(list),
        revocation_file: None,
        proof_file: None,
        bundle: Some(bundle.clone()),
        bundle_file: None,
        share_file: None,
        pending_shares: None,
        registry_dir: None,
        relays: Default::default(),
        relays_files: None,
        places: Default::default(),
        running_file: None,
        own_relay: None,
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    })
    .await
    .unwrap();
    let mut events = root.events();
    let proof_file = dir.join("laptop.proof");
    old.save(&proof_file).unwrap();
    let behind = Node::bind(NodeConfig {
        identity: Identity::load_or_create(&key).unwrap(),
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: Some(old),
        revocation: None,
        revocation_file: None,
        proof_file: Some(proof_file.clone()),
        bundle: None,
        bundle_file: Some(dir.join("laptop.bundle")),
        share_file: None,
        pending_shares: None,
        registry_dir: None,
        relays: Default::default(),
        relays_files: None,
        places: Default::default(),
        running_file: None,
        own_relay: None,
        shared_relay: None,
        friends_dir: None,
        devices_file: None,
    })
    .await
    .unwrap();

    let mut conn = behind.dial(root.id()).await.unwrap();
    conn.ping().await.unwrap();

    assert_eq!(conn.peer().proof(), root.proof().as_ref());
    assert_eq!(behind.proof(), bundle.proof_for(device));
    assert_eq!(DeviceProof::load(&proof_file).unwrap().log().root_seq(), 1);
    let caught_up = async {
        loop {
            match events.next().await {
                Some(NetEvent::PeerCaughtUp { peer, root_seq, .. }) => return (peer, root_seq),
                Some(_) => continue,
                None => panic!("the node closed"),
            }
        }
    };
    let seen = tokio::time::timeout(Duration::from_secs(5), caught_up)
        .await
        .expect("no catch-up within 5 s");
    assert_eq!(seen, (device, 1));
    let stored = async {
        while RotationBundle::load(&dir.join("laptop.bundle"))
            .ok()
            .flatten()
            .as_ref()
            != Some(&bundle)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), stored)
        .await
        .expect("the bundle was not stored within 5 s");
    assert_eq!(behind.rotation_bundle(), Some(bundle));
    let _ = std::fs::remove_dir_all(&dir);

    behind.close().await;
    root.close().await;
}

struct RootMachine {
    dir: std::path::PathBuf,
    store: RootStore,
    passphrase: Passphrase,
    directory: LocalDirectory,
    identity: Option<Identity>,
    own: DeviceProof,
}

impl RootMachine {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("the-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = RootStore::new(&dir);
        let passphrase = Passphrase::new("correct horse battery".to_string());
        store.init(&passphrase).unwrap();
        let identity = Identity::generate();
        let own = store
            .issue_device(
                identity.id(),
                DeviceRole::Full,
                "desktop".parse().unwrap(),
                1_765_000_000,
                Some(&passphrase),
            )
            .unwrap();
        Self {
            dir,
            store,
            passphrase,
            directory: LocalDirectory::new(),
            identity: Some(identity),
            own,
        }
    }

    fn sign(&self, device: &Identity) -> DeviceProof {
        self.store
            .sign_device(
                device.id(),
                DeviceRole::Full,
                "laptop".parse().unwrap(),
                1_765_000_001,
                Some(&self.passphrase),
            )
            .unwrap()
    }

    async fn start(&mut self) -> Node {
        Node::bind(NodeConfig {
            identity: self.identity.take().unwrap(),
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof: Some(self.own.clone()),
            revocation: self.store.revocation_list().unwrap(),
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: Some(self.dir.clone()),
            relays: Default::default(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        })
        .await
        .unwrap()
    }

    async fn device(&self, identity: Identity, proof: Option<DeviceProof>) -> Node {
        self.device_with_file(identity, proof, None).await
    }

    async fn device_with_file(
        &self,
        identity: Identity,
        proof: Option<DeviceProof>,
        proof_file: Option<std::path::PathBuf>,
    ) -> Node {
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file,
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
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        })
        .await
        .unwrap()
    }

    fn listed(&self) -> Vec<String> {
        let devices = self.store.devices().unwrap();
        devices
            .iter()
            .map(|device| device.name().to_string())
            .collect()
    }
}

impl Drop for RootMachine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn a_device_whose_confirmation_was_lost_comes_into_the_registry_on_its_next_hello() {
    let mut machine = RootMachine::new("lost-confirmation");
    let identity = Identity::generate();
    let proof = machine.sign(&identity);
    assert_eq!(machine.listed(), ["desktop"]);
    let root = machine.start().await;
    let mut events = root.events();
    let device = machine.device(identity, Some(proof)).await;

    drop(device.dial(root.id()).await.unwrap());

    wait_for(
        &mut events,
        NetEvent::DeviceRecorded {
            peer: device.id(),
            name: "laptop".parse().unwrap(),
        },
    )
    .await;
    assert_eq!(machine.listed(), ["desktop", "laptop"]);
    let listed = machine.store.devices().unwrap();
    assert_eq!(listed[1].node(), device.id());
    assert_eq!(listed[1].issued_at(), 1_765_000_001);

    drop(root.dial(device.id()).await.unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(machine.listed(), ["desktop", "laptop"]);

    device.close().await;
    root.close().await;
}

#[tokio::test]
async fn a_revoked_device_does_not_come_into_the_registry_on_a_hello() {
    let mut machine = RootMachine::new("revoked-not-recorded");
    let identity = Identity::generate();
    let proof = machine.sign(&identity);
    machine
        .store
        .revoke(
            identity.id(),
            machine.own.cert().node(),
            Some(&machine.passphrase),
        )
        .unwrap();
    let root = machine.start().await;
    let mut events = root.events();
    let device = machine.device(identity, Some(proof)).await;

    let error = device.dial(root.id()).await.unwrap_err();

    assert!(matches!(error, Error::RejectedByPeer), "{error}");
    wait_for(
        &mut events,
        NetEvent::Disconnected {
            peer: device.id(),
            direction: Direction::Incoming,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(machine.listed(), ["desktop"]);

    device.close().await;
    root.close().await;
}

#[tokio::test]
async fn a_device_that_does_not_store_its_proof_is_not_in_the_registry() {
    let mut machine = RootMachine::new("not-confirmed");
    let root = machine.start().await;
    let mut events = root.events();
    let missing = machine.dir.join("no-such-directory").join("node.proof");
    let joiner = machine
        .device_with_file(Identity::generate(), None, Some(missing.clone()))
        .await;
    let (signing, recording) = (machine.store.clone(), machine.store.clone());
    let passphrase = Passphrase::new("correct horse battery".to_string());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            |_| Ok(()),
            move |node, role, name| {
                signing.sign_device(node, role, name, 1_765_000_001, Some(&passphrase))
            },
            move |proof| recording.record_device(proof).map(drop),
        )
        .unwrap();
    let invite = Invite::parse(&hosting.invite().to_text()).unwrap();

    let joining = joiner.join(&invite, "laptop".parse().unwrap(), |_| {});
    let approving = async {
        let request = hosting.request().await.unwrap();
        let name = request.name().clone();
        request.approve(name);
    };
    let (joined, ()) = tokio::join!(joining, approving);

    assert!(joined.is_err());
    assert!(!missing.exists());
    wait_for(
        &mut events,
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: net_core::PairFailure::NotConfirmed,
        },
    )
    .await;
    assert_eq!(machine.listed(), ["desktop"]);

    joiner.close().await;
    root.close().await;
}
