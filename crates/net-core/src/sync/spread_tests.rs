use std::{fs::write, time::Duration};

use iroh::endpoint::{Connection, ReadError, ReadToEndError};

use super::{
    BUNDLE_FILE_BROKEN, BUNDLE_MALFORMED, NO_BUNDLE, NOT_VALID, PROOF_FILE_BROKEN,
    UNEXPECTED_BUNDLE,
};
use crate::{
    bundle::RotationBundle,
    config::{Discovery, LocalDirectory, NodeConfig},
    device_proof::{
        DeviceProof,
        testing::{ROTATED, bundle_with, list_with, proof_of, proof_with},
    },
    event::{Events, NetEvent},
    fs::testing::TempDir,
    hello::{Hello, greet},
    identity::Identity,
    node::Node,
    own::{OTHER_LOG, PROOF_NOT_NEWER, PROOF_NOT_VALID},
    revocation::RevocationList,
    service::{BUNDLE, SYNC, UNKNOWN_SERVICE},
};

const ALICE: u8 = 1;
const FORK: u8 = 101;
const SECOND: u8 = 102;

struct World {
    directory: LocalDirectory,
    dir: TempDir,
}

#[derive(Default)]
struct Setup<'a> {
    branch: &'a [u8],
    bundle: Option<RotationBundle>,
    list: Option<RevocationList>,
    files: Option<&'a str>,
}

impl World {
    fn new(name: &str) -> Self {
        Self {
            directory: LocalDirectory::new(),
            dir: TempDir::new(name),
        }
    }

    fn file(&self, node: &str, kind: &str) -> std::path::PathBuf {
        self.dir.file(&format!("{node}.{kind}"))
    }

    async fn start(&self, identity: Identity, setup: Setup<'_>) -> Node {
        let proof = proof_with(ALICE, setup.branch, identity.id());
        if let Some(name) = setup.files {
            proof.save(&self.file(name, "proof")).unwrap();
        }
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof: Some(proof),
            revocation: setup.list,
            revocation_file: setup.files.map(|name| self.file(name, "revoked")),
            proof_file: setup.files.map(|name| self.file(name, "proof")),
            bundle: setup.bundle,
            bundle_file: setup.files.map(|name| self.file(name, "bundle")),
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

    async fn rotated(&self, bundle: Option<&RotationBundle>) -> Node {
        let setup = Setup {
            branch: &[ROTATED],
            bundle: bundle.cloned(),
            ..Setup::default()
        };
        self.start(Identity::generate(), setup).await
    }
}

fn bundle() -> RotationBundle {
    bundle_with(ALICE, &[ROTATED], &[Identity::generate().id()])
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    let waiting = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

async fn has(node: &Node, bundle: &RotationBundle) {
    eventually("the node did not get the bundle", || {
        node.rotation_bundle().as_ref() == Some(bundle)
    })
    .await;
}

fn is_rotation(event: &NetEvent) -> bool {
    matches!(
        event,
        NetEvent::ProofUpdated { .. }
            | NetEvent::RotationBundleUpdated { .. }
            | NetEvent::RotationSyncFailed { .. }
            | NetEvent::RevocationListUpdated { .. }
            | NetEvent::RevocationSyncFailed { .. }
    )
}

async fn rotation_event(events: &mut Events) -> NetEvent {
    let waiting = async {
        loop {
            match events.next().await {
                Some(event) if is_rotation(&event) => return event,
                Some(_) => continue,
                None => panic!("the node closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("no event of the rotation within 5 s")
}

async fn no_rotation_event_for(events: &mut Events, time: Duration) {
    let waiting = async {
        loop {
            match events.next().await {
                Some(event) if is_rotation(&event) => return event,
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
    greet(&conn, &Hello::of(from.id(), from.proof()))
        .await
        .unwrap();
    conn
}

struct Reply {
    version: u64,
    rest: Result<Vec<u8>, ReadToEndError>,
}

async fn offer(conn: &Connection, service: u8, claimed: u64, bytes: &[u8]) -> Reply {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[service]).await.unwrap();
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

#[tokio::test]
async fn the_bundle_goes_to_the_node_without_one_in_both_directions() {
    let world = World::new("bundle-both");
    let bundle = bundle();
    let with = world.rotated(Some(&bundle)).await;
    let (dialing, dialed) = (world.rotated(None).await, world.rotated(None).await);
    let mut events = dialing.events();

    let there = dialing.dial(with.id()).await.unwrap();
    let back = with.dial(dialed.id()).await.unwrap();

    has(&dialing, &bundle).await;
    has(&dialed, &bundle).await;
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationBundleUpdated {
            from: Some(with.id()),
            root_seq: 1
        }
    );
    assert_eq!(with.rotation_bundle(), Some(bundle));
    drop((there, back));
}

#[tokio::test]
async fn a_bundle_goes_on_to_the_other_connections_of_a_node() {
    let world = World::new("bundle-on");
    let bundle = bundle();
    let (far, middle) = (world.rotated(None).await, world.rotated(None).await);
    let mut events = far.events();
    let kept = far.dial(middle.id()).await.unwrap();
    assert_eq!(middle.rotation_bundle(), None);

    let with = world.rotated(Some(&bundle)).await;
    let conn = with.dial(middle.id()).await.unwrap();

    has(&middle, &bundle).await;
    has(&far, &bundle).await;
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationBundleUpdated {
            from: Some(middle.id()),
            root_seq: 1
        }
    );
    no_rotation_event_for(&mut events, Duration::from_millis(300)).await;
    drop((kept, conn));
}

#[tokio::test]
async fn a_node_gives_its_bundle_to_a_peer_that_names_a_lower_number() {
    let world = World::new("bundle-gives");
    let bundle = bundle();
    let with = world.rotated(Some(&bundle)).await;
    let without = world.rotated(None).await;
    let peer = world.rotated(None).await;

    let conn = raw(&peer, &with).await;
    let given = offer(&conn, BUNDLE, 0, &[]).await;
    let same = offer(&conn, BUNDLE, 1, &[]).await;
    let conn = raw(&peer, &without).await;
    let nothing = offer(&conn, BUNDLE, 0, &[]).await;

    assert_eq!(given.version, 1);
    assert_eq!(given.rest.unwrap(), bundle.encode().unwrap());
    assert_eq!(same.version, 1);
    assert_eq!(same.rest.unwrap(), [0u8; 0]);
    assert_eq!(nothing.version, 0);
    assert_eq!(nothing.rest.unwrap(), [0u8; 0]);
}

#[tokio::test]
async fn a_bundle_that_a_peer_sends_is_taken_only_if_it_is_good() {
    let world = World::new("bundle-refused");
    let good = bundle();
    let mut cut = good.encode().unwrap();
    cut.pop();
    let own = world.rotated(None).await;
    let peer = world.rotated(None).await;
    let mut events = own.events();
    let conn = raw(&peer, &own).await;
    let failed = |reason| NetEvent::RotationSyncFailed {
        peer: Some(peer.id()),
        reason,
    };

    for (claimed, bytes, reason) in [
        (1, Vec::new(), NO_BUNDLE),
        (0, good.encode().unwrap(), UNEXPECTED_BUNDLE),
        (1, cut, BUNDLE_MALFORMED),
        (1, b"bundle".to_vec(), BUNDLE_MALFORMED),
        (
            1,
            bundle_with(ALICE, &[FORK], &[]).encode().unwrap(),
            OTHER_LOG,
        ),
        (
            2,
            bundle_with(ALICE, &[ROTATED, SECOND], &[])
                .encode()
                .unwrap(),
            OTHER_LOG,
        ),
        (
            1,
            bundle_with(5, &[ROTATED], &[]).encode().unwrap(),
            OTHER_LOG,
        ),
    ] {
        let reply = offer(&conn, BUNDLE, claimed, &bytes).await;

        assert_eq!(reply.version, 0);
        assert_eq!(rotation_event(&mut events).await, failed(reason));
        assert_eq!(own.rotation_bundle(), None);
    }

    offer(&conn, BUNDLE, 1, &good.encode().unwrap()).await;
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationBundleUpdated {
            from: Some(peer.id()),
            root_seq: 1
        }
    );
    assert_eq!(own.rotation_bundle(), Some(good));
}

#[tokio::test]
async fn a_node_without_a_proof_does_not_know_the_bundle_service() {
    let directory = LocalDirectory::new();
    let open = |identity| {
        Node::bind(NodeConfig {
            identity,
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
    };
    let (dialer, listener) = (
        open(Identity::generate()).await.unwrap(),
        open(Identity::generate()).await.unwrap(),
    );
    let conn = raw(&dialer, &listener).await;

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[BUNDLE, 0, 0, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let rest = recv.read_to_end(64).await;

    assert!(
        matches!(
            rest,
            Err(ReadToEndError::Read(ReadError::Reset(code))) if code == UNKNOWN_SERVICE.into()
        ),
        "{rest:?}"
    );
}

#[tokio::test]
async fn a_list_of_an_older_root_key_is_not_offered_after_a_catch_up() {
    let world = World::new("list-outdated");
    let revoked = Identity::generate().id();
    let old = list_with(ALICE, &[], 3, &[revoked]);
    let identity = Identity::generate();
    let own = identity.id();
    let setup = Setup {
        list: Some(old.clone()),
        files: Some("node"),
        ..Setup::default()
    };
    let node = world.start(identity, setup).await;
    let peer = world.rotated(None).await;
    let mut events = node.events();

    let conn = raw(
        &world.start(Identity::generate(), Setup::default()).await,
        &node,
    )
    .await;
    let before = offer(&conn, SYNC, 0, &[]).await;
    proof_with(ALICE, &[ROTATED], own)
        .update(&world.file("node", "proof"), &own)
        .unwrap();
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::ProofUpdated { root_seq: 1 }
    );
    let conn = raw(&peer, &node).await;
    let after = offer(&conn, SYNC, 0, &[]).await;

    assert_eq!(before.version, 3);
    assert_eq!(before.rest.unwrap(), old.to_canonical_bytes());
    assert_eq!(after.version, 0);
    assert_eq!(after.rest.unwrap(), [0u8; 0]);
    assert!(node.revocation_list().unwrap().contains(&revoked));

    let new = list_with(ALICE, &[ROTATED], 4, &[revoked]);
    let taken = offer(&conn, SYNC, 4, &new.to_canonical_bytes()).await;
    assert_eq!(taken.version, 0);
    eventually("the node did not take the new list", || {
        node.revocation_list().as_ref() == Some(&new)
    })
    .await;
    assert_eq!(offer(&conn, SYNC, 0, &[]).await.version, 4);
}

#[tokio::test]
async fn a_running_node_takes_a_newer_proof_from_its_file() {
    let world = World::new("proof-file");
    let identity = Identity::generate();
    let own = identity.id();
    let setup = Setup {
        files: Some("node"),
        ..Setup::default()
    };
    let node = world.start(identity, setup).await;
    let rotated = world.rotated(None).await;
    let mut events = node.events();
    no_rotation_event_for(&mut events, Duration::from_millis(300)).await;
    let new = proof_with(ALICE, &[ROTATED], own);

    new.update(&world.file("node", "proof"), &own).unwrap();

    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::ProofUpdated { root_seq: 1 }
    );
    assert_eq!(node.proof(), Some(new.clone()));
    let mut conn = node.dial(rotated.id()).await.unwrap();
    conn.ping().await.unwrap();
    assert_eq!(conn.peer().proof(), rotated.proof().as_ref());
    assert_eq!(
        DeviceProof::load(&world.file("node", "proof")).unwrap(),
        new
    );
    no_rotation_event_for(&mut events, Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_proof_file_that_is_not_a_newer_proof_of_the_node_is_ignored_with_one_event() {
    let world = World::new("proof-file-ignored");
    let identity = Identity::generate();
    let own = identity.id();
    let setup = Setup {
        branch: &[ROTATED],
        files: Some("node"),
        ..Setup::default()
    };
    let node = world.start(identity, setup).await;
    let current = node.proof();
    let mut events = node.events();
    let path = world.file("node", "proof");
    let mut forged = proof_with(ALICE, &[ROTATED, SECOND], own).to_canonical_bytes();
    *forged.last_mut().unwrap() ^= 0x01;

    for (bytes, reason) in [
        (b"not a proof".to_vec(), PROOF_FILE_BROKEN),
        (forged, PROOF_FILE_BROKEN),
        (proof_of(ALICE, own).to_canonical_bytes(), PROOF_NOT_NEWER),
        (
            proof_with(ALICE, &[FORK, SECOND], own).to_canonical_bytes(),
            PROOF_NOT_NEWER,
        ),
        (
            proof_with(ALICE, &[ROTATED, SECOND], Identity::generate().id()).to_canonical_bytes(),
            PROOF_NOT_VALID,
        ),
    ] {
        write(&path, bytes).unwrap();

        assert_eq!(
            rotation_event(&mut events).await,
            NetEvent::RotationSyncFailed { peer: None, reason }
        );
        no_rotation_event_for(&mut events, Duration::from_millis(200)).await;
        assert_eq!(node.proof(), current);
    }

    std::fs::remove_file(&path).unwrap();
    no_rotation_event_for(&mut events, Duration::from_millis(300)).await;
}

#[tokio::test]
async fn a_running_node_takes_a_bundle_from_its_file() {
    let world = World::new("bundle-file");
    let setup = Setup {
        branch: &[ROTATED],
        files: Some("node"),
        ..Setup::default()
    };
    let node = world.start(Identity::generate(), setup).await;
    let peer = world.rotated(None).await;
    let conn = peer.dial(node.id()).await.unwrap();
    let mut events = node.events();
    let path = world.file("node", "bundle");
    let good = bundle();

    write(&path, b"not a bundle").unwrap();
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationSyncFailed {
            peer: None,
            reason: BUNDLE_FILE_BROKEN
        }
    );
    bundle_with(ALICE, &[FORK], &[]).store(&path).unwrap();
    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationSyncFailed {
            peer: None,
            reason: OTHER_LOG
        }
    );
    bundle_with(ALICE, &[], &[]).store(&path).unwrap();
    no_rotation_event_for(&mut events, Duration::from_millis(300)).await;
    good.store(&path).unwrap();

    assert_eq!(
        rotation_event(&mut events).await,
        NetEvent::RotationBundleUpdated {
            from: None,
            root_seq: 1
        }
    );
    assert_eq!(node.rotation_bundle(), Some(good.clone()));
    has(&peer, &good).await;
    drop(conn);
}

#[tokio::test]
async fn a_bundle_and_a_list_that_wait_for_a_newer_proof_are_read_again_after_it() {
    let world = World::new("files-order");
    let identity = Identity::generate();
    let own = identity.id();
    let setup = Setup {
        files: Some("node"),
        ..Setup::default()
    };
    let good = bundle();
    let list = list_with(ALICE, &[ROTATED], 2, &[Identity::generate().id()]);
    good.store(&world.file("node", "bundle")).unwrap();
    list.store(&world.file("node", "revoked")).unwrap();
    let node = world.start(identity, setup).await;
    let mut events = node.events();

    assert_eq!(
        [
            rotation_event(&mut events).await,
            rotation_event(&mut events).await,
        ],
        [
            NetEvent::RotationSyncFailed {
                peer: None,
                reason: OTHER_LOG
            },
            NetEvent::RevocationSyncFailed {
                peer: None,
                reason: NOT_VALID
            },
        ]
    );
    no_rotation_event_for(&mut events, Duration::from_millis(200)).await;
    assert_eq!(node.rotation_bundle(), None);
    proof_with(ALICE, &[ROTATED], own)
        .update(&world.file("node", "proof"), &own)
        .unwrap();

    assert_eq!(
        [
            rotation_event(&mut events).await,
            rotation_event(&mut events).await,
            rotation_event(&mut events).await,
        ],
        [
            NetEvent::ProofUpdated { root_seq: 1 },
            NetEvent::RotationBundleUpdated {
                from: None,
                root_seq: 1
            },
            NetEvent::RevocationListUpdated {
                from: None,
                version: 2
            },
        ]
    );
    assert_eq!(node.rotation_bundle(), Some(good));
    assert_eq!(node.revocation_list(), Some(list));
    assert_eq!(node.id(), own);
}

#[tokio::test]
async fn a_node_keeps_the_bundle_of_its_configuration_only_with_the_same_key_log() {
    let world = World::new("bundle-config");
    let good = bundle();
    let node = |branch: &'static [u8]| {
        let setup = Setup {
            branch,
            bundle: Some(good.clone()),
            ..Setup::default()
        };
        world.start(Identity::generate(), setup)
    };

    assert_eq!(node(&[ROTATED]).await.rotation_bundle(), Some(good.clone()));
    assert_eq!(node(&[]).await.rotation_bundle(), None);
    assert_eq!(node(&[FORK]).await.rotation_bundle(), None);
}
