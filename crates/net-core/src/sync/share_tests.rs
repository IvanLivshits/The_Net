use std::{path::PathBuf, time::Duration};

use ed25519_dalek::SigningKey;

use super::shares::{PEER_REFUSED, PENDING_BROKEN, take};
use crate::{
    config::{Discovery, LocalDirectory, NodeConfig},
    event::{Events, NetEvent},
    fs::testing::TempDir,
    id::NodeId,
    identity::Identity,
    node::Node,
    recovery::testing::recover,
    root::RootKey,
    shamir::{SEED, Share},
    share::{
        ANOTHER_DEVICE, ANOTHER_ROOT_KEY, NOT_OPENED, NOT_SIGNED, ShareMessage, pending_path,
        seal_pending, store_pending,
        testing::{Quorum, node_key, node_of, phrase},
    },
};

struct World {
    directory: LocalDirectory,
    dir: TempDir,
    quorum: Quorum,
    plain: Vec<[u8; SEED]>,
    devices: Vec<Device>,
}

struct Device {
    name: String,
    key: SigningKey,
    node: NodeId,
}

impl World {
    fn new(name: &str, threshold: u8, devices: usize, set: u32) -> Self {
        let dir = TempDir::new(name);
        let (quorum, shares) = Quorum::new(threshold, devices, set);
        let devices: Vec<Device> = (0..devices)
            .map(|place| {
                let name = format!("device{place}");
                let key_file = dir.file(&format!("{name}.key"));
                let node = Identity::load_or_create(&key_file).unwrap().id();
                Device {
                    name,
                    key: node_key(&key_file),
                    node,
                }
            })
            .collect();
        let world = Self {
            directory: LocalDirectory::new(),
            plain: shares.iter().map(|share| *share.y()).collect(),
            dir,
            quorum,
            devices,
        };
        world.seal(shares);
        world
    }

    fn seal(&self, shares: Vec<Share>) {
        let nodes: Vec<NodeId> = self.devices.iter().map(|device| device.node).collect();
        let (log, root) = (&self.quorum.log, &self.quorum.root);
        seal_pending(shares, &nodes, log, root, &self.pending()).unwrap();
    }

    fn pending(&self) -> PathBuf {
        self.dir.file("pending-shares")
    }

    fn waiting(&self) -> usize {
        std::fs::read_dir(self.pending()).map_or(0, Iterator::count)
    }

    fn share_file(&self, place: usize) -> PathBuf {
        self.dir
            .file(&format!("{}.share", self.devices[place].name))
    }

    fn stored(&self, place: usize) -> Option<ShareMessage> {
        ShareMessage::load(&self.share_file(place)).unwrap()
    }

    fn share_of(&self, place: usize) -> Share {
        let message = self.stored(place).unwrap();
        message.verify(&self.quorum.log).unwrap();
        message.open(&self.devices[place].key).unwrap()
    }

    async fn node(&self, identity: Identity, share: Option<PathBuf>, pending: bool) -> Node {
        let proof = self.quorum.proof(identity.id());
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof: Some(proof),
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: None,
            bundle_file: None,
            share_file: share,
            pending_shares: pending.then(|| self.pending()),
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

    async fn machine(&self) -> Node {
        self.node(Identity::generate(), None, true).await
    }

    async fn device(&self, place: usize) -> Node {
        let key_file = self.dir.file(&format!("{}.key", self.devices[place].name));
        let identity = Identity::load_or_create(&key_file).unwrap();
        self.node(identity, Some(self.share_file(place)), false)
            .await
    }
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    let waiting = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

async fn share_event(events: &mut Events) -> NetEvent {
    let next = async {
        loop {
            let event = events.next().await.unwrap();
            if matches!(
                event,
                NetEvent::ShareStored { .. }
                    | NetEvent::ShareDelivered { .. }
                    | NetEvent::ShareSyncFailed { .. }
            ) {
                return event;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), next)
        .await
        .expect("no share event came")
}

async fn close(nodes: Vec<Node>) {
    for node in nodes {
        node.close().await;
    }
}

#[tokio::test]
async fn each_of_three_devices_gets_its_own_share_and_the_root_machine_keeps_none() {
    let world = World::new("shares-three", 2, 3, 1);
    assert_eq!(world.waiting(), 3);
    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let mut nodes = Vec::new();

    for place in 0..3 {
        let device = world.device(place).await;
        let mut events = device.events();
        let _conn = if place == 1 {
            machine.dial(device.id()).await.unwrap()
        } else {
            device.dial(machine.id()).await.unwrap()
        };
        assert_eq!(
            share_event(&mut events).await,
            NetEvent::ShareStored {
                from: machine.id(),
                root_seq: 0,
                set: 1
            }
        );
        assert_eq!(
            share_event(&mut machine_events).await,
            NetEvent::ShareDelivered {
                peer: device.id(),
                root_seq: 0,
                set: 1
            }
        );
        assert_eq!(world.waiting(), 2 - place);
        nodes.push(device);
    }

    for place in 0..3 {
        let share = world.share_of(place);
        assert_eq!((share.set(), share.threshold()), (1, 2));
        assert_eq!(
            (share.x(), *share.y()),
            (place as u8 + 1, world.plain[place])
        );
        let bytes = std::fs::read(world.share_file(place)).unwrap();
        let plain = &world.plain[place];
        assert!(
            !bytes
                .windows(8)
                .any(|window| plain.windows(8).any(|part| part == window))
        );
    }
    nodes.push(machine);
    close(nodes).await;
}

#[tokio::test]
async fn the_shares_of_the_devices_restore_the_next_root_key_with_and_without_the_phrase() {
    let world = World::new("shares-restore", 2, 3, 1);
    let machine = world.machine().await;
    let (mut nodes, mut conns) = (Vec::new(), Vec::new());
    for place in 0..3 {
        let device = world.device(place).await;
        conns.push(device.dial(machine.id()).await.unwrap());
        eventually("the share did not come", || world.stored(place).is_some()).await;
        nodes.push(device);
    }
    eventually("a share still waits", || world.waiting() == 0).await;

    let (log, next) = (&world.quorum.log, world.quorum.next.public());
    for place in 0..3 {
        let with_phrase = recover(Some(&phrase()), &[world.share_of(place)], log).unwrap();
        assert_eq!(with_phrase.public(), next);
    }
    let two = [world.share_of(0), world.share_of(2)];
    assert_eq!(recover(None, &two, log).unwrap().public(), next);
    assert!(recover(None, &[world.share_of(1)], log).is_err());
    nodes.push(machine);
    close(nodes).await;
}

#[tokio::test]
async fn a_device_that_was_offline_gets_its_share_when_it_connects() {
    let world = World::new("shares-offline", 2, 2, 1);
    let machine = world.machine().await;
    let first = world.device(0).await;
    let _conn = first.dial(machine.id()).await.unwrap();
    eventually("the share did not come", || world.stored(0).is_some()).await;
    eventually("the first share still waits", || world.waiting() == 1).await;
    assert!(world.stored(1).is_none());
    machine.close().await;

    let machine = world.machine().await;
    let late = world.device(1).await;
    let _conn = late.dial(machine.id()).await.unwrap();
    eventually("the late share did not come", || world.stored(1).is_some()).await;
    eventually("the late share still waits", || world.waiting() == 0).await;
    assert_eq!(*world.share_of(1).y(), world.plain[1]);
    close(vec![machine, first, late]).await;
}

#[tokio::test]
async fn a_newer_set_replaces_an_older_one_and_an_older_set_changes_nothing() {
    let world = World::new("shares-sets", 2, 1, 2);
    let device = world.device(0).await;
    let mut events = device.events();
    let machine = world.machine().await;
    let conn = device.dial(machine.id()).await.unwrap();
    eventually("set 2 did not come", || world.stored(0).is_some()).await;
    let second = std::fs::read(world.share_file(0)).unwrap();
    assert!(matches!(
        share_event(&mut events).await,
        NetEvent::ShareStored { set: 2, .. }
    ));
    conn.close();
    machine.close().await;

    let older = Share::new(1, 2, 1, zeroize::Zeroizing::new([7; SEED])).unwrap();
    world.seal(vec![older]);
    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let conn = device.dial(machine.id()).await.unwrap();
    assert!(matches!(
        share_event(&mut machine_events).await,
        NetEvent::ShareDelivered { set: 1, .. }
    ));
    assert_eq!(world.waiting(), 0);
    assert_eq!(std::fs::read(world.share_file(0)).unwrap(), second);
    conn.close();
    machine.close().await;

    let newer = Share::new(3, 2, 1, zeroize::Zeroizing::new([8; SEED])).unwrap();
    world.seal(vec![newer]);
    let machine = world.machine().await;
    let _conn = device.dial(machine.id()).await.unwrap();
    assert!(matches!(
        share_event(&mut events).await,
        NetEvent::ShareStored { set: 3, .. }
    ));
    assert_eq!(*world.share_of(0).y(), [8; SEED]);
    close(vec![machine, device]).await;
}

#[tokio::test]
async fn a_share_with_a_changed_byte_is_refused_and_stays_with_the_root_machine() {
    let world = World::new("shares-changed", 2, 1, 1);
    let path = pending_path(&world.pending(), world.devices[0].node);
    let good = std::fs::read(&path).unwrap();
    let mut changed = good.clone();
    changed[80] ^= 1;
    std::fs::write(&path, &changed).unwrap();

    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let device = world.device(0).await;
    let mut events = device.events();
    let conn = device.dial(machine.id()).await.unwrap();

    assert_eq!(
        share_event(&mut events).await,
        NetEvent::ShareSyncFailed {
            peer: machine.id(),
            reason: NOT_SIGNED
        }
    );
    assert_eq!(
        share_event(&mut machine_events).await,
        NetEvent::ShareSyncFailed {
            peer: device.id(),
            reason: PEER_REFUSED
        }
    );
    assert!(world.stored(0).is_none());
    assert_eq!(std::fs::read(&path).unwrap(), changed);
    conn.close();
    machine.close().await;

    std::fs::write(&path, b"not a share").unwrap();
    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let conn = device.dial(machine.id()).await.unwrap();
    assert_eq!(
        share_event(&mut machine_events).await,
        NetEvent::ShareSyncFailed {
            peer: device.id(),
            reason: PENDING_BROKEN
        }
    );
    conn.close();
    machine.close().await;

    std::fs::write(&path, &good).unwrap();
    let machine = world.machine().await;
    let _conn = device.dial(machine.id()).await.unwrap();
    eventually("the good share did not come", || world.stored(0).is_some()).await;
    close(vec![machine, device]).await;
}

#[tokio::test]
async fn a_node_without_a_share_file_refuses_and_a_share_of_another_device_is_not_sent() {
    let world = World::new("shares-no-file", 2, 2, 1);
    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let key_file = world.dir.file("device0.key");
    let identity = Identity::load_or_create(&key_file).unwrap();
    let device = world.node(identity, None, false).await;
    let conn = device.dial(machine.id()).await.unwrap();
    assert_eq!(
        share_event(&mut machine_events).await,
        NetEvent::ShareSyncFailed {
            peer: device.id(),
            reason: PEER_REFUSED
        }
    );
    assert_eq!(world.waiting(), 2);
    conn.close();
    device.close().await;
    machine.close().await;

    let (first, second) = (world.devices[0].node, world.devices[1].node);
    let of_second = std::fs::read(pending_path(&world.pending(), second)).unwrap();
    std::fs::write(pending_path(&world.pending(), first), of_second).unwrap();
    let machine = world.machine().await;
    let mut machine_events = machine.events();
    let device = world.device(0).await;
    let _conn = device.dial(machine.id()).await.unwrap();
    assert_eq!(
        share_event(&mut machine_events).await,
        NetEvent::ShareSyncFailed {
            peer: device.id(),
            reason: ANOTHER_DEVICE
        }
    );
    assert!(world.stored(0).is_none());
    close(vec![machine, device]).await;
}

#[test]
fn a_share_that_is_not_from_the_current_root_key_for_this_device_changes_nothing_on_disk() {
    let dir = TempDir::new("shares-take");
    let path = dir.file("node.share");
    let (quorum, _) = Quorum::new(2, 1, 1);
    let own = SigningKey::from_bytes(&[3; 32]);
    let other = SigningKey::from_bytes(&[4; 32]);
    let sealed = |set: u32, to: &SigningKey, signer: &RootKey, log| {
        let share = Share::new(set, 2, 1, zeroize::Zeroizing::new([9; SEED])).unwrap();
        let pending = dir.file(&format!("made-{set}"));
        seal_pending(vec![share], &[node_of(to)], log, signer, &pending).unwrap();
        ShareMessage::load(&pending_path(&pending, node_of(to)))
            .unwrap()
            .unwrap()
    };
    let log = &quorum.log;

    let first = sealed(5, &own, &quorum.root, log);
    assert!(take(&first, log, &own, &path).unwrap().stored);
    let kept = std::fs::read(&path).unwrap();
    let refused = |message: &ShareMessage, log, reason: &str| {
        assert_eq!(take(message, log, &own, &path).err(), Some(reason));
        assert_eq!(std::fs::read(&path).unwrap(), kept);
    };

    let after = RootKey::from_seed([50; 32]);
    let rotated = log.rotate_to(&quorum.next, &after.public()).unwrap();
    refused(
        &sealed(6, &own, &quorum.root, log),
        &rotated,
        ANOTHER_ROOT_KEY,
    );

    let node_as_root = RootKey::from_seed([4; 32]);
    let forged_log = crate::rotation::KeyLog::from(crate::person::InceptionRecord::new(
        &node_as_root.public(),
        &after.public(),
    ));
    let by_node_key = sealed(7, &own, &node_as_root, &forged_log);
    assert!(take(&by_node_key, log, &own, &path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), kept);

    refused(&sealed(8, &other, &quorum.root, log), log, ANOTHER_DEVICE);

    let good = sealed(9, &own, &quorum.root, log).to_bytes();
    for place in [0, 1, 33, 37, 41, 42, 43, 75, 107, 150, 157, good.len() - 1] {
        let mut changed = good.clone();
        changed[place] ^= 1;
        let taken = ShareMessage::from_bytes(&changed)
            .map_err(|_| NOT_OPENED)
            .and_then(|message| take(&message, log, &own, &path));
        assert!(taken.is_err(), "byte {place}");
        assert_eq!(std::fs::read(&path).unwrap(), kept);
    }

    let same = take(&first, log, &own, &path).unwrap();
    assert!(!same.stored);
    assert!(
        !take(&sealed(4, &own, &quorum.root, log), log, &own, &path)
            .unwrap()
            .stored
    );
    assert_eq!(std::fs::read(&path).unwrap(), kept);
    assert!(
        take(&sealed(9, &own, &quorum.root, log), log, &own, &path)
            .unwrap()
            .stored
    );
    assert_ne!(std::fs::read(&path).unwrap(), kept);
    store_pending(&dir.file("again"), &first).unwrap();
}
