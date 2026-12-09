use std::{path::PathBuf, time::Duration};

use super::lend::{
    APPROVAL, BUSY, COOLDOWN, COOLING, DEVICE_REFUSED, NO_APPROVER, NOT_APPROVED, ShareRequest,
    ShareRequests,
};
use crate::{
    config::{Discovery, LocalDirectory, NodeConfig},
    device_cert::DeviceRole,
    device_proof::DeviceProof,
    error::Error,
    event::{Events, NetEvent},
    fs::testing::TempDir,
    id::NodeId,
    identity::Identity,
    node::Node,
    passphrase::Passphrase,
    quorum::{ANOTHER_ROOT_KEY, NOT_OWN_CALL, NOT_SIGNED, QuorumState, Request, ShareCall},
    recovery::testing::recover,
    root::RootKey,
    root_store::RootStore,
    rotation::KeyLog,
    shamir::{MIXED_SETS, Share},
    share::{
        ShareMessage,
        testing::{node_key, phrase},
    },
};

const TIME: u64 = 1_770_000_000;
const LIMIT: Duration = Duration::from_secs(8);

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

struct World {
    directory: LocalDirectory,
    dir: TempDir,
    store: RootStore,
    machine: NodeId,
    old_root: RootKey,
    old_log: KeyLog,
    devices: Vec<NodeId>,
}

impl World {
    fn new(name: &str, devices: usize) -> Self {
        let dir = TempDir::new(name);
        let store = RootStore::cheap(&dir.file("root"));
        store.init(&pass()).unwrap();
        let machine = Identity::load_or_create(&dir.file("machine.key"))
            .unwrap()
            .id();
        let mut world = Self {
            directory: LocalDirectory::new(),
            old_root: store.load_current(Some(&pass())).unwrap(),
            old_log: store.key_log().unwrap(),
            store,
            machine,
            dir,
            devices: Vec::new(),
        };
        world.issue(machine, "desk");
        for _ in 0..devices {
            world.add_device();
        }
        world
            .store
            .quorum_start(machine, TIME, &pass(), &phrase(), 2)
            .unwrap();
        world
    }

    fn issue(&self, node: NodeId, name: &str) {
        let name = name.parse().unwrap();
        self.store
            .issue_device(node, DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap();
    }

    fn add_device(&mut self) -> usize {
        let place = self.devices.len();
        let node = Identity::load_or_create(&self.key_file(place))
            .unwrap()
            .id();
        self.issue(node, &format!("device{place}"));
        self.devices.push(node);
        place
    }

    fn key_file(&self, place: usize) -> PathBuf {
        self.dir.file(&format!("device{place}.key"))
    }

    fn share_file(&self, place: usize) -> PathBuf {
        self.dir.file(&format!("device{place}.share"))
    }

    fn log(&self) -> KeyLog {
        self.store.key_log().unwrap()
    }

    fn proof(&self, node: NodeId) -> DeviceProof {
        let log = self.log();
        if let Some(bundle) = self.store.rotation_bundle().unwrap()
            && let Some(cert) = bundle.cert_for(node)
        {
            return DeviceProof::new(log, cert.clone());
        }
        let issued = self.store.devices().unwrap();
        let entry = issued.iter().find(|entry| entry.node() == node).unwrap();
        self.store
            .issue_device(
                node,
                entry.role().clone(),
                entry.name().clone(),
                TIME,
                Some(&pass()),
            )
            .unwrap()
    }

    async fn node(&self, identity: Identity, share: Option<PathBuf>, root: bool) -> Node {
        let proof = self.proof(identity.id());
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof: Some(proof),
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: self.store.rotation_bundle().unwrap().filter(|_| root),
            bundle_file: None,
            share_file: share,
            pending_shares: root.then(|| self.store.pending_shares()),
        })
        .await
        .unwrap()
    }

    async fn machine(&self) -> Node {
        let identity = Identity::load_or_create(&self.dir.file("machine.key")).unwrap();
        self.node(identity, None, true).await
    }

    async fn device(&self, place: usize) -> Node {
        let identity = Identity::load_or_create(&self.key_file(place)).unwrap();
        self.node(identity, Some(self.share_file(place)), false)
            .await
    }

    fn stored(&self, place: usize) -> Option<ShareMessage> {
        ShareMessage::load(&self.share_file(place)).unwrap()
    }

    fn set_of(&self, place: usize) -> Option<(u32, u32)> {
        self.stored(place)
            .map(|message| (message.root_seq(), message.set()))
    }

    fn share_of(&self, place: usize) -> Share {
        self.stored(place)
            .unwrap()
            .open(&node_key(&self.key_file(place)))
            .unwrap()
    }

    fn call(&self) -> ShareCall {
        self.store.share_call(self.machine, Some(&pass())).unwrap()
    }

    fn state(&self) -> QuorumState {
        self.store.quorum().unwrap().unwrap()
    }

    fn no_plain_share(&self, shares: &[&Share]) {
        let mut waiting = vec![self.dir.file("root")];
        while let Some(dir) = waiting.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    waiting.push(path);
                    continue;
                }
                let bytes = std::fs::read(&path).unwrap();
                for share in shares {
                    let leaked = bytes
                        .windows(8)
                        .any(|window| share.y().windows(8).any(|part| part == window));
                    assert!(!leaked, "{} holds a part of a share", path.display());
                }
            }
        }
    }

    async fn deliver(&self, machine: &Node, device: &Node, place: usize, wanted: (u32, u32)) {
        let conn = machine.dial(device.id()).await.unwrap();
        eventually("the share did not come", || {
            self.set_of(place) == Some(wanted)
        })
        .await;
        let waits = crate::share::pending_path(&self.store.pending_shares(), device.id());
        eventually("the share still waits", || !waits.exists()).await;
        conn.close();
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

async fn failed(events: &mut Events) -> &'static str {
    let next = async {
        loop {
            if let NetEvent::ShareSyncFailed { reason, .. } = events.next().await.unwrap() {
                return reason;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), next)
        .await
        .expect("no failure came")
}

fn answering(
    mut requests: ShareRequests,
    answer: impl Fn(ShareRequest) + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(request) = requests.next().await {
            answer(request);
        }
    })
}

fn approve(request: ShareRequest) {
    assert!(request.approve());
}

async fn close(nodes: Vec<Node>) {
    for node in nodes {
        node.close().await;
    }
}

async fn online(world: &World, places: &[usize]) -> (Node, Vec<Node>) {
    let machine = world.machine().await;
    let state = world.state();
    let mut devices = Vec::new();
    for place in places {
        let device = world.device(*place).await;
        world
            .deliver(&machine, &device, *place, (state.root_seq(), state.set()))
            .await;
        devices.push(device);
    }
    (machine, devices)
}

#[tokio::test]
async fn a_request_that_nobody_approves_gives_no_share() {
    let world = World::new("lend-refused", 2);
    let (machine, devices) = online(&world, &[0, 1]).await;
    let few = |outcome| matches!(outcome, Err(Error::TooFewShares { have: 0, need: 1 }));

    let mut events = devices[0].events();
    assert!(few(machine.collect_shares(&world.call(), LIMIT).await));
    assert_eq!(failed(&mut events).await, NO_APPROVER);

    let call = world.call();
    let (peer, code) = (machine.id(), call.code());
    let rejecting = answering(devices[0].share_requests(), move |request| {
        assert_eq!((request.peer(), request.code()), (peer, code));
        request.reject();
    });
    let dropping = answering(devices[1].share_requests(), drop);
    let mut machine_events = machine.events();
    assert!(few(machine.collect_shares(&call, LIMIT).await));
    assert_eq!(failed(&mut events).await, NOT_APPROVED);
    assert_eq!(failed(&mut machine_events).await, DEVICE_REFUSED);
    assert_eq!(failed(&mut machine_events).await, DEVICE_REFUSED);
    rejecting.abort();
    dropping.abort();

    tokio::time::sleep(COOLDOWN).await;
    let (keep, mut kept) = tokio::sync::mpsc::channel(4);
    let silent = answering(devices[0].share_requests(), move |request| {
        keep.try_send(request).unwrap();
    });
    let unheard = answering(devices[1].share_requests(), drop);
    let started = std::time::Instant::now();
    assert!(few(machine.collect_shares(&world.call(), LIMIT).await));
    assert!(started.elapsed() >= APPROVAL);
    assert!(kept.recv().await.is_some());
    silent.abort();
    unheard.abort();

    drop(devices[0].share_requests());
    assert!(few(machine.collect_shares(&world.call(), LIMIT).await));
    close(devices).await;
    machine.close().await;
}

#[tokio::test]
async fn a_request_that_the_current_root_key_did_not_sign_reaches_no_person() {
    let world = World::new("lend-forged", 2);
    let (machine, devices) = online(&world, &[0, 1]).await;
    let (asked, mut requests) = tokio::sync::mpsc::channel(4);
    let listening = answering(devices[0].share_requests(), move |request| {
        asked.try_send(request.code()).unwrap();
        assert!(request.approve());
    });
    drop(devices[1].share_requests());
    let mut events = devices[0].events();
    let (state, log) = (world.state(), world.log());
    let forged = |request: Request| ShareCall::new(request, &state);
    let few = |outcome| matches!(outcome, Err(Error::TooFewShares { have: 0, need: 1 }));

    let by_old_key = Request::forged(&log, &world.old_root, 1, machine.id(), [1; 32]);
    assert!(few(machine
        .collect_shares(&forged(by_old_key), LIMIT)
        .await));
    assert_eq!(failed(&mut events).await, NOT_SIGNED);

    let old = Request::forged(&world.old_log, &world.old_root, 1, machine.id(), [2; 32]);
    assert!(few(machine.collect_shares(&forged(old), LIMIT).await));
    assert_eq!(failed(&mut events).await, ANOTHER_ROOT_KEY);

    let node_key = RootKey::from_seed(node_key(&world.dir.file("machine.key")).to_bytes());
    let by_node_key = Request::forged(&log, &node_key, 1, machine.id(), [3; 32]);
    assert!(few(machine
        .collect_shares(&forged(by_node_key), LIMIT)
        .await));
    assert_eq!(failed(&mut events).await, NOT_SIGNED);

    let current = world.store.load_current(Some(&pass())).unwrap();
    let for_other = Request::forged(&log, &current, 1, devices[1].id(), [4; 32]);
    assert!(matches!(
        machine.collect_shares(&forged(for_other), LIMIT).await,
        Err(Error::InvalidShareRequest(NOT_OWN_CALL))
    ));
    assert!(requests.try_recv().is_err());

    let good = world.call();
    let collected = machine.collect_shares(&good, LIMIT).await.unwrap();
    assert_eq!(collected.from(), [devices[0].id()]);
    assert_eq!(requests.recv().await, Some(good.code()));
    assert!(!format!("{collected:?}").contains("shares"));
    listening.abort();
    close(devices).await;
    machine.close().await;
}

#[tokio::test]
async fn the_phrase_and_one_approved_device_make_a_new_set_of_the_same_key() {
    let mut world = World::new("lend-renew", 2);
    let (machine, mut devices) = online(&world, &[0, 1]).await;
    let log = world.log();
    let old = [world.share_of(0), world.share_of(1)];
    let key = recover(Some(&phrase()), &old[..1], &log).unwrap().public();
    world.no_plain_share(&[&old[0], &old[1]]);

    let added = world.add_device();
    devices.push(world.device(added).await);
    let approving = answering(devices[0].share_requests(), approve);
    let mut given = devices[0].events();
    let collected = machine.collect_shares(&world.call(), LIMIT).await.unwrap();
    assert_eq!(collected.from(), [devices[0].id()]);
    world.no_plain_share(&[&old[0], &old[1]]);

    let state = world
        .store
        .quorum_renew(machine.id(), TIME, Some(&pass()), &phrase(), collected)
        .unwrap();
    assert_eq!((state.set(), state.devices().len()), (2, 3));
    loop {
        if let NetEvent::ShareGiven { to, root_seq, set } = given.next().await.unwrap() {
            assert_eq!((to, root_seq, set), (machine.id(), 1, 1));
            break;
        }
    }

    world.deliver(&machine, &devices[0], 0, (1, 2)).await;
    world.deliver(&machine, &devices[2], 2, (1, 2)).await;
    assert_eq!(world.set_of(1), Some((1, 1)));
    let new = [world.share_of(0), world.share_of(2)];
    world.no_plain_share(&[&old[0], &old[1], &new[0], &new[1]]);
    for share in &new {
        let restored = recover(Some(&phrase()), std::slice::from_ref(share), &log).unwrap();
        assert_eq!(restored.public(), key);
    }
    assert_eq!(recover(None, &new, &log).unwrap().public(), key);
    let mixed = [world.share_of(1), world.share_of(2)];
    assert!(matches!(
        recover(None, &mixed, &log),
        Err(Error::SharesDoNotCombine(MIXED_SETS))
    ));

    approving.abort();
    let late = answering(devices[1].share_requests(), approve);
    drop(devices[0].share_requests());
    let again = machine.collect_shares(&world.call(), LIMIT).await.unwrap();
    assert_eq!(again.from(), [devices[1].id()]);
    assert_eq!(world.set_of(1), Some((1, 2)));
    late.abort();
    close(devices).await;
    machine.close().await;
}

#[tokio::test]
async fn a_rotation_after_a_revocation_gives_the_devices_that_remain_a_new_set() {
    let world = World::new("lend-rotate", 3);
    let (machine, devices) = online(&world, &[0, 1, 2]).await;
    let old_log = world.log();
    let old = [world.share_of(0), world.share_of(2)];
    world
        .store
        .revoke(devices[2].id(), machine.id(), Some(&pass()))
        .unwrap();

    let approving = answering(devices[0].share_requests(), approve);
    drop(devices[1].share_requests());
    let collected = machine.collect_shares(&world.call(), LIMIT).await.unwrap();
    let report = world
        .store
        .quorum_rotate(machine.id(), TIME + 1, &pass(), &phrase(), collected)
        .unwrap();
    assert_eq!(report.root_seq(), 2);
    machine.close().await;

    let machine = world.machine().await;
    world.deliver(&machine, &devices[0], 0, (2, 1)).await;
    world.deliver(&machine, &devices[1], 1, (2, 1)).await;
    assert_eq!(world.set_of(2), Some((1, 1)));

    let log = world.log();
    let revealed = recover(None, &old, &old_log).unwrap();
    assert_eq!(revealed.public(), *log.current());
    assert!(!log.commits_to(&revealed.public()));
    assert!(matches!(
        recover(None, &old, &log),
        Err(Error::RecoveryMismatch)
    ));
    let new = [world.share_of(0), world.share_of(1)];
    world.no_plain_share(&[&old[0], &old[1], &new[0], &new[1]]);
    let next = recover(Some(&phrase()), &new[..1], &log).unwrap();
    assert!(log.commits_to(&next.public()));
    assert_eq!(recover(None, &new, &log).unwrap().public(), next.public());

    approving.abort();
    close(devices).await;
    machine.close().await;
}

#[tokio::test]
async fn one_request_waits_at_a_time_and_a_refusal_closes_the_door_for_a_while() {
    let world = World::new("lend-fatigue", 2);
    let (machine, devices) = online(&world, &[0, 1]).await;
    drop(devices[1].share_requests());
    let mut events = devices[0].events();
    let (keep, mut kept) = tokio::sync::mpsc::channel::<ShareRequest>(8);
    let holding = answering(devices[0].share_requests(), move |request| {
        keep.try_send(request).unwrap();
    });
    let few = |outcome| matches!(outcome, Err(Error::TooFewShares { have: 0, need: 1 }));

    let (first, second) = (world.call(), world.call());
    let waiting = machine.collect_shares(&first, LIMIT);
    let pushing = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        let outcome = machine.collect_shares(&second, LIMIT).await;
        assert!(started.elapsed() < APPROVAL);
        let held = kept.recv().await.unwrap();
        assert_eq!(held.code(), first.code());
        assert!(kept.try_recv().is_err());
        assert!(held.approve());
        outcome
    };
    let (collected, pushed) = tokio::join!(waiting, pushing);
    assert_eq!(collected.unwrap().from(), [devices[0].id()]);
    assert!(few(pushed));
    assert_eq!(failed(&mut events).await, BUSY);

    let again = world.call();
    let asking = machine.collect_shares(&again, LIMIT);
    let rejecting = async {
        let request = kept.recv().await.unwrap();
        assert_eq!(request.code(), again.code());
        request.reject();
    };
    let (rejected, ()) = tokio::join!(asking, rejecting);
    assert!(few(rejected));
    assert_eq!(failed(&mut events).await, NOT_APPROVED);
    assert!(few(machine.collect_shares(&world.call(), LIMIT).await));
    assert_eq!(failed(&mut events).await, COOLING);
    assert!(kept.try_recv().is_err());

    tokio::time::sleep(COOLDOWN).await;
    let expiring = world.call();
    assert!(few(machine.collect_shares(&expiring, LIMIT).await));
    assert_eq!(failed(&mut events).await, NOT_APPROVED);
    let late = kept.recv().await.unwrap();
    assert_eq!(late.code(), expiring.code());
    assert!(!late.approve());
    assert!(few(machine.collect_shares(&world.call(), LIMIT).await));
    assert_eq!(failed(&mut events).await, COOLING);
    assert!(kept.try_recv().is_err());

    tokio::time::sleep(COOLDOWN).await;
    let good = world.call();
    let asking = machine.collect_shares(&good, LIMIT);
    let approving = async { assert!(kept.recv().await.unwrap().approve()) };
    let (given, ()) = tokio::join!(asking, approving);
    assert_eq!(given.unwrap().from(), [devices[0].id()]);
    let next = world.call();
    let asking = machine.collect_shares(&next, LIMIT);
    let approving = async {
        let request = kept.recv().await.unwrap();
        assert_eq!(request.code(), next.code());
        assert!(request.approve());
    };
    let (given, ()) = tokio::join!(asking, approving);
    assert!(given.is_ok());

    holding.abort();
    close(devices).await;
    machine.close().await;
}
