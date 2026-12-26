use std::{cell::Cell, path::PathBuf, time::Duration};

use crate::{
    config::{Discovery, LocalDirectory, NodeConfig},
    device_cert::DeviceRole,
    device_proof::{DeviceProof, testing::proof_with},
    error::Error,
    fs::testing::TempDir,
    id::NodeId,
    identity::Identity,
    invite::Invite,
    node::Node,
    pair::PairFailure,
    passphrase::Passphrase,
    phrase::RecoveryPhrase,
    recover::{LOGS_CONFLICT, NO_KITS, NOT_A_CANDIDATE, RecoveryKit, TWO_PERSONS},
    recovery::testing::recover as restored,
    revocation::testing::node as other_node,
    root_store::{RootMode, RootStore},
    share::{
        ShareMessage, load_pending,
        testing::{node_key, phrase},
    },
};

const TIME: u64 = 1_770_000_000;
const WRONG: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn wrong() -> RecoveryPhrase {
    RecoveryPhrase::parse(WRONG).unwrap()
}

struct World {
    directory: LocalDirectory,
    dir: TempDir,
    store: RootStore,
    machine: NodeId,
    devices: Vec<NodeId>,
}

impl World {
    fn new(name: &str, devices: usize, quorum: Option<u8>) -> Self {
        let dir = TempDir::new(name);
        let store = RootStore::cheap(&dir.file("root"));
        store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();
        let machine = Identity::load_or_create(&dir.file("machine.key"))
            .unwrap()
            .id();
        let mut world = Self {
            directory: LocalDirectory::new(),
            dir,
            store,
            machine,
            devices: Vec::new(),
        };
        world.issue(machine, "desk");
        for place in 0..devices {
            let node = Identity::load_or_create(&world.key_file(place))
                .unwrap()
                .id();
            world.issue(node, &format!("device{place}"));
            world.devices.push(node);
        }
        match quorum {
            Some(threshold) => {
                world
                    .store
                    .quorum_start(machine, TIME, &pass(), &phrase(), threshold)
                    .unwrap();
                for (place, node) in world.devices.iter().enumerate() {
                    load_pending(&world.store.pending_shares(), *node)
                        .unwrap()
                        .unwrap()
                        .store(&world.share_file(place))
                        .unwrap();
                }
            }
            None => {
                world
                    .store
                    .phrase_rotate(machine, TIME, &pass(), &phrase())
                    .unwrap();
            }
        }
        world
    }

    fn issue(&self, node: NodeId, name: &str) -> DeviceProof {
        let name = name.parse().unwrap();
        self.store
            .issue_device(node, DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap()
    }

    fn key_file(&self, place: usize) -> PathBuf {
        self.dir.file(&format!("device{place}.key"))
    }

    fn share_file(&self, place: usize) -> PathBuf {
        self.dir.file(&format!("device{place}.share"))
    }

    fn proof(&self, node: NodeId) -> DeviceProof {
        let bundle = self.store.rotation_bundle().unwrap().unwrap();
        bundle.proof_for(node).unwrap()
    }

    fn kit(&self, place: usize) -> RecoveryKit {
        let share = ShareMessage::load(&self.share_file(place))
            .unwrap()
            .map(|message| message.open(&node_key(&self.key_file(place))).unwrap());
        RecoveryKit {
            helper: self.devices[place],
            proof: self.proof(self.devices[place]),
            list: self.store.revocation_list().unwrap(),
            bundle: self.store.rotation_bundle().unwrap(),
            relays: self.store.relay_list().unwrap(),
            records: Vec::new(),
            share,
        }
    }

    async fn device(&self, place: usize) -> Node {
        let identity = Identity::load_or_create(&self.key_file(place)).unwrap();
        let proof = self.proof(identity.id());
        self.bind(
            identity,
            Some(proof),
            &self.store,
            Some(self.share_file(place)),
        )
        .await
    }

    async fn bind(
        &self,
        identity: Identity,
        proof: Option<DeviceProof>,
        store: &RootStore,
        share: Option<PathBuf>,
    ) -> Node {
        let rooted = proof.is_some();
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: rooted.then(|| store.rotation_bundle().unwrap()).flatten(),
            bundle_file: None,
            share_file: share,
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

    async fn new_machine(&self) -> Node {
        let identity = Identity::load_or_create(&self.dir.file("new.key")).unwrap();
        self.bind(identity, None, &self.store, None).await
    }

    fn new_id(&self) -> NodeId {
        Identity::load_or_create(&self.dir.file("new.key"))
            .unwrap()
            .id()
    }

    fn new_store(&self) -> RootStore {
        RootStore::cheap(&self.dir.file("new-root"))
    }

    fn lose_the_root_machine(&self) {
        std::fs::remove_dir_all(self.dir.file("root")).unwrap();
    }

    fn nothing_written(&self) {
        assert!(!self.dir.file("new-root").exists());
        assert!(!self.dir.file("new-root.recovering").exists());
    }

    async fn recovered_machine(&self, store: &RootStore) -> Node {
        let identity = Identity::load_or_create(&self.dir.file("new.key")).unwrap();
        let bundle = store.rotation_bundle().unwrap().unwrap();
        let proof = bundle.proof_for(identity.id()).unwrap();
        self.bind(identity, Some(proof), store, None).await
    }
}

fn name(text: &str) -> crate::device_cert::DeviceName {
    text.parse().unwrap()
}

fn names(store: &RootStore) -> Vec<String> {
    store
        .devices()
        .unwrap()
        .iter()
        .map(|device| device.name().as_str().to_string())
        .collect()
}

async fn help(helper: &Node, new: &Node) -> RecoveryKit {
    let mut hosting = helper.host_recovery().unwrap();
    assert_eq!(hosting.root_seq(), helper.proof().unwrap().log().root_seq());
    let invite = Invite::parse(&hosting.invite().to_text()).unwrap();
    let shown = Cell::new(None);
    let asking = new.recover(&invite, |code| shown.set(Some(code)));
    let peer = new.id();
    let approving = async {
        let request = hosting.request().await.unwrap();
        assert_eq!(request.peer(), peer);
        let code = request.code();
        request.approve();
        code
    };
    let (kit, code) = tokio::join!(asking, approving);
    assert_eq!(shown.get(), Some(code));
    kit.unwrap()
}

async fn catch_up(device: &Node, machine: &Node, root_seq: u32) {
    let trying = async {
        loop {
            let _ = device.dial(machine.id()).await;
            if device.proof().unwrap().log().root_seq() == root_seq {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), trying)
        .await
        .expect("the device did not catch up");
    device.dial(machine.id()).await.unwrap().close();
}

#[tokio::test]
async fn a_helper_and_the_phrase_recover_an_identity_in_phrase_mode() {
    let world = World::new("recover-phrase", 2, None);
    let (first, second) = (world.device(0).await, world.device(1).await);
    let old_log = world.store.key_log().unwrap();
    world.lose_the_root_machine();
    let new = world.new_machine().await;
    let store = world.new_store();

    let kit = help(&first, &new).await;
    assert_eq!((kit.helper(), kit.root_seq()), (first.id(), 1));
    assert!(!kit.has_share());
    assert!(matches!(
        store.recovery_plan(vec![kit], new.id(), &wrong()),
        Err(Error::RecoveryWithoutShare)
    ));
    world.nothing_written();

    let plan = store
        .recovery_plan(vec![help(&first, &new).await], new.id(), &phrase())
        .unwrap();
    assert_eq!(
        (plan.person_id(), plan.root_seq(), plan.mode()),
        (old_log.person_id(), 1, RootMode::Phrase)
    );
    let found: Vec<NodeId> = plan
        .candidates()
        .iter()
        .map(|device| device.node())
        .collect();
    assert_eq!(found, [world.machine, first.id(), second.id()]);
    world.nothing_written();
    new.close().await;

    let keep = [first.id(), second.id()];
    let report = store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();

    assert_eq!((report.root_seq(), report.reissued()), (2, 3));
    assert!(report.own_reissued());
    assert_eq!(names(&store), ["laptop", "device0", "device1"]);
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    let log = store.key_log().unwrap();
    assert_eq!(log.prefix(1), Some(old_log.clone()));
    assert!(old_log.commits_to(log.current()));
    let list = store.revocation_list().unwrap().unwrap();
    assert_eq!(list.nodes(), [world.machine]);
    list.verify(&log).unwrap();
    assert!(!world.dir.file("new-root.recovering").exists());
    assert!(!world.dir.file("new-root").join("next.key").exists());

    let machine = world.recovered_machine(&store).await;
    catch_up(&first, &machine, 2).await;
    catch_up(&second, &machine, 2).await;
    assert_eq!(first.proof().unwrap().cert().name().as_str(), "device0");

    let again = store
        .phrase_rotate(world.new_id(), TIME + 2, &pass(), &phrase())
        .unwrap();
    assert_eq!(again.root_seq(), 3);
    for node in [first, second, machine] {
        node.close().await;
    }
}

#[tokio::test]
async fn an_invite_that_is_rejected_used_or_burned_gives_nothing() {
    let world = World::new("recover-refused", 1, None);
    let helper = world.device(0).await;
    let new = world.new_machine().await;
    let refused = |outcome: crate::error::Result<RecoveryKit>, reason| {
        assert!(matches!(outcome, Err(Error::PairRefused(found)) if found == reason));
    };
    let invite_of = |hosting: &crate::pair::RecoveryHosting| {
        Invite::parse(&hosting.invite().to_text()).unwrap()
    };

    let mut hosting = helper.host_recovery().unwrap();
    assert!(matches!(
        helper.host_recovery(),
        Err(Error::PairFailed(PairFailure::AlreadyHosting))
    ));
    let invite = invite_of(&hosting);
    let asking = new.recover(&invite, |_| {});
    let rejecting = async { hosting.request().await.unwrap().reject() };
    let (outcome, ()) = tokio::join!(asking, rejecting);
    refused(outcome, PairFailure::Rejected);
    assert!(new.recover(&invite, |_| {}).await.is_err());
    drop(hosting);

    let mut hosting = helper.host_recovery().unwrap();
    let invite = invite_of(&hosting);
    let asking = new.recover(&invite, |_| {});
    let dropping = async { drop(hosting.request().await.unwrap()) };
    let (outcome, ()) = tokio::join!(asking, dropping);
    refused(outcome, PairFailure::Rejected);
    drop(hosting);

    let mut hosting = helper.host_recovery().unwrap();
    let invite = invite_of(&hosting);
    let burning = Invite::with_secret(helper.id(), [7; 18]);
    refused(
        new.recover(&burning, |_| {}).await,
        PairFailure::WrongSecret,
    );
    assert_eq!(
        hosting.request().await.unwrap_err(),
        PairFailure::WrongSecret
    );
    assert!(new.recover(&invite, |_| {}).await.is_err());
    drop(hosting);

    let mut hosting = helper.host_recovery().unwrap();
    let invite = invite_of(&hosting);
    let joining = new.join(&invite, name("laptop"), |_| {});
    assert!(matches!(
        joining.await,
        Err(Error::PairRefused(PairFailure::BadRequest))
    ));
    assert_eq!(
        hosting.request().await.unwrap_err(),
        PairFailure::BadRequest
    );
    drop(hosting);

    let mut pairing = helper
        .host_invite(
            DeviceRole::Full,
            |_| Ok(()),
            |_, _, _| Err(Error::PairFailed(PairFailure::NotIssued)),
            |_| Ok(()),
        )
        .unwrap();
    let invite = Invite::parse(&pairing.invite().to_text()).unwrap();
    refused(new.recover(&invite, |_| {}).await, PairFailure::BadRequest);
    assert_eq!(
        pairing.request().await.unwrap_err(),
        PairFailure::BadRequest
    );
    drop(pairing);

    let hosting = helper.host_recovery_for(Duration::from_millis(50)).unwrap();
    let invite = invite_of(&hosting);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(new.recover(&invite, |_| {}).await.is_err());

    assert!(matches!(
        helper.recover(&invite, |_| {}).await,
        Err(Error::PairFailed(PairFailure::HasProof))
    ));
    assert!(matches!(
        new.host_recovery(),
        Err(Error::PairFailed(PairFailure::NoOwnProof))
    ));
    world.nothing_written();
    helper.close().await;
    new.close().await;
}

#[tokio::test]
async fn the_phrase_and_the_share_of_the_helper_recover_a_quorum_with_the_threshold_2() {
    let world = World::new("recover-quorum-2", 2, Some(2));
    let (first, second) = (world.device(0).await, world.device(1).await);
    std::fs::remove_file(world.share_file(1)).unwrap();
    world.lose_the_root_machine();
    let new = world.new_machine().await;
    let store = world.new_store();

    let without = help(&second, &new).await;
    assert!(!without.has_share());
    assert!(matches!(
        store.recovery_plan(vec![without], new.id(), &phrase()),
        Err(Error::RecoveryWithoutShare)
    ));
    let kit = help(&first, &new).await;
    assert!(kit.has_share());
    assert!(matches!(
        store.recovery_plan(vec![kit], new.id(), &wrong()),
        Err(Error::RecoveryMismatch)
    ));
    world.nothing_written();

    let plan = store
        .recovery_plan(vec![help(&first, &new).await], new.id(), &phrase())
        .unwrap();
    assert_eq!(plan.mode(), RootMode::Quorum);
    new.close().await;
    let keep = [first.id(), second.id()];
    let report = store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();

    assert_eq!(report.root_seq(), 2);
    assert_eq!(store.mode().unwrap(), RootMode::Quorum);
    let state = store.quorum().unwrap().unwrap();
    assert_eq!(
        (state.root_seq(), state.set(), state.threshold()),
        (2, 1, 2)
    );
    assert_eq!(state.devices(), keep);
    let log = store.key_log().unwrap();
    let share = load_pending(&store.pending_shares(), first.id())
        .unwrap()
        .unwrap();
    share.verify(&log).unwrap();
    let share = share.open(&node_key(&world.key_file(0))).unwrap();
    let next = restored(Some(&phrase()), std::slice::from_ref(&share), &log).unwrap();
    assert!(log.commits_to(&next.public()));
    for (_, bytes) in files(&world.dir.file("new-root")) {
        let leaked = bytes
            .windows(8)
            .any(|window| share.y().windows(8).any(|part| part == window));
        assert!(!leaked);
    }

    let machine = world.recovered_machine(&store).await;
    catch_up(&first, &machine, 2).await;
    for node in [first, second, machine] {
        node.close().await;
    }
}

fn files(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(next) = left.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
            } else {
                found.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    found
}

#[tokio::test]
async fn a_quorum_with_the_threshold_3_needs_the_shares_of_two_helpers() {
    let world = World::new("recover-quorum-3", 3, Some(3));
    let (first, second) = (world.device(0).await, world.device(1).await);
    world.lose_the_root_machine();
    let new = world.new_machine().await;
    let store = world.new_store();

    let one = vec![help(&first, &new).await];
    assert!(matches!(
        store.recovery_plan(one, new.id(), &phrase()),
        Err(Error::TooFewShares { have: 1, need: 2 })
    ));
    let same = vec![help(&first, &new).await, help(&first, &new).await];
    assert!(matches!(
        store.recovery_plan(same, new.id(), &phrase()),
        Err(Error::TooFewShares { have: 1, need: 2 })
    ));
    world.nothing_written();

    let two = vec![help(&first, &new).await, help(&second, &new).await];
    let typed = phrase().typed_by_person();
    let plan = store.recovery_plan(two, new.id(), &typed).unwrap();
    let keep = world.devices.clone();
    store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();

    let state = store.quorum().unwrap().unwrap();
    assert_eq!((state.threshold(), state.devices()), (3, keep));
    let status = store.recovery_status(new.id(), TIME + 1).unwrap();
    assert_eq!(status.phrase_checked_at(), Some(TIME + 1));
    for node in [first, second, new] {
        node.close().await;
    }
}

#[test]
fn a_quorum_that_keeps_one_device_becomes_phrase_mode_with_the_same_phrase() {
    let world = World::new("recover-quorum-small", 2, Some(2));
    let store = world.new_store();
    let own = world.new_id();

    let plan = store
        .recovery_plan(vec![world.kit(0)], own, &phrase())
        .unwrap();
    assert_eq!(plan.mode(), RootMode::Quorum);
    store
        .recover(plan, &[world.devices[0]], name("laptop"), TIME + 1, &pass())
        .unwrap();

    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    let status = store.recovery_status(own, TIME + 1).unwrap();
    assert_eq!(status.phrase_checked_at(), None);
    assert!(store.quorum().unwrap().is_none());
    assert!(!store.pending_shares().exists());
    let list = store.revocation_list().unwrap().unwrap();
    assert!(list.contains(&world.machine) && list.contains(&world.devices[1]));
    let rotated = store
        .phrase_rotate(own, TIME + 2, &pass(), &phrase())
        .unwrap();
    assert_eq!(rotated.root_seq(), 3);
}

#[test]
fn a_device_that_the_helper_does_not_know_as_revoked_is_dropped_by_the_person() {
    let world = World::new("recover-stale-list", 3, None);
    let stale = world.kit(0);
    assert!(stale.list.is_none());
    let stolen = world.devices[2];
    world
        .store
        .revoke(stolen, world.machine, Some(&pass()))
        .unwrap();
    let fresh = world.kit(1);
    let own = world.new_id();
    let store = world.new_store();
    let nodes = |plan: &crate::root_store::RecoveryPlan| -> Vec<NodeId> {
        plan.candidates()
            .iter()
            .map(|device| device.node())
            .collect()
    };

    let plan = store.recovery_plan(vec![stale], own, &phrase()).unwrap();
    assert_eq!(
        nodes(&plan),
        [world.machine, world.devices[0], world.devices[1], stolen]
    );
    let foreign = [world.devices[0], other_node(9)];
    assert!(matches!(
        store.recover(plan, &foreign, name("laptop"), TIME + 1, &pass()),
        Err(Error::InvalidRecovery(NOT_A_CANDIDATE))
    ));
    world.nothing_written();

    let plan = store
        .recovery_plan(vec![world.kit_without_list(0)], own, &phrase())
        .unwrap();
    let keep = [world.devices[0], world.devices[1]];
    store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();
    assert_eq!(names(&store), ["laptop", "device0", "device1"]);
    let list = store.revocation_list().unwrap().unwrap();
    assert!(list.contains(&stolen) && list.contains(&world.machine));
    let bundle = store.rotation_bundle().unwrap().unwrap();
    assert!(bundle.proof_for(stolen).is_none());
    assert!(bundle.proof_for(world.devices[1]).is_some());

    let union = World::new("recover-union", 3, None);
    let stale = union.kit(0);
    let stolen = union.devices[2];
    union
        .store
        .revoke(stolen, union.machine, Some(&pass()))
        .unwrap();
    let store = union.new_store();
    let plan = store
        .recovery_plan(vec![stale, union.kit(1)], union.new_id(), &phrase())
        .unwrap();
    assert_eq!(
        nodes(&plan),
        [union.machine, union.devices[0], union.devices[1]]
    );
    let keep = nodes(&plan);
    store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();
    let list = store.revocation_list().unwrap().unwrap();
    assert_eq!(list.nodes(), [stolen]);
    assert_eq!((list.root_seq(), list.version()), (2, 2));
    drop(fresh);
}

impl World {
    fn kit_without_list(&self, place: usize) -> RecoveryKit {
        RecoveryKit {
            list: None,
            ..self.kit(place)
        }
    }
}

#[test]
fn the_longest_log_is_used_and_logs_that_conflict_stop_the_recovery() {
    let world = World::new("recover-logs", 2, None);
    let behind = world.kit(0);
    world
        .store
        .phrase_rotate(world.machine, TIME, &pass(), &phrase())
        .unwrap();
    let ahead = world.kit(1);
    let (own, store) = (world.new_id(), world.new_store());

    let plan = store
        .recovery_plan(vec![behind, ahead], own, &phrase())
        .unwrap();
    assert_eq!(plan.root_seq(), 2);
    drop(plan);

    let kit = |branch: &[u8], seed: u8| RecoveryKit {
        helper: other_node(seed),
        proof: proof_with(1, branch, other_node(seed)),
        list: None,
        bundle: None,
        relays: None,
        records: Vec::new(),
        share: None,
    };
    assert!(matches!(
        store.recovery_plan(vec![kit(&[1], 3), kit(&[2], 4)], own, &phrase()),
        Err(Error::InvalidRecovery(LOGS_CONFLICT))
    ));
    let stranger = RecoveryKit {
        proof: proof_with(2, &[], other_node(4)),
        ..kit(&[], 4)
    };
    assert!(matches!(
        store.recovery_plan(vec![kit(&[], 3), stranger], own, &phrase()),
        Err(Error::InvalidRecovery(TWO_PERSONS))
    ));
    assert!(matches!(
        store.recovery_plan(Vec::new(), own, &phrase()),
        Err(Error::InvalidRecovery(NO_KITS))
    ));
    world.nothing_written();
}

#[test]
fn a_crash_before_the_commit_leaves_no_root_directory() {
    let world = World::new("recover-crash", 2, Some(2));
    let (own, store) = (world.new_id(), world.new_store());
    let stopping = store.stopping_after(1);
    let keep = world.devices.clone();

    let plan = stopping
        .recovery_plan(vec![world.kit(0)], own, &phrase())
        .unwrap();
    assert!(
        stopping
            .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
            .is_err()
    );

    assert!(!world.dir.file("new-root").exists());
    assert!(
        world
            .dir
            .file("new-root.recovering")
            .join("current.key")
            .exists()
    );
    assert!(matches!(store.status(), Err(Error::NoRoot { .. })));
    world.nothing_written();

    let plan = store
        .recovery_plan(vec![world.kit(0)], own, &phrase())
        .unwrap();
    let weak = Passphrase::new("short".to_string());
    assert!(
        store
            .recover(plan, &keep, name("laptop"), TIME + 1, &weak)
            .is_err()
    );
    world.nothing_written();
    let plan = store
        .recovery_plan(vec![world.kit(0)], own, &phrase())
        .unwrap();
    store
        .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
        .unwrap();
    assert_eq!(
        store.status().unwrap().person_id(),
        &world.store.status().unwrap().person_id().clone()
    );
    assert!(matches!(
        store.recovery_plan(vec![world.kit(0)], own, &phrase()),
        Err(Error::RecordExists { .. })
    ));
}

#[test]
fn a_recovery_signs_the_newest_relay_list_of_the_helpers_with_the_new_root_key() {
    use crate::relay::{RelayKey, RelaySecret};

    let relay = |seed: u8| RelaySecret::from_seed([seed; 32]).public();
    let world = World::new("recover-relays", 2, None);
    let older = world
        .store
        .set_relays(&[relay(7), relay(9)], Some(&pass()))
        .unwrap();
    let newer = world.store.set_relays(&[relay(9)], Some(&pass())).unwrap();
    let stranger = World::new("recover-relays-stranger", 1, None);
    let foreign = stranger
        .store
        .set_relays(&[relay(11)], Some(&pass()))
        .unwrap();
    let kit = |place: usize, relays: Option<&crate::relay::RelayList>| RecoveryKit {
        relays: relays.cloned(),
        ..world.kit(place)
    };
    let (own, keep) = (world.new_id(), world.devices.clone());
    let recovered = |name_of: &str, kits: Vec<RecoveryKit>| {
        let store = RootStore::cheap(&world.dir.file(name_of));
        let plan = store.recovery_plan(kits, own, &phrase()).unwrap();
        store
            .recover(plan, &keep, name("laptop"), TIME + 1, &pass())
            .unwrap();
        store
    };

    let store = recovered("both", vec![kit(0, Some(&older)), kit(1, Some(&newer))]);
    let log = store.key_log().unwrap();
    let list = store.relay_list().unwrap().unwrap();
    list.verify(&log).unwrap();
    assert_eq!((list.root_seq(), list.version()), (2, 2));
    assert_eq!(list.keys(), [relay(9)]);
    assert!(list.is_newer_than(&newer));
    assert!(matches!(
        newer.verify(&log),
        Err(Error::OutdatedRootSeq { .. })
    ));
    let keys: Vec<RelayKey> = vec![relay(7), relay(9)];
    assert_eq!(store.set_relays(&keys, Some(&pass())).unwrap().version(), 3);

    let store = recovered("one", vec![kit(0, Some(&older)), kit(1, None)]);
    let list = store.relay_list().unwrap().unwrap();
    assert_eq!((list.root_seq(), list.version()), (2, 1));
    assert_eq!(list.keys().len(), 2);

    let store = recovered("foreign", vec![kit(0, Some(&foreign))]);
    assert_eq!(store.relay_list().unwrap(), None);

    let store = recovered("none", vec![kit(0, None)]);
    assert_eq!(store.relay_list().unwrap(), None);
    assert!(!world.dir.file("none").join("relays.list").exists());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one chain: a relay, a helper, a recovery and a dial from the recovered machine, where each step needs what the step before made"
)]
async fn a_recovered_machine_runs_on_the_relay_that_the_helper_gave() {
    use crate::{
        Locations, OwnRelayState,
        relay::{OwnRelays, testing::TestRelay},
    };

    let world = World::new("recover-own-relay", 1, None);
    let relay = TestRelay::spawn(7).await;
    let old = world
        .store
        .set_relays(&[relay.key()], Some(&pass()))
        .unwrap();
    let mut known = OwnRelays::default();
    known
        .take_list(old.clone(), &world.store.key_log().unwrap())
        .unwrap();
    known.take_record(relay.record(3)).unwrap();
    let helper_proof = world.proof(world.devices[0]);
    let helper_bundle = world.store.rotation_bundle().unwrap();
    let helper_config = |discovery: Discovery| {
        let identity = Identity::load_or_create(&world.key_file(0)).unwrap();
        NodeConfig {
            proof: Some(helper_proof.clone()),
            identity,
            discovery,
            port: None,
            revocation: None,
            revocation_file: None,
            proof_file: None,
            bundle: helper_bundle.clone(),
            bundle_file: None,
            share_file: None,
            pending_shares: None,
            registry_dir: None,
            relays: known.clone(),
            relays_files: None,
            places: Default::default(),
            running_file: None,
            own_relay: None,
            shared_relay: None,
            friends_dir: None,
            devices_file: None,
        }
    };
    let helper = Node::bind(helper_config(Discovery::Local(world.directory.clone())))
        .await
        .unwrap();
    world.lose_the_root_machine();
    let new = world.new_machine().await;
    let own = new.id();
    let store = world.new_store();

    let kit = help(&helper, &new).await;
    new.close().await;
    helper.close().await;
    let plan = store.recovery_plan(vec![kit], own, &phrase()).unwrap();
    let records = plan.address_records().to_vec();
    assert_eq!(records, [relay.record(3)]);
    store
        .recover(plan, &[world.devices[0]], name("laptop"), TIME + 1, &pass())
        .unwrap();

    let list = store.relay_list().unwrap().unwrap();
    list.verify(&store.key_log().unwrap()).unwrap();
    assert_eq!((list.root_seq(), list.version()), (2, old.version()));
    assert_eq!(list.keys(), [relay.key()]);

    let locations = Locations {
        key_file: world.dir.file("new.key"),
        root_dir: world.dir.file("new-root"),
    };
    let bundle = store.rotation_bundle().unwrap().unwrap();
    let proof = bundle.proof_for(own).unwrap();
    proof.install(&locations.proof_file(), &own).unwrap();
    assert_eq!(locations.keep_records(&records).unwrap(), 0);
    assert!(locations.catch_up(&store, own).unwrap().relays_replaced);
    assert_eq!(locations.keep_records(&records).unwrap(), 1);
    assert_eq!(locations.keep_records(&records).unwrap(), 0);
    let stranger = crate::relay::AddressRecord::sign(
        &crate::relay::testing::secret(9),
        1,
        &["203.0.113.9:443".parse().unwrap()],
    )
    .unwrap();
    assert_eq!(locations.keep_records(&[stranger]).unwrap(), 0);

    let identity = Identity::load_or_create(&locations.key_file).unwrap();
    let config = locations
        .node_config(identity, Discovery::default())
        .unwrap();
    assert!(matches!(config.discovery, Discovery::OwnRelays));
    assert_eq!(config.relays.list(), Some(&list));
    assert_eq!(config.relays.records(), [relay.record(3)]);
    let machine = Node::bind(config).await.unwrap();
    let behind = Node::bind(helper_config(Discovery::OwnRelays))
        .await
        .unwrap();
    let online = async {
        while machine.own_relay_state() != Some(OwnRelayState::Online)
            || behind.own_relay_state() != Some(OwnRelayState::Online)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), online)
        .await
        .expect("the relay did not answer");

    catch_up(&behind, &machine, 2).await;
    let _open = behind.dial(machine.id()).await.unwrap();
    let taking = async {
        while behind.own_relays().list() != Some(&list) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), taking)
        .await
        .expect("the device did not take the list of the new root key");
    assert_eq!(behind.own_relays().records(), [relay.record(3)]);
    assert!(relay.saw(machine.id()) && relay.saw(behind.id()));
}
