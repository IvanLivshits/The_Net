use std::{future::Future, path::PathBuf, sync::atomic::Ordering, time::Duration};

use iroh::endpoint::{Connection, ReadError, ReadToEndError};

use super::Node;
use crate::{
    config::{Discovery, LocalDirectory, NodeConfig},
    device_cert::{DeviceActions, DeviceCert, DeviceRole},
    device_proof::{
        DeviceProof,
        testing::{ROTATED, list_with, proof_of, proof_with},
    },
    error::Error,
    event::{Events, NetEvent},
    friend::{FriendName, FriendPing, FriendTrust, book::Source},
    fs::testing::TempDir,
    hello::{Head, friend::known_frame, greet, head_frame},
    identity::Identity,
    invite::Invite,
    pair::{LIFETIME, PairFailure, friend::FriendHosting},
    person::PersonId,
    ping::ping,
    probe::ProbeStatus,
    revocation::RevocationList,
    root::RootKey,
    service::{BUNDLE, FRIENDS, REACH, RELAYS, SHARE, SHARE_REQUEST, SYNC, UNKNOWN_SERVICE},
};

pub(super) const ALICE: u8 = 1;
pub(super) const BOB: u8 = 5;
pub(super) const CAROL: u8 = 9;
pub(super) const LIMIT: Duration = Duration::from_secs(8);

pub(super) struct World {
    directory: LocalDirectory,
    dir: TempDir,
}

struct Setup {
    proof: Option<DeviceProof>,
    list: Option<RevocationList>,
    friends_dir: Option<PathBuf>,
    devices_file: Option<PathBuf>,
}

impl World {
    pub(super) fn new(name: &str) -> Self {
        Self {
            directory: LocalDirectory::new(),
            dir: TempDir::new(name),
        }
    }

    pub(super) async fn device(&self, person: u8) -> Node {
        let identity = Identity::generate();
        let proof = Some(proof_of(person, identity.id()));
        self.node(identity, Setup::with(proof)).await
    }

    async fn node(&self, identity: Identity, setup: Setup) -> Node {
        Node::bind(NodeConfig {
            identity,
            discovery: Discovery::Local(self.directory.clone()),
            port: None,
            proof: setup.proof,
            revocation: setup.list,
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
            friends_dir: setup.friends_dir,
            devices_file: setup.devices_file,
        })
        .await
        .unwrap()
    }
}

impl Setup {
    fn with(proof: Option<DeviceProof>) -> Self {
        Self {
            proof,
            list: None,
            friends_dir: None,
            devices_file: None,
        }
    }
}

pub(super) fn person(seed: u8) -> PersonId {
    proof_of(seed, Identity::generate().id()).log().person_id()
}

fn name(text: &str) -> FriendName {
    text.parse().unwrap()
}

fn copy(hosting: &FriendHosting) -> Invite {
    Invite::with_secret(hosting.invite().root(), *hosting.invite().secret())
}

pub(super) async fn within<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, what)
        .await
        .expect("not done within 8 s")
}

pub(super) async fn eventually(what: &str, check: impl Fn() -> bool) {
    let waiting = async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, waiting)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

pub(super) async fn befriend(host: &Node, guest: &Node, guest_name: &str, host_name: &str) {
    let mut hosting = host.host_friend_invite().unwrap();
    let invite = copy(&hosting);
    let (from_guest, at_guest) =
        within(async { tokio::join!(hosting.request(), guest.join_friend(&invite)) }).await;
    let (from_guest, at_guest) = (from_guest.unwrap(), at_guest.unwrap());
    assert_eq!(from_guest.code(), at_guest.code());
    let (at_host, at_guest) = within(async {
        tokio::join!(
            from_guest.approve(name(guest_name)),
            at_guest.approve(name(host_name))
        )
    })
    .await;
    at_host.unwrap();
    at_guest.unwrap();
}

fn names(node: &Node) -> Vec<String> {
    node.friends()
        .iter()
        .map(|friend| friend.name().to_string())
        .collect()
}

pub(super) async fn has_friends(node: &Node, wanted: &[&str]) {
    eventually("the node did not get the list of friends", || {
        names(node) == wanted
    })
    .await;
}

pub(super) async fn answers(node: &Node, friend: u8) -> bool {
    let ping = within(node.ping_friend(person(friend), LIMIT))
        .await
        .unwrap();
    matches!(ping, FriendPing::Answered { .. })
}

pub(super) async fn raw(from: &Node, to: &Node) -> Connection {
    let conn = from.connect(to.id()).await.unwrap();
    greet(&conn, &from.hello).await.unwrap();
    conn
}

async fn friends_event(events: &mut Events) -> NetEvent {
    within(async {
        loop {
            match events.next().await {
                Some(event @ NetEvent::FriendsChanged { .. }) => return event,
                Some(_) => continue,
                None => panic!("the node closed"),
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_device_of_a_person_that_is_not_a_friend_is_refused() {
    let world = World::new("friend-stranger");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);

    assert!(within(alice.dial(bob.id())).await.is_err());
    assert!(within(bob.dial(alice.id())).await.is_err());
}

#[tokio::test]
async fn two_persons_that_both_confirm_the_digits_are_friends_and_ping_each_other() {
    let world = World::new("friend-add");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let mut events = alice.events();

    befriend(&alice, &bob, "Bob", "Alice").await;

    assert_eq!(names(&alice), ["Bob"]);
    assert_eq!(names(&bob), ["Alice"]);
    assert_eq!(alice.friends()[0].person(), person(BOB));
    assert_eq!(alice.friends()[0].devices(), [bob.id()]);
    assert_eq!(bob.friends()[0].devices(), [alice.id()]);
    assert_eq!(
        friends_event(&mut events).await,
        NetEvent::FriendsChanged { from: None }
    );
    assert!(answers(&alice, BOB).await);
    assert!(answers(&bob, ALICE).await);
}

#[tokio::test]
async fn a_friend_gets_the_ping_and_is_refused_each_other_service() {
    let world = World::new("friend-services");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;

    let conn = raw(&bob, &alice).await;

    for service in [SYNC, BUNDLE, SHARE, SHARE_REQUEST, RELAYS, REACH, FRIENDS] {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&[service, 1, 2, 3]).await.unwrap();
        let rest = within(recv.read_to_end(64)).await;
        assert!(
            matches!(
                rest,
                Err(ReadToEndError::Read(ReadError::Reset(code)))
                    if code == UNKNOWN_SERVICE.into()
            ),
            "service {service}"
        );
        ping(&conn, u32::from(service)).await.unwrap();
    }
}

#[tokio::test]
async fn a_friend_that_is_connected_gets_none_of_the_sync_between_own_devices() {
    let world = World::new("friend-no-sync");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let conn = within(bob.dial(alice.id())).await.unwrap();
    assert!(conn.peer().friend_level().is_some());

    let list = list_with(ALICE, &[], 1, &[Identity::generate().id()]);
    assert!(alice.update_revocation_list(list).await.unwrap());
    let laptop = world.device(ALICE).await;
    let _own = within(laptop.dial(alice.id())).await.unwrap();
    eventually("the own device did not get the list", || {
        laptop.revocation_list().is_some()
    })
    .await;

    assert_eq!(bob.revocation_list(), None);
    assert!(
        alice
            .registry
            .connections()
            .iter()
            .all(|(peer, _)| *peer != bob.id())
    );
}

#[tokio::test]
async fn a_second_device_of_a_friend_is_accepted_with_no_new_ceremony() {
    let world = World::new("friend-second-device");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let phone = world.device(BOB).await;

    let _own = within(phone.dial(bob.id())).await.unwrap();
    has_friends(&phone, &["Alice"]).await;

    assert!(answers(&phone, ALICE).await);
    eventually("alice did not remember the second device", || {
        alice.friends()[0].devices().contains(&phone.id())
    })
    .await;
}

#[tokio::test]
async fn a_friend_added_on_one_device_appears_on_a_second_own_device_after_a_sync() {
    let world = World::new("friend-sync");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let laptop = world.device(ALICE).await;
    let mut events = laptop.events();

    let _own = within(laptop.dial(alice.id())).await.unwrap();

    has_friends(&laptop, &["Bob"]).await;
    assert_eq!(
        friends_event(&mut events).await,
        NetEvent::FriendsChanged {
            from: Some(alice.id())
        }
    );
    assert!(answers(&laptop, BOB).await);
}

#[tokio::test]
async fn a_change_of_the_friends_goes_to_an_own_device_that_is_connected() {
    let world = World::new("friend-spread");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let (laptop, carol) = (world.device(ALICE).await, world.device(CAROL).await);
    let _own = within(laptop.dial(alice.id())).await.unwrap();

    befriend(&alice, &bob, "Bob", "Alice").await;
    has_friends(&laptop, &["Bob"]).await;
    befriend(&carol, &laptop, "Alice", "Carol").await;
    has_friends(&alice, &["Bob", "Carol"]).await;

    within(alice.remove_friend(person(BOB))).await.unwrap();
    has_friends(&laptop, &["Carol"]).await;
}

#[tokio::test]
async fn a_removed_friend_gets_no_answer_and_keeps_its_own_list() {
    let world = World::new("friend-remove");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let open = within(bob.dial(alice.id())).await.unwrap();

    within(alice.remove_friend(person(BOB))).await.unwrap();

    assert!(names(&alice).is_empty());
    assert_eq!(names(&bob), ["Alice"]);
    assert!(!answers(&bob, ALICE).await);
    assert!(matches!(
        alice.ping_friend(person(BOB), LIMIT).await,
        Err(Error::NotAFriend { .. })
    ));
    assert!(matches!(
        alice.remove_friend(person(BOB)).await,
        Err(Error::NotAFriend { .. })
    ));
    let mut open = open;
    assert!(within(open.ping()).await.is_err());
}

#[tokio::test]
async fn a_friend_stays_after_the_device_that_added_it_is_revoked() {
    let world = World::new("friend-revoked-adder");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let laptop = world.device(ALICE).await;
    let own = within(laptop.dial(alice.id())).await.unwrap();
    has_friends(&laptop, &["Bob"]).await;
    drop(own);

    let list = list_with(ALICE, &[], 1, &[alice.id()]);
    assert!(laptop.update_revocation_list(list.clone()).await.unwrap());
    let identity = Identity::generate();
    let setup = Setup {
        proof: Some(proof_of(ALICE, identity.id())),
        list: Some(list),
        friends_dir: None,
        devices_file: None,
    };
    let tablet = world.node(identity, setup).await;
    let _own = within(tablet.dial(laptop.id())).await.unwrap();

    has_friends(&tablet, &["Bob"]).await;
    assert_eq!(names(&laptop), ["Bob"]);
    assert!(answers(&laptop, BOB).await);
}

#[tokio::test]
async fn a_revoked_device_cannot_deliver_an_entry() {
    let world = World::new("friend-revoked-delivers");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let identity = Identity::generate();
    let setup = Setup {
        proof: Some(proof_of(ALICE, identity.id())),
        list: Some(list_with(ALICE, &[], 1, &[alice.id()])),
        friends_dir: None,
        devices_file: None,
    };
    let laptop = world.node(identity, setup).await;
    befriend(&alice, &bob, "Bob", "Alice").await;

    let refused = within(alice.dial(laptop.id())).await;

    assert!(refused.is_err());
    assert!(names(&laptop).is_empty());
    assert!(laptop.registry.connections().is_empty());
}

fn limited(person: u8, identity: &Identity) -> DeviceProof {
    let root = RootKey::from_seed([person; 32]);
    let log = proof_of(person, identity.id()).log().clone();
    let role = DeviceRole::Limited(DeviceActions::none());
    let name = "tablet".parse().unwrap();
    let cert = DeviceCert::issue(&root, &log, identity.id(), role, name, 1).unwrap();
    DeviceProof::new(log, cert)
}

#[tokio::test]
async fn a_device_with_the_limited_role_adds_and_removes_no_friend() {
    let world = World::new("friend-limited");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let identity = Identity::generate();
    let proof = Some(limited(ALICE, &identity));
    let tablet = world.node(identity, Setup::with(proof)).await;
    let _own = within(tablet.dial(alice.id())).await.unwrap();
    has_friends(&tablet, &["Bob"]).await;
    let hosting = world.device(CAROL).await.host_friend_invite().unwrap();

    assert!(matches!(
        tablet.host_friend_invite(),
        Err(Error::FriendsNeedFullRole)
    ));
    assert!(matches!(
        tablet.join_friend(&copy(&hosting)).await,
        Err(Error::FriendsNeedFullRole)
    ));
    assert!(matches!(
        tablet.remove_friend(person(BOB)).await,
        Err(Error::FriendsNeedFullRole)
    ));
    assert_eq!(names(&tablet), ["Bob"]);
    assert!(answers(&tablet, BOB).await);
}

#[tokio::test]
async fn a_node_without_a_proof_has_no_friends_and_adds_none() {
    let world = World::new("friend-open");
    let open = world.node(Identity::generate(), Setup::with(None)).await;

    assert!(open.friends().is_empty());
    assert!(matches!(
        open.host_friend_invite(),
        Err(Error::FriendsNeedProof)
    ));
}

#[tokio::test]
async fn a_revoked_device_of_a_friend_is_refused_once_its_revocation_list_is_known() {
    let world = World::new("friend-revoked-device");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let phone = world.device(BOB).await;
    let own = within(phone.dial(bob.id())).await.unwrap();
    has_friends(&phone, &["Alice"]).await;
    assert!(answers(&phone, ALICE).await);
    drop(own);
    eventually("the two devices of bob are still connected", || {
        bob.registry.connections().is_empty()
    })
    .await;

    let list = list_with(BOB, &[], 1, &[phone.id()]);
    assert!(bob.update_revocation_list(list).await.unwrap());
    assert!(answers(&phone, ALICE).await);
    assert!(answers(&bob, ALICE).await);

    assert!(!answers(&phone, ALICE).await);
    assert_eq!(alice.friends()[0].devices(), [bob.id()]);
    assert!(answers(&alice, BOB).await);
}

#[tokio::test]
async fn an_invite_for_a_friend_does_not_pair_a_device() {
    let world = World::new("friend-not-pair");
    let alice = world.device(ALICE).await;
    let new = world.node(Identity::generate(), Setup::with(None)).await;
    let mut hosting = alice.host_friend_invite().unwrap();

    let joined = within(new.join(&copy(&hosting), "phone".parse().unwrap(), |_| {})).await;

    assert!(matches!(
        joined,
        Err(Error::PairRefused(PairFailure::BadRequest))
    ));
    assert_eq!(
        within(hosting.request()).await.unwrap_err(),
        PairFailure::BadRequest
    );
    assert!(alice.friends().is_empty());
    assert_eq!(new.proof(), None);
}

#[tokio::test]
async fn an_invite_for_a_device_makes_nobody_a_friend_and_still_pairs_a_device() {
    let world = World::new("pair-not-friend");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let new = world.node(Identity::generate(), Setup::with(None)).await;
    let mut hosting = alice
        .host_invite_for(LIFETIME, DeviceRole::Full, |node, _, _| {
            Ok(proof_of(ALICE, node))
        })
        .unwrap();
    let invite = Invite::with_secret(hosting.invite().root(), *hosting.invite().secret());

    let refused = within(bob.join_friend(&invite)).await;

    assert!(matches!(
        refused,
        Err(Error::PairRefused(PairFailure::BadRequest))
    ));
    assert!(alice.friends().is_empty());
    assert!(bob.friends().is_empty());
    let (request, joined) = within(async {
        tokio::join!(
            async {
                let request = hosting.request().await.unwrap();
                request.approve("laptop".parse().unwrap());
            },
            new.join(&invite, "laptop".parse().unwrap(), |_| {})
        )
    })
    .await;
    let () = request;
    assert_eq!(joined.unwrap().cert().person_id(), person(ALICE));
}

#[tokio::test]
async fn when_the_person_that_invited_says_that_the_digits_do_not_match_nobody_is_added() {
    let world = World::new("friend-host-rejects");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let mut hosting = alice.host_friend_invite().unwrap();
    let invite = copy(&hosting);
    let (at_alice, at_bob) =
        within(async { tokio::join!(hosting.request(), bob.join_friend(&invite)) }).await;

    at_alice.unwrap().reject();
    let outcome = within(at_bob.unwrap().approve(name("Alice"))).await;

    assert_eq!(outcome, Err(PairFailure::Rejected));
    assert!(alice.friends().is_empty());
    assert!(bob.friends().is_empty());
    assert!(within(alice.dial(bob.id())).await.is_err());
}

#[tokio::test]
async fn when_the_person_that_pasted_says_that_the_digits_do_not_match_nobody_is_added() {
    let world = World::new("friend-guest-rejects");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let mut hosting = alice.host_friend_invite().unwrap();
    let invite = copy(&hosting);
    let (at_alice, at_bob) =
        within(async { tokio::join!(hosting.request(), bob.join_friend(&invite)) }).await;

    let approving = tokio::spawn(at_alice.unwrap().approve(name("Bob")));
    at_bob.unwrap().reject();
    let outcome = within(approving).await.unwrap();

    assert_eq!(outcome, Err(PairFailure::Rejected));
    assert!(alice.friends().is_empty());
    assert!(bob.friends().is_empty());
    assert!(within(bob.dial(alice.id())).await.is_err());
}

#[tokio::test]
async fn a_wrong_secret_adds_nobody_and_cancels_the_invite() {
    let world = World::new("friend-wrong-secret");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let mut hosting = alice.host_friend_invite().unwrap();
    let mut secret = *hosting.invite().secret();
    secret[0] ^= 1;
    let wrong = Invite::with_secret(alice.id(), secret);

    let joined = within(bob.join_friend(&wrong)).await;

    assert!(matches!(
        joined,
        Err(Error::PairRefused(PairFailure::WrongSecret))
    ));
    assert_eq!(
        within(hosting.request()).await.unwrap_err(),
        PairFailure::WrongSecret
    );
    let again = within(bob.join_friend(&copy(&hosting))).await;
    assert!(again.is_err());
    assert!(alice.friends().is_empty());
    assert!(bob.friends().is_empty());
}

#[tokio::test]
async fn an_invite_for_a_friend_that_ran_out_adds_nobody() {
    let world = World::new("friend-expired");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let mut hosting = alice
        .host_friend_invite_for(Duration::from_millis(50))
        .unwrap();

    assert_eq!(
        within(hosting.request()).await.unwrap_err(),
        PairFailure::Expired
    );
    let joined = within(bob.join_friend(&copy(&hosting))).await;

    assert!(joined.is_err());
    assert!(bob.friends().is_empty());
}

#[tokio::test]
async fn the_invite_of_an_own_device_makes_nobody_a_friend() {
    let world = World::new("friend-same-person");
    let (alice, laptop) = (world.device(ALICE).await, world.device(ALICE).await);
    let mut hosting = alice.host_friend_invite().unwrap();

    let joined = within(laptop.join_friend(&copy(&hosting))).await;

    assert!(matches!(
        joined,
        Err(Error::PairRefused(PairFailure::SamePerson))
    ));
    assert_eq!(
        within(hosting.request()).await.unwrap_err(),
        PairFailure::SamePerson
    );
    assert!(alice.friends().is_empty());
}

#[tokio::test]
async fn the_friends_of_a_node_come_back_from_its_directory_after_a_restart() {
    let world = World::new("friend-restart");
    let bob = world.device(BOB).await;
    let key = world.dir.file("node.key");
    let identity = Identity::load_or_create(&key).unwrap();
    let (id, proof) = (identity.id(), proof_of(ALICE, identity.id()));
    let setup = || Setup {
        proof: Some(proof.clone()),
        list: None,
        friends_dir: Some(world.dir.file("friends")),
        devices_file: None,
    };
    let alice = world.node(identity, setup()).await;
    befriend(&alice, &bob, "Bob", "Alice").await;
    alice.close().await;

    let identity = Identity::load_or_create(&key).unwrap();
    let again = world.node(identity, setup()).await;

    assert_eq!(again.id(), id);
    assert_eq!(names(&again), ["Bob"]);
    assert!(answers(&again, BOB).await);
}

#[tokio::test]
async fn three_own_devices_that_are_connected_come_in_step() {
    let world = World::new("friend-three");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let (laptop, tablet) = (world.device(ALICE).await, world.device(ALICE).await);
    let _first = within(laptop.dial(alice.id())).await.unwrap();
    let _second = within(tablet.dial(alice.id())).await.unwrap();
    let _third = within(tablet.dial(laptop.id())).await.unwrap();

    befriend(&alice, &bob, "Bob", "Alice").await;
    has_friends(&laptop, &["Bob"]).await;
    has_friends(&tablet, &["Bob"]).await;
    assert!(answers(&tablet, BOB).await);

    eventually("the devices did not come in step", || {
        alice.syncer.friends.root() == laptop.syncer.friends.root()
            && laptop.syncer.friends.root() == tablet.syncer.friends.root()
    })
    .await;
}

#[tokio::test]
async fn a_stranger_that_names_a_friend_gets_no_certificate_no_key_log_and_no_list() {
    let world = World::new("friend-impostor");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    let mallory = world.node(Identity::generate(), Setup::with(None)).await;
    let (of_alice, of_bob) = (alice.proof().unwrap(), bob.proof().unwrap());
    let own_head = head_frame(Some(&Head::of(of_alice.log())));
    let conn = mallory.connect(alice.id()).await.unwrap();

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let claim = [head_frame(Some(&Head::of(of_bob.log()))), known_frame(0, 0)].concat();
    send.write_all(&claim).await.unwrap();
    let mut told = [0u8; 82];
    within(recv.read_exact(&mut told)).await.unwrap();
    assert_eq!(told.to_vec(), [own_head, known_frame(0, 0)].concat());

    let not_a_proof = [vec![0], vec![0, 3, 1, 2, 3], vec![0, 0, 0, 0]].concat();
    send.write_all(&not_a_proof).await.unwrap();
    send.finish().unwrap();
    let mut rest = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(Ok(Some(read))) = tokio::time::timeout(LIMIT, recv.read(&mut chunk)).await {
        rest.extend_from_slice(&chunk[..read]);
    }

    assert!(rest.is_empty(), "{} bytes", rest.len());
    within(conn.closed()).await;
    assert!(ping(&conn, 1).await.is_err());
}

#[tokio::test]
async fn a_check_of_the_own_devices_brings_the_friends_in_step_in_both_directions() {
    let world = World::new("friend-probe");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let (laptop, carol) = (world.device(ALICE).await, world.device(CAROL).await);
    befriend(&alice, &bob, "Bob", "Alice").await;
    befriend(&carol, &laptop, "Alice", "Carol").await;
    assert_eq!(names(&alice), ["Bob"]);
    assert_eq!(names(&laptop), ["Carol"]);

    let probes = within(alice.probe(&[laptop.id()], LIMIT)).await;

    assert!(
        matches!(probes[0].status(), ProbeStatus::Online { .. }),
        "{:?}",
        probes[0].status()
    );
    has_friends(&laptop, &["Bob", "Carol"]).await;
    has_friends(&alice, &["Bob", "Carol"]).await;
}

fn copy_of(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for file in std::fs::read_dir(from).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
    }
}

#[tokio::test]
async fn a_friend_that_rotated_its_root_key_is_accepted_and_a_device_with_the_old_log_is_refused() {
    let world = World::new("friend-rotated");
    let alice = world.device(ALICE).await;
    let key = world.dir.file("bob.key");
    let identity = Identity::load_or_create(&key).unwrap();
    let id = identity.id();
    let setup = |proof, dir: &str| Setup {
        proof: Some(proof),
        list: None,
        friends_dir: Some(world.dir.file(dir)),
        devices_file: None,
    };
    let bob = world
        .node(identity, setup(proof_of(BOB, id), "friends"))
        .await;
    befriend(&alice, &bob, "Bob", "Alice").await;
    bob.close().await;
    copy_of(&world.dir.file("friends"), &world.dir.file("old"));
    let held = |node: &Node| node.syncer.friends.state_of(person(BOB)).unwrap();
    let before = held(&alice);

    let identity = Identity::load_or_create(&key).unwrap();
    let rotated = proof_with(BOB, &[ROTATED], id);
    let bob = world
        .node(identity, setup(rotated.clone(), "friends"))
        .await;
    assert!(answers(&bob, ALICE).await);

    assert_eq!(
        (before.root_seq, before.tip),
        (0, proof_of(BOB, id).log().tip())
    );
    assert_eq!(
        (held(&alice).root_seq, held(&alice).tip),
        (1, rotated.log().tip())
    );
    assert!(answers(&alice, BOB).await);
    let stale = Identity::generate();
    let proof = proof_of(BOB, stale.id());
    let stale = world.node(stale, setup(proof, "old")).await;
    assert_eq!(names(&stale), ["Alice"]);
    assert!(!answers(&stale, ALICE).await);
    assert_eq!(held(&alice).root_seq, 1);
}

#[tokio::test]
async fn an_own_device_takes_a_removal_and_no_friend_from_a_device_with_the_limited_role() {
    const NOTHING_MORE: Duration = Duration::from_millis(300);
    let world = World::new("friend-from-limited");
    let (alice, bob) = (world.device(ALICE).await, world.device(BOB).await);
    let carol = world.device(CAROL).await;
    befriend(&alice, &bob, "Bob", "Alice").await;
    befriend(&alice, &carol, "Carol", "Alice").await;
    alice.remove_friend(person(CAROL)).await.unwrap();
    let identity = Identity::generate();
    let proof = Some(limited(ALICE, &identity));
    let tablet = world.node(identity, Setup::with(proof)).await;
    let own = within(tablet.dial(alice.id())).await.unwrap();
    has_friends(&tablet, &["Bob"]).await;
    drop(own);
    let laptop = world.device(ALICE).await;

    let _limited = within(laptop.dial(tablet.id())).await.unwrap();
    eventually("the laptop did not take the removal", || {
        laptop.syncer.friends.digests().len() == 1
    })
    .await;
    tokio::time::sleep(NOTHING_MORE).await;

    assert!(laptop.friends().is_empty());
    let _full = within(laptop.dial(alice.id())).await.unwrap();
    has_friends(&laptop, &["Bob"]).await;
    assert!(answers(&laptop, BOB).await);
}

impl World {
    async fn remembering(&self, person: u8, name: &str) -> Node {
        let identity = Identity::load_or_create(&self.dir.file(&format!("{name}.key"))).unwrap();
        let setup = Setup {
            proof: Some(proof_of(person, identity.id())),
            list: None,
            friends_dir: Some(self.dir.file(&format!("{name}.friends"))),
            devices_file: Some(self.dir.file(&format!("{name}.devices"))),
        };
        self.node(identity, setup).await
    }
}

async fn meet_once(one: &Node, other: &Node) {
    let conn = within(one.dial(other.id())).await.unwrap();
    drop(conn);
}

fn at_rest(node: &Node) -> bool {
    node.registry.connections().is_empty() && node.syncer.spreading.load(Ordering::SeqCst) == 0
}

async fn all_at_rest(nodes: &[&Node]) {
    eventually("a connection stays open or a dial is pending", || {
        nodes.iter().all(|node| at_rest(node))
    })
    .await;
}

fn trust(node: &Node) -> FriendTrust {
    node.friends()[0].trust()
}

#[tokio::test]
async fn a_friend_added_or_removed_on_one_device_reaches_a_device_that_it_met_before() {
    let world = World::new("friend-reach");
    let (phone, laptop) = (
        world.remembering(ALICE, "phone").await,
        world.remembering(ALICE, "laptop").await,
    );
    let bob = world.device(BOB).await;
    meet_once(&laptop, &phone).await;
    all_at_rest(&[&phone, &laptop]).await;

    befriend(&phone, &bob, "Bob", "Alice").await;
    has_friends(&laptop, &["Bob"]).await;

    assert_eq!(trust(&phone), FriendTrust::Checked);
    assert_eq!(trust(&laptop), FriendTrust::OnTrust);
    assert!(answers(&laptop, BOB).await);
    assert_eq!(trust(&laptop), FriendTrust::Checked);

    laptop.remove_friend(person(BOB)).await.unwrap();
    has_friends(&phone, &[]).await;
    all_at_rest(&[&phone, &laptop]).await;
}

#[tokio::test]
async fn a_change_stops_travelling_between_three_devices_that_all_know_each_other() {
    const NOTHING_MORE: Duration = Duration::from_millis(300);
    let world = World::new("friend-spread-three");
    let (one, two, three) = (
        world.remembering(ALICE, "one").await,
        world.remembering(ALICE, "two").await,
        world.remembering(ALICE, "three").await,
    );
    let bob = world.device(BOB).await;
    meet_once(&one, &two).await;
    meet_once(&one, &three).await;
    meet_once(&two, &three).await;
    let all = [&one, &two, &three];
    all_at_rest(&all).await;
    for node in all {
        assert_eq!(node.registry.devices().nodes().len(), 2);
    }

    befriend(&one, &bob, "Bob", "Alice").await;
    for node in all {
        has_friends(node, &["Bob"]).await;
    }
    all_at_rest(&all).await;
    tokio::time::sleep(NOTHING_MORE).await;

    assert!(all.iter().all(|node| at_rest(node)));
    assert_eq!(one.syncer.friends.root(), two.syncer.friends.root());
    assert_eq!(one.syncer.friends.root(), three.syncer.friends.root());
}

#[tokio::test]
async fn a_change_reaches_a_device_that_never_met_its_maker_through_a_device_that_met_both() {
    let world = World::new("friend-spread-chain");
    let (one, two, three) = (
        world.remembering(ALICE, "one").await,
        world.remembering(ALICE, "two").await,
        world.remembering(ALICE, "three").await,
    );
    let bob = world.device(BOB).await;
    meet_once(&one, &two).await;
    meet_once(&two, &three).await;
    all_at_rest(&[&one, &two, &three]).await;

    befriend(&one, &bob, "Bob", "Alice").await;

    has_friends(&three, &["Bob"]).await;
}

#[tokio::test]
async fn a_revoked_device_leaves_the_file_of_own_devices_and_is_not_dialed() {
    const NOTHING_MORE: Duration = Duration::from_millis(300);
    let world = World::new("friend-spread-revoked");
    let (phone, laptop, tablet) = (
        world.remembering(ALICE, "phone").await,
        world.remembering(ALICE, "laptop").await,
        world.remembering(ALICE, "tablet").await,
    );
    let bob = world.device(BOB).await;
    meet_once(&phone, &laptop).await;
    meet_once(&phone, &tablet).await;
    all_at_rest(&[&phone, &laptop, &tablet]).await;
    let file = world.dir.file("phone.devices");
    let stored = || {
        std::fs::read(&file)
            .map(|bytes| crate::own_devices::from_bytes(&bytes).unwrap())
            .unwrap_or_default()
    };
    eventually("the phone did not write its two devices", || {
        stored().len() == 2
    })
    .await;

    let list = list_with(ALICE, &[], 1, &[tablet.id()]);
    assert!(phone.update_revocation_list(list).await.unwrap());
    eventually("the revoked device is still in the file", || {
        stored().iter().map(|met| met.node).collect::<Vec<_>>() == [laptop.id()]
    })
    .await;
    befriend(&phone, &bob, "Bob", "Alice").await;
    has_friends(&laptop, &["Bob"]).await;
    all_at_rest(&[&phone, &laptop]).await;
    tokio::time::sleep(NOTHING_MORE).await;

    assert!(tablet.friends().is_empty());
    assert_eq!(phone.registry.devices().nodes(), [laptop.id()]);
}

#[tokio::test]
async fn a_device_that_was_off_takes_the_change_when_it_starts_with_no_action_of_the_person() {
    let world = World::new("friend-spread-start");
    let (phone, laptop) = (
        world.remembering(ALICE, "phone").await,
        world.remembering(ALICE, "laptop").await,
    );
    let bob = world.device(BOB).await;
    meet_once(&laptop, &phone).await;
    all_at_rest(&[&phone, &laptop]).await;
    eventually("the laptop did not write the phone to its file", || {
        std::fs::read(world.dir.file("laptop.devices")).is_ok_and(|bytes| bytes.len() == 43)
    })
    .await;
    laptop.close().await;
    befriend(&phone, &bob, "Bob", "Alice").await;
    all_at_rest(&[&phone]).await;

    let laptop = world.remembering(ALICE, "laptop").await;

    has_friends(&laptop, &["Bob"]).await;
}

impl World {
    async fn remembering_with(&self, name: &str, proof: impl Fn(&Identity) -> DeviceProof) -> Node {
        let identity = Identity::load_or_create(&self.dir.file(&format!("{name}.key"))).unwrap();
        let setup = Setup {
            proof: Some(proof(&identity)),
            list: None,
            friends_dir: Some(self.dir.file(&format!("{name}.friends"))),
            devices_file: Some(self.dir.file(&format!("{name}.devices"))),
        };
        self.node(identity, setup).await
    }
}

fn knows(node: &Node, other: &Node) -> bool {
    node.registry.devices().nodes().contains(&other.id())
}

async fn all_online(probes: Vec<crate::probe::Probe>) {
    for probe in probes {
        assert!(
            matches!(probe.status(), ProbeStatus::Online { .. }),
            "{probe:?}"
        );
    }
}

#[tokio::test]
async fn two_devices_that_met_only_the_root_machine_bring_each_other_a_friend_after_one_check() {
    let world = World::new("friend-named");
    let (desk, one, two) = (
        world.remembering(ALICE, "desk").await,
        world.remembering(ALICE, "one").await,
        world.remembering(ALICE, "two").await,
    );
    let (bob, carol) = (world.device(BOB).await, world.device(CAROL).await);

    meet_once(&one, &desk).await;
    all_at_rest(&[&desk, &one]).await;
    let pairing = within(two.dial(desk.id())).await.unwrap();
    eventually("the second device did not hear of the first", || {
        knows(&two, &one)
    })
    .await;
    drop(pairing);
    all_at_rest(&[&desk, &one, &two]).await;
    assert!(!knows(&one, &two));
    assert_eq!(two.registry.devices().met_nodes(), [desk.id()]);

    all_online(within(desk.probe(&[one.id(), two.id()], LIMIT)).await).await;
    eventually("the first device did not hear of the second", || {
        knows(&one, &two)
    })
    .await;
    all_at_rest(&[&desk, &one, &two]).await;
    desk.close().await;

    befriend(&one, &bob, "Bob", "Alice").await;
    has_friends(&two, &["Bob"]).await;
    all_at_rest(&[&one, &two]).await;
    befriend(&two, &carol, "Carol", "Alice").await;
    eventually(
        "the friend of the second device did not reach the first",
        || names(&one).contains(&"Carol".to_string()),
    )
    .await;
    assert!(one.registry.devices().met_nodes().contains(&two.id()));
    assert!(two.registry.devices().met_nodes().contains(&one.id()));
}

#[tokio::test]
async fn a_device_gives_on_only_the_devices_that_it_met_itself() {
    let world = World::new("friend-named-once");
    let (desk, one, two, three) = (
        world.remembering(ALICE, "desk").await,
        world.remembering(ALICE, "one").await,
        world.remembering(ALICE, "two").await,
        world.remembering(ALICE, "three").await,
    );
    meet_once(&one, &desk).await;
    all_at_rest(&[&desk, &one]).await;
    let pairing = within(two.dial(desk.id())).await.unwrap();
    eventually("the second device did not hear of the first", || {
        knows(&two, &one)
    })
    .await;
    drop(pairing);
    all_at_rest(&[&desk, &one, &two]).await;

    all_online(within(three.probe(&[two.id()], LIMIT)).await).await;
    all_at_rest(&[&two, &three]).await;

    assert!(knows(&three, &two) && knows(&three, &desk));
    assert!(!knows(&three, &one));
    assert!(knows(&two, &three) && knows(&two, &one) && knows(&two, &desk));
}

#[tokio::test]
async fn a_device_with_the_limited_role_names_no_device_and_takes_none() {
    let world = World::new("friend-named-limited");
    let desk = world.remembering(ALICE, "desk").await;
    let phone = world.remembering(ALICE, "phone").await;
    let tablet = world
        .remembering_with("tablet", |identity| limited(ALICE, identity))
        .await;
    meet_once(&phone, &desk).await;
    all_at_rest(&[&desk, &phone]).await;
    assert!(knows(&desk, &phone));

    all_online(within(tablet.probe(&[desk.id()], LIMIT)).await).await;
    all_online(within(desk.probe(&[phone.id(), tablet.id()], LIMIT)).await).await;
    all_at_rest(&[&desk, &phone, &tablet]).await;

    assert_eq!(tablet.registry.devices().nodes(), [desk.id()]);
    assert!(knows(&desk, &tablet));
    assert!(knows(&phone, &tablet));
    assert!(tablet.syncer.devices_for(Source::FullRole).is_empty());
    assert!(desk.syncer.devices_for(Source::LimitedRole).is_empty());
    tablet
        .syncer
        .hear_devices(Source::FullRole, vec![phone.id()])
        .await;
    desk.syncer
        .hear_devices(Source::LimitedRole, vec![Identity::generate().id()])
        .await;
    assert_eq!(tablet.registry.devices().nodes(), [desk.id()]);
    assert_eq!(desk.registry.devices().nodes().len(), 2);
}

#[tokio::test]
async fn a_device_on_the_revocation_list_is_not_taken_from_another_device_and_not_named() {
    let world = World::new("friend-named-revoked");
    let (desk, phone, laptop) = (
        world.remembering(ALICE, "desk").await,
        world.remembering(ALICE, "phone").await,
        world.remembering(ALICE, "laptop").await,
    );
    let stranger = Identity::generate().id();
    meet_once(&phone, &desk).await;
    meet_once(&laptop, &desk).await;
    all_at_rest(&[&desk, &phone, &laptop]).await;
    assert_eq!(desk.syncer.devices_for(Source::FullRole).len(), 2);

    let list = list_with(ALICE, &[], 1, &[laptop.id(), stranger]);
    assert!(desk.update_revocation_list(list).await.unwrap());
    desk.syncer
        .hear_devices(Source::FullRole, vec![stranger, laptop.id(), desk.id()])
        .await;

    assert_eq!(desk.syncer.devices_for(Source::FullRole), [phone.id()]);
    assert_eq!(desk.registry.devices().nodes(), [phone.id()]);
}

#[tokio::test]
async fn a_node_with_a_file_of_a_friend_of_version_1_starts_and_has_no_friend_from_it() {
    let world = World::new("friend-old-version");
    let phone = world.remembering(ALICE, "phone").await;
    let bob = world.device(BOB).await;
    befriend(&phone, &bob, "Bob", "Alice").await;
    all_at_rest(&[&phone]).await;
    phone.close().await;
    let file = world
        .dir
        .file("phone.friends")
        .join(format!("{}.friend", person(BOB)));
    let mut bytes = std::fs::read(&file).unwrap();
    assert_eq!(bytes[0], 0x02);
    bytes[0] = 0x01;
    std::fs::write(&file, &bytes).unwrap();

    let phone = world.remembering(ALICE, "phone").await;
    let mut events = phone.events();

    assert!(phone.friends().is_empty());
    let skipped = within(async {
        loop {
            if let Some(NetEvent::FriendFileSkipped { path, reason }) = events.next().await {
                return (path, reason);
            }
        }
    })
    .await;
    assert_eq!(skipped.0, file);
    assert_eq!(
        skipped.1,
        "the version of the record of a friend is not known"
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[tokio::test]
async fn a_device_that_was_reset_and_paired_to_another_person_starts_with_no_friend() {
    let world = World::new("friend-reset");
    let locations = crate::Locations {
        key_file: world.dir.file("node.key"),
        root_dir: world.dir.file("root"),
    };
    let start = |person: u8| {
        let identity = Identity::load_or_create(&locations.key_file).unwrap();
        let setup = Setup {
            proof: Some(proof_of(person, identity.id())),
            list: None,
            friends_dir: Some(locations.friends_dir()),
            devices_file: Some(locations.devices_file()),
        };
        world.node(identity, setup)
    };
    let (device, bob) = (start(ALICE).await, world.device(BOB).await);
    befriend(&device, &bob, "Bob", "Alice").await;
    all_at_rest(&[&device]).await;
    let old = device.id();
    device.close().await;
    assert_eq!(
        std::fs::read_dir(locations.friends_dir()).unwrap().count(),
        2
    );

    locations.reset_device().unwrap();
    assert!(!locations.friends_dir().exists());
    assert!(!locations.devices_file().exists());

    let device = start(CAROL).await;
    let mut events = device.events();
    assert_ne!(device.id(), old);
    assert!(device.friends().is_empty());
    let first = within(events.next()).await;
    assert!(
        !matches!(first, Some(NetEvent::FriendFileSkipped { .. })),
        "{first:?}"
    );
}
