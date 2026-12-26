use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::SecretKey;

use super::{
    ALPN, BAD_REQUEST, DEVICE_REVOKED, ENDED, MAX_DEVICE_PROOF, MAX_REPLY, NO_INVITE, NOT_ISSUED,
    PairCode, PairFailure, REJECTED, Reply, Role, WRONG_SECRET, encode_reply, encode_request,
    pair_code, pair_proof, parse_reply, parse_request, refusal,
};
use crate::{
    config::{Discovery, LocalDirectory, NodeConfig},
    device_cert::{DeviceActions, DeviceCert, DeviceName, DeviceRole},
    device_proof::{DeviceProof, testing::proof_of},
    error::{Error, Result},
    event::{ConnectionFailure, Events, NetEvent},
    fs::testing::TempDir,
    id::NodeId,
    identity::Identity,
    invite::Invite,
    node::{Node, bind_local},
    person::{InceptionRecord, PersonId},
    root::RootKey,
    rotation::KeyLog,
};

const ALICE: u8 = 1;
const BOB: u8 = 5;
const SECRET: [u8; 18] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11,
];
const GOLDEN_PROOF: &str = "19977f7c11e4c87875b24aef120a2ac72bf38f8ca686c198740e4bc596cc8d1a";
const GOLDEN_ISSUER_PROOF: &str =
    "7cb708cdff997b0be69f67b88dbea8a12ddc4c53540965920105931b6e280b25";
const GOLDEN_CODE: &str = "120054";

fn key(seed: u8) -> NodeId {
    NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn name(text: &str) -> DeviceName {
    text.parse().unwrap()
}

fn person(seed: u8) -> PersonId {
    proof_of(seed, key(9)).log().person_id()
}

fn issued(person: u8, node: NodeId, role: DeviceRole, name: DeviceName) -> DeviceProof {
    let root = RootKey::from_seed([person; 32]);
    let next = RootKey::from_seed([person.wrapping_add(2); 32]);
    let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
    let cert = DeviceCert::issue(&root, &record, node, role, name, 1_765_000_000).unwrap();
    DeviceProof::new(record, cert)
}

fn issuer(
    person: u8,
    token: &Arc<()>,
) -> impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static {
    let token = token.clone();
    move |node, role, name| {
        let _held = &token;
        Ok(issued(person, node, role, name))
    }
}

fn any_device(_: NodeId) -> Result<()> {
    Ok(())
}

fn no_record(_: &DeviceProof) -> Result<()> {
    Ok(())
}

fn copy(hosting: &super::Hosting) -> Invite {
    Invite::with_secret(hosting.invite().root(), *hosting.invite().secret())
}

async fn node(directory: &LocalDirectory, person: Option<u8>) -> Node {
    let identity = Identity::generate();
    let proof = person.map(|seed| proof_of(seed, identity.id()));
    Node::bind(NodeConfig {
        identity,
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof,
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
    .unwrap()
}

async fn pair() -> (Node, Node) {
    let directory = LocalDirectory::new();
    (
        node(&directory, Some(ALICE)).await,
        node(&directory, None).await,
    )
}

async fn pair_events(events: &mut Events, count: usize) -> Vec<NetEvent> {
    let mut seen = Vec::new();
    while seen.len() < count {
        let event = tokio::time::timeout(Duration::from_secs(8), events.next())
            .await
            .expect("no event within 8 s")
            .expect("the node closed");
        if matches!(
            event,
            NetEvent::PairRequested { .. } | NetEvent::Paired { .. } | NetEvent::PairFailed { .. }
        ) {
            seen.push(event);
        }
    }
    seen
}

async fn released(token: &Arc<()>) {
    let waiting = async {
        while Arc::strong_count(token) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the issuer is still alive");
}

fn refused(error: &Error, code: u8) {
    assert!(
        matches!(error, Error::PairRefused(reason) if *reason == refusal(code)),
        "{error}"
    );
}

fn failed(error: &Error, wanted: PairFailure) {
    assert!(
        matches!(error, Error::PairFailed(reason) if *reason == wanted),
        "{error}"
    );
}

const REASONS: [PairFailure; 26] = [
    PairFailure::NoInvite,
    PairFailure::WrongSecret,
    PairFailure::Rejected,
    PairFailure::Ended,
    PairFailure::BadRequest,
    PairFailure::NotIssued,
    PairFailure::DeviceRevoked,
    PairFailure::UnknownRefusal,
    PairFailure::Expired,
    PairFailure::HasProof,
    PairFailure::NoOwnProof,
    PairFailure::AlreadyHosting,
    PairFailure::NotWaiting,
    PairFailure::NoConnection,
    PairFailure::Closed,
    PairFailure::NoRequest,
    PairFailure::NoAnswer,
    PairFailure::BadAnswer,
    PairFailure::NotAProof,
    PairFailure::NotValid,
    PairFailure::RootForeign,
    PairFailure::NewForeign,
    PairFailure::TwoPersons,
    PairFailure::NotChecked,
    PairFailure::NotConfirmed,
    PairFailure::NotRecorded,
];

#[test]
fn each_failure_has_whole_sentences_for_both_sides_without_a_command() {
    for reason in REASONS {
        for side in [super::PairSide::Root, super::PairSide::Device] {
            let text = reason.explain(side);

            assert!(text.ends_with('.'), "{text}");
            assert!(text.starts_with(char::is_uppercase), "{text}");
            assert!(!text.contains('`') && !text.contains("net pair"), "{text}");
            assert!(!text.contains("  "), "{text}");
        }
    }
}

#[test]
fn the_root_machine_and_the_new_device_read_the_same_failure_in_their_own_words() {
    use super::PairSide::{Device, Root};

    assert_eq!(
        PairFailure::WrongSecret.explain(Root),
        "Someone used a wrong code. The invite is cancelled."
    );
    assert_eq!(
        PairFailure::WrongSecret.explain(Device),
        "The root machine did not accept the invite: its secret is wrong. \
             That invite is now cancelled."
    );
    assert_eq!(
        PairFailure::Rejected.explain(Root),
        "The device was not added."
    );
    assert_eq!(
        PairFailure::Rejected.explain(Device),
        "The person on the root machine did not approve this device."
    );
    assert_eq!(
        PairFailure::DeviceRevoked.explain(Device),
        "This device is revoked, so it cannot join the person again."
    );
    assert_eq!(
        PairFailure::Expired.explain(Root),
        "No device used the invite in 10 minutes."
    );
    assert_eq!(super::LIFETIME, Duration::from_secs(600));
    assert_eq!(Invite::LIFETIME, super::LIFETIME);
    for reason in [PairFailure::NoInvite, PairFailure::NotWaiting] {
        assert_eq!(
            reason.explain(Device),
            "The root machine is not waiting for an invite. It may have been used or have \
                 expired."
        );
    }
    for reason in [PairFailure::Closed, PairFailure::NoRequest] {
        assert_eq!(
            reason.explain(Root),
            "The new device went away before the pairing ended. The device was not added."
        );
    }
    assert_eq!(
        PairFailure::NotValid.explain(Device),
        "The root machine sent a device proof that this device does not accept: the root \
             machine sent a device proof that is not valid. Nothing was stored."
    );
    assert_eq!(
        PairFailure::BadRequest.explain(Root),
        "The device was not added: the request is not well formed."
    );
    assert_eq!(
        PairFailure::Expired.explain(Device),
        "Pairing failed: the invite was not used in time."
    );
}

#[test]
fn the_golden_proof_and_code_are_fixed() {
    let (device, issuer) = (key(4), key(5));

    assert_eq!(
        hex(device.as_bytes()),
        "ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c"
    );
    assert_eq!(
        hex(&pair_proof(Role::Device, &SECRET, device, issuer)),
        GOLDEN_PROOF
    );
    assert_eq!(
        hex(&pair_proof(Role::Issuer, &SECRET, device, issuer)),
        GOLDEN_ISSUER_PROOF
    );
    assert_eq!(pair_code(&SECRET, device, issuer).to_string(), GOLDEN_CODE);
    assert_eq!(
        hex(issuer.as_bytes()),
        "6e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1"
    );
}

#[test]
fn a_proof_depends_on_the_role_the_secret_and_both_nodes() {
    let proof = pair_proof(Role::Device, &SECRET, key(4), key(5));
    let mut other = SECRET;
    other[17] ^= 1;

    assert_ne!(proof, pair_proof(Role::Issuer, &SECRET, key(4), key(5)));
    assert_ne!(proof, pair_proof(Role::Device, &other, key(4), key(5)));
    assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(5), key(4)));
    assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(6), key(5)));
    assert_ne!(proof, pair_proof(Role::Device, &SECRET, key(4), key(6)));
}

#[test]
fn a_code_depends_on_the_secret_and_both_nodes_and_is_not_the_proof() {
    let code = pair_code(&SECRET, key(4), key(5));
    let mut other = SECRET;
    other[0] ^= 1;

    assert_eq!(code, pair_code(&SECRET, key(4), key(5)));
    assert_ne!(code, pair_code(&other, key(4), key(5)));
    assert_ne!(code, pair_code(&SECRET, key(5), key(4)));
    assert_ne!(code, pair_code(&SECRET, key(6), key(5)));
    assert_ne!(code, pair_code(&SECRET, key(4), key(6)));
}

#[test]
fn a_code_is_shown_as_6_digits_with_leading_zeros() {
    assert_eq!(PairCode(0).to_string(), "000000");
    assert_eq!(PairCode(42).to_string(), "000042");
    assert_eq!(PairCode(999_999).to_string(), "999999");
    for seed in 0..50u8 {
        let code = pair_code(&[seed; 18], key(4), key(5));
        assert!(code.0 < 1_000_000);
        assert_eq!(code.to_string().len(), 6);
    }
}

#[test]
fn a_recovery_request_is_the_version_the_type_and_the_proof() {
    use super::{SECRET_LENGTH, Wanted, encode_recover, parse_wanted, session};

    let bytes = encode_recover(&[7; 32]);
    assert_eq!(bytes[..2], [0x01, 0x04]);
    assert_eq!(bytes[2..], [7; 32]);
    assert!(matches!(parse_wanted(&bytes), Some(Wanted::Recover(proof)) if proof == [7; 32]));
    assert!(parse_wanted(&bytes[..33]).is_none());
    assert!(parse_wanted(&[&bytes[..], &[0]].concat()).is_none());
    let pairing = encode_request(&[7; 32], &name("tablet"));
    assert!(matches!(parse_wanted(&pairing), Some(Wanted::Pair(_))));

    let (secret, device, helper) = ([3; SECRET_LENGTH], key(1), key(2));
    let recoverer = pair_proof(Role::Recoverer, &secret, device, helper);
    assert_ne!(recoverer, pair_proof(Role::Device, &secret, device, helper));
    assert_ne!(recoverer, pair_proof(Role::Issuer, &secret, device, helper));
    let bound = session(&secret, device, helper);
    assert_ne!(bound, session(&[4; SECRET_LENGTH], device, helper));
    assert_ne!(bound, session(&secret, helper, device));
    assert_ne!(bound, recoverer);
    assert_ne!(
        bound,
        super::hash(super::PAIR_CODE, &super::parties(&secret, device, helper))
    );
}

#[test]
fn a_request_is_the_version_the_type_the_proof_and_the_name() {
    let bytes = encode_request(&[7; 32], &name("tablet"));

    assert_eq!(bytes[..2], [0x01, 0x01]);
    assert_eq!(bytes[2..34], [7; 32]);
    assert_eq!(bytes[34], 6);
    assert_eq!(bytes[35..], *b"tablet");
    let request = parse_request(&bytes).unwrap();
    assert_eq!(request.proof, [7; 32]);
    assert_eq!(request.name, name("tablet"));

    let empty = parse_request(&encode_request(&[7; 32], &name(""))).unwrap();
    assert_eq!(empty.name, name(""));
    let longest = "x".repeat(64);
    let bytes = encode_request(&[7; 32], &name(&longest));
    assert_eq!(bytes.len(), 99);
    assert_eq!(parse_request(&bytes).unwrap().name, name(&longest));
}

#[test]
fn a_request_that_is_not_well_formed_does_not_parse() {
    let good = encode_request(&[7; 32], &name("tablet"));
    let with = |index: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[index] = byte;
        bytes
    };
    let control = [&good[..34], &[1, 0x1b][..]].concat();
    let not_utf8 = [&good[..34], &[1, 0xff][..]].concat();
    let too_long = [&good[..34], &[65][..], &[b'x'; 65][..]].concat();

    for bytes in [
        Vec::new(),
        good[..1].to_vec(),
        good[..34].to_vec(),
        good[..good.len() - 1].to_vec(),
        [&good[..], &[0][..]].concat(),
        with(0, 0x02),
        with(1, 0x02),
        with(34, 5),
        with(34, 7),
        control,
        not_utf8,
        too_long,
    ] {
        assert!(parse_request(&bytes).is_none(), "{bytes:?}");
    }
}

#[test]
fn a_reply_survives_its_bytes() {
    let issued = Reply::Issued {
        root: vec![1, 2, 3],
        new: vec![4, 5],
        relays: None,
    };
    let largest = Reply::Issued {
        root: vec![9; MAX_DEVICE_PROOF],
        new: Vec::new(),
        relays: None,
    };

    assert_eq!(
        encode_reply(&issued).unwrap(),
        [0x01, 0x02, 0, 0, 0, 3, 1, 2, 3, 0, 0, 0, 2, 4, 5]
    );
    assert_eq!(encode_reply(&Reply::Refused(3)).unwrap(), [0x01, 0x03, 3]);
    assert_eq!(
        encode_reply(&Reply::Kit(vec![8, 9])).unwrap(),
        [0x01, 0x05, 8, 9]
    );
    let kit = Reply::Kit(vec![7; 40]);
    let with_relays = Reply::Issued {
        root: vec![1],
        new: vec![2],
        relays: Some(vec![0, 0, 0]),
    };
    assert_eq!(
        encode_reply(&with_relays).unwrap(),
        [
            0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x07, 0, 0, 0
        ]
    );
    let fullest = Reply::Issued {
        root: vec![9; MAX_DEVICE_PROOF],
        new: vec![9; MAX_DEVICE_PROOF],
        relays: Some(vec![5; super::relays::LIMIT]),
    };
    assert_eq!(encode_reply(&fullest).unwrap().len(), MAX_REPLY);
    for reply in [
        issued,
        largest,
        kit,
        with_relays,
        fullest,
        Reply::Refused(0),
        Reply::Refused(255),
    ] {
        assert_eq!(parse_reply(&encode_reply(&reply).unwrap()), Some(reply));
    }

    let too_many = [0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x07];
    let too_many = [&too_many[..], &vec![5; super::relays::LIMIT + 1]].concat();
    assert_eq!(parse_reply(&too_many), None);
    let other_message = [0x01, 0x02, 0, 0, 0, 1, 1, 0, 0, 0, 1, 2, 0x01, 0x08, 0];
    assert_eq!(parse_reply(&other_message), None);
    assert_eq!([super::STORED, super::RELAYS], [0x06, 0x07]);
}

#[test]
fn a_reply_that_is_not_well_formed_does_not_parse() {
    let too_large = [
        &[0x01, 0x02][..],
        &(MAX_DEVICE_PROOF as u32 + 1).to_be_bytes(),
        &vec![0; MAX_DEVICE_PROOF + 1],
        &[0, 0, 0, 0],
    ]
    .concat();

    for bytes in [
        &[][..],
        &[0x01],
        &[0x01, 0x03],
        &[0x01, 0x03, 1, 0],
        &[0x02, 0x03, 1],
        &[0x01, 0x01, 1],
        &[0x01, 0x04, 1],
        &[0x01, 0x02],
        &[0x01, 0x02, 0, 0, 0, 1, 7],
        &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0],
        &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0, 2, 8],
        &[0x01, 0x02, 0, 0, 0, 1, 7, 0, 0, 0, 1, 8, 0],
        &too_large,
    ] {
        assert_eq!(parse_reply(bytes), None, "{bytes:?}");
    }
}

#[test]
fn every_refusal_code_has_its_own_reason_and_text() {
    let reasons: Vec<PairFailure> = (0..=10u8).map(refusal).collect();

    assert_eq!(reasons[0], PairFailure::UnknownRefusal);
    assert_eq!(
        reasons[8..],
        [
            PairFailure::SamePerson,
            PairFailure::LimitedRole,
            PairFailure::UnknownRefusal
        ]
    );
    assert_eq!(
        PairFailure::DeviceRevoked.to_string(),
        "the device is revoked"
    );
    assert_eq!(
        reasons[1..8],
        [
            PairFailure::NoInvite,
            PairFailure::WrongSecret,
            PairFailure::Rejected,
            PairFailure::Ended,
            PairFailure::BadRequest,
            PairFailure::NotIssued,
            PairFailure::DeviceRevoked,
        ]
    );
    assert_eq!(
        [
            NO_INVITE,
            WRONG_SECRET,
            REJECTED,
            ENDED,
            BAD_REQUEST,
            NOT_ISSUED,
            DEVICE_REVOKED
        ],
        [1, 2, 3, 4, 5, 6, 7]
    );
}

#[test]
fn every_reason_has_its_own_text() {
    let all = [
        PairFailure::NoInvite,
        PairFailure::WrongSecret,
        PairFailure::Rejected,
        PairFailure::Ended,
        PairFailure::BadRequest,
        PairFailure::NotIssued,
        PairFailure::UnknownRefusal,
        PairFailure::Expired,
        PairFailure::HasProof,
        PairFailure::NoOwnProof,
        PairFailure::AlreadyHosting,
        PairFailure::NotWaiting,
        PairFailure::NoConnection,
        PairFailure::Closed,
        PairFailure::NoRequest,
        PairFailure::NoAnswer,
        PairFailure::BadAnswer,
        PairFailure::NotAProof,
        PairFailure::NotValid,
        PairFailure::RootForeign,
        PairFailure::NewForeign,
        PairFailure::TwoPersons,
        PairFailure::NotChecked,
        PairFailure::NotConfirmed,
        PairFailure::NotRecorded,
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();

    for text in &texts {
        assert!(text.len() > 10, "{text}");
        assert_eq!(
            texts.iter().filter(|other| *other == text).count(),
            1,
            "{text}"
        );
    }
    assert_eq!(
        PairFailure::WrongSecret.to_string(),
        "the secret of the invite is wrong; the invite is cancelled"
    );
    assert_eq!(
        Error::PairRefused(PairFailure::Rejected).to_string(),
        "the root machine refused: the person rejected the device"
    );
}

#[tokio::test]
async fn a_new_device_joins_and_both_sides_see_one_code() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let limited = DeviceRole::Limited(DeviceActions::none());
    let mut hosting = root
        .host_invite(
            limited.clone(),
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);
    assert_eq!(hosting.invite().root(), root.id());
    let shown = Mutex::new(None);

    let joining = joiner.join(&invite, name("tablet"), |code| {
        *shown.lock().unwrap() = Some(code);
    });
    let approving = async {
        let request = hosting.request().await.unwrap();
        let seen = (request.peer(), request.name().clone(), request.code());
        request.approve(name("kitchen tablet"));
        seen
    };
    let (proof, (peer, proposed, code)) = tokio::join!(joining, approving);
    let proof = proof.unwrap();

    assert_eq!(peer, joiner.id());
    assert_eq!(proposed, name("tablet"));
    assert_eq!(shown.lock().unwrap().unwrap(), code);
    proof.verify().unwrap();
    assert_eq!(proof.cert().node(), joiner.id());
    assert_eq!(proof.cert().person_id(), person(ALICE));
    assert_eq!(
        proof.cert().person_id(),
        root.proof().unwrap().cert().person_id()
    );
    assert_eq!(*proof.cert().role(), limited);
    assert_eq!(*proof.cert().name(), name("kitchen tablet"));
    assert_eq!(
        pair_events(&mut events, 2).await,
        [
            NetEvent::PairRequested {
                peer,
                name: name("tablet"),
                code,
            },
            NetEvent::Paired {
                peer,
                name: name("kitchen tablet"),
            },
        ]
    );
    assert_eq!(hosting.request().await.unwrap_err(), PairFailure::NoInvite);
    released(&token).await;
}

type Recorded = Arc<Mutex<Vec<DeviceProof>>>;

fn recorder() -> (
    Recorded,
    impl Fn(&DeviceProof) -> Result<()> + Send + Sync + 'static,
) {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let record = {
        let recorded = recorded.clone();
        move |proof: &DeviceProof| {
            recorded.lock().unwrap().push(proof.clone());
            Ok(())
        }
    };
    (recorded, record)
}

async fn node_with_proof_file(directory: &LocalDirectory, file: std::path::PathBuf) -> Node {
    Node::bind(NodeConfig {
        identity: Identity::generate(),
        discovery: Discovery::Local(directory.clone()),
        port: None,
        proof: None,
        revocation: None,
        revocation_file: None,
        proof_file: Some(file),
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

#[tokio::test]
async fn the_device_stores_its_proof_and_confirms_before_the_root_machine_records_it() {
    let directory = LocalDirectory::new();
    let dir = TempDir::new("pair-stored");
    let file = dir.file("node.proof");
    let root = node(&directory, Some(ALICE)).await;
    let joiner = node_with_proof_file(&directory, file.clone()).await;
    let mut events = root.events();
    let token = Arc::new(());
    let stored_then = Arc::new(Mutex::new(Vec::new()));
    let record = {
        let (stored_then, file) = (stored_then.clone(), file.clone());
        move |proof: &DeviceProof| {
            let stored = DeviceProof::load(&file).ok();
            stored_then
                .lock()
                .unwrap()
                .push(stored.as_ref() == Some(proof));
            Ok(())
        }
    };
    let mut hosting = root
        .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    let proof = joined.unwrap();
    assert_eq!(DeviceProof::load(&file).unwrap(), proof);
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::Paired {
            peer: joiner.id(),
            name: name("tablet"),
        }
    );
    assert_eq!(*stored_then.lock().unwrap(), [true]);
}

#[tokio::test]
async fn a_device_that_leaves_before_it_confirms_is_not_recorded() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let (recorded, record) = recorder();
    let mut hosting = root
        .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
        .unwrap();
    let invite = copy(&hosting);
    let proof = pair_proof(Role::Device, invite.secret(), joiner.id(), root.id());

    let leaving = async {
        let conn = joiner
            .endpoint()
            .connect(root.id().endpoint_id(), ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_request(&proof, &name("tablet")))
            .await
            .unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(MAX_REPLY).await.unwrap();
        conn.close(0u32.into(), b"gone");
        reply
    };
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (reply, ()) = tokio::join!(leaving, approving);

    assert!(matches!(
        parse_reply(&reply),
        Some(Reply::Issued { relays: None, .. })
    ));
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::NotConfirmed,
        }
    );
    assert!(recorded.lock().unwrap().is_empty());
    released(&token).await;
}

#[tokio::test]
async fn a_device_that_cannot_store_its_proof_does_not_confirm_and_is_not_recorded() {
    let directory = LocalDirectory::new();
    let dir = TempDir::new("pair-not-stored");
    let file = dir.file("missing").join("node.proof");
    let root = node(&directory, Some(ALICE)).await;
    let joiner = node_with_proof_file(&directory, file.clone()).await;
    let mut events = root.events();
    let token = Arc::new(());
    let (recorded, record) = recorder();
    let mut hosting = root
        .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), record)
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    let error = joined.unwrap_err();
    assert!(matches!(error, Error::WriteFile { .. }), "{error}");
    assert!(!file.exists());
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::NotConfirmed,
        }
    );
    assert!(recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_confirmed_device_that_cannot_be_recorded_is_reported_as_not_recorded() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(DeviceRole::Full, any_device, issuer(ALICE, &token), |_| {
            Err(Error::DevicesFull)
        })
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    joined.unwrap();
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::NotRecorded,
        }
    );
}

#[test]
fn the_messages_have_fixed_limits() {
    assert_eq!(super::MAX_REQUEST, 99);
    assert_eq!(super::relays::LIMIT, 9963);
    assert_eq!(
        super::MAX_REPLY,
        2 + 4 + 128 * 1024 + 4 + 128 * 1024 + 2 + 9963
    );
}

#[tokio::test]
async fn the_debug_text_of_a_hosted_invite_holds_no_secret() {
    let (root, _joiner) = pair().await;
    let token = Arc::new(());
    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let text = hosting.invite().to_text().replace('-', "");

    let debug = format!("{hosting:?}");

    assert!(debug.contains("Pairing"), "{debug}");
    assert!(debug.contains(&root.id().to_string()), "{debug}");
    assert!(!debug.contains(&text[60..80]), "{debug}");
    assert!(!debug.contains("secret"), "{debug}");
}

#[tokio::test]
async fn an_old_invite_that_is_dropped_does_not_end_a_new_one() {
    let (root, joiner) = pair().await;
    let token = Arc::new(());
    let old = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let mut guess = *old.invite().secret();
    guess[0] ^= 1;
    let wrong = Invite::with_secret(root.id(), guess);
    joiner
        .join(&wrong, name("tablet"), |_| {})
        .await
        .unwrap_err();

    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);
    drop(old);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);
    joined.unwrap();
}

#[tokio::test]
async fn a_rejected_device_gets_no_proof() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let rejecting = async { hosting.request().await.unwrap().reject() };
    let (joined, ()) = tokio::join!(joining, rejecting);

    refused(&joined.unwrap_err(), REJECTED);
    let seen = pair_events(&mut events, 2).await;
    assert!(
        matches!(seen[0], NetEvent::PairRequested { .. }),
        "{seen:?}"
    );
    assert_eq!(
        seen[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::Rejected,
        }
    );
    released(&token).await;
}

#[tokio::test]
async fn a_dropped_request_rejects_the_device() {
    let (root, joiner) = pair().await;
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let dropping = async { drop(hosting.request().await.unwrap()) };
    let (joined, ()) = tokio::join!(joining, dropping);

    refused(&joined.unwrap_err(), REJECTED);
    released(&token).await;
}

#[tokio::test]
async fn a_wrong_secret_cancels_the_invite_also_for_the_right_secret() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);
    let mut guess = *hosting.invite().secret();
    guess[0] ^= 1;
    let wrong = Invite::with_secret(root.id(), guess);

    let error = joiner
        .join(&wrong, name("tablet"), |_| {})
        .await
        .unwrap_err();

    refused(&error, WRONG_SECRET);
    assert_eq!(
        pair_events(&mut events, 1).await,
        [NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::WrongSecret,
        }]
    );
    assert_eq!(
        hosting.request().await.unwrap_err(),
        PairFailure::WrongSecret
    );
    released(&token).await;

    let started = Instant::now();
    let error = joiner
        .join(&invite, name("tablet"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::NotWaiting);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn an_invite_is_good_for_one_device() {
    let directory = LocalDirectory::new();
    let root = node(&directory, Some(ALICE)).await;
    let (first, second) = (node(&directory, None).await, node(&directory, None).await);
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);

    let joining = first.join(&invite, name("first"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("first")) };
    let (joined, ()) = tokio::join!(joining, approving);
    joined.unwrap();

    let error = second
        .join(&invite, name("second"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::NotWaiting);
    released(&token).await;
}

#[tokio::test]
async fn an_invite_past_its_lifetime_is_not_accepted() {
    let (root, joiner) = pair().await;
    let token = Arc::new(());
    let mut hosting = root
        .host_invite_for(
            Duration::from_millis(100),
            DeviceRole::Full,
            issuer(ALICE, &token),
        )
        .unwrap();
    let invite = copy(&hosting);

    assert_eq!(hosting.request().await.unwrap_err(), PairFailure::Expired);
    released(&token).await;
    let error = joiner
        .join(&invite, name("tablet"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::NotWaiting);
}

#[tokio::test]
async fn an_invite_that_ends_while_the_person_thinks_is_refused() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite_for(
            Duration::from_millis(500),
            DeviceRole::Full,
            issuer(ALICE, &token),
        )
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let thinking = async {
        let request = hosting.request().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        request.approve(name("tablet"));
    };
    let (joined, ()) = tokio::join!(joining, thinking);

    refused(&joined.unwrap_err(), ENDED);
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::Ended,
        }
    );
    released(&token).await;
}

#[tokio::test]
async fn a_device_with_a_proof_does_not_join_and_does_not_dial() {
    let directory = LocalDirectory::new();
    let owned = node(&directory, Some(BOB)).await;
    let nowhere = Invite::generate(key(9)).unwrap();
    let started = Instant::now();

    let error = owned
        .join(&nowhere, name("tablet"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::HasProof);
    assert_eq!(
        error.to_string(),
        "pairing failed: this device already has a device proof"
    );
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn a_node_without_a_proof_cannot_host_and_a_node_hosts_one_invite() {
    let (root, plain) = pair().await;
    let token = Arc::new(());

    let error = plain
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap_err();
    failed(&error, PairFailure::NoOwnProof);
    assert_eq!(Arc::strong_count(&token), 1);

    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let error = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap_err();
    failed(&error, PairFailure::AlreadyHosting);
    assert_eq!(Arc::strong_count(&token), 2);

    drop(hosting);
    assert_eq!(Arc::strong_count(&token), 1);
    root.host_invite(
        DeviceRole::Full,
        any_device,
        issuer(ALICE, &token),
        no_record,
    )
    .unwrap();
}

#[tokio::test]
async fn a_root_machine_that_is_not_reached_is_not_called_one_that_does_not_wait() {
    let (_, joiner) = pair().await;
    let invite = Invite::generate(key(77)).unwrap();

    let error = joiner
        .join(&invite, name("tablet"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::NoConnection);
}

#[tokio::test]
async fn the_pairing_protocol_is_refused_when_no_invite_is_hosted() {
    let (root, joiner) = pair().await;
    let token = Arc::new(());
    let invite = Invite::generate(root.id()).unwrap();
    let started = Instant::now();

    let error = joiner
        .join(&invite, name("tablet"), |_| {})
        .await
        .unwrap_err();

    failed(&error, PairFailure::NotWaiting);
    assert!(started.elapsed() < Duration::from_secs(5));
    let mut events = root.events();
    let refused = loop {
        let event = tokio::time::timeout(Duration::from_secs(8), events.next())
            .await
            .expect("no event within 8 s")
            .expect("the node closed");
        if let NetEvent::ConnectionFailed { failure, reason } = event {
            break (failure, reason);
        }
    };
    assert_eq!(refused.0, ConnectionFailure::NoProtocol);
    assert!(refused.1.contains("error 120"), "{}", refused.1);

    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    joiner
        .endpoint()
        .connect(root.id().endpoint_id(), ALPN)
        .await
        .unwrap();
    drop(hosting);
    assert!(
        joiner
            .endpoint()
            .connect(root.id().endpoint_id(), ALPN)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_hello_works_while_a_node_hosts_an_invite_and_after() {
    let directory = LocalDirectory::new();
    let root = node(&directory, Some(ALICE)).await;
    let device = node(&directory, Some(ALICE)).await;
    let token = Arc::new(());

    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    device.dial(root.id()).await.unwrap().ping().await.unwrap();
    drop(hosting);
    device.dial(root.id()).await.unwrap().ping().await.unwrap();
}

#[tokio::test]
async fn a_connection_without_a_good_request_does_not_cancel_the_invite() {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);

    for junk in [&b"hello"[..], &[0x01, 0x01, 7, 7], &[]] {
        let conn = joiner
            .endpoint()
            .connect(root.id().endpoint_id(), ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(junk).await.unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(64).await.unwrap();
        assert_eq!(parse_reply(&reply), Some(Reply::Refused(BAD_REQUEST)));
    }
    assert_eq!(
        pair_events(&mut events, 3).await[2],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::BadRequest,
        }
    );

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);
    joined.unwrap();
}

#[tokio::test]
async fn the_issuer_is_dropped_when_the_invite_ends_in_any_way() {
    let (root, _joiner) = pair().await;
    let token = Arc::new(());

    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    assert_eq!(Arc::strong_count(&token), 2);
    drop(hosting);
    assert_eq!(Arc::strong_count(&token), 1);

    let hosting = root
        .host_invite_for(
            Duration::from_millis(50),
            DeviceRole::Full,
            issuer(ALICE, &token),
        )
        .unwrap();
    released(&token).await;
    drop(hosting);

    let hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            issuer(ALICE, &token),
            no_record,
        )
        .unwrap();
    root.close().await;
    assert_eq!(Arc::strong_count(&token), 1);
    drop(hosting);
}

async fn turned_away(admit: impl Fn(NodeId) -> Result<()> + Send + Sync + 'static, code: u8) {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let token = Arc::new(());
    let mut hosting = root
        .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token), no_record)
        .unwrap();
    let invite = copy(&hosting);

    let error = joiner
        .join(&invite, name("tablet"), |_| {})
        .await
        .unwrap_err();

    refused(&error, code);
    assert_eq!(hosting.request().await.unwrap_err(), refusal(code));
    released(&token).await;
    let peer = joiner.id();
    root.close().await;
    let mut seen = Vec::new();
    while let Some(event) = events.next().await {
        if matches!(
            event,
            NetEvent::PairRequested { .. } | NetEvent::Paired { .. } | NetEvent::PairFailed { .. }
        ) {
            seen.push(event);
        }
    }
    assert_eq!(
        seen,
        [NetEvent::PairFailed {
            peer,
            reason: refusal(code)
        }]
    );
}

#[tokio::test]
async fn a_revoked_device_is_refused_before_the_person_is_asked() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();

    turned_away(
        move |node| {
            seen.lock().unwrap().push(node);
            Err(Error::DeviceIsRevoked { node })
        },
        DEVICE_REVOKED,
    )
    .await;

    assert_eq!(asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_check_that_fails_refuses_the_device_before_the_person_is_asked() {
    turned_away(|_| Err(Error::RevocationListFull), NOT_ISSUED).await;
}

#[tokio::test]
async fn the_check_gets_the_key_of_the_device_that_joins() {
    let (root, joiner) = pair().await;
    let token = Arc::new(());
    let expected = joiner.id();
    let admit = move |node| {
        if node == expected {
            Ok(())
        } else {
            Err(Error::DeviceIsRevoked { node })
        }
    };
    let mut hosting = root
        .host_invite(DeviceRole::Full, admit, issuer(ALICE, &token), no_record)
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    joined.unwrap();
}

#[tokio::test]
async fn an_issuer_that_finds_the_device_revoked_refuses_it_as_revoked() {
    let (root, joiner) = pair().await;
    let mut hosting = root
        .host_invite(
            DeviceRole::Full,
            any_device,
            |node, _, _| Err(Error::DeviceIsRevoked { node }),
            no_record,
        )
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    refused(&joined.unwrap_err(), DEVICE_REVOKED);
}

async fn misissued(
    wrong: impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof> + Send + Sync + 'static,
) {
    let (root, joiner) = pair().await;
    let mut events = root.events();
    let mut hosting = root
        .host_invite(DeviceRole::Full, any_device, wrong, no_record)
        .unwrap();
    let invite = copy(&hosting);

    let joining = joiner.join(&invite, name("tablet"), |_| {});
    let approving = async { hosting.request().await.unwrap().approve(name("tablet")) };
    let (joined, ()) = tokio::join!(joining, approving);

    refused(&joined.unwrap_err(), NOT_ISSUED);
    assert_eq!(
        pair_events(&mut events, 2).await[1],
        NetEvent::PairFailed {
            peer: joiner.id(),
            reason: PairFailure::NotIssued,
        }
    );
}

#[tokio::test]
async fn a_proof_that_the_issuer_did_not_make_as_asked_is_not_sent() {
    let limited = || DeviceRole::Limited(DeviceActions::none());

    misissued(|_, role, name| Ok(issued(ALICE, key(9), role, name))).await;
    misissued(|node, role, name| Ok(issued(BOB, node, role, name))).await;
    misissued(move |node, _, name| Ok(issued(ALICE, node, limited(), name))).await;
    misissued(|node, role, _| Ok(issued(ALICE, node, role, "other".parse().unwrap()))).await;
    misissued(|_, _, _| Err(Error::NotCurrentRoot)).await;
    misissued(|_, _, _| panic!("the issuer broke")).await;
}

async fn fake_root(
    directory: &LocalDirectory,
    reply: impl FnOnce(NodeId, NodeId) -> Vec<u8> + Send + 'static,
) -> Invite {
    let endpoint = bind_local(SecretKey::generate(), directory, None)
        .await
        .unwrap();
    endpoint.set_alpns(vec![ALPN.to_vec()]);
    let id = NodeId::new(endpoint.id());
    tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        recv.read_to_end(128).await.unwrap();
        let peer = NodeId::new(conn.remote_id());
        send.write_all(&reply(id, peer)).await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
    });
    Invite::generate(id).unwrap()
}

async fn answered(
    reply: impl FnOnce(NodeId, NodeId) -> Vec<u8> + Send + 'static,
) -> Result<DeviceProof> {
    let directory = LocalDirectory::new();
    let joiner = node(&directory, None).await;
    let invite = fake_root(&directory, reply).await;

    let joined = joiner.join(&invite, name("tablet"), |_| {}).await;

    if let Ok(proof) = &joined {
        assert_eq!(proof.cert().node(), joiner.id());
    }
    joined
}

fn issued_reply(root: &DeviceProof, new: &DeviceProof) -> Vec<u8> {
    encode_reply(&Reply::Issued {
        root: root.to_canonical_bytes(),
        new: new.to_canonical_bytes(),
        relays: None,
    })
    .unwrap()
}

fn tablet(person: u8, node: NodeId) -> DeviceProof {
    issued(person, node, DeviceRole::Full, name("tablet"))
}

#[tokio::test]
async fn the_joiner_accepts_two_good_proofs_of_one_person() {
    let proof = answered(|root, peer| issued_reply(&proof_of(ALICE, root), &tablet(ALICE, peer)))
        .await
        .unwrap();

    assert_eq!(proof.cert().person_id(), person(ALICE));
}

#[tokio::test]
async fn the_joiner_refuses_proofs_that_do_not_fit() {
    let other_person =
        answered(|root, peer| issued_reply(&proof_of(ALICE, root), &tablet(BOB, peer)));
    let other_device =
        answered(|root, _| issued_reply(&proof_of(ALICE, root), &tablet(ALICE, key(9))));
    let other_root =
        answered(|_, peer| issued_reply(&proof_of(ALICE, key(9)), &tablet(ALICE, peer)));
    let tampered = answered(|root, peer| {
        let mut bytes = issued_reply(&proof_of(ALICE, root), &tablet(ALICE, peer));
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        bytes
    });
    let garbage = answered(|_, _| {
        encode_reply(&Reply::Issued {
            root: vec![1, 2, 3],
            new: vec![4, 5, 6],
            relays: None,
        })
        .unwrap()
    });

    failed(&other_person.await.unwrap_err(), PairFailure::TwoPersons);
    failed(&other_device.await.unwrap_err(), PairFailure::NewForeign);
    failed(&other_root.await.unwrap_err(), PairFailure::RootForeign);
    failed(&tampered.await.unwrap_err(), PairFailure::NotValid);
    failed(&garbage.await.unwrap_err(), PairFailure::NotAProof);
}

#[tokio::test]
async fn the_joiner_reports_a_refusal_and_a_reply_that_is_not_well_formed() {
    refused(
        &answered(|_, _| vec![0x01, 0x03, NO_INVITE])
            .await
            .unwrap_err(),
        NO_INVITE,
    );
    refused(
        &answered(|_, _| vec![0x01, 0x03, 0x77]).await.unwrap_err(),
        0x77,
    );
    failed(
        &answered(|_, _| vec![0x02, 0x03, 1]).await.unwrap_err(),
        PairFailure::BadAnswer,
    );
    failed(
        &answered(|_, _| Vec::new()).await.unwrap_err(),
        PairFailure::BadAnswer,
    );
}
