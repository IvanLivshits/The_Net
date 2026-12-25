use std::time::Duration;

use iroh::SecretKey;

use super::{
    ANOTHER_OWNER, BAD_SIGNATURE, FriendEntry, FriendName, FriendPing, FriendTrust, MAX_ENTRY,
    SIGNER_FOREIGN, SIGNER_LIMITED, SIGNER_NOT_OWN, VERSIONS_SPENT,
    book::{
        Change, FULL, FriendBook, MAX_FRIENDS, MAX_RECORDS, MAX_REMOVALS, NO_TIP, NOT_A_FRIEND,
        NOT_CONTINUED, OLDER_KEY, REMOVALS_FULL, REVOKED as REVOKED_NODE, SIGNER_UNKNOWN, Shown,
        Source,
    },
    record::{
        DIGEST_LENGTH, Digest, FriendRecord, MALFORMED, MAX_DEVICES, MAX_RECORD, Mark,
        STATE_MISMATCH, State,
    },
    signers::NOT_A_SIGNER,
};
use crate::{
    access::FriendLevel,
    device_cert::{DeviceActions, DeviceCert, DeviceRole},
    device_proof::{
        DeviceProof,
        testing::{ROTATED, cert_with, list_with, proof_of, proof_with, rotated},
    },
    error::Error,
    fs::testing::TempDir,
    hello::{FOREIGN, NOT_VALID},
    id::NodeId,
    person::PersonId,
    root::RootKey,
    rotation::Tip,
    short_input::each_proper_prefix_is_refused,
};

const ALICE: u8 = 1;
const BOB: u8 = 5;
const LAPTOP: u8 = 10;
const PHONE: u8 = 11;
const SIGNED_AT: u64 = 1_780_000_000;

const GOLDEN_ENTRY: &str = concat!(
    "012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2647c872a1c57253",
    "aeae46c32a7c9727bd7545b781529e97acd38d8fa3446c979900000001010103426f62000000006a",
    "18a50043a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c04126ba455",
    "8636d00c5da6676fb84fdc4cf8834f2fbf5ea12af836cfe866df9d1a031285dbe6553988a5eb467e",
    "70c31f04a9e0584b60a000c36517e501bb4600",
);
const GOLDEN_REMOVAL: &str = concat!(
    "012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2647c872a1c57253",
    "aeae46c32a7c9727bd7545b781529e97acd38d8fa3446c979900000002000100000000006a18a500",
    "43a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c878eea01bf4fc92b",
    "d20c4260724fb5bb1176f7b7817752ea42941e20dbf5da994c68158653628a4a3457a35ea9437121",
    "242cbecd8ac8c45a9ad8275957788609",
);
const GOLDEN_DIGEST: &str = concat!(
    "47c872a1c57253aeae46c32a7c9727bd7545b781529e97acd38d8fa3446c979951c7500ce191bbc1",
    "00000001006ab7fb77311ea322",
);
const GOLDEN_RECORD: &str = concat!(
    "0200b3012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2647c872a1",
    "c57253aeae46c32a7c9727bd7545b781529e97acd38d8fa3446c979900000001010103426f620000",
    "00006a18a50043a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c0412",
    "6ba4558636d00c5da6676fb84fdc4cf8834f2fbf5ea12af836cfe866df9d1a031285dbe6553988a5",
    "eb467e70c31f04a9e0584b60a000c36517e501bb4600010000000000b478c64904f4c8e8aca84e18",
    "806c7dd51f32ff9f340fccc5ae73750814b895580166be7e332c7a453332bd9d0a7f7db055f5c5ef",
    "1a06ada66d98b39fb6810c473a000000006a18a5000000000000000004000162a611b472d89b0e5f",
    "c93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe010000",
);
const GOLDEN_REMOVED_RECORD: &str = concat!(
    "0200b0012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2647c872a1",
    "c57253aeae46c32a7c9727bd7545b781529e97acd38d8fa3446c979900000002000100000000006a",
    "18a50043a72e714401762df66b68c26dfbdf2682aaec9f2474eca4613e424a0fbafd3c878eea01bf",
    "4fc92bd20c4260724fb5bb1176f7b7817752ea42941e20dbf5da994c68158653628a4a3457a35ea9",
    "437121242cbecd8ac8c45a9ad827595778860900",
);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn secret(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

fn node(seed: u8) -> NodeId {
    NodeId::new(secret(seed).public())
}

fn person(seed: u8) -> PersonId {
    proof_of(seed, node(LAPTOP)).log().person_id()
}

fn name(text: &str) -> FriendName {
    text.parse().unwrap()
}

fn entry(signer: u8, version: u32, named: Option<&str>) -> FriendEntry {
    FriendEntry::sign(
        &secret(signer),
        person(ALICE),
        person(BOB),
        version,
        named.map(name),
        SIGNED_AT,
    )
    .unwrap()
}

fn own() -> DeviceProof {
    proof_of(ALICE, node(LAPTOP))
}

fn limited(person: u8, device: NodeId) -> DeviceProof {
    let root = RootKey::from_seed([person; 32]);
    let log = proof_of(person, device).log().clone();
    let role = DeviceRole::Limited(DeviceActions::none());
    let cert = DeviceCert::issue(&root, &log, device, role, "tablet".parse().unwrap(), 1).unwrap();
    DeviceProof::new(log, cert)
}

fn added(version: u32) -> FriendRecord {
    let theirs = proof_of(BOB, node(PHONE));
    let mut state = State::new(&Tip::of(theirs.log()));
    state.see(theirs.cert().node(), SIGNED_AT);
    FriendRecord {
        entry: entry(LAPTOP, version, Some("Bob")),
        state: Some(state),
    }
}

fn removed(version: u32) -> FriendRecord {
    FriendRecord {
        entry: entry(LAPTOP, version, None),
        state: None,
    }
}

fn reason(outcome: crate::error::Result<()>) -> &'static str {
    match outcome {
        Err(Error::InvalidFriendEntry(reason)) => reason,
        other => panic!("not a refused entry: {other:?}"),
    }
}

#[test]
fn the_bytes_of_an_entry_are_pinned() {
    let bytes = entry(LAPTOP, 1, Some("Bob")).to_canonical_bytes();

    assert_eq!(hex(&bytes), GOLDEN_ENTRY);
    assert_eq!(bytes.len(), MAX_ENTRY - 64 + 3);
    assert_eq!(
        hex(&entry(LAPTOP, 2, None).to_canonical_bytes()),
        GOLDEN_REMOVAL
    );
}

#[test]
fn the_longest_entry_has_240_bytes() {
    let long = "n".repeat(64);

    let bytes = entry(LAPTOP, u32::MAX, Some(&long)).to_canonical_bytes();

    assert_eq!(bytes.len(), 240);
    assert_eq!(MAX_ENTRY, 240);
}

#[test]
fn an_entry_comes_back_from_its_bytes() {
    for entry in [entry(LAPTOP, 7, Some("Bob")), entry(LAPTOP, 8, None)] {
        let read = FriendEntry::from_canonical_bytes(&entry.to_canonical_bytes()).unwrap();

        assert_eq!(read, entry);
        assert_eq!(read.owner(), person(ALICE));
        assert_eq!(read.friend(), person(BOB));
        assert_eq!(read.signer(), node(LAPTOP));
        assert_eq!(read.signed_at(), SIGNED_AT);
        assert_eq!(read.level(), FriendLevel::Guest);
    }
}

#[test]
fn each_proper_prefix_of_an_entry_is_refused() {
    let bytes = entry(LAPTOP, 1, Some("Bob")).to_canonical_bytes();

    each_proper_prefix_is_refused(&bytes, |prefix| {
        FriendEntry::from_canonical_bytes(prefix).is_err()
    });
}

#[test]
fn bytes_that_are_not_an_entry_are_refused() {
    let valid = entry(LAPTOP, 1, Some("Bob")).to_canonical_bytes();
    let changed = |index: usize, byte: u8| {
        let mut bytes = valid.clone();
        bytes[index] = byte;
        bytes
    };
    let state = 1 + 32 + 32 + 4;

    let unknown_version = changed(0, 0x02);
    let unknown_state = changed(state, 0x02);
    let removal_with_a_name = changed(state, 0x00);
    let unknown_level = changed(state + 1, 0x02);
    let control_in_name = changed(state + 3, 0x07);
    let trailing = [valid.clone(), vec![0]].concat();
    let own_person = [&valid[..33], &valid[1..33], &valid[65..]].concat();

    for bytes in [
        unknown_version,
        unknown_state,
        removal_with_a_name,
        unknown_level,
        control_in_name,
        trailing,
        own_person,
    ] {
        assert!(FriendEntry::from_canonical_bytes(&bytes).is_err());
    }
}

#[test]
fn an_entry_of_a_device_with_the_full_role_is_valid() {
    let own = own();

    entry(LAPTOP, 1, Some("Bob"))
        .verify(own.cert(), own.log())
        .unwrap();
    entry(LAPTOP, 2, None)
        .verify(own.cert(), own.log())
        .unwrap();
}

#[test]
fn an_entry_of_a_device_with_the_limited_role_is_refused() {
    let tablet = limited(ALICE, node(PHONE));

    let outcome = entry(PHONE, 1, Some("Bob")).verify(tablet.cert(), tablet.log());

    assert_eq!(reason(outcome), SIGNER_LIMITED);
}

#[test]
fn an_entry_with_the_certificate_of_another_device_is_refused() {
    let phone = proof_of(ALICE, node(PHONE));

    let outcome = entry(LAPTOP, 1, Some("Bob")).verify(phone.cert(), phone.log());

    assert_eq!(reason(outcome), SIGNER_FOREIGN);
}

#[test]
fn an_entry_of_a_device_of_another_person_is_refused() {
    let stranger = proof_of(9, node(LAPTOP));

    let by_cert = entry(LAPTOP, 1, Some("Bob")).verify(stranger.cert(), own().log());
    let by_log = entry(LAPTOP, 1, Some("Bob")).verify(stranger.cert(), stranger.log());

    assert_eq!(reason(by_cert), SIGNER_NOT_OWN);
    assert_eq!(reason(by_log), ANOTHER_OWNER);
}

#[test]
fn an_entry_with_a_changed_byte_is_refused() {
    let own = own();
    let mut bytes = entry(LAPTOP, 1, Some("Bob")).to_canonical_bytes();
    bytes[1 + 32 + 32 + 3] ^= 1;

    let changed = FriendEntry::from_canonical_bytes(&bytes).unwrap();

    assert_eq!(changed.version(), 0);
    assert_eq!(reason(changed.verify(own.cert(), own.log())), BAD_SIGNATURE);
}

#[test]
fn an_entry_stays_valid_after_a_rotation_of_the_root_key() {
    let (log, _) = rotated(ALICE, &[ROTATED]);

    entry(LAPTOP, 1, Some("Bob"))
        .verify(own().cert(), &log)
        .unwrap();
}

#[test]
fn an_entry_with_a_certificate_of_a_root_key_that_the_log_does_not_have_is_refused() {
    let newer = cert_with(ALICE, &[ROTATED], node(LAPTOP));

    let outcome = entry(LAPTOP, 1, Some("Bob")).verify(&newer, own().log());

    assert_eq!(reason(outcome), SIGNER_NOT_OWN);
}

#[test]
fn the_entry_with_the_higher_version_wins() {
    let (older, newer) = (entry(LAPTOP, 3, None), entry(LAPTOP, 4, Some("Bob")));

    assert!(newer.replaces(&older));
    assert!(!older.replaces(&newer));
}

#[test]
fn a_removal_wins_over_an_add_of_the_same_version() {
    let (add, removal) = (entry(LAPTOP, 3, Some("Bob")), entry(PHONE, 3, None));

    assert!(removal.replaces(&add));
    assert!(!add.replaces(&removal));
}

#[test]
fn of_two_entries_of_one_version_and_one_state_exactly_one_wins() {
    let (one, other) = (entry(LAPTOP, 3, Some("Bob")), entry(PHONE, 3, Some("Rob")));

    assert_ne!(one.replaces(&other), other.replaces(&one));
    assert!(!one.replaces(&one));
}

#[test]
fn a_person_is_not_a_friend_of_itself() {
    let outcome = FriendEntry::sign(&secret(LAPTOP), person(ALICE), person(ALICE), 1, None, 0);

    assert!(matches!(outcome, Err(Error::InvalidFriendEntry(_))));
}

#[test]
fn the_name_of_a_friend_has_1_to_64_bytes_and_no_control_character() {
    assert_eq!(name("Bob").as_str(), "Bob");
    assert_eq!(name("Bob").to_string(), "Bob");
    assert!("n".repeat(64).parse::<FriendName>().is_ok());

    for bad in [String::new(), "n".repeat(65), "Bo\nb".to_string()] {
        assert!(matches!(
            bad.parse::<FriendName>(),
            Err(Error::InvalidFriendName(_))
        ));
    }
}

#[test]
fn a_ping_of_a_friend_says_what_happened_in_a_few_words() {
    let answered = |millis| FriendPing::Answered {
        device: node(PHONE),
        rtt: Duration::from_micros(millis),
    };

    assert_eq!(answered(42_300).explain(), "Answered in 42 ms");
    assert_eq!(answered(300).explain(), "Answered in under 1 ms");
    assert_eq!(FriendPing::NoAnswer.explain(), "No answer");
    assert!(FriendPing::Paused.explain().starts_with("Not pinged"));
}

fn book() -> FriendBook {
    let book = FriendBook::default();
    book.learn(own().cert().clone(), own().log()).unwrap();
    book
}

fn take(book: &FriendBook, record: FriendRecord) -> Result<Change, &'static str> {
    book.take(record, own().log(), Source::Own)
}

fn grow(state: &mut State, tip: &Tip) -> bool {
    let before = state.root_seq;
    state.meet(tip, None);
    state.root_seq != before
}

fn from_full(book: &FriendBook, record: FriendRecord) -> Result<Change, &'static str> {
    book.take(record, own().log(), Source::FullRole)
}

fn state_of_bob() -> State {
    State::new(&Tip::of(proof_of(BOB, node(PHONE)).log()))
}

fn listed(state: &mut State, branch: &[u8], version: u64, nodes: &[NodeId]) -> bool {
    let tip = Tip::of(&rotated(BOB, branch).0);
    state.take_list(&list_with(BOB, branch, version, nodes), &tip)
}

fn with_devices(count: u8) -> FriendRecord {
    let mut record = added(1);
    let state = record.state.as_mut().unwrap();
    for seed in 0..count - 1 {
        state.see(node(20 + seed), SIGNED_AT + u64::from(seed));
    }
    record
}

#[test]
fn the_bytes_of_a_record_are_pinned() {
    let mut record = added(1);
    assert!(listed(record.state.as_mut().unwrap(), &[], 4, &[node(77)]));

    let bytes = record.to_bytes().unwrap();
    let gone = removed(2).to_bytes().unwrap();

    assert_eq!(hex(&bytes), GOLDEN_RECORD);
    assert_eq!(hex(&gone), GOLDEN_REMOVED_RECORD);
    assert_eq!(hex(&record.digest().to_bytes()), GOLDEN_DIGEST);
    assert_eq!(DIGEST_LENGTH, 53);
}

#[test]
fn a_friend_takes_a_few_hundred_bytes_and_a_removal_less() {
    let one = with_devices(1).to_bytes().unwrap();
    let eight = with_devices(8).to_bytes().unwrap();
    let gone = removed(2).to_bytes().unwrap();
    let mut worst = with_devices(8);
    let state = worst.state.as_mut().unwrap();
    for index in 0..1024u32 {
        let mut key = [0xAB; 32];
        key[..4].copy_from_slice(&index.to_be_bytes());
        state.revoked.insert(key);
    }

    assert_eq!(one.len(), 274);
    assert_eq!(eight.len(), 554);
    assert_eq!(gone.len(), 180);
    assert_eq!(worst.to_bytes().unwrap().len(), 554 + 1024 * 32);
    assert_eq!(
        MAX_RECORD,
        1 + 2 + MAX_ENTRY + 2 + 36 + 1 + 8 * 40 + 10 + 1024 * 32 + 3 + 1024 * 32
    );
}

#[test]
fn a_record_comes_back_from_its_bytes() {
    let mut with_list = added(1);
    assert!(listed(
        with_list.state.as_mut().unwrap(),
        &[],
        4,
        &[node(77), node(78)]
    ));

    for record in [added(1), with_devices(8), with_list, removed(2)] {
        let bytes = record.to_bytes().unwrap();

        assert_eq!(FriendRecord::from_bytes(&bytes).unwrap(), record);
        assert!(bytes.len() <= MAX_RECORD);
        record.check(person(ALICE)).unwrap();
    }
}

#[test]
fn each_proper_prefix_of_a_record_is_refused() {
    let mut with_list = added(1);
    assert!(listed(
        with_list.state.as_mut().unwrap(),
        &[],
        4,
        &[node(77)]
    ));

    for record in [added(1), with_list, removed(2)] {
        let bytes = record.to_bytes().unwrap();

        each_proper_prefix_is_refused(&bytes, |prefix| FriendRecord::from_bytes(prefix).is_err());
        assert!(FriendRecord::from_bytes(&[bytes, vec![0]].concat()).is_err());
    }
}

#[test]
fn a_record_that_names_a_device_or_a_revoked_key_two_times_is_refused() {
    let mut twice = with_devices(2);
    let state = twice.state.as_mut().unwrap();
    state.devices[1].node = state.devices[0].node;
    let mut unsorted = added(1).to_bytes().unwrap();
    let length = unsorted.len();
    unsorted[length - 2..].copy_from_slice(&[0, 2]);
    unsorted.extend_from_slice(&[[9; 32], [9; 32]].concat());

    assert_eq!(
        FriendRecord::from_bytes(&twice.to_bytes().unwrap()),
        Err(MALFORMED)
    );
    assert_eq!(FriendRecord::from_bytes(&unsorted), Err(MALFORMED));
}

#[test]
fn a_digest_comes_back_from_its_bytes() {
    for record in [added(1), removed(2)] {
        let digest = record.digest();

        assert_eq!(Digest::from_bytes(&digest.to_bytes()), Some(digest));
    }
    let mut bytes = added(1).digest().to_bytes();
    bytes[32 + 8 + 4] = 2;
    assert_eq!(Digest::from_bytes(&bytes), None);
}

#[test]
fn a_record_whose_state_does_not_fit_its_entry_is_refused() {
    let mut add_without_state = added(1);
    add_without_state.state = None;
    let mut removal_with_state = removed(1);
    removal_with_state.state = added(1).state;

    for record in [add_without_state, removal_with_state] {
        assert_eq!(record.check(person(ALICE)), Err(STATE_MISMATCH));
    }
}

#[test]
fn of_nine_devices_of_a_friend_the_eight_that_connected_last_are_kept() {
    let mut state = state_of_bob();

    for seed in 20..29u8 {
        state.see(node(seed), u64::from(seed));
    }

    let kept = state.nodes();
    assert_eq!(kept.len(), MAX_DEVICES);
    assert_eq!(kept.first(), Some(&node(28)));
    assert!(!kept.contains(&node(20)));

    state.see(node(20), 100);
    assert_eq!(state.nodes().first(), Some(&node(20)));
    assert!(!state.nodes().contains(&node(21)));
}

#[test]
fn a_revoked_device_of_a_friend_is_dropped_first_and_does_not_come_back() {
    let mut state = state_of_bob();
    for seed in 20..28u8 {
        state.see(node(seed), u64::from(seed));
    }

    assert!(listed(&mut state, &[], 1, &[node(27)]));

    assert!(state.revokes(&node(27)));
    assert_eq!(state.nodes().len(), MAX_DEVICES - 1);
    state.see(node(27), 500);
    assert!(!state.nodes().contains(&node(27)));
    state.see(node(28), 28);
    assert!(state.nodes().contains(&node(28)));
    assert!(state.nodes().contains(&node(20)));
}

#[test]
fn the_revoked_keys_of_a_friend_only_grow_and_a_list_is_checked_before_it_is_used() {
    let mut state = state_of_bob();
    let tip = Tip::of(proof_of(BOB, node(PHONE)).log());

    assert!(!state.take_list(&list_with(9, &[], 5, &[node(20)]), &tip));
    assert!(listed(&mut state, &[], 2, &[node(20)]));
    assert!(!listed(&mut state, &[], 1, &[]));
    assert!(!listed(&mut state, &[], 2, &[node(21)]));
    assert!(!listed(&mut state, &[ROTATED], 9, &[node(22)]));
    assert!(listed(&mut state, &[], 3, &[node(23)]));

    assert_eq!(state.list, 3);
    assert_eq!(
        state.revoked,
        [node(20), node(23)].map(|node| *node.as_bytes()).into()
    );
}

#[test]
fn a_rotation_of_a_friend_moves_the_tip_and_starts_the_revoked_keys_again() {
    let mut state = state_of_bob();
    state.see(node(PHONE), 1);
    assert!(listed(&mut state, &[], 2, &[node(20)]));
    let old = state.tip;
    let longer = Tip::of(&rotated(BOB, &[ROTATED]).0);

    assert!(grow(&mut state, &longer));
    assert!(!grow(
        &mut state,
        &Tip::of(proof_of(BOB, node(PHONE)).log())
    ));
    assert!(!grow(&mut state, &longer));

    assert_eq!((state.root_seq, state.tip), (1, longer.link()));
    assert_ne!(state.tip, old);
    assert_eq!((state.list, state.revoked.len()), (0, 0));
    assert_eq!(state.nodes(), [node(PHONE)]);
}

#[test]
fn a_digest_has_news_when_its_entry_wins_or_its_devices_differ() {
    let base = added(1);
    let renamed = FriendRecord {
        entry: entry(LAPTOP, 2, Some("Rob")),
        ..added(1)
    };
    let mut with_device = added(1);
    with_device.state.as_mut().unwrap().see(node(30), 9);

    assert!(!base.digest().has_news_for(&base.digest()));
    for ahead in [&renamed, &removed(1)] {
        assert!(ahead.digest().has_news_for(&base.digest()));
        assert!(!base.digest().has_news_for(&ahead.digest()));
    }
    assert!(with_device.digest().has_news_for(&base.digest()));
    assert!(base.digest().has_news_for(&with_device.digest()));
}

#[test]
fn what_only_this_device_knows_about_a_friend_is_not_in_the_digest() {
    let mut local = added(1);
    let state = local.state.as_mut().unwrap();
    assert!(listed(state, &[], 7, &[node(77)]));
    assert!(grow(state, &Tip::of(&rotated(BOB, &[ROTATED]).0)));
    state.mark = Mark::Corrected;
    state.unconfirmed = None;

    assert_eq!(local.digest(), added(1).digest());
    assert_eq!(DIGEST_LENGTH, 53);
}

#[test]
fn a_book_takes_a_friend_one_time() {
    let book = book();

    assert_eq!(take(&book, added(1)), Ok(Change::Entry));
    assert_eq!(take(&book, added(1)), Ok(Change::Nothing));

    let friends = book.friends();
    assert_eq!(friends.len(), 1);
    assert_eq!(friends[0].person(), person(BOB));
    assert_eq!(friends[0].name().as_str(), "Bob");
    assert_eq!(friends[0].level(), FriendLevel::Guest);
    assert_eq!(friends[0].devices(), [node(PHONE)]);
    assert_eq!(book.level_of(person(BOB)), Some(FriendLevel::Guest));
}

#[test]
fn in_a_book_a_removal_wins_over_an_add_of_the_same_version_in_each_order() {
    let (first, second) = (book(), book());

    take(&first, added(3)).unwrap();
    assert_eq!(take(&first, removed(3)), Ok(Change::Entry));
    take(&second, removed(3)).unwrap();
    assert_eq!(take(&second, added(3)), Ok(Change::Nothing));

    for book in [&first, &second] {
        assert!(book.friends().is_empty());
        assert_eq!(book.level_of(person(BOB)), None);
        assert_eq!(book.digests(), [removed(3).digest()]);
    }
    assert_eq!(first.root(), second.root());
}

#[test]
fn in_a_book_an_add_of_a_higher_version_brings_a_removed_friend_back() {
    let book = book();
    take(&book, added(1)).unwrap();
    take(&book, removed(2)).unwrap();

    assert_eq!(take(&book, added(2)), Ok(Change::Nothing));
    assert_eq!(take(&book, added(3)), Ok(Change::Entry));

    assert_eq!(book.friends().len(), 1);
}

#[test]
fn a_book_takes_the_devices_of_another_own_device_and_its_revoked_keys_on_trust() {
    let book = with_bob();
    let mut seen_more = added(1);
    let state = seen_more.state.as_mut().unwrap();
    state.see(node(30), SIGNED_AT + 5);
    state.see(node(31), SIGNED_AT + 6);
    assert!(listed(state, &[], 4, &[node(31)]));

    assert_eq!(from_full(&book, seen_more), Ok(Change::State));

    assert_eq!(book.friends()[0].devices(), [node(30), node(PHONE)]);
    let held = book.state_of(person(BOB)).unwrap();
    assert!(held.revokes(&node(31)));
    assert_eq!((held.list, held.revoked.len()), (0, 0));
    assert_eq!(held.unconfirmed, Some([*node(31).as_bytes()].into()));
    assert_eq!(held.mark, Mark::Checked);
}

#[test]
fn a_revoked_key_that_a_book_holds_is_not_dropped_by_a_record_without_it() {
    let book = book();
    let mut with_list = added(1);
    assert!(listed(
        with_list.state.as_mut().unwrap(),
        &[],
        4,
        &[node(31)]
    ));
    take(&book, with_list).unwrap();

    assert_eq!(from_full(&book, added(1)), Ok(Change::Nothing));

    assert!(book.state_of(person(BOB)).unwrap().revokes(&node(31)));
}

#[test]
fn a_tip_that_this_device_checked_is_not_replaced_by_a_tip_of_another_own_device() {
    let book = with_bob();
    let mut ahead = added(1);
    let longer = Tip::of(&rotated(BOB, &[ROTATED]).0);
    assert!(grow(ahead.state.as_mut().unwrap(), &longer));

    assert_eq!(from_full(&book, ahead), Ok(Change::Nothing));

    assert_eq!(book.record(person(BOB).as_bytes()), Some(added(1)));
}

#[test]
fn a_friend_from_another_own_device_is_on_trust_and_takes_a_higher_tip_and_no_lower_one() {
    let book = book();
    let mut ahead = added(1);
    let longer = Tip::of(&rotated(BOB, &[ROTATED]).0);
    assert!(grow(ahead.state.as_mut().unwrap(), &longer));

    assert_eq!(from_full(&book, added(1)), Ok(Change::Entry));
    assert_eq!(book.friends()[0].trust(), FriendTrust::OnTrust);
    assert_eq!(from_full(&book, ahead), Ok(Change::State));
    assert_eq!(from_full(&book, added(1)), Ok(Change::Nothing));

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!((held.root_seq, held.tip), (1, longer.link()));
    assert_eq!(held.mark, Mark::OnTrust);
}

#[test]
fn a_book_takes_nothing_about_a_friend_from_a_device_without_the_full_role() {
    let (new, held) = (book(), book());
    take(&held, added(1)).unwrap();
    let mut ahead = FriendRecord {
        entry: entry(LAPTOP, 2, Some("Rob")),
        ..added(1)
    };
    let state = ahead.state.as_mut().unwrap();
    assert!(grow(state, &Tip::of(&rotated(BOB, &[ROTATED]).0)));
    state.see(node(66), SIGNED_AT + 9);
    state.revoked.insert(*node(PHONE).as_bytes());

    assert_eq!(
        new.take(added(1), own().log(), Source::LimitedRole),
        Ok(Change::Nothing)
    );
    assert_eq!(
        held.take(ahead, own().log(), Source::LimitedRole),
        Ok(Change::Entry)
    );
    assert_eq!(
        new.take(removed(5), own().log(), Source::LimitedRole),
        Ok(Change::Entry)
    );

    assert!(new.friends().is_empty());
    assert_eq!(held.friends()[0].name().as_str(), "Rob");
    assert_eq!(held.state_of(person(BOB)), added(1).state);
}

#[test]
fn a_book_refuses_a_record_that_does_not_verify() {
    let book = book();
    let tablet = limited(ALICE, node(PHONE));
    let by_limited = FriendRecord {
        entry: entry(PHONE, 1, Some("Bob")),
        state: added(1).state,
    };

    assert_eq!(
        book.learn(tablet.cert().clone(), own().log()),
        Err(NOT_A_SIGNER)
    );
    assert_eq!(take(&book, by_limited), Err(SIGNER_UNKNOWN));
    assert!(
        book.take(added(1), proof_of(9, node(LAPTOP)).log(), Source::Own)
            .is_err()
    );
    assert!(book.friends().is_empty());
}

#[test]
fn a_book_refuses_a_record_whose_signer_it_does_not_know() {
    let book = FriendBook::default();

    assert_eq!(take(&book, added(1)), Err(SIGNER_UNKNOWN));
    assert_eq!(
        book.learn(proof_of(9, node(LAPTOP)).cert().clone(), own().log()),
        Err(NOT_A_SIGNER)
    );
    assert!(book.signers_of(&[*person(BOB).as_bytes()]).is_empty());
}

#[test]
fn a_book_names_the_certificate_of_each_signer_one_time() {
    let book = book();
    take(&book, added(1)).unwrap();
    take(&book, other(7, true)).unwrap();
    let friends = [
        *person(BOB).as_bytes(),
        *other(7, true).entry.friend().as_bytes(),
    ];

    assert_eq!(book.signers_of(&friends), [own().cert().clone()]);
}

fn other(index: u32, is_added: bool) -> FriendRecord {
    let mut friend = [0xEE; 32];
    friend[..4].copy_from_slice(&index.to_be_bytes());
    FriendRecord {
        entry: FriendEntry::sign(
            &secret(LAPTOP),
            person(ALICE),
            PersonId::from_bytes(friend),
            1,
            is_added.then(|| name("Friend")),
            SIGNED_AT,
        )
        .unwrap(),
        state: is_added.then(state_of_bob),
    }
}

fn unsigned(index: u32, is_added: bool) -> FriendRecord {
    let template = other(0, is_added);
    let mut bytes = template.entry.to_canonical_bytes();
    bytes[33..37].copy_from_slice(&index.to_be_bytes());
    FriendRecord {
        entry: FriendEntry::from_canonical_bytes(&bytes).unwrap(),
        state: template.state,
    }
}

#[test]
fn a_book_holds_at_most_4096_friends_and_a_removal_does_not_count_toward_them() {
    let book = book();
    let limit = u32::try_from(MAX_FRIENDS).unwrap();
    for index in 0..limit - 1 {
        book.hold(unsigned(index, true));
    }
    for index in limit..limit + 100 {
        book.hold(unsigned(index, false));
    }

    assert_eq!(take(&book, other(limit - 1, true)), Ok(Change::Entry));
    assert_eq!(take(&book, other(9000, true)), Err(FULL));
    assert_eq!(take(&book, added(1)), Err(FULL));

    assert_eq!((MAX_FRIENDS, MAX_REMOVALS, MAX_RECORDS), (4096, 4096, 8192));
    assert_eq!(book.friends().len(), MAX_FRIENDS);
    assert_eq!(book.digests().len(), MAX_FRIENDS + 100);
}

#[test]
fn a_book_takes_at_most_4096_removals_and_still_removes_a_friend_that_it_holds() {
    let book = book();
    take(&book, added(1)).unwrap();
    for index in 0..u32::try_from(MAX_REMOVALS).unwrap() {
        book.hold(unsigned(index, false));
    }

    assert_eq!(take(&book, other(9000, false)), Err(REMOVALS_FULL));
    assert_eq!(take(&book, other(9001, true)), Ok(Change::Entry));
    book.remove(&secret(LAPTOP), &own(), person(BOB), SIGNED_AT)
        .unwrap();

    assert_eq!(book.friends().len(), 1);
    assert_eq!(book.digests().len(), MAX_REMOVALS + 2);
}

#[test]
fn a_device_with_the_full_role_adds_and_removes_a_friend() {
    let book = FriendBook::default();
    let (own, theirs) = (own(), proof_of(BOB, node(PHONE)));

    let friend = book
        .add(&secret(LAPTOP), &own, &theirs, name("Bob"), SIGNED_AT)
        .unwrap();
    assert_eq!(friend.person(), person(BOB));
    assert_eq!(book.record(person(BOB).as_bytes()), Some(added(1)));

    book.remove(&secret(LAPTOP), &own, person(BOB), SIGNED_AT)
        .unwrap();
    assert!(book.friends().is_empty());
    assert_eq!(
        book.record(person(BOB).as_bytes()).unwrap().entry.version(),
        2
    );

    book.add(&secret(LAPTOP), &own, &theirs, name("Bob"), SIGNED_AT)
        .unwrap();
    assert_eq!(
        book.record(person(BOB).as_bytes()).unwrap().entry.version(),
        3
    );
    assert_eq!(
        book.signers_of(&[*person(BOB).as_bytes()]),
        [own.cert().clone()]
    );
}

#[test]
fn a_friend_at_the_highest_version_can_still_be_removed_and_then_never_added_again() {
    let book = book();
    let (own, theirs) = (own(), proof_of(BOB, node(PHONE)));
    take(&book, added(u32::MAX)).unwrap();
    assert_eq!(book.friends().len(), 1);

    book.remove(&secret(LAPTOP), &own, person(BOB), SIGNED_AT)
        .unwrap();

    assert!(book.friends().is_empty());
    let held = book.record(person(BOB).as_bytes()).unwrap().entry;
    assert_eq!((held.version(), held.is_removal()), (u32::MAX, true));
    let again = book.add(&secret(LAPTOP), &own, &theirs, name("Bob"), SIGNED_AT);
    assert!(matches!(again, Err(Error::FriendNotTaken(VERSIONS_SPENT))));
    assert!(book.friends().is_empty());
}

#[test]
fn a_device_with_the_limited_role_adds_and_removes_no_friend() {
    let book = book();
    take(&book, added(1)).unwrap();
    let tablet = limited(ALICE, node(PHONE));
    let carol = proof_of(9, node(40));

    let add = book.add(&secret(PHONE), &tablet, &carol, name("Carol"), SIGNED_AT);
    let remove = book.remove(&secret(PHONE), &tablet, person(BOB), SIGNED_AT);

    assert!(matches!(add, Err(Error::FriendsNeedFullRole)));
    assert!(matches!(remove, Err(Error::FriendsNeedFullRole)));
    assert_eq!(book.friends().len(), 1);
}

#[test]
fn a_person_that_is_not_a_friend_cannot_be_removed() {
    let book = FriendBook::default();

    let outcome = book.remove(&secret(LAPTOP), &own(), person(BOB), SIGNED_AT);

    assert!(matches!(outcome, Err(Error::NotAFriend { person: gone }) if gone == person(BOB)));
}

fn stored(dir: &TempDir) -> FriendBook {
    let (book, skipped) = FriendBook::load(Some(dir.file("friends")), Some(own().log())).unwrap();
    assert_eq!(skipped, []);
    book
}

#[test]
fn a_book_reads_its_friends_and_the_certificates_of_their_signers_from_its_directory() {
    let dir = TempDir::new("friend-book");
    let book = stored(&dir);
    book.learn(own().cert().clone(), own().log()).unwrap();
    let mut with_list = added(1);
    assert!(listed(
        with_list.state.as_mut().unwrap(),
        &[],
        4,
        &[node(77)]
    ));
    take(&book, with_list).unwrap();
    take(&book, other(3, false)).unwrap();

    let again = stored(&dir);

    assert_eq!(again.friends(), book.friends());
    assert_eq!(again.root(), book.root());
    assert_eq!(
        again.record(person(BOB).as_bytes()),
        book.record(person(BOB).as_bytes())
    );
    assert!(again.state_of(person(BOB)).unwrap().revokes(&node(77)));
    assert_eq!(
        again.signers_of(&[*person(BOB).as_bytes()]),
        [own().cert().clone()]
    );
    let files = std::fs::read_dir(dir.file("friends")).unwrap().count();
    assert_eq!(files, 3);
    let signer = dir.file("friends").join(format!("{}.signer", node(LAPTOP)));
    assert_eq!(
        std::fs::read(signer).unwrap(),
        own().cert().to_canonical_bytes()
    );
}

#[test]
fn a_book_skips_a_damaged_file_and_a_file_of_another_person_and_names_each() {
    let dir = TempDir::new("friend-book-damaged");
    let book = stored(&dir);
    book.learn(own().cert().clone(), own().log()).unwrap();
    take(&book, added(1)).unwrap();
    let file = dir.file("friends").join(format!("{}.friend", person(BOB)));
    let signer = dir.file("friends").join(format!("{}.signer", node(LAPTOP)));
    let load =
        |log: &crate::KeyLog| FriendBook::load(Some(dir.file("friends")), Some(log)).unwrap();
    let names = |skipped: &[(std::path::PathBuf, String)]| -> Vec<std::path::PathBuf> {
        skipped.iter().map(|(path, _)| path.clone()).collect()
    };

    let (of_another, skipped) = load(proof_of(9, node(LAPTOP)).log());
    assert!(of_another.friends().is_empty());
    assert_eq!(names(&skipped), [signer.clone(), file.clone()]);

    let good = std::fs::read(&file).unwrap();
    let mut old_version = good.clone();
    old_version[0] = 0x01;
    for bytes in [vec![1, 2, 3], old_version] {
        std::fs::write(&file, bytes).unwrap();
        let (damaged, skipped) = load(own().log());
        assert!(damaged.friends().is_empty());
        assert_eq!(damaged.root(), FriendBook::default().root());
        assert_eq!(names(&skipped), std::slice::from_ref(&file));
    }
    assert!(skipped_reason(&dir, &file).contains("version"));

    std::fs::remove_file(&signer).unwrap();
    std::fs::write(&file, &good).unwrap();
    let (without_signer, skipped) = load(own().log());
    assert!(without_signer.friends().is_empty());
    assert_eq!(skipped, [(file.clone(), SIGNER_UNKNOWN.to_string())]);
    assert_eq!(std::fs::read(&file).unwrap(), good);
}

fn skipped_reason(dir: &TempDir, file: &std::path::Path) -> String {
    let (_, skipped) = FriendBook::load(Some(dir.file("friends")), Some(own().log())).unwrap();
    let found = skipped.iter().find(|(path, _)| path == file).unwrap();
    found.1.clone()
}

#[test]
fn a_node_without_a_proof_has_an_empty_book() {
    let dir = TempDir::new("friend-book-open");

    let (book, skipped) = FriendBook::load(Some(dir.file("friends")), None).unwrap();

    assert_eq!(skipped, []);
    assert!(book.friends().is_empty());
    assert_eq!(book.root(), FriendBook::default().root());
}

fn shown_by(book: &FriendBook, proof: &DeviceProof, list: &[u8]) -> Shown {
    let state = book.state_of(person(BOB));
    let held = state.map_or(0, |state| state.known(proof.log().root_seq()).0);
    Shown {
        tip: proof.log().tip_record(held),
        records: proof.log().after(held).to_vec(),
        cert: proof.cert().to_canonical_bytes(),
        list: list.to_vec(),
        head: proof.log().tip(),
    }
}

fn met(
    book: &FriendBook,
    proof: &DeviceProof,
    list: &[u8],
    remote: NodeId,
) -> Result<(), &'static str> {
    let shown = shown_by(book, proof, list);
    book.meet(person(BOB), shown, remote, SIGNED_AT + 60)
}

fn with_bob() -> FriendBook {
    let book = book();
    take(&book, added(1)).unwrap();
    book
}

#[test]
fn a_second_device_of_a_friend_is_accepted_with_no_ceremony_and_remembered() {
    let book = with_bob();
    let second = proof_of(BOB, node(30));

    met(&book, &second, &[], node(30)).unwrap();

    assert_eq!(book.friends()[0].devices(), [node(30), node(PHONE)]);
    assert_eq!(book.state_of(person(BOB)).unwrap().tip, second.log().tip());
}

#[test]
fn a_device_that_shows_a_certificate_that_is_not_its_own_or_not_valid_is_refused() {
    let book = with_bob();
    let second = proof_of(BOB, node(30));
    let stranger = proof_of(9, node(30));
    let forged = Shown {
        cert: stranger.cert().to_canonical_bytes(),
        ..shown_by(&book, &second, &[])
    };
    let old_key = Shown {
        cert: second.cert().to_canonical_bytes(),
        ..shown_by(&book, &proof_with(BOB, &[ROTATED], node(30)), &[])
    };

    assert_eq!(met(&book, &second, &[], node(31)), Err(FOREIGN));
    assert_eq!(
        book.meet(person(BOB), forged, node(30), SIGNED_AT),
        Err(NOT_VALID)
    );
    assert_eq!(
        book.meet(person(BOB), old_key, node(30), SIGNED_AT),
        Err(NOT_VALID)
    );
    assert_eq!(book.record(person(BOB).as_bytes()), Some(added(1)));
}

#[test]
fn a_tip_record_that_does_not_match_the_held_hash_is_refused() {
    let book = with_bob();
    let second = proof_of(BOB, node(30));
    let stranger = proof_of(9, node(30));
    let another_record = Shown {
        tip: stranger.log().tip_record(0),
        ..shown_by(&book, &second, &[])
    };
    let later_record = Shown {
        tip: rotated(BOB, &[ROTATED]).0.tip_record(1),
        ..shown_by(&book, &second, &[])
    };
    let no_record = Shown {
        tip: None,
        ..shown_by(&book, &second, &[])
    };

    assert_eq!(met(&book, &stranger, &[], node(30)), Err(NOT_CONTINUED));
    for (shown, reason) in [
        (another_record, NOT_CONTINUED),
        (later_record, NOT_CONTINUED),
        (no_record, NO_TIP),
    ] {
        assert_eq!(
            book.meet(person(BOB), shown, node(30), SIGNED_AT),
            Err(reason)
        );
    }
    assert_eq!(book.record(person(BOB).as_bytes()), Some(added(1)));
}

#[test]
fn a_device_of_a_person_that_is_not_a_friend_is_refused() {
    let book = book();
    take(&book, removed(1)).unwrap();

    let outcome = met(&book, &proof_of(BOB, node(PHONE)), &[], node(PHONE));

    assert_eq!(outcome, Err(NOT_A_FRIEND));
}

#[test]
fn a_device_on_the_held_revoked_keys_is_refused_with_no_signature_kept() {
    let dir = TempDir::new("friend-book-revoked");
    let book = stored(&dir);
    book.learn(own().cert().clone(), own().log()).unwrap();
    take(&book, added(1)).unwrap();
    let list = list_with(BOB, &[], 1, &[node(30)]);
    met(&book, &proof_of(BOB, node(30)), &[], node(30)).unwrap();

    met(
        &book,
        &proof_of(BOB, node(PHONE)),
        &list.to_canonical_bytes(),
        node(PHONE),
    )
    .unwrap();

    let again = stored(&dir);
    for book in [&book, &again] {
        assert_eq!(
            met(book, &proof_of(BOB, node(30)), &[], node(30)),
            Err(REVOKED_NODE)
        );
        assert_eq!(book.friends()[0].devices(), [node(PHONE)]);
    }
    let file = dir.file("friends").join(format!("{}.friend", person(BOB)));
    let stored = std::fs::read(file).unwrap();
    assert_eq!(stored.len(), 272 + 32);
}

#[test]
fn a_revocation_list_that_the_key_of_the_tip_did_not_sign_revokes_nothing() {
    let book = with_bob();
    let forged = list_with(9, &[], 3, &[node(PHONE)]).to_canonical_bytes();

    met(&book, &proof_of(BOB, node(PHONE)), &forged, node(PHONE)).unwrap();

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!((held.list, held.revoked.len()), (0, 0));
}

#[test]
fn a_revoked_device_that_brings_the_list_that_names_it_is_refused_in_the_same_hello() {
    let book = with_bob();
    let list = list_with(BOB, &[], 1, &[node(30)]).to_canonical_bytes();

    let outcome = met(&book, &proof_of(BOB, node(30)), &list, node(30));

    assert_eq!(outcome, Err(REVOKED_NODE));
    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!(held.list, 1);
    assert!(held.revokes(&node(30)));
    assert_eq!(
        met(&book, &proof_of(BOB, node(30)), &[], node(30)),
        Err(REVOKED_NODE)
    );
}

#[test]
fn a_rotation_of_a_friend_is_taken_from_the_tip_forward_and_the_held_hash_moves() {
    let book = with_bob();
    let rotated = proof_with(BOB, &[ROTATED], node(30));
    let before = book.state_of(person(BOB)).unwrap();

    met(&book, &rotated, &[], node(30)).unwrap();

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!(
        (before.root_seq, before.tip),
        (0, proof_of(BOB, node(30)).log().tip())
    );
    assert_eq!((held.root_seq, held.tip), (1, rotated.log().tip()));
    assert_eq!(book.friends()[0].devices(), [node(30), node(PHONE)]);
    met(&book, &rotated, &[], node(30)).unwrap();
}

#[test]
fn an_older_key_log_than_the_held_one_and_another_branch_of_it_are_refused() {
    let book = with_bob();
    met(&book, &proof_with(BOB, &[ROTATED], node(30)), &[], node(30)).unwrap();
    let held = book.record(person(BOB).as_bytes());
    let older = proof_of(BOB, node(PHONE));
    let played_back = Shown {
        tip: older.log().tip_record(0),
        ..shown_by(&book, &older, &[])
    };
    let branch = proof_with(BOB, &[ROTATED + 1], node(PHONE));

    assert_eq!(met(&book, &older, &[], node(PHONE)), Err(NO_TIP));
    assert_eq!(
        book.meet(person(BOB), played_back, node(PHONE), SIGNED_AT),
        Err(NOT_CONTINUED)
    );
    assert_eq!(met(&book, &branch, &[], node(PHONE)), Err(NOT_CONTINUED));
    assert_eq!(book.record(person(BOB).as_bytes()), held);
}

#[test]
fn a_rotation_record_that_does_not_follow_the_held_tip_is_refused() {
    let book = with_bob();
    let twice = proof_with(BOB, &[ROTATED, ROTATED + 1], node(30));
    let skipped = Shown {
        records: twice.log().after(1).to_vec(),
        ..shown_by(&book, &twice, &[])
    };

    assert_eq!(
        book.meet(person(BOB), skipped, node(30), SIGNED_AT),
        Err(NOT_CONTINUED)
    );
    met(&book, &twice, &[], node(30)).unwrap();
    assert_eq!(book.state_of(person(BOB)).unwrap().root_seq, 2);
}

fn on_trust_at(branch: &[u8]) -> FriendRecord {
    let mut named = added(1);
    let state = named.state.as_mut().unwrap();
    if !branch.is_empty() {
        assert!(grow(state, &Tip::of(&rotated(BOB, branch).0)));
    }
    named
}

fn with_bob_on_trust(named: FriendRecord) -> FriendBook {
    let book = book();
    assert_eq!(from_full(&book, named), Ok(Change::Entry));
    assert_eq!(book.friends()[0].trust(), FriendTrust::OnTrust);
    book
}

fn false_tip(root_seq: u32) -> FriendRecord {
    let mut named = added(1);
    let state = named.state.as_mut().unwrap();
    (state.root_seq, state.tip) = (root_seq, [0xFA; 32]);
    named
}

fn mark_of(book: &FriendBook) -> Mark {
    book.state_of(person(BOB)).unwrap().mark
}

#[test]
fn a_friend_that_the_ceremony_added_is_checked_at_once() {
    let book = FriendBook::default();
    let theirs = proof_of(BOB, node(PHONE));

    let friend = book
        .add(&secret(LAPTOP), &own(), &theirs, name("Bob"), SIGNED_AT)
        .unwrap();

    assert_eq!(friend.trust(), FriendTrust::Checked);
    assert_eq!(friend.trust().explain(), None);
}

#[test]
fn a_friend_on_trust_is_checked_after_a_device_shows_its_key_log_from_the_first_record() {
    for branch in [&[][..], &[ROTATED][..], &[ROTATED, ROTATED + 1][..]] {
        let book = with_bob_on_trust(on_trust_at(branch));
        let device = proof_with(BOB, branch, node(30));
        let given = shown_by(&book, &device, &[]);
        assert_eq!(given.tip, device.log().tip_record(0));
        assert_eq!(given.records.len(), branch.len());

        book.meet(person(BOB), given, node(30), SIGNED_AT).unwrap();

        let held = book.state_of(person(BOB)).unwrap();
        assert_eq!(held.mark, Mark::Checked);
        assert_eq!(held.tip, device.log().tip());
        assert_eq!(book.friends()[0].trust(), FriendTrust::Checked);
        let later = shown_by(&book, &device, &[]);
        assert_eq!(later.records.len(), 0);
        book.meet(person(BOB), later, node(30), SIGNED_AT).unwrap();
    }
}

#[test]
fn a_friend_on_trust_whose_device_shows_a_longer_key_log_is_checked_at_the_longer_one() {
    let book = with_bob_on_trust(on_trust_at(&[]));
    let device = proof_with(BOB, &[ROTATED], node(30));

    met(&book, &device, &[], node(30)).unwrap();

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!((held.mark, held.root_seq), (Mark::Checked, 1));
    assert_eq!(held.tip, device.log().tip());
}

#[test]
fn a_false_tip_from_an_own_device_goes_when_the_real_friend_shows_its_key_log() {
    for (named, branch) in [
        (0, &[][..]),
        (1, &[ROTATED][..]),
        (1, &[ROTATED, ROTATED + 1][..]),
    ] {
        let book = with_bob_on_trust(false_tip(named));
        let real = proof_with(BOB, branch, node(30));

        met(&book, &real, &[], node(30)).unwrap();

        let held = book.state_of(person(BOB)).unwrap();
        assert_eq!(held.mark, Mark::Corrected);
        assert_eq!(held.tip, real.log().tip());
        assert_ne!(held.tip, [0xFA; 32]);
        assert_eq!(book.friends()[0].trust(), FriendTrust::Corrected);
        met(&book, &real, &[], node(30)).unwrap();
    }
}

#[test]
fn an_attacker_that_holds_the_key_of_a_false_tip_is_refused() {
    let attacker = proof_with(9, &[ROTATED], node(66));
    let mut named = added(1);
    let state = named.state.as_mut().unwrap();
    (state.root_seq, state.tip) = (1, attacker.log().tip());
    let book = with_bob_on_trust(named.clone());
    let from_the_held_number = Shown {
        tip: attacker.log().tip_record(1),
        records: Vec::new(),
        ..shown_by(&book, &attacker, &[])
    };

    assert_eq!(met(&book, &attacker, &[], node(66)), Err(NOT_CONTINUED));
    assert_eq!(
        book.meet(person(BOB), from_the_held_number, node(66), SIGNED_AT),
        Err(NOT_CONTINUED)
    );

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!((held.mark, held.tip), (Mark::OnTrust, attacker.log().tip()));
    assert!(held.devices.iter().all(|known| known.node != node(66)));
}

#[test]
fn a_holder_of_an_old_root_key_is_refused_by_a_device_that_holds_a_newer_tip_on_trust() {
    let book = with_bob_on_trust(on_trust_at(&[ROTATED]));
    let before = book.state_of(person(BOB)).unwrap();
    let thief = proof_of(BOB, node(66));

    assert_eq!(met(&book, &thief, &[], node(66)), Err(OLDER_KEY));

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!(held.mark, Mark::OlderShown);
    assert_eq!(
        held,
        State {
            mark: Mark::OlderShown,
            ..before
        }
    );
    let trust = book.friends()[0].trust();
    assert_eq!(trust, FriendTrust::OlderKeyShown);
    assert!(trust.explain().unwrap().contains("older key"));

    met(&book, &proof_with(BOB, &[ROTATED], node(30)), &[], node(30)).unwrap();
    assert_eq!(mark_of(&book), Mark::Checked);
    assert_eq!(met(&book, &thief, &[], node(66)), Err(NO_TIP));
}

#[test]
fn a_false_higher_tip_refuses_the_real_friend_until_a_new_ceremony_repairs_it() {
    let book = with_bob_on_trust(false_tip(5));
    let real = proof_of(BOB, node(PHONE));

    assert_eq!(met(&book, &real, &[], node(PHONE)), Err(OLDER_KEY));
    assert_eq!(
        book.friends()[0].trust().explain(),
        Some(
            "A device of this friend showed an older key than another device of yours named. Remove the friend and add them again to settle it."
        )
    );
    assert_eq!(from_full(&book, false_tip(5)), Ok(Change::Nothing));

    book.add(&secret(LAPTOP), &own(), &real, name("Bob"), SIGNED_AT)
        .unwrap();

    let held = book.state_of(person(BOB)).unwrap();
    assert_eq!((held.mark, held.root_seq), (Mark::Checked, 0));
    assert_eq!(held.tip, real.log().tip());
    met(&book, &real, &[], node(PHONE)).unwrap();
    assert_eq!(from_full(&book, false_tip(5)), Ok(Change::Nothing));
    assert_eq!(mark_of(&book), Mark::Checked);
}

fn naming(revoked: &[NodeId]) -> FriendRecord {
    let mut named = added(1);
    let state = named.state.as_mut().unwrap();
    state.see(node(30), SIGNED_AT);
    state.revoked = revoked.iter().map(|node| *node.as_bytes()).collect();
    named
}

#[test]
fn revoked_keys_on_trust_do_not_survive_a_signed_list_that_does_not_name_them() {
    let book = with_bob_on_trust(naming(&[node(40)]));
    assert!(book.state_of(person(BOB)).unwrap().revokes(&node(40)));
    let list = list_with(BOB, &[], 2, &[node(41)]).to_canonical_bytes();

    met(&book, &proof_of(BOB, node(30)), &list, node(30)).unwrap();

    let held = book.state_of(person(BOB)).unwrap();
    assert!(!held.revokes(&node(40)));
    assert!(held.revokes(&node(41)));
    assert_eq!((held.list, held.unconfirmed.clone()), (2, None));
    met(&book, &proof_of(BOB, node(40)), &[], node(40)).unwrap();
    assert_eq!(from_full(&book, naming(&[node(40)])), Ok(Change::Nothing));
    assert!(!book.state_of(person(BOB)).unwrap().revokes(&node(40)));
}

#[test]
fn a_device_among_the_revoked_keys_on_trust_is_refused_until_another_device_is_met() {
    let book = with_bob_on_trust(naming(&[node(40)]));
    let named = proof_of(BOB, node(40));

    assert_eq!(met(&book, &named, &[], node(40)), Err(REVOKED_NODE));
    assert_eq!(mark_of(&book), Mark::Checked);
    assert!(book.state_of(person(BOB)).unwrap().revokes(&node(40)));

    met(&book, &proof_of(BOB, node(30)), &[], node(30)).unwrap();
    met(&book, &named, &[], node(40)).unwrap();
    assert_eq!(book.state_of(person(BOB)).unwrap().unconfirmed, None);
}

#[test]
fn a_device_names_number_0_while_the_tip_is_on_trust_and_version_0_while_keys_are_on_trust() {
    let mut state = on_trust_at(&[ROTATED]).state.unwrap();
    state.list = 7;

    assert_eq!(state.known(1), (1, 0));
    state.unconfirmed = None;
    assert_eq!(state.known(1), (1, 7));
    assert_eq!(state.known(2), (1, 0));
    state.mark = Mark::OnTrust;
    assert_eq!(state.known(1), (0, 7));
    state.mark = Mark::OlderShown;
    assert_eq!(state.known(1), (0, 7));
}

#[test]
fn each_mark_comes_back_from_the_bytes_of_a_record_and_an_unknown_mark_is_refused() {
    for mark in [
        Mark::Checked,
        Mark::OnTrust,
        Mark::Corrected,
        Mark::OlderShown,
    ] {
        let mut record = naming(&[node(40)]);
        let state = record.state.as_mut().unwrap();
        state.mark = mark;
        state.unconfirmed = Some([[7; 32], [9; 32]].into());

        let bytes = record.to_bytes().unwrap();

        assert_eq!(FriendRecord::from_bytes(&bytes).unwrap(), record);
        each_proper_prefix_is_refused(&bytes, |prefix| FriendRecord::from_bytes(prefix).is_err());
    }
    let mut bytes = added(1).to_bytes().unwrap();
    let mark = 1 + 2 + entry(LAPTOP, 1, Some("Bob")).to_canonical_bytes().len() + 1;
    assert_eq!(bytes[mark], 0);
    bytes[mark] = 4;
    assert_eq!(FriendRecord::from_bytes(&bytes), Err(MALFORMED));
}

#[test]
fn the_sentence_of_each_trust_is_pinned() {
    assert_eq!(FriendTrust::Checked.explain(), None);
    assert_eq!(
        FriendTrust::OnTrust.explain(),
        Some("This device has not checked this friend yet. A ping checks it.")
    );
    assert_eq!(
        FriendTrust::Corrected.explain(),
        Some(
            "Another device of yours gave a wrong key for this friend. This device corrected it. Check your devices."
        )
    );
}
