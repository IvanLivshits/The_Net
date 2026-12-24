use std::time::Duration;

use iroh::SecretKey;
use sha2::{Digest as _, Sha256};

use super::{
    ANOTHER_OWNER, BAD_SIGNATURE, FriendEntry, FriendName, FriendPing, MAX_ENTRY, SIGNER_FOREIGN,
    SIGNER_LIMITED, SIGNER_NOT_OWN, VERSIONS_SPENT,
    book::{
        Change, FULL, FriendBook, MAX_FRIENDS, NOT_A_FRIEND, NOT_CONTINUED, REVOKED as REVOKED_NODE,
    },
    record::{
        ANOTHER_FRIEND, DIGEST_LENGTH, Digest, FriendRecord, MAX_DEVICES, MAX_RECORD,
        STATE_MISMATCH, State,
    },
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
    "0000000100000000000000000000000004c6ac4cdd58510ce9",
);
const GOLDEN_RECORD_LENGTH: usize = 730;
const GOLDEN_RECORD_SHA256: &str =
    "76cfb663a10f922e832f08a0ecc3fca1db66939b2dbb1edd3c369bb9172653b5";
const GOLDEN_REMOVED_RECORD_LENGTH: usize = 335;
const GOLDEN_REMOVED_RECORD_SHA256: &str =
    "148712e2c40114facff61288939589e05c9d40755c4fb9964f9de3fe2478ca5a";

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
    let mut state = State::new(theirs.log().clone());
    state.see(theirs.cert().clone(), SIGNED_AT);
    FriendRecord {
        entry: entry(LAPTOP, version, Some("Bob")),
        signer: own().cert().clone(),
        state: Some(state),
    }
}

fn removed(version: u32) -> FriendRecord {
    FriendRecord {
        entry: entry(LAPTOP, version, None),
        signer: own().cert().clone(),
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

#[test]
fn the_bytes_of_a_record_are_pinned() {
    let mut record = added(1);
    record
        .state
        .as_mut()
        .unwrap()
        .take_list(list_with(BOB, &[], 4, &[node(77)]));

    let bytes = record.to_bytes().unwrap();
    let gone = removed(2).to_bytes().unwrap();

    assert_eq!(bytes.len(), GOLDEN_RECORD_LENGTH);
    assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_RECORD_SHA256);
    assert_eq!(gone.len(), GOLDEN_REMOVED_RECORD_LENGTH);
    assert_eq!(hex(&Sha256::digest(&gone)), GOLDEN_REMOVED_RECORD_SHA256);
    assert_eq!(hex(&record.digest().to_bytes()), GOLDEN_DIGEST);
    assert_eq!(DIGEST_LENGTH, 65);
}

#[test]
fn a_record_comes_back_from_its_bytes() {
    let mut with_list = added(1);
    with_list
        .state
        .as_mut()
        .unwrap()
        .take_list(list_with(BOB, &[], 4, &[node(77)]));

    for record in [added(1), with_list, removed(2)] {
        let bytes = record.to_bytes().unwrap();

        assert_eq!(FriendRecord::from_bytes(&bytes).unwrap(), record);
        assert!(bytes.len() <= MAX_RECORD);
        record.check(own().log()).unwrap();
    }
}

#[test]
fn each_proper_prefix_of_a_record_is_refused() {
    for record in [added(1), removed(2)] {
        let bytes = record.to_bytes().unwrap();

        each_proper_prefix_is_refused(&bytes, |prefix| FriendRecord::from_bytes(prefix).is_err());
        assert!(FriendRecord::from_bytes(&[bytes, vec![0]].concat()).is_err());
    }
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
    let log = own();
    let mut add_without_state = added(1);
    add_without_state.state = None;
    let mut removal_with_state = removed(1);
    removal_with_state.state = added(1).state;
    let mut of_another_person = added(1);
    of_another_person.state = Some(State::new(proof_of(9, node(PHONE)).log().clone()));

    assert_eq!(add_without_state.check(log.log()), Err(STATE_MISMATCH));
    assert_eq!(removal_with_state.check(log.log()), Err(STATE_MISMATCH));
    assert_eq!(of_another_person.check(log.log()), Err(ANOTHER_FRIEND));
}

#[test]
fn of_nine_devices_of_a_friend_the_eight_that_connected_last_are_kept() {
    let mut state = State::new(proof_of(BOB, node(PHONE)).log().clone());

    for seed in 20..29u8 {
        let cert = proof_of(BOB, node(seed)).cert().clone();
        assert!(state.see(cert, u64::from(seed)));
    }

    let kept = state.nodes();
    assert_eq!(kept.len(), MAX_DEVICES);
    assert_eq!(kept.first(), Some(&node(28)));
    assert!(!kept.contains(&node(20)));

    let returned = proof_of(BOB, node(20)).cert().clone();
    assert!(state.see(returned, 100));
    assert_eq!(state.nodes().first(), Some(&node(20)));
    assert!(!state.nodes().contains(&node(21)));
}

#[test]
fn a_revoked_device_of_a_friend_is_dropped_first_and_does_not_come_back() {
    let mut state = State::new(proof_of(BOB, node(PHONE)).log().clone());
    for seed in 20..28u8 {
        state.see(proof_of(BOB, node(seed)).cert().clone(), u64::from(seed));
    }

    assert!(state.take_list(list_with(BOB, &[], 1, &[node(27)])));

    assert!(state.revokes(&node(27)));
    assert_eq!(state.nodes().len(), MAX_DEVICES - 1);
    assert!(!state.nodes().contains(&node(27)));
    assert!(!state.see(proof_of(BOB, node(27)).cert().clone(), 500));
    assert!(state.see(proof_of(BOB, node(28)).cert().clone(), 28));
    assert!(state.nodes().contains(&node(20)));
}

#[test]
fn the_revocation_list_of_a_friend_only_grows_and_is_checked() {
    let mut state = State::new(proof_of(BOB, node(PHONE)).log().clone());

    assert!(!state.take_list(list_with(9, &[], 5, &[node(20)])));
    assert!(state.take_list(list_with(BOB, &[], 2, &[node(20)])));
    assert!(!state.take_list(list_with(BOB, &[], 1, &[])));
    assert!(!state.take_list(list_with(BOB, &[], 2, &[node(21)])));

    assert_eq!(state.list_version(), 2);
    assert!(state.revokes(&node(20)));
}

#[test]
fn the_key_log_of_a_friend_only_grows_and_the_old_certificates_go() {
    let mut state = State::new(proof_of(BOB, node(PHONE)).log().clone());
    state.see(proof_of(BOB, node(PHONE)).cert().clone(), 1);
    let (longer, _) = rotated(BOB, &[ROTATED]);

    assert!(!state.grow(proof_of(9, node(PHONE)).log().clone()));
    assert!(state.grow(longer.clone()));
    assert!(!state.grow(proof_of(BOB, node(PHONE)).log().clone()));

    assert_eq!(state.log, longer);
    assert!(state.nodes().is_empty());
    assert!(state.see(cert_with(BOB, &[ROTATED], node(PHONE)), 2));
}

#[test]
fn a_digest_has_news_when_its_entry_wins_or_its_state_is_ahead() {
    let base = added(1);
    let renamed = FriendRecord {
        entry: entry(LAPTOP, 2, Some("Rob")),
        ..added(1)
    };
    let mut with_list = added(1);
    with_list
        .state
        .as_mut()
        .unwrap()
        .take_list(list_with(BOB, &[], 1, &[node(77)]));
    let mut with_device = added(1);
    with_device
        .state
        .as_mut()
        .unwrap()
        .see(proof_of(BOB, node(30)).cert().clone(), 9);
    let mut rotated_log = added(1);
    rotated_log
        .state
        .as_mut()
        .unwrap()
        .grow(rotated(BOB, &[ROTATED]).0);

    assert!(!base.digest().has_news_for(&base.digest()));
    for ahead in [&renamed, &with_list, &removed(1)] {
        assert!(ahead.digest().has_news_for(&base.digest()));
        assert!(!base.digest().has_news_for(&ahead.digest()));
    }
    assert!(rotated_log.digest().has_news_for(&base.digest()));
    assert!(with_device.digest().has_news_for(&base.digest()));
    assert!(base.digest().has_news_for(&with_device.digest()));
}

#[test]
fn a_book_takes_a_friend_one_time() {
    let book = FriendBook::default();

    assert_eq!(book.take(added(1), own().log()), Ok(Change::Entry));
    assert_eq!(book.take(added(1), own().log()), Ok(Change::Nothing));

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
    let (first, second) = (FriendBook::default(), FriendBook::default());
    let log = own();

    first.take(added(3), log.log()).unwrap();
    assert_eq!(first.take(removed(3), log.log()), Ok(Change::Entry));
    second.take(removed(3), log.log()).unwrap();
    assert_eq!(second.take(added(3), log.log()), Ok(Change::Nothing));

    for book in [&first, &second] {
        assert!(book.friends().is_empty());
        assert_eq!(book.level_of(person(BOB)), None);
        assert_eq!(book.digests(), [removed(3).digest()]);
    }
    assert_eq!(first.root(), second.root());
}

#[test]
fn in_a_book_an_add_of_a_higher_version_brings_a_removed_friend_back() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    book.take(removed(2), own().log()).unwrap();

    assert_eq!(book.take(added(2), own().log()), Ok(Change::Nothing));
    assert_eq!(book.take(added(3), own().log()), Ok(Change::Entry));

    assert_eq!(book.friends().len(), 1);
}

#[test]
fn a_book_takes_the_devices_that_another_own_device_saw() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let mut seen_more = added(1);
    seen_more
        .state
        .as_mut()
        .unwrap()
        .see(proof_of(BOB, node(30)).cert().clone(), SIGNED_AT + 5);

    assert_eq!(book.take(seen_more, own().log()), Ok(Change::State));

    assert_eq!(book.friends()[0].devices(), [node(30), node(PHONE)]);
}

#[test]
fn a_book_refuses_a_record_that_does_not_verify() {
    let book = FriendBook::default();
    let tablet = limited(ALICE, node(PHONE));
    let by_limited = FriendRecord {
        entry: entry(PHONE, 1, Some("Bob")),
        signer: tablet.cert().clone(),
        state: added(1).state,
    };

    assert!(book.take(by_limited, own().log()).is_err());
    assert!(
        book.take(added(1), proof_of(9, node(LAPTOP)).log())
            .is_err()
    );
    assert!(book.friends().is_empty());
}

#[test]
fn a_book_holds_at_most_1024_friends() {
    let book = FriendBook::default();
    let own = own();
    let record = |index: u32| {
        let mut friend = [0xEE; 32];
        friend[..4].copy_from_slice(&index.to_be_bytes());
        FriendRecord {
            entry: FriendEntry::sign(
                &secret(LAPTOP),
                person(ALICE),
                PersonId::from_bytes(friend),
                1,
                None,
                SIGNED_AT,
            )
            .unwrap(),
            signer: own.cert().clone(),
            state: None,
        }
    };

    for index in 0..u32::try_from(MAX_FRIENDS).unwrap() {
        book.take(record(index), own.log()).unwrap();
    }

    assert_eq!(MAX_FRIENDS, 1024);
    assert_eq!(book.take(record(5000), own.log()), Err(FULL));
    assert_eq!(book.take(added(1), own.log()), Err(FULL));
    assert_eq!(book.digests().len(), MAX_FRIENDS);
}

#[test]
fn a_device_with_the_full_role_adds_and_removes_a_friend() {
    let book = FriendBook::default();
    let (own, theirs) = (own(), proof_of(BOB, node(PHONE)));

    let friend = book
        .add(&secret(LAPTOP), &own, &theirs, name("Bob"), SIGNED_AT)
        .unwrap();
    assert_eq!(friend.person(), person(BOB));
    assert_eq!(
        book.record(person(BOB).as_bytes()).unwrap().entry.version(),
        1
    );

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
}

#[test]
fn a_friend_at_the_highest_version_can_still_be_removed_and_then_never_added_again() {
    let book = FriendBook::default();
    let (own, theirs) = (own(), proof_of(BOB, node(PHONE)));
    book.take(added(u32::MAX), own.log()).unwrap();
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
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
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

#[test]
fn a_book_reads_its_friends_from_its_directory() {
    let dir = TempDir::new("friend-book");
    let own = own();
    let book = FriendBook::load(Some(dir.file("friends")), Some(own.log())).unwrap();
    book.take(added(1), own.log()).unwrap();
    let digests = book.digests();

    let read = FriendBook::load(Some(dir.file("friends")), Some(own.log())).unwrap();

    assert_eq!(read.digests(), digests);
    assert_eq!(read.friends(), book.friends());
    let file = dir.file("friends").join(format!("{}.friend", person(BOB)));
    assert_eq!(std::fs::read(file).unwrap(), added(1).to_bytes().unwrap());
}

#[test]
fn a_book_refuses_a_directory_with_a_damaged_file_or_a_file_of_another_person() {
    let dir = TempDir::new("friend-book-bad");
    let own = own();
    let book = FriendBook::load(Some(dir.file("friends")), Some(own.log())).unwrap();
    book.take(added(1), own.log()).unwrap();
    let file = dir.file("friends").join(format!("{}.friend", person(BOB)));

    let of_another = FriendBook::load(
        Some(dir.file("friends")),
        Some(proof_of(9, node(LAPTOP)).log()),
    );
    std::fs::write(&file, [1, 2, 3]).unwrap();
    let damaged = FriendBook::load(Some(dir.file("friends")), Some(own.log()));

    for outcome in [of_another, damaged] {
        assert!(matches!(outcome, Err(Error::InvalidFriendFile { path, .. }) if path == file));
    }
}

#[test]
fn a_node_without_a_proof_has_an_empty_book() {
    let dir = TempDir::new("friend-book-open");

    let book = FriendBook::load(Some(dir.file("friends")), None).unwrap();

    assert!(book.friends().is_empty());
    assert_eq!(book.root(), FriendBook::default().root());
}

fn met(
    book: &FriendBook,
    proof: &DeviceProof,
    list: &[u8],
    remote: NodeId,
) -> Result<DeviceProof, &'static str> {
    let held = book.state_of(person(BOB)).map(|state| state.log.root_seq());
    let records = proof.log().after(held.unwrap_or(0)).to_vec();
    book.meet(
        person(BOB),
        records,
        &proof.cert().to_canonical_bytes(),
        list,
        remote,
        proof.log().tip(),
        SIGNED_AT + 60,
    )
}

#[test]
fn a_device_of_a_friend_that_shows_a_valid_certificate_is_remembered() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let second = proof_of(BOB, node(30));

    let shown = met(&book, &second, &[], node(30)).unwrap();

    assert_eq!(shown, second);
    assert_eq!(book.friends()[0].devices(), [node(30), node(PHONE)]);
}

#[test]
fn a_device_that_shows_a_certificate_that_is_not_its_own_or_not_valid_is_refused() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let second = proof_of(BOB, node(30));
    let stranger = proof_of(9, node(30));

    assert_eq!(met(&book, &second, &[], node(31)), Err(FOREIGN));
    assert_eq!(met(&book, &stranger, &[], node(30)), Err(NOT_CONTINUED));
    let forged = book.meet(
        person(BOB),
        Vec::new(),
        &stranger.cert().to_canonical_bytes(),
        &[],
        node(30),
        second.log().tip(),
        SIGNED_AT,
    );
    assert_eq!(forged, Err(NOT_VALID));
    assert_eq!(book.friends()[0].devices(), [node(PHONE)]);
}

#[test]
fn a_device_of_a_person_that_is_not_a_friend_is_refused() {
    let book = FriendBook::default();
    book.take(removed(1), own().log()).unwrap();

    let outcome = met(&book, &proof_of(BOB, node(PHONE)), &[], node(PHONE));

    assert_eq!(outcome, Err(NOT_A_FRIEND));
}

#[test]
fn a_device_of_a_friend_is_refused_once_the_revocation_list_of_the_friend_names_it() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let list = list_with(BOB, &[], 1, &[node(30)]).to_canonical_bytes();
    met(&book, &proof_of(BOB, node(30)), &[], node(30)).unwrap();

    met(&book, &proof_of(BOB, node(PHONE)), &list, node(PHONE)).unwrap();

    assert_eq!(
        met(&book, &proof_of(BOB, node(30)), &[], node(30)),
        Err(REVOKED_NODE)
    );
    assert_eq!(book.friends()[0].devices(), [node(PHONE)]);
}

#[test]
fn a_revoked_device_that_brings_the_list_that_names_it_is_refused_in_the_same_hello() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let list = list_with(BOB, &[], 1, &[node(30)]).to_canonical_bytes();

    let outcome = met(&book, &proof_of(BOB, node(30)), &list, node(30));

    assert_eq!(outcome, Err(REVOKED_NODE));
    assert_eq!(book.state_of(person(BOB)).unwrap().list_version(), 1);
}

#[test]
fn a_device_of_a_friend_brings_the_rotation_of_its_person() {
    let book = FriendBook::default();
    book.take(added(1), own().log()).unwrap();
    let rotated = proof_with(BOB, &[ROTATED], node(30));

    met(&book, &rotated, &[], node(30)).unwrap();

    assert_eq!(book.state_of(person(BOB)).unwrap().log.root_seq(), 1);
    assert_eq!(book.friends()[0].devices(), [node(30)]);
    assert_eq!(
        met(&book, &proof_of(BOB, node(PHONE)), &[], node(PHONE)),
        Err(NOT_CONTINUED)
    );
}
