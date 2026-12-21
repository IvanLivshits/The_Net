use std::fs::write;

use sha2::{Digest, Sha256};

use super::{HEAD_LENGTH, MAX_BYTES, MAX_NODES, RevocationList, testing::node};
use crate::{
    error::Error, fs::testing::TempDir, id::NodeId, person::InceptionRecord, root::RootKey,
    rotation::KeyLog,
};

const GOLDEN_SHA256: &str = "3bf05722007fb51545aac30a060bbb4bad5097df7301d39afb5fa9746154b594";
const GOLDEN_LENGTH: usize = 3455;

#[test]
fn load_reads_the_list_that_a_file_holds() {
    let dir = TempDir::new("list-load");
    let path = dir.file("node.revoked");
    let alice = person(1);
    let stored = list(&alice, 4, &[7, 9]);
    write(&path, stored.to_canonical_bytes()).unwrap();

    let loaded = RevocationList::load(&path).unwrap();

    assert_eq!(loaded, stored);
    loaded.verify(&alice.record).unwrap();
}

#[test]
fn store_writes_the_list_and_replaces_an_older_one() {
    let dir = TempDir::new("list-store");
    let path = dir.file("node.revoked");
    let alice = person(1);
    let (first, second) = (list(&alice, 1, &[7]), list(&alice, 2, &[7, 9]));

    first.store(&path).unwrap();
    assert_eq!(RevocationList::load(&path).unwrap(), first);
    second.store(&path).unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), second.to_canonical_bytes());
    assert_eq!(std::fs::read_dir(dir.file("")).unwrap().count(), 1);
}

#[test]
fn store_changes_nothing_while_the_temporary_file_exists() {
    let dir = TempDir::new("list-store-busy");
    let path = dir.file("node.revoked");
    let tmp = dir.file("node.revoked.tmp");
    let alice = person(1);
    list(&alice, 1, &[7]).store(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    write(&tmp, b"left over").unwrap();

    let busy = list(&alice, 2, &[7, 9]).store(&path).unwrap_err();
    let nowhere = list(&alice, 2, &[7, 9])
        .store(&dir.file("absent/node.revoked"))
        .unwrap_err();

    assert!(
        matches!(&busy, Error::RevocationBusy { path } if *path == tmp),
        "{busy}"
    );
    assert!(matches!(nowhere, Error::WriteFile { .. }), "{nowhere}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(std::fs::read(&tmp).unwrap(), b"left over");
}

#[test]
fn load_reports_a_missing_file_a_broken_file_and_a_directory() {
    let dir = TempDir::new("list-load-errors");
    let missing = dir.file("absent.revoked");
    let broken = dir.file("broken.revoked");
    write(&broken, b"not a list").unwrap();

    let error = RevocationList::load(&missing).unwrap_err();
    assert!(
        matches!(&error, Error::RevocationListMissing { path } if *path == missing),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        format!("{} does not exist", missing.display())
    );

    let error = RevocationList::load(&broken).unwrap_err();
    assert!(
        matches!(&error, Error::InvalidRevocationFile { path, source }
                if *path == broken
                    && matches!(source.downcast_ref(), Some(Error::InvalidRevocationList(_)))),
        "{error}"
    );

    let error = RevocationList::load(&dir.file("")).unwrap_err();
    assert!(
        matches!(error, Error::ReadFile { .. })
            || (cfg!(windows) && matches!(error, Error::RevocationListMissing { .. })),
        "{error}"
    );
}

#[test]
fn load_refuses_a_file_that_is_larger_than_the_largest_list() {
    let dir = TempDir::new("list-load-large");
    let fits = dir.file("fits.revoked");
    let large = dir.file("large.revoked");
    write(&fits, vec![1u8; MAX_BYTES as usize]).unwrap();
    write(&large, vec![1u8; MAX_BYTES as usize + 1]).unwrap();
    let reason = |path: &std::path::Path| match RevocationList::load(path).unwrap_err() {
        Error::InvalidRevocationFile { source, .. } => match source.downcast_ref() {
            Some(Error::InvalidRevocationList(reason)) => *reason,
            other => panic!("{other:?}"),
        },
        other => panic!("{other}"),
    };

    assert_ne!(reason(&fits), "the file is too large");
    assert_eq!(reason(&large), "the file is too large");
}

struct Person {
    root: RootKey,
    record: KeyLog,
}

fn person(seed: u8) -> Person {
    let root = RootKey::from_seed([seed; 32]);
    let next = RootKey::from_seed([seed.wrapping_add(2); 32]);
    let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
    Person { root, record }
}

fn list(person: &Person, version: u64, seeds: &[u8]) -> RevocationList {
    let nodes = seeds.iter().map(|seed| node(*seed)).collect();
    RevocationList::sign(&person.root, &person.record, version, nodes).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn invalid(bytes: &[u8]) -> &'static str {
    match RevocationList::from_canonical_bytes(bytes) {
        Err(Error::InvalidRevocationList(reason)) => reason,
        other => panic!("expected an invalid list, got {other:?}"),
    }
}

#[test]
fn the_golden_list_of_a_hybrid_root_is_fixed() {
    let root = RootKey::from_seeds([1; 32], [2; 32]);
    let next = RootKey::from_seeds([3; 32], [3; 32]);
    let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));

    let list = RevocationList::sign(&root, &record, 1, vec![node(4)]).unwrap();
    let bytes = list.to_canonical_bytes();

    list.verify(&record).unwrap();
    assert_eq!(bytes.len(), GOLDEN_LENGTH);
    assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_SHA256);
}

#[test]
fn a_signed_list_verifies_and_names_its_fields() {
    let alice = person(1);
    let signed = list(&alice, 7, &[4, 5, 6]);

    signed.verify(&alice.record).unwrap();
    assert_eq!(signed.format_version(), 1);
    assert_eq!(signed.person_id(), alice.record.person_id());
    assert_eq!(signed.root_seq(), 0);
    assert_eq!(signed.version(), 7);
    assert_eq!(signed.nodes().len(), 3);
    alice
        .record
        .current()
        .verify(
            "thenet/revocation/v1",
            &signed.to_canonical_bytes()[..HEAD_LENGTH + 3 * 32],
            signed.signature(),
        )
        .unwrap();
}

#[test]
fn the_nodes_are_sorted_by_their_bytes_and_have_no_duplicates() {
    let alice = person(1);
    let signed = list(&alice, 1, &[6, 4, 5, 4, 6]);
    let again = list(&alice, 1, &[4, 5, 6]);

    let keys: Vec<&[u8; 32]> = signed.nodes().iter().map(NodeId::as_bytes).collect();
    assert_eq!(keys.len(), 3);
    assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(signed, again);
}

#[test]
fn a_list_contains_the_nodes_that_it_revokes_and_no_other() {
    let alice = person(1);
    let signed = list(&alice, 1, &[4, 5, 6, 7, 8]);
    let empty = list(&alice, 1, &[]);

    for seed in 4..=8 {
        assert!(signed.contains(&node(seed)), "{seed}");
    }
    for seed in [1, 2, 3, 9, 10] {
        assert!(!signed.contains(&node(seed)), "{seed}");
    }
    assert!(!empty.contains(&node(4)));
    empty.verify(&alice.record).unwrap();
}

#[test]
fn the_bytes_round_trip() {
    let alice = person(1);
    for signed in [list(&alice, 1, &[]), list(&alice, u64::MAX, &[4, 5, 6])] {
        let bytes = signed.to_canonical_bytes();

        let parsed = RevocationList::from_canonical_bytes(&bytes).unwrap();

        assert_eq!(parsed, signed);
        assert_eq!(parsed.to_canonical_bytes(), bytes);
        parsed.verify(&alice.record).unwrap();
    }
}

#[test]
fn the_layout_is_fixed() {
    let alice = person(1);
    let signed = list(&alice, 0x0102_0304_0506_0708, &[4, 5]);
    let bytes = signed.to_canonical_bytes();
    let signature = signed.signature().to_canonical_bytes();

    assert_eq!(HEAD_LENGTH, 47);
    assert_eq!(bytes[0], 0x01);
    assert_eq!(bytes[1..33], *alice.record.person_id().as_bytes());
    assert_eq!(bytes[33..37], [0, 0, 0, 0]);
    assert_eq!(bytes[37..45], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(bytes[45..47], [0, 2]);
    assert_eq!(bytes[47..79], *signed.nodes()[0].as_bytes());
    assert_eq!(bytes[79..111], *signed.nodes()[1].as_bytes());
    assert_eq!(bytes[111..113], (signature.len() as u16).to_be_bytes());
    assert_eq!(bytes[113..], signature);
}

#[test]
fn every_changed_byte_fails_to_parse_or_to_verify() {
    let alice = person(1);
    let bytes = list(&alice, 3, &[4, 5]).to_canonical_bytes();

    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;

        let accepted = RevocationList::from_canonical_bytes(&changed)
            .and_then(|parsed| parsed.verify(&alice.record));

        assert!(accepted.is_err(), "byte {index}");
    }
}

#[test]
fn bytes_that_are_cut_or_extended_do_not_parse() {
    let alice = person(1);
    let bytes = list(&alice, 3, &[4, 5]).to_canonical_bytes();

    for length in 0..bytes.len() {
        assert!(
            RevocationList::from_canonical_bytes(&bytes[..length]).is_err(),
            "{length}"
        );
    }
    let mut extended = bytes.clone();
    extended.push(0);
    assert_eq!(invalid(&extended), "the length of the signature is wrong");
    assert_eq!(invalid(&bytes[..10]), "the bytes end too early");
}

#[test]
fn a_list_of_another_person_does_not_verify() {
    let alice = person(1);
    let bob = person(5);
    let signed = list(&alice, 1, &[4]);

    let error = signed.verify(&bob.record).unwrap_err();

    assert!(
        matches!(
            error,
            Error::RevocationPersonMismatch { expected, found }
                if expected == bob.record.person_id() && found == alice.record.person_id()
        ),
        "{error}"
    );
}

#[test]
fn a_list_that_another_key_signed_does_not_verify() {
    let alice = person(1);
    let bob = person(5);
    let mut forged = list(&alice, 1, &[4]);
    forged.signature = list(&bob, 1, &[4]).signature;

    assert!(matches!(
        forged.verify(&alice.record),
        Err(Error::BadSignature)
    ));
}

#[test]
fn a_root_key_that_is_not_the_current_one_does_not_sign() {
    let alice = person(1);
    let bob = person(5);

    let error = RevocationList::sign(&bob.root, &alice.record, 1, vec![node(4)]).unwrap_err();

    assert!(matches!(error, Error::NotCurrentRoot), "{error}");
}

#[test]
fn a_root_seq_other_than_0_does_not_verify() {
    let alice = person(1);
    let mut signed = list(&alice, 1, &[4]);
    signed.body.root_seq = 1;
    signed.signature = alice
        .root
        .sign("thenet/revocation/v1", &signed.body.to_bytes())
        .unwrap();
    let parsed = RevocationList::from_canonical_bytes(&signed.to_canonical_bytes()).unwrap();

    let error = parsed.verify(&alice.record).unwrap_err();

    assert_eq!(parsed.root_seq(), 1);
    assert!(matches!(error, Error::UnknownRootSeq(1)), "{error}");
}

fn with_nodes(person: &Person, nodes: Vec<NodeId>) -> Vec<u8> {
    let mut signed = list(person, 1, &[]);
    signed.body.nodes = nodes;
    signed.signature = person
        .root
        .sign("thenet/revocation/v1", &signed.body.to_bytes())
        .unwrap();
    signed.to_canonical_bytes()
}

#[test]
fn unsorted_or_duplicate_nodes_in_the_bytes_are_rejected() {
    let alice = person(1);
    let sorted = list(&alice, 1, &[4, 5]).nodes().to_vec();
    let (low, high) = (sorted[0], sorted[1]);

    RevocationList::from_canonical_bytes(&with_nodes(&alice, vec![low, high])).unwrap();
    for nodes in [vec![high, low], vec![low, low], vec![low, high, high]] {
        assert_eq!(
            invalid(&with_nodes(&alice, nodes)),
            "the node ids are not sorted and unique"
        );
    }
}

#[test]
fn bytes_with_an_unknown_version_the_list_version_0_or_a_bad_key_are_rejected() {
    let alice = person(1);
    let bytes = list(&alice, 1, &[4]).to_canonical_bytes();

    let mut version = bytes.clone();
    version[0] = 0x02;
    let mut zero = bytes.clone();
    zero[37..45].fill(0);
    let mut signature = bytes.clone();
    signature[HEAD_LENGTH + 32 + 2] = 0x7f;

    assert_eq!(invalid(&version), "the version is not known");
    assert_eq!(invalid(&zero), "the list version is 0");
    assert_eq!(invalid(&signature), "the signature is not a root signature");
    assert_eq!(invalid(&[]), "the bytes end too early");
}

#[test]
fn a_list_holds_at_most_1024_nodes() {
    let alice = person(1);
    let many = |count: usize| -> Vec<NodeId> {
        (0..count)
            .map(|index| {
                let mut seed = [7u8; 32];
                seed[..8].copy_from_slice(&(index as u64).to_be_bytes());
                NodeId::new(iroh::SecretKey::from_bytes(&seed).public())
            })
            .collect()
    };

    let full = RevocationList::sign(&alice.root, &alice.record, 1, many(MAX_NODES)).unwrap();
    let error =
        RevocationList::sign(&alice.root, &alice.record, 1, many(MAX_NODES + 1)).unwrap_err();
    let mut sorted = many(MAX_NODES + 1);
    sorted.sort_unstable_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    let bytes = full.to_canonical_bytes();

    assert_eq!(MAX_NODES, 1024);
    assert_eq!(MAX_BYTES, 47 + 1024 * 32 + 2 + 8192);
    assert_eq!(full.nodes().len(), 1024);
    assert!(matches!(error, Error::RevocationListFull), "{error}");
    assert!((bytes.len() as u64) <= MAX_BYTES);
    assert_eq!(RevocationList::from_canonical_bytes(&bytes).unwrap(), full);
    assert_eq!(
        invalid(&with_nodes(&alice, sorted)),
        "the list holds too many nodes"
    );
}

#[test]
fn the_list_version_0_is_not_signed() {
    let alice = person(1);

    let error = RevocationList::sign(&alice.root, &alice.record, 0, vec![node(4)]).unwrap_err();

    assert!(
        matches!(error, Error::InvalidRevocationList("the list version is 0")),
        "{error}"
    );
}

#[test]
fn a_list_drops_from_another_when_it_lacks_one_of_its_devices() {
    let alice = person(1);
    let older = list(&alice, 1, &[4, 5]);

    assert!(!list(&alice, 2, &[4, 5]).drops_from(&older));
    assert!(!list(&alice, 2, &[6, 5, 4]).drops_from(&older));
    assert!(!older.drops_from(&older));
    assert!(list(&alice, 2, &[4]).drops_from(&older));
    assert!(list(&alice, 2, &[5, 6]).drops_from(&older));
    assert!(list(&alice, 2, &[6, 7, 8]).drops_from(&older));
    assert!(!older.drops_from(&list(&alice, 1, &[5])));
}

#[test]
fn a_list_is_newer_only_with_a_higher_version_of_the_same_person() {
    let alice = person(1);
    let bob = person(5);
    let second = list(&alice, 2, &[4, 5]);

    assert!(second.is_newer_than(&list(&alice, 1, &[4])));
    assert!(!second.is_newer_than(&list(&alice, 2, &[4])));
    assert!(!second.is_newer_than(&second));
    assert!(!second.is_newer_than(&list(&alice, 3, &[4, 5, 6])));
    assert!(!second.is_newer_than(&list(&bob, 1, &[4])));
    assert!(!list(&bob, 9, &[4]).is_newer_than(&second));
}

fn after_rotation(seed: u8) -> (Person, KeyLog) {
    let old = person(seed);
    let next = RootKey::from_seed([seed.wrapping_add(2); 32]);
    let (log, _) = old.record.rotate(&next).unwrap();
    (old, log)
}

#[test]
fn a_list_of_the_current_root_key_verifies_after_a_rotation() {
    let (_, log) = after_rotation(1);
    let next = RootKey::from_seed([3; 32]);

    let signed = RevocationList::sign(&next, &log, 2, vec![node(4)]).unwrap();

    assert_eq!(signed.root_seq(), 1);
    signed.verify(&log).unwrap();
}

#[test]
fn a_list_of_an_earlier_root_key_is_outdated() {
    let (old, log) = after_rotation(1);
    let signed = list(&old, 9, &[4]);
    signed.verify(&old.record).unwrap();

    let error = signed.verify(&log).unwrap_err();

    assert!(
        matches!(
            error,
            Error::OutdatedRootSeq {
                found: 0,
                current: 1
            }
        ),
        "{error}"
    );
}

#[test]
fn a_list_of_a_later_root_key_than_the_log_is_unknown() {
    let (old, log) = after_rotation(1);
    let next = RootKey::from_seed([3; 32]);
    let signed = RevocationList::sign(&next, &log, 2, vec![node(4)]).unwrap();

    let error = signed.verify(&old.record).unwrap_err();

    assert!(matches!(error, Error::UnknownRootSeq(1)), "{error}");
}

#[test]
fn the_old_root_key_signs_no_list_after_a_rotation() {
    let (old, log) = after_rotation(1);

    let error = RevocationList::sign(&old.root, &log, 2, vec![node(4)]).unwrap_err();

    assert!(matches!(error, Error::NotCurrentRoot), "{error}");
}
