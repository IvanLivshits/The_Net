use std::{
    fs::{read, read_dir, remove_file, write},
    path::Path,
};

use super::{LOCK, MARK, RootStore};
use crate::{
    device_cert::{DeviceActions, DeviceRole},
    device_proof::DeviceProof,
    error::Error,
    fs::{Claim, claim, testing::TempDir},
    id::NodeId,
    passphrase::Passphrase,
    person::InceptionRecord,
    revocation::testing::node as device,
    root::{RootAlgorithm, RootKey},
    rotation::KeyLog,
};

const ISSUED: u64 = 1_765_000_000;
const ROTATED: u64 = 1_770_000_000;
const OWN: u8 = 7;
const OTHER: u8 = 8;
const REVOKED: u8 = 9;

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn key(seed: u8) -> RootKey {
    RootKey::from_seed([seed; 32])
}

fn empty(dir: &TempDir) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    store.create(&key(1), &key(2), &pass()).unwrap();
    store
}

fn issue(store: &RootStore, seed: u8, role: DeviceRole, name: &str) -> DeviceProof {
    store
        .issue_device(
            device(seed),
            role,
            name.parse().unwrap(),
            ISSUED,
            Some(&pass()),
        )
        .unwrap()
}

fn full(dir: &TempDir) -> (RootStore, [DeviceProof; 3]) {
    let store = empty(dir);
    let proofs = [
        issue(&store, OWN, DeviceRole::Full, "desk"),
        issue(
            &store,
            OTHER,
            DeviceRole::Limited(DeviceActions::none()),
            "phone",
        ),
        issue(&store, REVOKED, DeviceRole::Full, "lost"),
    ];
    store
        .revoke(device(REVOKED), device(OWN), Some(&pass()))
        .unwrap();
    (store, proofs)
}

fn rotate(store: &RootStore) -> crate::error::Result<super::RotationReport> {
    store.rotate(device(OWN), ROTATED, &pass())
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
    names(&store.dir)
        .into_iter()
        .filter(|name| name != LOCK)
        .map(|name| {
            let bytes = read(store.dir.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

fn stopping(store: &RootStore, after: usize) -> RootStore {
    RootStore {
        stop_after: Some(after),
        ..store.clone()
    }
}

fn rotated_state(store: &RootStore, seq: u32, version: u64) {
    let status = store.status().unwrap();
    let log = store.key_log().unwrap();
    assert_eq!(log.root_seq(), seq);
    assert_eq!(status.current(), log.current());
    assert!(status.next_on_device());
    assert!(status.encrypted());

    let current = store.load_current(Some(&pass())).unwrap();
    assert_eq!(current.public(), *log.current());
    assert!(log.commits_to(&store.load_next(Some(&pass())).unwrap().public()));

    let list = store.revocation_list().unwrap().unwrap();
    list.verify(&log).unwrap();
    assert_eq!(list.root_seq(), seq);
    assert_eq!(list.version(), version);
    assert_eq!(list.nodes(), [device(REVOKED)]);

    let bundle = store.rotation_bundle().unwrap().unwrap();
    assert_eq!(*bundle.log(), log);
    let reissued: Vec<NodeId> = bundle.certs().iter().map(|cert| cert.node()).collect();
    assert_eq!(reissued, [device(OWN), device(OTHER)]);
    for cert in bundle.certs() {
        cert.verify(&log).unwrap();
        assert_eq!(cert.root_seq(), seq);
        assert_eq!(cert.issued_at(), ROTATED);
    }

    let issued: Vec<(NodeId, u64)> = store
        .devices()
        .unwrap()
        .iter()
        .map(|entry| (entry.node(), entry.issued_at()))
        .collect();
    assert_eq!(
        issued,
        [
            (device(OWN), ROTATED),
            (device(OTHER), ROTATED),
            (device(REVOKED), ISSUED)
        ]
    );
    assert_eq!(
        names(&store.dir),
        [
            "current.key",
            "devices.list",
            "inception.record",
            "key.log",
            "next.key",
            "revoked.list",
            "rotation.bundle",
            "rotation.lock"
        ]
    );
}

#[test]
fn a_rotation_moves_the_store_to_the_next_key() {
    let dir = TempDir::new("rotate");
    let (store, _) = full(&dir);
    let old_next = store.load_next(Some(&pass())).unwrap().public();

    let report = rotate(&store).unwrap();

    assert_eq!(report.root_seq(), 1);
    assert_eq!(report.reissued(), 2);
    assert!(report.own_reissued());
    rotated_state(&store, 1, 2);
    let log = store.key_log().unwrap();
    assert_eq!(log.rotations().len(), 1);
    assert_eq!(*log.current(), old_next);
    assert_eq!(*log.current(), key(2).public());
    let next = store.load_next(Some(&pass())).unwrap().public();
    assert_eq!(next.algorithm(), RootAlgorithm::Ed25519MlDsa65);
    assert_ne!(next, old_next);
}

#[test]
fn the_old_current_key_is_removed_and_both_new_keys_are_encrypted() {
    let dir = TempDir::new("rotate-keys");
    let (store, _) = full(&dir);
    let old = read(store.dir.join("current.key")).unwrap();

    rotate(&store).unwrap();

    for name in ["current.key", "next.key"] {
        let bytes = read(store.dir.join(name)).unwrap();
        assert_ne!(bytes, old);
        assert!(matches!(
            store.load_key(name, None),
            Err(Error::PassphraseRequired)
        ));
        let wrong = Passphrase::new("another passphrase".to_string());
        assert!(matches!(
            store.load_key(name, Some(&wrong)),
            Err(Error::WrongPassphrase)
        ));
    }
    assert_eq!(crate::sealed::public(&old).unwrap(), key(1).public());
    for name in names(&store.dir) {
        let bytes = read(store.dir.join(name)).unwrap();
        if let Ok(public) = crate::sealed::public(&bytes) {
            assert_ne!(public, key(1).public());
        }
    }
}

#[test]
fn the_new_certificates_verify_with_the_new_log_and_the_old_ones_are_outdated() {
    let dir = TempDir::new("rotate-certs");
    let (store, old) = full(&dir);

    rotate(&store).unwrap();

    let log = store.key_log().unwrap();
    let bundle = store.rotation_bundle().unwrap().unwrap();
    let roles = [
        (OWN, DeviceRole::Full, "desk"),
        (OTHER, DeviceRole::Limited(DeviceActions::none()), "phone"),
    ];
    for (seed, role, name) in roles {
        let proof = bundle.proof_for(device(seed)).unwrap();
        proof.verify().unwrap();
        assert_eq!(*proof.log(), log);
        assert_eq!(*proof.cert().role(), role);
        assert_eq!(proof.cert().name().as_str(), name);
    }
    assert_eq!(bundle.proof_for(device(REVOKED)), None);
    for proof in &old {
        let error = proof.cert().verify(&log).unwrap_err();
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
}

#[test]
fn the_old_current_key_signs_nothing_through_the_store_after_a_rotation() {
    let dir = TempDir::new("rotate-old-key");
    let (store, _) = full(&dir);
    let old = read(store.dir.join("current.key")).unwrap();
    rotate(&store).unwrap();
    let before = store.devices().unwrap();

    remove_file(store.dir.join("current.key")).unwrap();
    write(store.dir.join("current.key"), &old).unwrap();

    let refused = |error: Error| {
        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    };
    refused(store.status().unwrap_err());
    refused(
        store
            .issue_device(
                device(20),
                DeviceRole::Full,
                "new".parse().unwrap(),
                ROTATED,
                Some(&pass()),
            )
            .unwrap_err(),
    );
    refused(
        store
            .revoke(device(OTHER), device(OWN), Some(&pass()))
            .unwrap_err(),
    );
    refused(rotate(&store).unwrap_err());
    assert_eq!(
        read(store.dir.join("devices.list")).unwrap(),
        crate::issued::encode(&before).unwrap()
    );
}

#[test]
fn a_crash_after_any_step_leaves_the_old_state_or_the_new_one() {
    let mut finished_from = None;
    let mut steps = 0;
    for after in 1.. {
        let dir = TempDir::new(&format!("rotate-crash-{after}"));
        let (store, _) = full(&dir);
        let before = contents(&store);

        let outcome = rotate(&stopping(&store, after));

        let Err(error) = outcome else {
            steps = after - 1;
            rotated_state(&store, 1, 2);
            break;
        };
        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
        let seq = store.key_log().unwrap().root_seq();
        if seq == 0 {
            assert_eq!(finished_from, None, "step {after} went back");
            assert_eq!(contents(&store), before, "step {after}");
        } else {
            finished_from.get_or_insert(after);
            rotated_state(&store, 1, 2);
        }

        store
            .revoke(device(OTHER), device(OWN), Some(&pass()))
            .unwrap();
        let report = rotate(&store).unwrap();
        assert_eq!(report.root_seq(), seq + 1, "step {after}");
        assert_eq!(report.reissued(), 1);
    }

    assert_eq!(steps, 18);
    assert_eq!(finished_from, Some(11));
}

#[test]
fn a_crash_leaves_the_files_of_the_step_and_the_next_use_of_the_store_removes_them() {
    let dir = TempDir::new("rotate-crash-files");
    let (store, _) = full(&dir);

    rotate(&stopping(&store, 6)).unwrap_err();
    let left = names(&store.dir);
    for name in [
        "revoked.list.tmp",
        "devices.list.tmp",
        "relays.list.tmp",
        "rotation.new",
    ] {
        assert!(left.iter().any(|found| found == name), "{left:?}");
    }
    assert_eq!(
        names(&store.dir.join("rotation.new")),
        ["current.key", "next.key"]
    );
    store.status().unwrap();
    assert!(!names(&store.dir).iter().any(|name| {
        name.ends_with(".tmp") || name == "rotation.new" || name == "rotation.ready"
    }));

    rotate(&stopping(&store, 13)).unwrap_err();
    let left = names(&store.dir);
    assert!(left.iter().any(|name| name == "rotation.ready"), "{left:?}");
    assert!(!left.iter().any(|name| name == "rotation.new"), "{left:?}");
    assert_eq!(
        names(&store.dir.join("rotation.ready")),
        ["current.key", "key.log", "next.key", "rotation.bundle"]
    );
    rotated_state(&store, 1, 2);
}

#[test]
fn a_rotation_does_not_start_while_a_revocation_or_an_issue_holds_its_file() {
    for (name, revocation) in [("revoked.list.tmp", true), ("devices.list.tmp", false)] {
        let dir = TempDir::new(&format!("rotate-busy-{revocation}"));
        let (store, _) = full(&dir);
        let tmp = store.dir.join(name);
        write(&tmp, b"").unwrap();
        let before = names(&store.dir)
            .into_iter()
            .map(|name| read(store.dir.join(name)).unwrap())
            .collect::<Vec<_>>();

        let error = rotate(&store).unwrap_err();

        match (&error, revocation) {
            (Error::RevocationBusy { path }, true) | (Error::DevicesBusy { path }, false) => {
                assert_eq!(*path, tmp)
            }
            _ => panic!("{error}"),
        }
        let after = names(&store.dir)
            .into_iter()
            .map(|name| read(store.dir.join(name)).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(after, before);
        assert!(!store.dir.join(LOCK).exists());
    }
}

#[test]
fn a_file_that_a_revocation_takes_after_the_first_look_stops_the_rotation() {
    let dir = TempDir::new("rotate-busy-late");
    let (store, _) = full(&dir);
    rotate(&store).unwrap();
    let before = contents(&store);
    let tmp = store.dir.join("devices.list.tmp");
    write(store.dir.join("devices.list.tmp.tmp"), MARK).unwrap();
    std::fs::hard_link(store.dir.join("devices.list.tmp.tmp"), &tmp).unwrap();

    store.status().unwrap();
    assert!(!tmp.exists());
    assert!(!store.dir.join("devices.list.tmp.tmp").exists());

    write(&tmp, b"an issue that runs").unwrap();
    store.status().unwrap();
    let error = rotate(&store).unwrap_err();
    assert!(matches!(error, Error::DevicesBusy { .. }), "{error}");
    assert_eq!(read(&tmp).unwrap(), b"an issue that runs");
    remove_file(&tmp).unwrap();
    assert_eq!(contents(&store), before);
}

#[test]
fn the_store_is_closed_while_another_process_rotates() {
    let dir = TempDir::new("rotate-live");
    let (store, _) = full(&dir);
    let before = contents(&store);
    let Ok(Claim::Taken(held)) = claim(&store.dir.join(LOCK), true) else {
        panic!("the lock was not free");
    };

    for error in [
        store.status().unwrap_err(),
        store.devices().unwrap_err(),
        store.revocation_list().unwrap_err(),
        store
            .revoke(device(OTHER), device(OWN), Some(&pass()))
            .unwrap_err(),
        rotate(&store).unwrap_err(),
    ] {
        assert!(
            matches!(&error, Error::RotationInProgress { path } if *path == store.dir.join(LOCK)),
            "{error}"
        );
    }
    assert_eq!(contents(&store), before);

    drop(held);
    store.status().unwrap();
    rotate(&store).unwrap();
}

#[test]
fn a_store_without_the_next_key_does_not_rotate() {
    let dir = TempDir::new("rotate-no-next");
    let (store, _) = full(&dir);
    remove_file(store.dir.join("next.key")).unwrap();
    let before = names(&store.dir);
    let bytes = contents(&store);

    let error = rotate(&store).unwrap_err();

    assert!(
        matches!(&error, Error::NextNotOnDevice { dir } if *dir == store.dir),
        "{error}"
    );
    assert_eq!(names(&store.dir), before);
    assert_eq!(contents(&store), bytes);
}

#[test]
fn a_wrong_passphrase_rotates_nothing() {
    let dir = TempDir::new("rotate-wrong");
    let (store, _) = full(&dir);
    let before = contents(&store);

    let wrong = Passphrase::new("another passphrase".to_string());
    let error = store.rotate(device(OWN), ROTATED, &wrong).unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
    assert_eq!(contents(&store), before);
    rotate(&store).unwrap();
}

#[test]
fn two_rotations_in_a_row_give_a_log_with_two_rotations() {
    let dir = TempDir::new("rotate-twice");
    let (store, first) = full(&dir);

    rotate(&store).unwrap();
    let second = store
        .rotation_bundle()
        .unwrap()
        .unwrap()
        .proof_for(device(OTHER))
        .unwrap();
    let report = rotate(&store).unwrap();

    assert_eq!(report.root_seq(), 2);
    assert_eq!(report.reissued(), 2);
    rotated_state(&store, 2, 3);
    let log = store.key_log().unwrap();
    assert_eq!(log.rotations().len(), 2);
    assert_eq!(log.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
    for (proof, found) in [(&first[1], 0), (&second, 1)] {
        let error = proof.cert().verify(&log).unwrap_err();
        assert!(
            matches!(error, Error::OutdatedRootSeq { found: seq, current: 2 } if seq == found),
            "{error}"
        );
        assert!(log.is_longer_than(proof.log()));
    }
    issue(&store, 21, DeviceRole::Full, "tablet")
        .verify()
        .unwrap();
}

#[test]
fn a_store_without_devices_and_without_a_list_rotates_and_gets_neither_file() {
    let dir = TempDir::new("rotate-bare");
    let store = empty(&dir);

    let report = rotate(&store).unwrap();

    assert_eq!(report.root_seq(), 1);
    assert_eq!(report.reissued(), 0);
    assert!(!report.own_reissued());
    assert_eq!(
        names(&store.dir),
        [
            "current.key",
            "inception.record",
            "key.log",
            "next.key",
            "rotation.bundle",
            "rotation.lock"
        ]
    );
    assert_eq!(store.revocation_list().unwrap(), None);
    assert!(store.rotation_bundle().unwrap().unwrap().certs().is_empty());
}

#[test]
fn a_device_that_is_not_the_machine_of_the_store_is_not_reported_as_its_own() {
    let dir = TempDir::new("rotate-not-own");
    let (store, _) = full(&dir);

    let report = store.rotate(device(30), ROTATED, &pass()).unwrap();

    assert_eq!(report.reissued(), 2);
    assert!(!report.own_reissued());
}

#[test]
fn a_device_that_was_issued_twice_gets_one_certificate_with_its_last_name() {
    let dir = TempDir::new("rotate-twice-issued");
    let store = empty(&dir);
    issue(&store, OTHER, DeviceRole::Full, "old name");
    issue(&store, OWN, DeviceRole::Full, "desk");
    issue(
        &store,
        OTHER,
        DeviceRole::Limited(DeviceActions::none()),
        "new name",
    );

    let report = rotate(&store).unwrap();

    assert_eq!(report.reissued(), 2);
    let bundle = store.rotation_bundle().unwrap().unwrap();
    let named: Vec<&str> = bundle
        .certs()
        .iter()
        .map(|cert| cert.name().as_str())
        .collect();
    assert_eq!(named, ["desk", "new name"]);
    assert_eq!(
        *bundle.proof_for(device(OTHER)).unwrap().cert().role(),
        DeviceRole::Limited(DeviceActions::none())
    );
    let issued: Vec<u64> = store
        .devices()
        .unwrap()
        .iter()
        .map(|entry| entry.issued_at())
        .collect();
    assert_eq!(issued, [ISSUED, ROTATED, ROTATED]);
}

fn plain(dir: &TempDir) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    std::fs::create_dir_all(&store.dir).unwrap();
    write(store.dir.join("current.key"), key(1).to_secret_bytes()).unwrap();
    write(store.dir.join("next.key"), key(2).to_secret_bytes()).unwrap();
    store
        .save_record(&InceptionRecord::new(&key(1).public(), &key(2).public()))
        .unwrap();
    store
}

#[test]
fn a_plain_store_of_an_older_version_gets_encrypted_keys_and_a_key_log() {
    let dir = TempDir::new("rotate-plain");
    let store = plain(&dir);
    assert!(!store.status().unwrap().encrypted());

    let report = rotate(&store).unwrap();

    assert_eq!(report.root_seq(), 1);
    assert!(store.status().unwrap().encrypted());
    assert!(store.dir.join("key.log").exists());
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        key(2).public()
    );
    assert!(matches!(
        store.load_next(None),
        Err(Error::PassphraseRequired)
    ));
}

#[test]
fn a_plain_store_does_not_rotate_with_a_weak_passphrase() {
    let dir = TempDir::new("rotate-plain-weak");
    let store = plain(&dir);
    let before = contents(&store);

    let weak = Passphrase::new("short".to_string());
    let error = store.rotate(device(OWN), ROTATED, &weak).unwrap_err();

    assert!(matches!(error, Error::WeakPassphrase { .. }), "{error}");
    assert_eq!(contents(&store), before);
}

#[test]
fn a_store_with_a_full_key_log_does_not_rotate() {
    let dir = TempDir::new("rotate-full");
    let store = plain(&dir);
    let mut log = KeyLog::from(InceptionRecord::new(&key(1).public(), &key(2).public()));
    for seed in 2..18 {
        log = log.rotate_to(&key(seed), &key(seed + 1).public()).unwrap();
    }
    assert_eq!(log.rotations().len(), 16);
    write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();
    for (name, seed) in [("current.key", 17), ("next.key", 18)] {
        write(store.dir.join(name), key(seed).to_secret_bytes()).unwrap();
    }
    store.status().unwrap();
    let before = contents(&store);

    let error = rotate(&store).unwrap_err();

    assert!(matches!(error, Error::KeyLogFull), "{error}");
    assert_eq!(contents(&store), before);
    assert_eq!(store.key_log().unwrap(), log);
}

#[test]
fn a_store_without_an_identity_does_not_rotate_and_stays_empty() {
    let dir = TempDir::new("rotate-none");
    let store = RootStore::cheap(&dir.file("root"));

    let error = rotate(&store).unwrap_err();

    assert!(matches!(error, Error::NoRoot { .. }), "{error}");
    assert!(!store.dir.exists());
}

#[test]
fn the_bundle_is_absent_before_a_rotation_and_a_bad_file_is_an_error() {
    let dir = TempDir::new("rotate-bundle");
    let (store, _) = full(&dir);
    assert_eq!(store.rotation_bundle().unwrap(), None);
    let path = store.dir.join("rotation.bundle");

    rotate(&store).unwrap();
    let first = read(&path).unwrap();
    rotate(&store).unwrap();
    let second = read(&path).unwrap();

    for (bytes, reason) in [
        (first, "the bundle holds another key log"),
        (
            second[..second.len() - 1].to_vec(),
            "the bytes end too early",
        ),
        (
            vec![0u8; crate::bundle::MAX_BYTES as usize + 1],
            "the file is too large",
        ),
    ] {
        write(&path, bytes).unwrap();
        let error = store.rotation_bundle().unwrap_err();
        assert!(
            matches!(&error, Error::InvalidBundleFile { path: found, reason: why }
                    if *found == path && *why == reason),
            "{error}"
        );
    }
    write(&path, second).unwrap();
    store.rotation_bundle().unwrap().unwrap();
}
