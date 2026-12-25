use std::fs::{read, read_dir, write};

use super::{IssuedDevice, MAX_DEVICES, RootStore, replaces};
use crate::rotation::KeyLog;
use crate::{
    backup::RootSlot,
    device_cert::{DeviceActions, DeviceRole},
    device_proof::DeviceProof,
    error::{Error, report},
    fs::testing::TempDir,
    id::NodeId,
    passphrase::Passphrase,
    person::{InceptionRecord, PersonId},
    revocation::{RevocationList, testing::node as device},
    root::{RootAlgorithm, RootKey},
};

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn plain(store: &RootStore, name: &str, key: &RootKey) {
    std::fs::create_dir_all(&store.dir).unwrap();
    write(store.dir.join(name), key.to_secret_bytes()).unwrap();
}

fn known(store: &RootStore) -> PersonId {
    store
        .create(
            &RootKey::from_seed([1; 32]),
            &RootKey::from_seed([2; 32]),
            &pass(),
        )
        .unwrap()
}

fn record() -> InceptionRecord {
    InceptionRecord::new(
        &RootKey::from_seed([1; 32]).public(),
        &RootKey::from_seed([2; 32]).public(),
    )
}

fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
    names(store)
        .into_iter()
        .map(|name| {
            let bytes = read(store.dir.join(&name)).unwrap();
            (name, bytes)
        })
        .collect()
}

#[test]
fn init_creates_the_two_keys_and_the_record() {
    let dir = TempDir::new("init");
    let store = store(&dir);

    let id = store.init(&pass()).unwrap();

    assert_eq!(
        names(&store),
        ["current.key", "inception.record", "key.log", "next.key"]
    );
    let record = store.load_record().unwrap();
    assert_eq!(record.person_id(), id);
    assert!(record.commits_to(&store.load_next(Some(&pass())).unwrap().public()));
    assert_eq!(
        *record.current(),
        store.load_current(Some(&pass())).unwrap().public()
    );
}

#[test]
fn init_makes_a_new_person_each_time() {
    let dir = TempDir::new("init-twice");
    let first = RootStore::cheap(&dir.file("a"));
    let second = RootStore::cheap(&dir.file("b"));

    assert_ne!(first.init(&pass()).unwrap(), second.init(&pass()).unwrap());
    assert_ne!(
        first.load_current(Some(&pass())).unwrap().public(),
        first.load_next(Some(&pass())).unwrap().public()
    );
}

#[test]
fn init_refuses_a_complete_identity_and_writes_nothing() {
    let dir = TempDir::new("init-complete");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);

    let error = store.init(&pass()).unwrap_err();

    assert!(
        matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn init_refuses_a_lone_record_and_writes_nothing() {
    let dir = TempDir::new("init-record");
    let store = store(&dir);
    store.save_record(&record()).unwrap();
    let before = contents(&store);

    let error = store.init(&pass()).unwrap_err();

    assert!(matches!(error, Error::RecordExists { .. }), "{error}");
    assert_eq!(contents(&store), before);
}

#[test]
fn init_refuses_a_lone_current_key_as_unfinished_and_writes_nothing() {
    let dir = TempDir::new("init-current");
    let store = store(&dir);
    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();
    let before = contents(&store);

    let error = store.init(&pass()).unwrap_err();

    assert!(
        matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn init_refuses_a_lone_next_key_as_unfinished_and_writes_nothing() {
    let dir = TempDir::new("init-next");
    let store = store(&dir);
    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();
    let before = contents(&store);

    let error = store.init(&pass()).unwrap_err();

    assert!(
        matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn init_reports_both_keys_without_a_record_as_unfinished() {
    let dir = TempDir::new("init-keys");
    let store = store(&dir);
    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();
    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();
    let before = contents(&store);

    let error = store.init(&pass()).unwrap_err();

    assert!(matches!(error, Error::IncompleteRoot { .. }), "{error}");
    assert_eq!(contents(&store), before);
}

#[test]
fn init_reports_a_directory_that_cannot_be_looked_into() {
    let dir = TempDir::new("init-blocked");
    let blocker = dir.file("blocker");
    write(&blocker, b"file").unwrap();
    let store = RootStore::cheap(&blocker.join("root"));

    let error = store.init(&pass()).unwrap_err();

    assert!(
        matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. }),
        "{error}"
    );
    assert_eq!(read(&blocker).unwrap(), b"file");
}

fn replace(store: &RootStore, name: &str, bytes: &[u8]) {
    let path = store.dir.join(name);
    std::fs::remove_file(&path).unwrap();
    write(&path, bytes).unwrap();
}

#[test]
fn status_of_a_new_identity_names_the_person_and_both_keys() {
    let dir = TempDir::new("status");
    let store = store(&dir);
    let id = store.init(&pass()).unwrap();

    let status = store.status().unwrap();

    assert_eq!(*status.person_id(), id);
    assert_eq!(
        *status.current(),
        store.load_current(Some(&pass())).unwrap().public()
    );
    assert!(status.next_on_device());
}

#[test]
fn status_accepts_an_identity_without_the_next_key() {
    let dir = TempDir::new("status-no-next");
    let store = store(&dir);
    let id = store.init(&pass()).unwrap();
    std::fs::remove_file(store.dir.join("next.key")).unwrap();

    let status = store.status().unwrap();

    assert_eq!(*status.person_id(), id);
    assert!(!status.next_on_device());
}

#[test]
fn status_changes_nothing_on_disk() {
    let dir = TempDir::new("status-quiet");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);

    store.status().unwrap();

    assert_eq!(contents(&store), before);
}

#[test]
fn status_of_a_missing_directory_is_no_root() {
    let dir = TempDir::new("status-missing");
    let store = store(&dir);

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::NoRoot { dir } if *dir == store.dir),
        "{error}"
    );
    assert!(!store.dir.exists());
}

#[test]
fn status_of_an_empty_directory_is_no_root() {
    let dir = TempDir::new("status-empty");
    let store = store(&dir);
    std::fs::create_dir_all(&store.dir).unwrap();

    let error = store.status().unwrap_err();

    assert!(matches!(error, Error::NoRoot { .. }), "{error}");
}

#[test]
fn status_of_keys_without_a_record_is_an_unfinished_identity() {
    let dir = TempDir::new("status-unfinished");
    let store = store(&dir);
    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
        "{error}"
    );
}

#[test]
fn status_of_a_record_without_the_current_key_names_the_missing_file() {
    let dir = TempDir::new("status-no-current");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    std::fs::remove_file(store.dir.join("current.key")).unwrap();

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
        "{error}"
    );
}

#[test]
fn status_rejects_a_current_key_of_another_person() {
    let dir = TempDir::new("status-other-current");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    replace(
        &store,
        "current.key",
        &RootKey::from_seed([9; 32]).to_secret_bytes(),
    );

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
        "{error}"
    );
}

#[test]
fn status_rejects_a_next_key_of_another_person() {
    let dir = TempDir::new("status-other-next");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    replace(
        &store,
        "next.key",
        &RootKey::from_seed([9; 32]).to_secret_bytes(),
    );

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
        "{error}"
    );
}

#[test]
fn status_rejects_keys_that_changed_places() {
    let dir = TempDir::new("status-swapped");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let current = read(store.dir.join("current.key")).unwrap();
    let next = read(store.dir.join("next.key")).unwrap();
    replace(&store, "current.key", &next);
    replace(&store, "next.key", &current);

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
        "{error}"
    );
}

#[test]
fn status_reports_a_broken_record_and_a_broken_key_as_such() {
    let dir = TempDir::new("status-broken");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    replace(&store, "next.key", b"broken");

    let error = store.status().unwrap_err();
    assert!(matches!(error, Error::InvalidRootSecret { .. }), "{error}");

    replace(&store, "inception.record", b"broken");

    let error = store.status().unwrap_err();
    assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
}

#[test]
fn debug_output_of_a_status_shows_no_secret() {
    let dir = TempDir::new("status-debug");
    let store = store(&dir);
    known(&store);
    let secret = hex(&[1; 32]);

    let text = format!("{:?}", store.status().unwrap());

    assert!(text.contains("tnp_"), "{text}");
    assert!(!text.contains(&secret), "{text}");
}

#[test]
fn export_of_the_current_key_gives_the_key_of_the_identity() {
    let dir = TempDir::new("export-current");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    let text = store.export(RootSlot::Current, Some(&pass())).unwrap();

    let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
    assert_eq!(imported.public(), *store.status().unwrap().current());
}

#[test]
fn export_of_the_next_key_gives_the_key_that_the_record_commits_to() {
    let dir = TempDir::new("export-next");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    let text = store.export(RootSlot::Next, Some(&pass())).unwrap();

    let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();
    assert!(store.load_record().unwrap().commits_to(&imported.public()));
    assert_ne!(
        *text,
        *store.export(RootSlot::Current, Some(&pass())).unwrap()
    );
}

#[test]
fn export_changes_nothing_on_disk() {
    let dir = TempDir::new("export-quiet");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);

    store.export(RootSlot::Current, Some(&pass())).unwrap();
    store.export(RootSlot::Next, Some(&pass())).unwrap();

    assert_eq!(contents(&store), before);
}

#[test]
fn export_of_a_next_key_that_is_not_on_the_device_fails() {
    let dir = TempDir::new("export-no-next");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    std::fs::remove_file(store.dir.join("next.key")).unwrap();

    let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::NextNotOnDevice { dir } if *dir == store.dir),
        "{error}"
    );
    let text = store.export(RootSlot::Current, Some(&pass())).unwrap();
    let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
    assert_eq!(
        imported.public(),
        store.load_current(Some(&pass())).unwrap().public()
    );
}

#[test]
fn export_without_an_identity_is_no_root() {
    let dir = TempDir::new("export-missing");
    let store = store(&dir);

    for slot in [RootSlot::Current, RootSlot::Next] {
        let error = store.export(slot, Some(&pass())).unwrap_err();

        assert!(matches!(error, Error::NoRoot { .. }), "{error}");
    }
    assert!(!store.dir.exists());
}

#[test]
fn export_refuses_a_store_with_a_key_of_another_person() {
    let dir = TempDir::new("export-other");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    replace(
        &store,
        "current.key",
        &RootKey::from_seed([9; 32]).to_secret_bytes(),
    );
    let before = contents(&store);

    for slot in [RootSlot::Current, RootSlot::Next] {
        let error = store.export(slot, Some(&pass())).unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }
    assert_eq!(contents(&store), before);
}

#[test]
fn export_does_not_give_a_next_key_of_another_person() {
    let dir = TempDir::new("export-other-next");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    replace(
        &store,
        "next.key",
        &RootKey::from_seed([9; 32]).to_secret_bytes(),
    );

    let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
        "{error}"
    );
}

#[test]
fn errors_of_export_show_no_secret() {
    let dir = TempDir::new("export-errors");
    let store = store(&dir);
    known(&store);
    let secret = hex(&[1; 32]);
    let backup = store
        .export(RootSlot::Current, Some(&pass()))
        .unwrap()
        .to_string();
    std::fs::remove_file(store.dir.join("next.key")).unwrap();

    let error = store.export(RootSlot::Next, Some(&pass())).unwrap_err();

    for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
        assert!(!text.contains(&secret), "{text}");
        assert!(!text.contains(&backup), "{text}");
    }
}

fn exported(dir: &TempDir) -> (RootStore, PersonId, String, String) {
    let source = RootStore::cheap(&dir.file("source"));
    let id = source.init(&pass()).unwrap();
    let current = source
        .export(RootSlot::Current, Some(&pass()))
        .unwrap()
        .to_string();
    let next = source
        .export(RootSlot::Next, Some(&pass()))
        .unwrap()
        .to_string();
    (source, id, current, next)
}

fn typo(text: &str) -> String {
    let at = text.len() - 6;
    let other = if text[at..].starts_with('a') {
        'b'
    } else {
        'a'
    };
    format!("{}{other}{}", &text[..at], &text[at + 1..])
}

#[test]
fn import_restores_the_exported_identity_in_an_empty_store() {
    let dir = TempDir::new("import");
    let (source, id, current, next) = exported(&dir);
    let store = store(&dir);

    let imported = store.import(&current, &next, None, &pass()).unwrap();

    assert_eq!(imported, id);
    let status = store.status().unwrap();
    assert_eq!(*status.person_id(), id);
    assert!(status.next_on_device());
    assert!(status.encrypted());
    assert_eq!(names(&store), names(&source));
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        source.load_current(Some(&pass())).unwrap().public()
    );
    assert_eq!(
        store.load_next(Some(&pass())).unwrap().public(),
        source.load_next(Some(&pass())).unwrap().public()
    );
    assert_eq!(
        read(store.dir.join("inception.record")).unwrap(),
        read(source.dir.join("inception.record")).unwrap()
    );
}

#[test]
fn import_refuses_strings_that_changed_places_and_writes_nothing() {
    let dir = TempDir::new("import-swapped");
    let (_, _, current, next) = exported(&dir);
    let store = store(&dir);

    let error = store.import(&next, &current, None, &pass()).unwrap_err();

    assert!(
        matches!(
            error,
            Error::WrongRootSlot {
                expected: RootSlot::Current,
                found: RootSlot::Next
            }
        ),
        "{error}"
    );
    assert!(!store.dir.exists());
}

#[test]
fn import_refuses_a_mistyped_string_and_writes_nothing() {
    let dir = TempDir::new("import-typo");
    let (_, _, current, next) = exported(&dir);
    let store = store(&dir);

    for (current, next) in [(typo(&current), next.clone()), (current, typo(&next))] {
        let error = store.import(&current, &next, None, &pass()).unwrap_err();

        assert!(matches!(error, Error::BackupChecksum), "{error}");
        assert!(!store.dir.exists());
    }
}

#[test]
fn import_accepts_the_expected_person() {
    let dir = TempDir::new("import-expect");
    let (_, id, current, next) = exported(&dir);
    let store = store(&dir);

    assert_eq!(
        store.import(&current, &next, Some(&id), &pass()).unwrap(),
        id
    );
}

#[test]
fn import_refuses_keys_of_another_person_and_writes_nothing() {
    let dir = TempDir::new("import-other");
    let (_, id, current, next) = exported(&dir);
    let other = record().person_id();
    let store = store(&dir);

    let error = store
        .import(&current, &next, Some(&other), &pass())
        .unwrap_err();

    assert!(
        matches!(&error, Error::PersonMismatch { expected, found }
                if *expected == other && *found == id),
        "{error}"
    );
    assert!(!store.dir.exists());
}

#[test]
fn import_refuses_a_complete_identity_and_changes_nothing() {
    let dir = TempDir::new("import-complete");
    let (_, _, current, next) = exported(&dir);
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);

    let error = store.import(&current, &next, None, &pass()).unwrap_err();

    assert!(
        matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn import_refuses_an_unfinished_identity_and_changes_nothing() {
    let dir = TempDir::new("import-unfinished");
    let (_, _, current, next) = exported(&dir);
    let store = store(&dir);
    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();
    let before = contents(&store);

    let error = store.import(&current, &next, None, &pass()).unwrap_err();

    assert!(
        matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn errors_of_import_show_no_backup_string() {
    let dir = TempDir::new("import-errors");
    let (_, _, current, next) = exported(&dir);
    let other = record().person_id();
    let store = store(&dir);
    let mistyped = typo(&current);

    for error in [
        store.import(&next, &current, None, &pass()).unwrap_err(),
        store.import(&mistyped, &next, None, &pass()).unwrap_err(),
        store.import("tnk_short", &next, None, &pass()).unwrap_err(),
        store
            .import(&current, &next, Some(&other), &pass())
            .unwrap_err(),
    ] {
        for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
            for secret in [&current, &next, &mistyped] {
                assert!(!text.contains(secret.as_str()), "{text}");
            }
            assert!(!text.contains("tnk_"), "{text}");
        }
    }
}

fn short() -> Passphrase {
    Passphrase::new("short".to_string())
}

fn other_pass() -> Passphrase {
    Passphrase::new("another horse battery".to_string())
}

#[test]
fn a_new_identity_is_encrypted() {
    let dir = TempDir::new("encrypted");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    assert!(store.status().unwrap().encrypted());
    for name in ["current.key", "next.key"] {
        assert_eq!(read(store.dir.join(name)).unwrap()[0], 0x02, "{name}");
    }
}

#[test]
fn a_new_identity_has_hybrid_keys() {
    let dir = TempDir::new("hybrid");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    let status = store.status().unwrap();

    assert_eq!(status.current().algorithm(), RootAlgorithm::Ed25519MlDsa65);
    assert_eq!(
        store.load_next(Some(&pass())).unwrap().public().algorithm(),
        RootAlgorithm::Ed25519MlDsa65
    );
    assert_eq!(read(store.dir.join("current.key")).unwrap().len(), 2118);
    assert_eq!(read(store.dir.join("next.key")).unwrap().len(), 2118);
    assert_eq!(
        read(store.dir.join("inception.record")).unwrap().len(),
        2021
    );
}

#[test]
fn a_hybrid_identity_survives_export_and_import() {
    let dir = TempDir::new("hybrid-cycle");
    let (source, id, current, next) = exported(&dir);
    let store = store(&dir);

    let imported = store.import(&current, &next, None, &pass()).unwrap();

    assert_eq!(imported, id);
    assert_eq!(current.len(), 148);
    assert_eq!(
        store.status().unwrap().current(),
        source.status().unwrap().current()
    );
    assert_eq!(
        store.status().unwrap().current().algorithm(),
        RootAlgorithm::Ed25519MlDsa65
    );
}

#[test]
fn keys_of_the_old_algorithm_import_and_stay_ed25519() {
    let dir = TempDir::new("old-cycle");
    let store = store(&dir);
    let current = RootKey::from_seed([1; 32]);
    let next = RootKey::from_seed([2; 32]);
    let id = InceptionRecord::new(&current.public(), &next.public()).person_id();

    let imported = store
        .import(
            &current.to_backup(RootSlot::Current),
            &next.to_backup(RootSlot::Next),
            Some(&id),
            &pass(),
        )
        .unwrap();

    assert_eq!(imported, id);
    assert_eq!(
        store.status().unwrap().current().algorithm(),
        RootAlgorithm::Ed25519
    );
    assert_eq!(read(store.dir.join("current.key")).unwrap().len(), 134);
    assert_eq!(
        *store.export(RootSlot::Current, Some(&pass())).unwrap(),
        *current.to_backup(RootSlot::Current)
    );
}

#[test]
fn init_refuses_a_weak_passphrase_and_writes_nothing() {
    let dir = TempDir::new("init-weak");
    let store = store(&dir);

    let error = store.init(&short()).unwrap_err();

    assert!(
        matches!(error, Error::WeakPassphrase { min: 10 }),
        "{error}"
    );
    assert!(!store.dir.exists());
}

#[test]
fn import_refuses_a_weak_passphrase_and_writes_nothing() {
    let dir = TempDir::new("import-weak");
    let (_, _, current, next) = exported(&dir);
    let store = store(&dir);

    let error = store.import(&current, &next, None, &short()).unwrap_err();

    assert!(
        matches!(error, Error::WeakPassphrase { min: 10 }),
        "{error}"
    );
    assert!(!store.dir.exists());
}

#[test]
fn a_store_with_a_short_passphrase_still_unlocks() {
    let dir = TempDir::new("short-unlocks");
    let store = store(&dir);
    let id = store
        .create(
            &RootKey::from_seed([1; 32]),
            &RootKey::from_seed([2; 32]),
            &short(),
        )
        .unwrap();

    assert_eq!(*store.status().unwrap().person_id(), id);
    assert_eq!(
        store.load_current(Some(&short())).unwrap().public(),
        RootKey::from_seed([1; 32]).public()
    );
    let text = store.export(RootSlot::Next, Some(&short())).unwrap();
    let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();
    assert_eq!(imported.public(), RootKey::from_seed([2; 32]).public());
}

#[test]
fn a_wrong_passphrase_is_reported_as_such_and_changes_nothing() {
    let dir = TempDir::new("wrong-passphrase");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);

    for error in [
        store.load_current(Some(&other_pass())).unwrap_err(),
        store.load_next(Some(&other_pass())).unwrap_err(),
        store
            .export(RootSlot::Current, Some(&other_pass()))
            .unwrap_err(),
        store
            .export(RootSlot::Next, Some(&other_pass()))
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::WrongPassphrase), "{error}");
    }
    assert_eq!(contents(&store), before);
}

#[test]
fn an_encrypted_key_needs_a_passphrase() {
    let dir = TempDir::new("no-passphrase");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    for error in [
        store.load_current(None).unwrap_err(),
        store.load_next(None).unwrap_err(),
        store.export(RootSlot::Current, None).unwrap_err(),
    ] {
        assert!(matches!(error, Error::PassphraseRequired), "{error}");
    }
}

#[test]
fn status_needs_no_passphrase_and_finds_an_encrypted_key_of_another_person() {
    let dir = TempDir::new("status-encrypted-other");
    for (name, own_passphrase) in [
        ("current.key", true),
        ("current.key", false),
        ("next.key", true),
    ] {
        let store = RootStore::cheap(&dir.file(&format!("{name}-{own_passphrase}")));
        store.init(&pass()).unwrap();
        let foreign = RootStore::cheap(&dir.file("foreign"));
        let passphrase = if own_passphrase { pass() } else { other_pass() };
        foreign
            .save_current(&RootKey::from_seed([9; 32]), &passphrase)
            .unwrap();
        replace(
            &store,
            name,
            &read(foreign.dir.join("current.key")).unwrap(),
        );
        std::fs::remove_dir_all(&foreign.dir).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join(name)),
            "{error}"
        );
    }
}

#[test]
fn a_plain_store_of_an_older_version_works_without_a_passphrase() {
    let dir = TempDir::new("plain-store");
    let store = store(&dir);
    plain(&store, "current.key", &RootKey::from_seed([1; 32]));
    plain(&store, "next.key", &RootKey::from_seed([2; 32]));
    store.save_record(&record()).unwrap();

    let status = store.status().unwrap();

    assert_eq!(*status.person_id(), record().person_id());
    assert!(!status.encrypted());
    assert!(status.next_on_device());
    for passphrase in [None, Some(&pass())] {
        let text = store.export(RootSlot::Current, passphrase).unwrap();
        let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
        assert_eq!(imported.public(), RootKey::from_seed([1; 32]).public());
    }
}

#[test]
fn a_store_with_one_plain_key_is_not_encrypted() {
    let dir = TempDir::new("mixed-store");
    for plain_name in ["current.key", "next.key"] {
        let store = RootStore::cheap(&dir.file(plain_name));
        let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
        if plain_name == "current.key" {
            plain(&store, "current.key", &current);
            store.save_next(&next, &pass()).unwrap();
        } else {
            store.save_current(&current, &pass()).unwrap();
            plain(&store, "next.key", &next);
        }
        store.save_record(&record()).unwrap();

        assert!(!store.status().unwrap().encrypted(), "{plain_name}");
    }
}

#[test]
fn an_encrypted_store_without_the_next_key_is_encrypted() {
    let dir = TempDir::new("encrypted-no-next");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    std::fs::remove_file(store.dir.join("next.key")).unwrap();

    assert!(store.status().unwrap().encrypted());
}

#[test]
fn a_key_is_checked_against_the_record_after_it_is_decrypted() {
    let dir = TempDir::new("checked-after");
    let store = store(&dir);
    known(&store);
    let own = store.load_record().unwrap();
    let other = InceptionRecord::new(
        &RootKey::from_seed([7; 32]).public(),
        &RootKey::from_seed([8; 32]).public(),
    );

    for (slot, name) in [
        (RootSlot::Current, "current.key"),
        (RootSlot::Next, "next.key"),
    ] {
        assert!(
            store
                .load_checked(slot, Some(&pass()), &own.clone().into())
                .is_ok()
        );

        let error = store
            .load_checked(slot, Some(&pass()), &other.clone().into())
            .unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join(name)),
            "{error}"
        );
    }
}

#[test]
fn a_key_with_a_cost_out_of_range_is_a_broken_file_and_not_a_wrong_passphrase() {
    let dir = TempDir::new("cost-out-of-range");
    let cheap = store(&dir);
    cheap.init(&pass()).unwrap();
    let strict = RootStore::new(&cheap.dir);

    let error = strict.load_current(Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::InvalidRootSecret { path, .. } if *path == cheap.dir.join("current.key")),
        "{error}"
    );
    assert!(
        report(&error).contains("out of range"),
        "{}",
        report(&error)
    );
    assert!(strict.status().is_ok());
}

#[test]
fn a_broken_encrypted_key_file_is_reported_with_its_path() {
    let dir = TempDir::new("encrypted-broken");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let mut bytes = read(store.dir.join("current.key")).unwrap();
    bytes.truncate(100);
    replace(&store, "current.key", &bytes);

    for error in [
        store.status().unwrap_err(),
        store.load_current(Some(&pass())).unwrap_err(),
    ] {
        assert!(
            matches!(&error, Error::InvalidRootSecret { path, .. } if *path == store.dir.join("current.key")),
            "{error}"
        );
        assert!(
            report(&error).contains("wrong length"),
            "{}",
            report(&error)
        );
    }
}

#[test]
fn errors_of_a_locked_store_show_no_passphrase() {
    let dir = TempDir::new("passphrase-errors");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    for error in [
        store.load_current(Some(&other_pass())).unwrap_err(),
        store.load_current(None).unwrap_err(),
        store.init(&short()).unwrap_err(),
    ] {
        let text = format!("{error} {error:?} {}", report(&error));

        for secret in ["correct horse", "another horse", "short"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}

#[test]
fn file_errors_do_not_speak_of_a_key() {
    let dir = TempDir::new("file-errors");
    let blocker = dir.file("blocker");
    write(&blocker, b"file").unwrap();
    let store = RootStore::cheap(&blocker.join("root"));

    for error in [
        store.status().unwrap_err(),
        store.save_record(&record()).unwrap_err(),
    ] {
        assert!(
            matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. })
                || (cfg!(windows) && matches!(error, Error::NoRoot { .. })),
            "{error}"
        );
        assert!(!error.to_string().contains("key"), "{error}");
    }
}

#[test]
fn the_record_round_trips() {
    let dir = TempDir::new("record");
    let store = store(&dir);
    let record = record();

    store.save_record(&record).unwrap();

    assert_eq!(store.load_record().unwrap(), record);
    assert_eq!(
        read(store.dir.join("inception.record")).unwrap(),
        record.to_canonical_bytes()
    );
    assert_eq!(names(&store), ["inception.record"]);
}

#[test]
fn a_missing_record_is_reported_with_its_path() {
    let dir = TempDir::new("record-missing");
    let store = store(&dir);

    let error = store.load_record().unwrap_err();

    assert!(
        matches!(&error, Error::RecordMissing { path } if *path == store.dir.join("inception.record")),
        "{error}"
    );
}

#[test]
fn a_second_save_of_the_record_is_refused_and_changes_nothing() {
    let dir = TempDir::new("record-twice");
    let store = store(&dir);
    let first = record();
    store.save_record(&first).unwrap();
    let other = InceptionRecord::new(
        &RootKey::from_seed([3; 32]).public(),
        &RootKey::from_seed([4; 32]).public(),
    );

    let error = store.save_record(&other).unwrap_err();

    assert!(
        matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
        "{error}"
    );
    assert_eq!(store.load_record().unwrap(), first);
    assert_eq!(names(&store), ["inception.record"]);
}

#[test]
fn a_broken_record_is_rejected() {
    let dir = TempDir::new("record-broken");
    let store = store(&dir);
    store.save_record(&record()).unwrap();
    let path = store.dir.join("inception.record");
    let mut bytes = read(&path).unwrap();
    bytes[0] = 0x02;
    std::fs::remove_file(&path).unwrap();
    write(&path, &bytes).unwrap();

    let error = store.load_record().unwrap_err();

    assert!(
        matches!(&error, Error::InvalidRecord { path: reported, .. } if *reported == path),
        "{error}"
    );
    assert!(
        report(&error).contains("unknown record version 0x02"),
        "{}",
        report(&error)
    );
}

#[test]
fn a_record_that_is_too_large_is_rejected() {
    let dir = TempDir::new("record-large");
    let store = store(&dir);
    std::fs::create_dir_all(&store.dir).unwrap();
    write(store.dir.join("inception.record"), vec![1u8; 5000]).unwrap();

    let error = store.load_record().unwrap_err();

    assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
}

fn store(dir: &TempDir) -> RootStore {
    RootStore::cheap(&dir.file("root"))
}

fn names(store: &RootStore) -> Vec<String> {
    let mut names: Vec<String> = read_dir(&store.dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn new_touches_nothing_on_disk() {
    let dir = TempDir::new("store-new");

    let store = store(&dir);

    assert!(!store.dir.exists());
}

#[test]
fn the_current_key_round_trips() {
    let dir = TempDir::new("store-current");
    let store = store(&dir);
    let key = RootKey::from_seed([1; 32]);

    store.save_current(&key, &pass()).unwrap();

    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        key.public()
    );
}

#[test]
fn the_next_key_round_trips() {
    let dir = TempDir::new("store-next");
    let store = store(&dir);
    let key = RootKey::from_seed([2; 32]);

    store.save_next(&key, &pass()).unwrap();

    assert_eq!(
        store.load_next(Some(&pass())).unwrap().public(),
        key.public()
    );
}

#[test]
fn a_generated_key_round_trips() {
    let dir = TempDir::new("store-generated");
    let store = store(&dir);
    let key = RootKey::generate().unwrap();

    store.save_current(&key, &pass()).unwrap();

    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        key.public()
    );
}

#[test]
fn saving_the_current_key_does_not_create_the_next_key() {
    let dir = TempDir::new("store-only-current");
    let store = store(&dir);

    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();

    assert_eq!(names(&store), ["current.key"]);
    let error = store.load_next(Some(&pass())).unwrap_err();
    assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
}

#[test]
fn saving_the_next_key_does_not_create_the_current_key() {
    let dir = TempDir::new("store-only-next");
    let store = store(&dir);

    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();

    assert_eq!(names(&store), ["next.key"]);
    let error = store.load_current(Some(&pass())).unwrap_err();
    assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
}

#[test]
fn current_and_next_are_separate_files() {
    let dir = TempDir::new("store-both");
    let store = store(&dir);
    let current = RootKey::from_seed([1; 32]);
    let next = RootKey::from_seed([2; 32]);

    store.save_current(&current, &pass()).unwrap();
    store.save_next(&next, &pass()).unwrap();

    assert_eq!(names(&store), ["current.key", "next.key"]);
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        current.public()
    );
    assert_eq!(
        store.load_next(Some(&pass())).unwrap().public(),
        next.public()
    );
}

#[test]
fn a_second_save_of_the_current_key_is_refused_and_changes_nothing() {
    let dir = TempDir::new("store-twice-current");
    let store = store(&dir);
    let first = RootKey::from_seed([1; 32]);
    store.save_current(&first, &pass()).unwrap();
    let before = read(store.dir.join("current.key")).unwrap();

    let error = store
        .save_current(&RootKey::from_seed([3; 32]), &pass())
        .unwrap_err();

    assert!(
        matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("current.key")),
        "{error}"
    );
    assert_eq!(read(store.dir.join("current.key")).unwrap(), before);
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        first.public()
    );
    assert_eq!(names(&store), ["current.key"]);
}

#[test]
fn a_second_save_of_the_next_key_is_refused_and_changes_nothing() {
    let dir = TempDir::new("store-twice-next");
    let store = store(&dir);
    let first = RootKey::from_seed([2; 32]);
    store.save_next(&first, &pass()).unwrap();

    let error = store
        .save_next(&RootKey::from_seed([3; 32]), &pass())
        .unwrap_err();

    assert!(
        matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("next.key")),
        "{error}"
    );
    assert_eq!(
        store.load_next(Some(&pass())).unwrap().public(),
        first.public()
    );
    assert_eq!(names(&store), ["next.key"]);
}

#[test]
fn no_temporary_file_is_left_after_a_save() {
    let dir = TempDir::new("store-tmp");
    let store = store(&dir);

    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();
    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();

    assert_eq!(names(&store), ["current.key", "next.key"]);
}

#[test]
fn a_missing_key_file_is_reported_with_its_path() {
    let dir = TempDir::new("store-missing");
    let store = store(&dir);

    let error = store.load_current(Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
        "{error}"
    );
}

#[test]
fn a_saved_key_file_is_encrypted() {
    let dir = TempDir::new("store-layout");
    let store = store(&dir);

    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();

    let bytes = read(store.dir.join("current.key")).unwrap();
    assert_eq!(bytes.len(), 134);
    assert_eq!(bytes[0], 0x02);
    assert!(!bytes.windows(8).any(|window| window == [1; 8]));
}

#[test]
fn a_plain_key_file_of_an_older_store_still_loads() {
    let dir = TempDir::new("store-plain");
    let store = store(&dir);
    let key = RootKey::from_seed([1; 32]);
    plain(&store, "current.key", &key);

    let mut expected = vec![0x01, 0x01];
    expected.extend_from_slice(&[1; 32]);
    assert_eq!(read(store.dir.join("current.key")).unwrap(), expected);
    assert_eq!(store.load_current(None).unwrap().public(), key.public());
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        key.public()
    );
}

fn broken(name: &str, change: impl FnOnce(&mut Vec<u8>)) -> Error {
    let dir = TempDir::new(name);
    let store = store(&dir);
    plain(&store, "current.key", &RootKey::from_seed([1; 32]));
    let path = store.dir.join("current.key");
    let mut bytes = read(&path).unwrap();
    change(&mut bytes);
    std::fs::remove_file(&path).unwrap();
    write(&path, &bytes).unwrap();

    let error = store.load_current(None).unwrap_err();

    assert!(
        matches!(&error, Error::InvalidRootSecret { path: reported, .. } if *reported == path),
        "{error}"
    );
    error
}

#[test]
fn a_truncated_key_file_is_rejected() {
    let error = broken("store-truncated", |bytes| bytes.truncate(33));

    assert!(
        report(&error).contains("wrong length"),
        "{}",
        report(&error)
    );
}

#[test]
fn an_empty_key_file_is_rejected() {
    broken("store-empty", |bytes| bytes.clear());
}

#[test]
fn a_key_file_with_an_extra_byte_is_rejected() {
    broken("store-extra", |bytes| bytes.push(0));
}

#[test]
fn a_key_file_with_an_unknown_format_is_rejected() {
    let error = broken("store-format", |bytes| bytes[0] = 0x03);

    assert!(
        report(&error).contains("unknown root secret format 0x03"),
        "{}",
        report(&error)
    );
}

#[test]
fn a_key_file_with_an_unknown_algorithm_is_rejected() {
    let error = broken("store-algorithm", |bytes| bytes[1] = 0x03);

    assert!(
        report(&error).contains("unknown root key algorithm 0x03"),
        "{}",
        report(&error)
    );
}

#[test]
fn a_key_file_that_is_too_large_is_rejected() {
    broken("store-large", |bytes| bytes.resize(5000, 0));
}

#[test]
fn a_broken_key_file_is_reported_without_its_bytes() {
    let error = broken("store-quiet", |bytes| bytes.push(0));
    let secret = hex(&[1; 32]);

    let text = format!("{} {error:?}", report(&error));

    assert!(!text.contains(&secret), "{text}");
}

#[test]
fn a_directory_in_place_of_the_key_file_is_a_read_error() {
    let dir = TempDir::new("store-dir");
    let store = store(&dir);
    std::fs::create_dir_all(store.dir.join("current.key")).unwrap();

    let error = store.load_current(Some(&pass())).unwrap_err();

    assert!(matches!(error, Error::ReadFile { .. }), "{error}");
}

#[test]
fn a_store_that_cannot_be_created_is_a_write_error() {
    let dir = TempDir::new("store-blocked");
    let blocker = dir.file("blocker");
    write(&blocker, b"file").unwrap();
    let store = RootStore::cheap(&blocker.join("root"));

    let error = store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap_err();

    assert!(matches!(error, Error::WriteFile { .. }), "{error}");
}

#[test]
fn a_file_in_place_of_the_store_directory_is_a_write_error_and_not_an_existing_key() {
    let dir = TempDir::new("store-file");
    let store = store(&dir);
    write(&store.dir, b"file").unwrap();

    let error = store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap_err();

    assert!(
        matches!(&error, Error::WriteFile { path, .. } if *path == store.dir),
        "{error}"
    );
    assert_eq!(read(&store.dir).unwrap(), b"file");
}

#[cfg(unix)]
#[test]
fn key_files_are_for_the_owner_only_and_so_is_the_directory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("store-modes");
    let store = store(&dir);
    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();
    store
        .save_next(&RootKey::from_seed([2; 32]), &pass())
        .unwrap();

    let mode = |name: &str| {
        std::fs::metadata(store.dir.join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };

    assert_eq!(mode(""), 0o700);
    assert_eq!(mode("current.key"), 0o600);
    assert_eq!(mode("next.key"), 0o600);
}

fn node() -> NodeId {
    NodeId::new(iroh::SecretKey::from_bytes(&[4; 32]).public())
}

fn issue(
    store: &RootStore,
    role: DeviceRole,
    passphrase: Option<&Passphrase>,
) -> crate::error::Result<DeviceProof> {
    store.issue_device(
        node(),
        role,
        "laptop".parse().unwrap(),
        1_765_000_000,
        passphrase,
    )
}

#[test]
fn issue_device_from_an_encrypted_store_gives_a_proof_that_verifies() {
    let dir = TempDir::new("issue");
    let store = store(&dir);
    let id = store.init(&pass()).unwrap();
    let before = contents(&store);

    let limited = DeviceRole::Limited(DeviceActions::none());
    let proof = issue(&store, limited.clone(), Some(&pass())).unwrap();

    proof.verify().unwrap();
    assert_eq!(*proof.log(), store.load_record().unwrap().into());
    assert_eq!(proof.cert().person_id(), id);
    assert_eq!(
        proof.cert().person_id(),
        *store.status().unwrap().person_id()
    );
    assert_eq!(proof.cert().node(), node());
    assert_eq!(*proof.cert().role(), limited);
    assert_eq!(proof.cert().name().as_str(), "laptop");
    assert_eq!(proof.cert().issued_at(), 1_765_000_000);
    assert_eq!(proof.cert().root_seq(), 0);
    let mut after = contents(&store);
    after.retain(|(name, _)| name != "devices.list");
    assert_eq!(after, before);
}

#[test]
fn a_store_admits_each_device_that_is_not_revoked() {
    let dir = TempDir::new("admits");
    let store = store(&dir);
    known(&store);

    store.admits(device(4)).unwrap();
    store.revoke(device(4), own(), Some(&pass())).unwrap();

    let error = store.admits(device(4)).unwrap_err();
    assert!(
        matches!(error, Error::DeviceIsRevoked { node } if node == device(4)),
        "{error}"
    );
    store.admits(device(5)).unwrap();
}

fn sign(store: &RootStore, seed: u8) -> DeviceProof {
    store
        .sign_device(
            device(seed),
            DeviceRole::Limited(DeviceActions::none()),
            "tablet".parse().unwrap(),
            1_765_000_009,
            Some(&pass()),
        )
        .unwrap()
}

#[test]
fn a_signed_device_comes_into_the_registry_only_when_it_is_recorded() {
    let dir = TempDir::new("record");
    let store = store(&dir);
    known(&store);
    let before = contents(&store);

    let proof = sign(&store, 4);

    proof.verify().unwrap();
    assert_eq!(contents(&store), before);
    assert!(store.devices().unwrap().is_empty());
    assert!(store.record_device(&proof).unwrap());
    assert!(!store.record_device(&proof).unwrap());
    let devices = store.devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].node(), device(4));
    assert_eq!(devices[0].name().as_str(), "tablet");
    assert_eq!(
        *devices[0].role(),
        DeviceRole::Limited(DeviceActions::none())
    );
    assert_eq!(devices[0].issued_at(), 1_765_000_009);
}

#[test]
fn a_revoked_a_foreign_and_an_outdated_certificate_are_not_recorded() {
    let dir = TempDir::new("record-refused");
    let store = store(&dir);
    known(&store);
    let other_dir = TempDir::new("record-other");
    let other = super::RootStore::with_small_recovery(&other_dir.file("root"));
    other.init(&pass()).unwrap();

    let revoked = sign(&store, 5);
    store.revoke(device(5), own(), Some(&pass())).unwrap();
    let error = store.record_device(&revoked).unwrap_err();
    assert!(
        matches!(error, Error::DeviceIsRevoked { node } if node == device(5)),
        "{error}"
    );

    let error = store.record_device(&sign(&other, 6)).unwrap_err();
    assert!(
        matches!(error, Error::NotOfCurrentRoot { node } if node == device(6)),
        "{error}"
    );

    let outdated = sign(&store, 7);
    store.rotate(own(), 1_765_000_100, &pass()).unwrap();
    let error = store.record_device(&outdated).unwrap_err();
    assert!(
        matches!(error, Error::NotOfCurrentRoot { node } if node == device(7)),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "the certificate of {} was not issued with the current root key of this store",
            device(7)
        )
    );
    assert!(store.devices().unwrap().is_empty());
    assert!(store.record_device(&sign(&store, 7)).unwrap());
}

fn machine(dir: &TempDir) -> (crate::Locations, crate::NodeId) {
    let locations = crate::Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("root"),
    };
    let node = crate::Identity::load_or_create(&locations.key_file)
        .unwrap()
        .id();
    (locations, node)
}

#[test]
fn a_reset_leaves_a_new_key_and_none_of_the_files_of_the_device() {
    let dir = TempDir::new("reset-device");
    let (locations, node) = machine(&dir);
    let store = store(&dir);
    known(&store);
    store
        .own_device(
            node,
            &locations.proof_file(),
            "desktop".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap();
    for file in [
        locations.bundle_file(),
        locations.share_file(),
        locations.devices_file(),
    ] {
        std::fs::write(file, b"left over").unwrap();
    }

    std::fs::create_dir(locations.friends_dir()).unwrap();
    std::fs::write(locations.friends_dir().join("a.friend"), b"left over").unwrap();

    let reset = locations.reset_device().unwrap();

    assert!(!locations.friends_dir().exists());
    assert_eq!(reset.old_node(), Some(node));
    assert_ne!(reset.new_node(), node);
    let loaded = crate::Identity::load_or_create(&locations.key_file).unwrap();
    assert_eq!(loaded.id(), reset.new_node());
    for file in [
        locations.proof_file(),
        locations.revocation_file(),
        locations.bundle_file(),
        locations.share_file(),
        locations.devices_file(),
    ] {
        assert!(!file.exists(), "{}", file.display());
    }
    assert_eq!(store.devices().unwrap().len(), 1);
}

#[test]
fn a_machine_keeps_a_list_only_next_to_a_proof_of_its_own_node() {
    let dir = TempDir::new("keep-list");
    let (locations, node) = machine(&dir);
    let store = store(&dir);
    known(&store);
    let list = store.revoke(device(4), node, Some(&pass())).unwrap();

    assert!(!locations.keep_list(&list, node).unwrap());
    assert_eq!(locations.seed_list(&store, node).unwrap(), None);
    assert_eq!(
        locations.catch_up(&store, node).unwrap(),
        crate::CaughtUp::default()
    );
    assert!(!locations.revocation_file().exists());

    store
        .own_device(
            node,
            &locations.proof_file(),
            "desktop".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap();
    let caught = locations.catch_up(&store, node).unwrap();

    assert!(!caught.proof_replaced);
    assert_eq!(caught.list, Some(list.clone()));
    assert_eq!(
        RevocationList::load(&locations.revocation_file()).unwrap(),
        list
    );
    assert_eq!(
        locations.catch_up(&store, node).unwrap(),
        crate::CaughtUp::default()
    );
}

fn config_of(locations: &crate::Locations) -> crate::error::Result<crate::NodeConfig> {
    locations.node_config(
        crate::Identity::load_or_create(&locations.key_file).unwrap(),
        crate::Discovery::Local(crate::LocalDirectory::new()),
    )
}

#[test]
fn the_node_config_of_a_machine_with_a_key_alone_has_no_proof_and_names_its_files() {
    let dir = TempDir::new("config-bare");
    let (locations, _) = machine(&dir);

    let config = config_of(&locations).unwrap();

    assert!(config.proof.is_none() && config.revocation.is_none() && config.bundle.is_none());
    assert_eq!(config.port, None);
    assert_eq!(config.proof_file, Some(dir.file("node.proof")));
    assert_eq!(config.revocation_file, Some(dir.file("node.revoked")));
    assert_eq!(config.bundle_file, Some(dir.file("node.bundle")));
    assert_eq!(config.share_file, Some(dir.file("node.share")));
    assert_eq!(
        config.pending_shares,
        Some(dir.file("root").join("pending-shares"))
    );
}

#[test]
fn the_node_config_takes_the_proof_and_the_checked_list_of_the_machine() {
    let dir = TempDir::new("config-proof");
    let (locations, node) = machine(&dir);
    let store = RootStore::cheap(&locations.root_dir);
    store.init(&pass()).unwrap();
    let proof = store
        .own_device(
            node,
            &locations.proof_file(),
            "desk".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap();
    let list = store.revoke(device(4), node, Some(&pass())).unwrap();
    list.store(&locations.revocation_file()).unwrap();

    let config = config_of(&locations).unwrap();

    assert_eq!(config.proof, proof);
    assert_eq!(config.revocation, Some(list));
}

#[test]
fn the_node_config_refuses_a_machine_that_its_list_revokes() {
    let dir = TempDir::new("config-revoked");
    let (locations, node) = machine(&dir);
    let store = RootStore::cheap(&locations.root_dir);
    store.init(&pass()).unwrap();
    store
        .own_device(
            node,
            &locations.proof_file(),
            "desk".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap();
    let list = store.revoke(node, device(9), Some(&pass())).unwrap();
    list.store(&locations.revocation_file()).unwrap();

    let error = config_of(&locations).unwrap_err();

    assert!(matches!(error, Error::ThisDeviceIsRevoked), "{error}");
}

#[test]
fn the_node_config_refuses_a_list_without_a_proof_and_a_proof_of_another_node() {
    let dir = TempDir::new("config-refused");
    let (locations, _) = machine(&dir);
    let store = RootStore::cheap(&locations.root_dir);
    store.init(&pass()).unwrap();
    let list = store.revoke(device(4), device(9), Some(&pass())).unwrap();
    list.store(&locations.revocation_file()).unwrap();

    let alone = config_of(&locations).unwrap_err();
    assert!(
        matches!(&alone, Error::ListWithoutProof { path } if *path == dir.file("node.revoked")),
        "{alone}"
    );

    store
        .issue_device(
            device(5),
            DeviceRole::Full,
            "other".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap()
        .save(&locations.proof_file())
        .unwrap();
    let foreign = config_of(&locations).unwrap_err();
    let Error::NodeFile { path, source } = &foreign else {
        panic!("{foreign}");
    };
    assert_eq!(*path, dir.file("node.proof"));
    assert!(
        matches!(**source, Error::ProofForAnotherDevice { found, .. } if found == device(5)),
        "{source}"
    );
    assert!(
        foreign
            .to_string()
            .starts_with(&format!("{}: ", path.display()))
    );
}

#[test]
fn own_device_issues_a_full_proof_for_this_machine_and_stores_it() {
    let dir = TempDir::new("own-device");
    let store = store(&dir);
    let id = store.init(&pass()).unwrap();
    let file = dir.file("node.proof");

    let proof = store
        .own_device(
            node(),
            &file,
            "desk".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap()
        .unwrap();

    assert_eq!(DeviceProof::load(&file).unwrap(), proof);
    assert_eq!(proof.cert().person_id(), id);
    assert_eq!(proof.cert().node(), node());
    assert_eq!(*proof.cert().role(), DeviceRole::Full);
    assert_eq!(proof.cert().name().as_str(), "desk");
    assert_eq!(store.devices().unwrap().len(), 1);
}

#[test]
fn own_device_keeps_a_proof_that_this_machine_already_has() {
    let dir = TempDir::new("own-device-twice");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let file = dir.file("node.proof");
    let own =
        |name: &str| store.own_device(node(), &file, name.parse().unwrap(), 1_765_000_000, None);
    store
        .own_device(
            node(),
            &file,
            "desk".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
        .unwrap();
    let before = (read(&file).unwrap(), contents(&store));

    assert!(own("other name").unwrap().is_none());

    assert_eq!((read(&file).unwrap(), contents(&store)), before);
}

#[test]
fn own_device_refuses_the_proof_of_another_person_and_of_another_node() {
    let dir = TempDir::new("own-device-foreign");
    let store = store(&dir);
    let id = store.init(&pass()).unwrap();
    let other_dir = TempDir::new("own-device-foreign-other");
    let other = RootStore::cheap(&other_dir.file("root"));
    let other_id = other.init(&pass()).unwrap();
    let foreign = dir.file("foreign.proof");
    issue(&other, DeviceRole::Full, Some(&pass()))
        .unwrap()
        .save(&foreign)
        .unwrap();
    let elsewhere = dir.file("elsewhere.proof");
    issue_as(&store, 9, "phone", DeviceRole::Full, 1_765_000_000)
        .save(&elsewhere)
        .unwrap();
    let before = contents(&store);
    let own = |file| {
        store.own_device(
            node(),
            file,
            "desk".parse().unwrap(),
            1_765_000_000,
            Some(&pass()),
        )
    };

    assert!(matches!(
        own(&foreign),
        Err(Error::ProofOfAnotherPerson { expected, found }) if expected == id && found == other_id
    ));
    assert!(matches!(
        own(&elsewhere),
        Err(Error::ProofForAnotherDevice { expected, found })
            if expected == node() && found == device(9)
    ));
    assert_eq!(contents(&store), before);
}

#[test]
fn own_device_without_the_passphrase_or_with_a_damaged_proof_writes_nothing() {
    let dir = TempDir::new("own-device-refused");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let file = dir.file("node.proof");
    let before = contents(&store);
    let own = |passphrase| {
        store.own_device(
            node(),
            &file,
            "desk".parse().unwrap(),
            1_765_000_000,
            passphrase,
        )
    };

    assert!(matches!(own(None), Err(Error::PassphraseRequired)));
    assert!(!file.exists());
    write(&file, b"broken").unwrap();
    assert!(matches!(
        own(Some(&pass())),
        Err(Error::InvalidDeviceProof(_))
    ));

    assert_eq!(read(&file).unwrap(), b"broken");
    assert_eq!(contents(&store), before);
}

fn issue_as(store: &RootStore, seed: u8, name: &str, role: DeviceRole, at: u64) -> DeviceProof {
    store
        .issue_device(device(seed), role, name.parse().unwrap(), at, Some(&pass()))
        .unwrap()
}

fn devices_file(store: &RootStore) -> std::path::PathBuf {
    store.dir.join("devices.list")
}

#[test]
fn the_registry_lists_the_issued_devices_in_the_order_of_issue() {
    let dir = TempDir::new("devices");
    let store = store(&dir);
    known(&store);
    let limited = DeviceRole::Limited(DeviceActions::none());
    assert_eq!(store.devices().unwrap(), []);
    assert!(!devices_file(&store).exists());

    issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
    issue_as(&store, 5, "phone", limited.clone(), 1_765_000_500);
    issue_as(&store, 4, "laptop two", DeviceRole::Full, 1_765_000_900);

    let devices = store.devices().unwrap();
    let fields: Vec<_> = devices
        .iter()
        .map(|entry| {
            (
                entry.node(),
                entry.name().as_str(),
                entry.role().clone(),
                entry.issued_at(),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            (device(4), "laptop", DeviceRole::Full, 1_765_000_000),
            (device(5), "phone", limited, 1_765_000_500),
            (device(4), "laptop two", DeviceRole::Full, 1_765_000_900),
        ]
    );
    assert_eq!(
        read(devices_file(&store)).unwrap(),
        crate::issued::encode(&devices).unwrap()
    );
    assert!(!names(&store).iter().any(|name| name.ends_with(".tmp")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(devices_file(&store))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_registry_needs_an_identity() {
    let dir = TempDir::new("devices-no-root");
    let error = store(&dir).devices().unwrap_err();

    assert!(matches!(error, Error::NoRoot { .. }), "{error}");
}

#[test]
fn an_issue_that_fails_adds_no_device() {
    let dir = TempDir::new("devices-failed");
    let store = store(&dir);
    known(&store);
    issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
    let before = contents(&store);
    let wrong = Passphrase::new("another horse battery".to_string());

    let error = store
        .issue_device(
            device(5),
            DeviceRole::Full,
            "phone".parse().unwrap(),
            1_765_000_001,
            Some(&wrong),
        )
        .unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
    assert_eq!(contents(&store), before);
    assert_eq!(store.devices().unwrap().len(), 1);
}

#[test]
fn a_revoked_device_gets_no_certificate_and_no_passphrase_is_needed_to_refuse_it() {
    let dir = TempDir::new("issue-revoked");
    let store = store(&dir);
    known(&store);
    store.revoke(device(4), own(), Some(&pass())).unwrap();
    let before = contents(&store);
    let attempt = |passphrase: Option<&Passphrase>| {
        store
            .issue_device(
                device(4),
                DeviceRole::Full,
                "laptop".parse().unwrap(),
                1_765_000_000,
                passphrase,
            )
            .unwrap_err()
    };

    for error in [attempt(None), attempt(Some(&pass()))] {
        assert!(
            matches!(&error, Error::DeviceIsRevoked { node } if *node == device(4)),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!("the device {} is revoked", device(4).short())
        );
    }
    assert_eq!(contents(&store), before);
    assert_eq!(store.devices().unwrap(), []);
    issue_as(&store, 5, "phone", DeviceRole::Full, 1_765_000_000);
}

#[test]
fn a_broken_revocation_list_stops_the_issue() {
    let dir = TempDir::new("issue-broken-list");
    let store = store(&dir);
    known(&store);
    write(revoked_file(&store), b"broken").unwrap();
    let before = contents(&store);

    let error = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

    assert!(
        matches!(error, Error::InvalidRevocationFile { .. }),
        "{error}"
    );
    assert_eq!(contents(&store), before);
}

#[test]
fn a_broken_registry_is_an_error_and_is_never_replaced() {
    let dir = TempDir::new("devices-broken");
    let store = store(&dir);
    known(&store);
    issue_as(&store, 4, "laptop", DeviceRole::Full, 1_765_000_000);
    let mut bytes = read(devices_file(&store)).unwrap();
    bytes[0] = 0x09;
    write(devices_file(&store), &bytes).unwrap();
    let before = contents(&store);

    let listed = store.devices().unwrap_err();
    let issued = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

    for error in [listed, issued] {
        assert!(
            matches!(
                &error,
                Error::InvalidDevicesFile { path, reason }
                    if *path == devices_file(&store) && *reason == "the version is not known"
            ),
            "{error}"
        );
    }
    assert_eq!(contents(&store), before);

    write(
        devices_file(&store),
        vec![0u8; crate::issued::MAX_BYTES as usize + 1],
    )
    .unwrap();
    let large = store.devices().unwrap_err();
    assert!(
        matches!(
            large,
            Error::InvalidDevicesFile {
                reason: "the file is too large",
                ..
            }
        ),
        "{large}"
    );
}

#[test]
fn an_issue_changes_nothing_while_the_temporary_file_of_the_registry_exists() {
    let dir = TempDir::new("devices-busy");
    let store = store(&dir);
    known(&store);
    let tmp = store.dir.join("devices.list.tmp");
    write(&tmp, b"left over").unwrap();
    let before = contents(&store);

    let error = issue(&store, DeviceRole::Full, Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::DevicesBusy { path } if *path == tmp),
        "{error}"
    );
    assert_eq!(contents(&store), before);
    assert_eq!(store.devices().unwrap(), []);
}

#[test]
fn a_full_registry_takes_no_more_devices() {
    let dir = TempDir::new("devices-full");
    let store = store(&dir);
    known(&store);
    let entry = IssuedDevice::new(
        device(4),
        DeviceRole::Full,
        1_765_000_000,
        "laptop".parse().unwrap(),
    );
    let fill = |count: usize| {
        write(
            devices_file(&store),
            crate::issued::encode(&vec![entry.clone(); count]).unwrap(),
        )
        .unwrap();
    };

    fill(MAX_DEVICES);
    let before = contents(&store);
    let error = issue(&store, DeviceRole::Full, None).unwrap_err();
    assert!(matches!(error, Error::DevicesFull), "{error}");
    assert_eq!(contents(&store), before);

    fill(MAX_DEVICES - 1);
    issue(&store, DeviceRole::Full, Some(&pass())).unwrap();
    assert_eq!(store.devices().unwrap().len(), MAX_DEVICES);
}

#[test]
fn issue_device_with_a_wrong_passphrase_fails_and_writes_nothing() {
    let dir = TempDir::new("issue-wrong");
    let store = store(&dir);
    store.init(&pass()).unwrap();
    let before = contents(&store);
    let wrong = Passphrase::new("correct horse batterz".to_string());

    let error = issue(&store, DeviceRole::Full, Some(&wrong)).unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
    assert_eq!(contents(&store), before);
}

#[test]
fn issue_device_from_an_encrypted_store_needs_a_passphrase() {
    let dir = TempDir::new("issue-locked");
    let store = store(&dir);
    store.init(&pass()).unwrap();

    let error = issue(&store, DeviceRole::Full, None).unwrap_err();

    assert!(matches!(error, Error::PassphraseRequired), "{error}");
}

#[test]
fn issue_device_from_a_plain_store_needs_no_passphrase() {
    let dir = TempDir::new("issue-plain");
    let store = store(&dir);
    plain(&store, "current.key", &RootKey::from_seed([1; 32]));
    plain(&store, "next.key", &RootKey::from_seed([2; 32]));
    store.save_record(&record()).unwrap();

    let proof = issue(&store, DeviceRole::Full, None).unwrap();

    proof.verify().unwrap();
    assert_eq!(*proof.log(), record().into());
    assert_eq!(*proof.cert().role(), DeviceRole::Full);
}

#[test]
fn issue_device_runs_the_checks_of_status_first() {
    let dir = TempDir::new("issue-status");
    let empty = RootStore::cheap(&dir.file("empty"));
    let mixed = store(&dir);
    known(&mixed);
    std::fs::remove_file(mixed.dir.join("next.key")).unwrap();
    mixed
        .save_next(&RootKey::from_seed([9; 32]), &pass())
        .unwrap();

    let error = issue(&empty, DeviceRole::Full, Some(&pass())).unwrap_err();
    assert!(matches!(error, Error::NoRoot { .. }), "{error}");

    let error = issue(&mixed, DeviceRole::Full, Some(&pass())).unwrap_err();
    assert!(
        matches!(&error, Error::RootMismatch { path } if path.ends_with("next.key")),
        "{error}"
    );
}

#[test]
fn issue_device_refuses_a_current_key_of_another_person() {
    let dir = TempDir::new("issue-foreign");
    let store = store(&dir);
    plain(&store, "current.key", &RootKey::from_seed([9; 32]));
    store.save_record(&record()).unwrap();

    let error = issue(&store, DeviceRole::Full, None).unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if path.ends_with("current.key")),
        "{error}"
    );
}

#[test]
fn debug_output_shows_the_directory_and_no_secret() {
    let dir = TempDir::new("store-debug");
    let store = store(&dir);
    store
        .save_current(&RootKey::from_seed([1; 32]), &pass())
        .unwrap();

    let text = format!("{store:?}");

    assert!(text.contains("root"), "{text}");
    assert!(!text.contains(&hex(&[1; 32])), "{text}");
    assert!(!text.contains("[1, 1, 1"), "{text}");
}

fn revoked_file(store: &RootStore) -> std::path::PathBuf {
    store.dir.join("revoked.list")
}

fn own() -> NodeId {
    device(9)
}

#[test]
fn two_revoked_devices_give_the_versions_1_and_2_and_a_list_with_both() {
    let dir = TempDir::new("revoke-two");
    let store = store(&dir);
    known(&store);
    assert_eq!(store.revocation_list().unwrap(), None);

    let first = store.revoke(device(4), own(), Some(&pass())).unwrap();
    let second = store.revoke(device(5), own(), Some(&pass())).unwrap();

    assert_eq!(first.version(), 1);
    assert_eq!(first.nodes(), [device(4)]);
    assert_eq!(second.version(), 2);
    assert!(second.contains(&device(4)) && second.contains(&device(5)));
    assert_eq!(second.nodes().len(), 2);
    assert!(second.is_newer_than(&first));
    second.verify(&record().into()).unwrap();
    assert_eq!(store.revocation_list().unwrap(), Some(second.clone()));
    assert_eq!(
        read(revoked_file(&store)).unwrap(),
        second.to_canonical_bytes()
    );
    assert_eq!(
        names(&store),
        [
            "current.key",
            "inception.record",
            "key.log",
            "next.key",
            "revoked.list"
        ]
    );
}

#[test]
fn a_wrong_or_missing_passphrase_revokes_nothing() {
    let dir = TempDir::new("revoke-wrong");
    let store = store(&dir);
    known(&store);
    let wrong = Passphrase::new("another horse battery".to_string());

    let error = store.revoke(device(4), own(), Some(&wrong)).unwrap_err();
    let missing = store.revoke(device(4), own(), None).unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
    assert!(matches!(missing, Error::PassphraseRequired), "{missing}");
    assert_eq!(
        names(&store),
        ["current.key", "inception.record", "key.log", "next.key"]
    );

    let first = store.revoke(device(4), own(), Some(&pass())).unwrap();
    let before = read(revoked_file(&store)).unwrap();
    let error = store.revoke(device(5), own(), Some(&wrong)).unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
    assert_eq!(read(revoked_file(&store)).unwrap(), before);
    assert_eq!(store.revocation_list().unwrap(), Some(first));
    assert_eq!(
        names(&store),
        [
            "current.key",
            "inception.record",
            "key.log",
            "next.key",
            "revoked.list"
        ]
    );
}

#[test]
fn a_device_is_not_revoked_twice() {
    let dir = TempDir::new("revoke-twice");
    let store = store(&dir);
    known(&store);
    store.revoke(device(4), own(), Some(&pass())).unwrap();
    let before = read(revoked_file(&store)).unwrap();

    let error = store
        .revoke(
            device(4),
            own(),
            Some(&Passphrase::new("not read".to_string())),
        )
        .unwrap_err();

    assert!(
        matches!(error, Error::AlreadyRevoked { node: found } if found == device(4)),
        "{error}"
    );
    assert_eq!(read(revoked_file(&store)).unwrap(), before);
    assert_eq!(
        names(&store),
        [
            "current.key",
            "inception.record",
            "key.log",
            "next.key",
            "revoked.list"
        ]
    );
}

#[test]
fn the_machine_of_the_store_does_not_revoke_itself() {
    let dir = TempDir::new("revoke-self");
    let store = store(&dir);
    known(&store);

    let error = store.revoke(own(), own(), Some(&pass())).unwrap_err();

    assert!(matches!(error, Error::CannotRevokeSelf), "{error}");
    assert_eq!(
        names(&store),
        ["current.key", "inception.record", "key.log", "next.key"]
    );
    assert_eq!(store.revocation_list().unwrap(), None);
}

#[test]
fn a_store_without_an_identity_revokes_nothing_and_has_no_list() {
    let dir = TempDir::new("revoke-no-root");
    let store = store(&dir);

    let revoked = store.revoke(device(4), own(), Some(&pass())).unwrap_err();
    let listed = store.revocation_list().unwrap_err();

    assert!(matches!(revoked, Error::NoRoot { .. }), "{revoked}");
    assert!(matches!(listed, Error::NoRoot { .. }), "{listed}");
    assert!(!store.dir.exists());
}

#[test]
fn a_temporary_file_in_the_way_stops_the_revocation() {
    let dir = TempDir::new("revoke-busy");
    let store = store(&dir);
    known(&store);
    store.revoke(device(4), own(), Some(&pass())).unwrap();
    let before = read(revoked_file(&store)).unwrap();
    let tmp = store.dir.join("revoked.list.tmp");
    write(&tmp, b"left by a crash").unwrap();

    let error = store.revoke(device(5), own(), Some(&pass())).unwrap_err();

    assert!(
        matches!(&error, Error::RevocationBusy { path } if *path == tmp),
        "{error}"
    );
    assert_eq!(read(revoked_file(&store)).unwrap(), before);
    assert_eq!(read(&tmp).unwrap(), b"left by a crash");

    std::fs::remove_file(&tmp).unwrap();
    let second = store.revoke(device(5), own(), Some(&pass())).unwrap();
    assert_eq!(second.version(), 2);
}

#[test]
fn a_damaged_list_is_an_error_and_is_not_replaced() {
    let dir = TempDir::new("revoke-damaged");
    let store = store(&dir);
    known(&store);
    let list = store.revoke(device(4), own(), Some(&pass())).unwrap();
    let good = list.to_canonical_bytes();
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 0x01;
    let foreign = {
        let root = RootKey::from_seed([7; 32]);
        let next = RootKey::from_seed([8; 32]);
        let record = InceptionRecord::new(&root.public(), &next.public()).into();
        RevocationList::sign(&root, &record, 5, vec![device(4)])
            .unwrap()
            .to_canonical_bytes()
    };
    let huge = vec![0u8; 64 * 1024];

    for bytes in [&flipped[..], &good[..40], &foreign, &huge, b""] {
        write(revoked_file(&store), bytes).unwrap();

        let listed = store.revocation_list().unwrap_err();
        let revoked = store.revoke(device(5), own(), Some(&pass())).unwrap_err();

        for error in [listed, revoked] {
            assert!(
                matches!(&error, Error::InvalidRevocationFile { path, .. }
                        if *path == revoked_file(&store)),
                "{error}"
            );
        }
        assert_eq!(read(revoked_file(&store)).unwrap(), bytes);
        assert_eq!(
            names(&store),
            [
                "current.key",
                "inception.record",
                "key.log",
                "next.key",
                "revoked.list"
            ]
        );
    }
}

#[test]
fn a_new_list_replaces_only_an_older_list_of_the_same_person() {
    let root = RootKey::from_seed([1; 32]);
    let sign =
        |version| RevocationList::sign(&root, &record().into(), version, vec![device(4)]).unwrap();

    assert!(replaces(&sign(1), None));
    assert!(replaces(&sign(2), Some(&sign(1))));
    assert!(!replaces(&sign(2), Some(&sign(2))));
    assert!(!replaces(&sign(1), Some(&sign(2))));
}

#[test]
fn a_new_list_replaces_a_stored_list_only_if_it_keeps_every_device() {
    let root = RootKey::from_seed([1; 32]);
    let sign = |version, nodes: &[u8]| {
        let nodes = nodes.iter().map(|seed| device(*seed)).collect();
        RevocationList::sign(&root, &record().into(), version, nodes).unwrap()
    };
    let stored = sign(1, &[4, 5]);

    assert!(replaces(&sign(2, &[4, 5, 6]), Some(&stored)));
    assert!(replaces(&sign(2, &[6, 5, 4]), Some(&stored)));
    assert!(replaces(&sign(2, &[4, 5]), Some(&stored)));
    assert!(!replaces(&sign(2, &[4, 6]), Some(&stored)));
    assert!(!replaces(&sign(2, &[5]), Some(&stored)));
    assert!(!replaces(&sign(2, &[]), Some(&stored)));
    assert!(replaces(&sign(2, &[]), Some(&sign(1, &[]))));
}

#[test]
fn each_revocation_keeps_the_devices_that_were_revoked_before() {
    let dir = TempDir::new("revoke-keeps");
    let store = store(&dir);
    known(&store);
    let mut before: Vec<NodeId> = Vec::new();

    for seed in [4, 5, 6] {
        let list = store.revoke(device(seed), own(), Some(&pass())).unwrap();

        assert!(before.iter().all(|node| list.contains(node)));
        before = list.nodes().to_vec();
    }
    assert_eq!(before.len(), 3);
    assert!([4, 5, 6].iter().all(|seed| before.contains(&device(*seed))));
}

#[test]
fn a_plain_store_of_an_older_version_revokes_without_a_passphrase() {
    let dir = TempDir::new("revoke-plain");
    let store = store(&dir);
    let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
    plain(&store, "current.key", &current);
    plain(&store, "next.key", &next);
    store.save_record(&record()).unwrap();

    let list = store.revoke(device(4), own(), None).unwrap();

    assert_eq!(list.version(), 1);
    list.verify(&record().into()).unwrap();
}

fn older(store: &RootStore) {
    plain(store, "current.key", &RootKey::from_seed([1; 32]));
    plain(store, "next.key", &RootKey::from_seed([2; 32]));
    store.save_record(&record()).unwrap();
}

#[test]
fn init_writes_a_key_log_without_rotations() {
    let dir = TempDir::new("init-log");
    let store = store(&dir);

    let id = store.init(&pass()).unwrap();

    let log = store.key_log().unwrap();
    assert_eq!(log.person_id(), id);
    assert_eq!(log.root_seq(), 0);
    assert_eq!(*log.inception(), store.load_record().unwrap());
    assert_eq!(
        read(store.dir.join("key.log")).unwrap(),
        log.to_canonical_bytes()
    );
}

#[test]
fn a_store_of_an_older_version_works_without_a_key_log_and_creates_none() {
    let dir = TempDir::new("no-log");
    let store = store(&dir);
    older(&store);

    let status = store.status().unwrap();
    let log = store.key_log().unwrap();
    let proof = store
        .issue_device(
            device(4),
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            7,
            None,
        )
        .unwrap();
    let list = store.revoke(device(5), own(), None).unwrap();

    assert_eq!(*status.person_id(), record().person_id());
    assert_eq!(log, KeyLog::from(record()));
    proof.verify().unwrap();
    assert_eq!(proof.cert().root_seq(), 0);
    list.verify(&log).unwrap();
    assert_eq!(store.devices().unwrap().len(), 1);
    assert_eq!(
        names(&store),
        [
            "current.key",
            "devices.list",
            "inception.record",
            "next.key",
            "revoked.list"
        ]
    );
}

#[test]
fn a_store_with_a_rotation_in_its_log_signs_with_the_revealed_key() {
    let dir = TempDir::new("rotated-log");
    let store = store(&dir);
    let revealed = RootKey::from_seed([2; 32]);
    let (log, next) = KeyLog::from(record()).rotate(&revealed).unwrap();
    plain(&store, "current.key", &revealed);
    plain(&store, "next.key", &next);
    write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();
    store.save_record(&record()).unwrap();

    let status = store.status().unwrap();
    let proof = store
        .issue_device(
            device(4),
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            7,
            None,
        )
        .unwrap();
    let list = store.revoke(device(5), own(), None).unwrap();

    assert_eq!(*status.person_id(), record().person_id());
    assert_eq!(*status.current(), revealed.public());
    assert!(status.next_on_device());
    assert_eq!(store.key_log().unwrap(), log);
    assert_eq!(*proof.log(), log);
    assert_eq!(proof.cert().root_seq(), 1);
    proof.verify().unwrap();
    assert_eq!(list.root_seq(), 1);
    list.verify(&log).unwrap();
    assert_eq!(store.revocation_list().unwrap(), Some(list));
}

#[test]
fn the_keys_of_the_inception_record_do_not_fit_a_log_with_a_rotation() {
    let dir = TempDir::new("rotated-old-keys");
    let store = store(&dir);
    let (log, _) = KeyLog::from(record())
        .rotate(&RootKey::from_seed([2; 32]))
        .unwrap();
    older(&store);
    write(store.dir.join("key.log"), log.to_canonical_bytes()).unwrap();

    let error = store.status().unwrap_err();

    assert!(
        matches!(&error, Error::RootMismatch { path } if path.ends_with("current.key")),
        "{error}"
    );
}

#[test]
fn a_key_log_that_is_damaged_or_of_another_person_is_an_error() {
    let dir = TempDir::new("bad-log");
    let store = store(&dir);
    known(&store);
    let path = store.dir.join("key.log");
    let good = read(&path).unwrap();
    let foreign = KeyLog::from(InceptionRecord::new(
        &RootKey::from_seed([7; 32]).public(),
        &RootKey::from_seed([8; 32]).public(),
    ))
    .to_canonical_bytes();
    let mut longer = good.clone();
    longer.push(0);

    for (bytes, reason) in [
        (foreign, "the log starts with another inception record"),
        (longer, "bytes follow the last record"),
        (good[..good.len() - 1].to_vec(), "the log ends too early"),
        (vec![1u8; 128 * 1024 + 1], "the file is too large"),
    ] {
        write(&path, &bytes).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(
                &error,
                Error::InvalidKeyLogFile { path: found, source }
                    if *found == path
                        && matches!(**source, Error::InvalidKeyLog(found) if found == reason)
            ),
            "{reason}: {error}"
        );
        assert_eq!(
            error.to_string(),
            format!("{} is not a valid key log", path.display())
        );
        assert!(store.key_log().is_err());
        assert!(
            store
                .issue_device(
                    device(4),
                    DeviceRole::Full,
                    "laptop".parse().unwrap(),
                    7,
                    Some(&pass())
                )
                .is_err()
        );
        assert!(store.revoke(device(5), own(), Some(&pass())).is_err());
        assert_eq!(read(&path).unwrap(), bytes);
    }
    write(&path, &good).unwrap();
    store.status().unwrap();
}

#[test]
fn a_lone_key_log_is_an_unfinished_identity() {
    let dir = TempDir::new("lone-log");
    let store = store(&dir);
    std::fs::create_dir_all(&store.dir).unwrap();
    let path = store.dir.join("key.log");
    write(&path, KeyLog::from(record()).to_canonical_bytes()).unwrap();

    for error in [
        store.init(&pass()).unwrap_err(),
        store.status().unwrap_err(),
    ] {
        assert!(
            matches!(&error, Error::IncompleteRoot { present, .. } if *present == path),
            "{error}"
        );
    }
    assert_eq!(names(&store), ["key.log"]);
}
