use std::path::Path;

use super::{NOT_A_STATE, NOT_TEST, OTHER_ROOT_KEY, QUORUM_TOO, RootMode};
use crate::{
    backup::RootSlot,
    device_cert::DeviceRole,
    error::Error,
    fs::testing::TempDir,
    passphrase::Passphrase,
    phrase::RecoveryPhrase,
    revocation::testing::node,
    root::RootKey,
    root_store::{RootStore, RotationReport},
    share::testing::PHRASE,
};

const OWN: u8 = 7;
const TIME: u64 = 1_770_000_000;
const OTHER_PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn phrase() -> RecoveryPhrase {
    RecoveryPhrase::parse(PHRASE).unwrap()
}

fn other() -> RecoveryPhrase {
    RecoveryPhrase::parse(OTHER_PHRASE).unwrap()
}

fn issue(store: &RootStore, seed: u8) {
    let name = format!("device{seed}").parse().unwrap();
    store
        .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
        .unwrap();
}

fn in_phrase_mode(dir: &TempDir) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();
    issue(&store, OWN);
    issue(&store, 3);
    store
}

fn with_next_key(dir: &TempDir) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
    store.create(&current, &next, &pass()).unwrap();
    issue(&store, OWN);
    issue(&store, 3);
    store
}

fn rotate(store: &RootStore, phrase: &RecoveryPhrase) -> crate::error::Result<RotationReport> {
    store.phrase_rotate(node(OWN), TIME, &pass(), phrase)
}

fn files(dir: &Path, found: &mut Vec<(String, Vec<u8>)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files(&path, found);
        } else if !path.ends_with("rotation.lock") {
            found.push((path.display().to_string(), std::fs::read(&path).unwrap()));
        }
    }
}

fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    files(&store.dir, &mut found);
    found
}

fn no_phrase(store: &RootStore) {
    let canonical = phrase().canonical();
    let mut secrets: Vec<&str> = canonical.split(' ').filter(|word| word.len() > 4).collect();
    secrets.push(canonical.as_str());
    for (name, bytes) in contents(store) {
        for secret in &secrets {
            let found = bytes
                .windows(secret.len())
                .any(|window| window.eq_ignore_ascii_case(secret.as_bytes()));
            assert!(!found, "{name} holds a part of the phrase");
        }
    }
}

fn commits_to_the_phrase(store: &RootStore, phrase: &RecoveryPhrase) -> bool {
    let log = store.key_log().unwrap();
    let seq = log.root_seq() + 1;
    let key = store.recipe.next_key(phrase, log.current(), seq).unwrap();
    log.commits_to(&key.public())
}

#[test]
fn a_new_identity_commits_to_the_key_of_the_phrase_and_stores_no_next_key() {
    let dir = TempDir::new("phrase-init");
    let store = RootStore::cheap(&dir.file("root"));
    let weak = Passphrase::new("short".to_string());
    assert!(store.init_with_phrase(&weak, &phrase(), TIME).is_err());
    assert!(!store.dir.exists());

    let person = store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();

    let status = store.status().unwrap();
    assert_eq!(*status.person_id(), person);
    assert!(!status.next_on_device() && status.encrypted());
    assert!(!store.dir.join("next.key").exists());
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    assert_eq!(store.key_log().unwrap().root_seq(), 0);
    assert!(commits_to_the_phrase(&store, &phrase()));
    assert!(!commits_to_the_phrase(&store, &other()));
    no_phrase(&store);

    assert!(matches!(
        store.rotate(node(OWN), TIME, &pass()),
        Err(Error::NextNotOnDevice { .. })
    ));
    assert!(matches!(
        store.export(RootSlot::Next, Some(&pass())),
        Err(Error::NextNotOnDevice { .. })
    ));
    assert!(matches!(
        store.phrase_start(node(OWN), TIME, &pass(), &phrase()),
        Err(Error::AlreadyPhraseMode { .. })
    ));
    assert!(matches!(
        store.init_with_phrase(&pass(), &phrase(), TIME),
        Err(Error::RecordExists { .. })
    ));
}

#[test]
fn a_rotation_needs_the_phrase_and_a_wrong_phrase_changes_nothing() {
    let dir = TempDir::new("phrase-rotate");
    let store = in_phrase_mode(&dir);
    let first = store.key_log().unwrap();
    let committed = store
        .recipe
        .next_key(&phrase(), first.current(), 1)
        .unwrap();

    let before = contents(&store);
    assert!(matches!(
        rotate(&store, &other()),
        Err(Error::RecoveryMismatch)
    ));
    let wrong = Passphrase::new("another horse battery".to_string());
    assert!(matches!(
        store.phrase_rotate(node(OWN), TIME, &wrong, &phrase()),
        Err(Error::WrongPassphrase)
    ));
    assert_eq!(contents(&store), before);

    let report = rotate(&store, &phrase()).unwrap();

    assert_eq!((report.root_seq(), report.reissued()), (1, 2));
    assert!(report.own_reissued());
    let log = store.key_log().unwrap();
    assert_eq!(*log.current(), committed.public());
    assert_eq!(
        store.load_current(Some(&pass())).unwrap().public(),
        committed.public()
    );
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    assert!(!store.dir.join("next.key").exists());
    assert!(commits_to_the_phrase(&store, &phrase()));
    assert_eq!(*store.rotation_bundle().unwrap().unwrap().log(), log);

    let second = rotate(&store, &phrase()).unwrap();

    assert_eq!(second.root_seq(), 2);
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    assert!(commits_to_the_phrase(&store, &phrase()));
    assert!(matches!(
        rotate(&store, &other()),
        Err(Error::RecoveryMismatch)
    ));
    no_phrase(&store);
}

#[test]
fn a_start_reveals_the_stored_key_and_then_only_the_phrase_rotates() {
    let dir = TempDir::new("phrase-start");
    let store = with_next_key(&dir);
    assert_eq!(store.mode().unwrap(), RootMode::Stored);
    assert!(matches!(
        rotate(&store, &phrase()),
        Err(Error::NotPhraseMode { .. })
    ));

    let report = store
        .phrase_start(node(OWN), TIME, &pass(), &phrase())
        .unwrap();

    assert_eq!((report.root_seq(), report.reissued()), (1, 2));
    let log = store.key_log().unwrap();
    assert_eq!(*log.current(), RootKey::from_seed([2; 32]).public());
    assert!(!store.dir.join("next.key").exists());
    assert!(!store.status().unwrap().next_on_device());
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);
    assert!(commits_to_the_phrase(&store, &phrase()));
    no_phrase(&store);

    assert!(matches!(
        store.rotate(node(OWN), TIME, &pass()),
        Err(Error::NextNotOnDevice { .. })
    ));
    assert!(matches!(
        rotate(&store, &other()),
        Err(Error::RecoveryMismatch)
    ));
    assert_eq!(rotate(&store, &phrase()).unwrap().root_seq(), 2);
}

#[test]
fn a_crash_at_any_step_of_a_start_leaves_the_old_store_or_phrase_mode() {
    let mut after = 1;
    loop {
        let dir = TempDir::new(&format!("phrase-crash-{after}"));
        let store = with_next_key(&dir);
        let stopping = RootStore {
            stop_after: Some(after),
            ..store.clone()
        };
        let done = stopping
            .phrase_start(node(OWN), TIME, &pass(), &phrase())
            .is_ok();

        let status = store.status().unwrap();
        let seq = store.key_log().unwrap().root_seq();
        match store.mode().unwrap() {
            RootMode::Stored => {
                assert!(status.next_on_device(), "step {after}");
                assert_eq!(seq, 0, "step {after}");
                store
                    .phrase_start(node(OWN), TIME, &pass(), &phrase())
                    .unwrap();
            }
            mode => {
                assert_eq!(mode, RootMode::Phrase, "step {after}");
                assert!(!status.next_on_device(), "step {after}");
                assert_eq!(seq, 1, "step {after}");
            }
        }
        assert!(
            !store.dir.join("rotation.ready").exists() && !store.dir.join("rotation.new").exists()
        );
        assert_eq!(rotate(&store, &phrase()).unwrap().root_seq(), 2);
        if done {
            break;
        }
        after += 1;
        assert!(after < 40);
    }
    assert!(after > 8);
}

#[test]
fn an_identity_of_a_test_build_is_refused_by_a_store_of_the_real_derivation() {
    let dir = TempDir::new("phrase-test-mark");
    let store = in_phrase_mode(&dir);
    assert_eq!(
        std::fs::read(store.dir.join("phrase.state")).unwrap()[1],
        0xF1
    );
    let real = RootStore::new(&store.dir);
    assert_eq!(real.phrase_state(0), [0x01, 0x01, 0, 0, 0, 0]);

    assert!(matches!(real.status(), Err(Error::TestIdentity { .. })));
    assert!(matches!(real.mode(), Err(Error::TestIdentity { .. })));
    assert!(matches!(real.key_log(), Err(Error::TestIdentity { .. })));
    assert!(matches!(
        real.phrase_rotate(node(OWN), TIME, &pass(), &phrase()),
        Err(Error::TestIdentity { .. })
    ));
    assert!(matches!(
        real.issue_device(
            node(4),
            DeviceRole::Full,
            "tablet".parse().unwrap(),
            TIME,
            Some(&pass())
        ),
        Err(Error::TestIdentity { .. })
    ));
    let text = real.status().unwrap_err().to_string();
    assert!(text.starts_with("this identity was made by a test build and cannot be used"));

    let state = store.dir.join("phrase.state");
    std::fs::write(&state, real.phrase_state(0)).unwrap();
    assert_eq!(real.mode().unwrap(), RootMode::Phrase);
    assert!(matches!(
        store.mode(),
        Err(Error::InvalidPhraseFile(NOT_TEST))
    ));
}

#[test]
fn a_state_that_is_damaged_or_of_another_root_key_is_refused() {
    let dir = TempDir::new("phrase-state");
    let store = in_phrase_mode(&dir);
    let state = store.dir.join("phrase.state");
    let good = std::fs::read(&state).unwrap();
    assert_eq!(good, store.phrase_state(0));

    for bad in [
        &[][..],
        &good[..5],
        &[0x02, 0xF1, 0, 0, 0, 0],
        &[0x01, 0x02, 0, 0, 0, 0],
        &[0x01, 0xF1, 0, 0, 0, 0, 0],
    ] {
        std::fs::write(&state, bad).unwrap();
        assert!(
            matches!(store.mode(), Err(Error::InvalidPhraseFile(NOT_A_STATE))),
            "{bad:?}"
        );
    }
    std::fs::write(&state, store.phrase_state(1)).unwrap();
    assert!(matches!(
        store.status(),
        Err(Error::InvalidPhraseFile(OTHER_ROOT_KEY))
    ));

    std::fs::write(&state, &good).unwrap();
    let quorum = crate::quorum::QuorumState::new(0, 1, 2, &[node(3), node(4)]).unwrap();
    std::fs::write(store.dir.join("quorum.state"), quorum.encode_for(true)).unwrap();
    assert!(matches!(
        store.mode(),
        Err(Error::InvalidPhraseFile(QUORUM_TOO))
    ));
    std::fs::remove_file(&state).unwrap();
    assert_eq!(store.mode().unwrap(), RootMode::Quorum);
}
