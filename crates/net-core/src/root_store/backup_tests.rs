use std::fs::read;

use super::{RootMode, RootStore, phrase::NOT_TEST};
use crate::{
    backup::{
        BAD_KEY, BAD_LOG, Backup, BackupMode, CUT_SHORT, DAMAGED, FOREIGN_KEY, NEXT_WITH_PHRASE,
        NOT_A_FILE, RootSlot, TRAILING, UNKNOWN_MODE, UNKNOWN_VERSION,
    },
    device_cert::DeviceRole,
    domain::{BACKUP_FILE, hash},
    error::Error,
    fs::testing::TempDir,
    passphrase::Passphrase,
    person::InceptionRecord,
    phrase::RecoveryPhrase,
    revocation::testing::node,
    root::RootKey,
    rotation::KeyLog,
    share::testing::PHRASE,
};

const OWN: u8 = 7;
const TIME: u64 = 1_770_000_000;
const OTHER: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";
const GOLDEN: &str = "746e6b6202000000004a010045010021018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c01fc42064cb84c9d0e7cd27498ce700ab521c1e4156d5ab8381cfa60169e04e59f0000002201010101010101010101010101010101010101010101010101010101010101010101002201010202020202020202020202020202020202020202020202020202020202020202";

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn phrase() -> RecoveryPhrase {
    RecoveryPhrase::parse(PHRASE).unwrap()
}

fn key(seed: u8) -> RootKey {
    RootKey::from_seed([seed; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn small() -> Backup {
    Backup {
        mode: BackupMode::Stored,
        log: KeyLog::from(InceptionRecord::new(&key(1).public(), &key(2).public())),
        current: key(1),
        next: Some(key(2)),
    }
}

fn sealed(mut body: Vec<u8>) -> Vec<u8> {
    let digest = hash(BACKUP_FILE, &body);
    body.extend_from_slice(&digest);
    body
}

fn body_of(backup: &Backup) -> Vec<u8> {
    let bytes = backup.encode();
    bytes[..bytes.len() - 32].to_vec()
}

fn refused(bytes: &[u8], reason: &str) {
    match Backup::decode(bytes) {
        Err(Error::InvalidBackupFile(found)) => assert_eq!(found, reason),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the backup was accepted"),
    }
}

fn stored(dir: &TempDir, name: &str) -> RootStore {
    let store = RootStore::cheap(&dir.file(name));
    store.create(&key(1), &key(2), &pass()).unwrap();
    store
        .issue_device(
            node(OWN),
            DeviceRole::Full,
            "desk".parse().unwrap(),
            TIME,
            Some(&pass()),
        )
        .unwrap();
    store
}

#[test]
fn the_backup_file_of_fixed_keys_never_changes() {
    let bytes = small().encode();

    let body = &bytes[..bytes.len() - 32];
    assert_eq!(hex(body), GOLDEN);
    assert_eq!(bytes[bytes.len() - 32..], hash(BACKUP_FILE, body));
    assert_eq!(&bytes[..6], b"tnkb\x02\x00");

    let read = Backup::decode(&bytes).unwrap();
    assert_eq!(read.mode, BackupMode::Stored);
    assert_eq!(read.log, small().log);
    assert_eq!(read.current.public(), key(1).public());
    assert_eq!(read.next.unwrap().public(), key(2).public());
}

#[test]
fn each_changed_byte_of_a_backup_file_is_refused() {
    let bytes = small().encode();

    for place in 0..bytes.len() {
        for bit in [0x01, 0x80] {
            let mut changed = bytes.to_vec();
            changed[place] ^= bit;
            assert!(Backup::decode(&changed).is_err(), "byte {place}");
        }
    }
    for end in 0..bytes.len() {
        assert!(Backup::decode(&bytes[..end]).is_err(), "length {end}");
    }
    refused(&[&bytes[..], &[0]].concat(), DAMAGED);
    refused(b"tnk_aeaq-caib", NOT_A_FILE);
    refused(&[], NOT_A_FILE);
    refused(b"tnkb", CUT_SHORT);
}

#[test]
fn a_backup_file_with_a_good_check_value_and_bad_content_is_refused() {
    let body = body_of(&small());
    let with = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut body = body.clone();
        change(&mut body);
        sealed(body)
    };

    refused(&with(&|body| body[4] = 0x03), UNKNOWN_VERSION);
    refused(&with(&|body| body[5] = 0x02), UNKNOWN_MODE);
    refused(&with(&|body| body[12] ^= 1), BAD_LOG);
    refused(&with(&|body| body.push(0)), TRAILING);
    refused(&with(&|body| body.truncate(body.len() - 1)), CUT_SHORT);
    refused(&with(&|body| body[5] = 0x01), NEXT_WITH_PHRASE);
    let end = body.len();
    refused(&with(&|body| body[end - 33] = 0x09), BAD_KEY);

    let foreign = Backup {
        current: key(3),
        ..small()
    };
    refused(&foreign.encode(), FOREIGN_KEY);
    let foreign = Backup {
        next: Some(key(3)),
        ..small()
    };
    refused(&foreign.encode(), FOREIGN_KEY);
    let none = Backup {
        next: None,
        ..small()
    };
    let read = Backup::decode(&none.encode()).unwrap();
    assert!(read.next.is_none());
    let mut no_current = body_of(&none);
    no_current.truncate(no_current.len() - 38);
    no_current.extend_from_slice(&[0, 0, 0, 0]);
    refused(&sealed(no_current), BAD_KEY);
}

#[test]
fn a_backup_restores_an_identity_with_0_1_and_16_rotations() {
    for rotations in [0usize, 1, 16] {
        let dir = TempDir::new(&format!("backup-round-{rotations}"));
        let store = stored(&dir, "root");
        for _ in 0..rotations {
            store.rotate(node(OWN), TIME, &pass()).unwrap();
        }
        let log = store.key_log().unwrap();
        assert_eq!(log.rotations().len(), rotations);

        let bytes = store.backup_bytes(Some(&pass())).unwrap();
        let other = Passphrase::new("another long passphrase".to_string());
        let copy = RootStore::cheap(&dir.file("copy"));
        let person = copy.restore_backup(&bytes, None, &other).unwrap();

        assert_eq!(person, log.person_id());
        assert_eq!(copy.key_log().unwrap(), log);
        assert_eq!(copy.mode().unwrap(), RootMode::Stored);
        let status = copy.status().unwrap();
        assert!(status.next_on_device() && status.encrypted());
        for load in [RootStore::load_current, RootStore::load_next] {
            assert_eq!(
                load(&copy, Some(&other)).unwrap().public(),
                load(&store, Some(&pass())).unwrap().public()
            );
        }
        assert!(copy.devices().unwrap().is_empty());
        let rotated = copy.rotate(node(OWN), TIME, &other);
        match rotations {
            16 => assert!(matches!(rotated, Err(Error::KeyLogFull))),
            _ => assert_eq!(rotated.unwrap().root_seq() as usize, rotations + 1),
        }

        let string = store.export(RootSlot::Current, Some(&pass()));
        match rotations {
            0 => assert!(string.is_ok()),
            _ => assert!(matches!(string, Err(Error::BackupNeedsFile { .. }))),
        }
    }
}

#[test]
fn an_identity_without_rotations_still_imports_from_its_two_strings() {
    let dir = TempDir::new("backup-strings");
    let store = stored(&dir, "root");
    let current = store.export(RootSlot::Current, Some(&pass())).unwrap();
    let next = store.export(RootSlot::Next, Some(&pass())).unwrap();

    let copy = RootStore::cheap(&dir.file("copy"));
    let person = copy.import(&current, &next, None, &pass()).unwrap();

    assert_eq!(person, *store.status().unwrap().person_id());
    assert_eq!(copy.key_log().unwrap(), store.key_log().unwrap());
}

#[test]
fn a_backup_of_phrase_mode_holds_no_next_key_and_rotates_with_the_phrase_after_import() {
    let dir = TempDir::new("backup-phrase");
    let store = RootStore::cheap(&dir.file("root"));
    store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();
    store
        .phrase_rotate(node(OWN), TIME, &pass(), &phrase())
        .unwrap();
    assert!(matches!(
        store.export(RootSlot::Current, Some(&pass())),
        Err(Error::BackupNeedsFile { .. })
    ));

    let bytes = store.backup_bytes(Some(&pass())).unwrap();
    assert_eq!(bytes[5], 0xF1);
    let decoded = Backup::decode(&bytes).unwrap();
    assert!(decoded.next.is_none());
    assert_eq!(decoded.mode, BackupMode::Phrase { test: true });
    let copy = RootStore::cheap(&dir.file("copy"));
    let person = copy.restore_backup(&bytes, None, &pass()).unwrap();

    assert_eq!(person, *store.status().unwrap().person_id());
    assert_eq!(copy.mode().unwrap(), RootMode::Phrase);
    assert_eq!(copy.key_log().unwrap().root_seq(), 1);
    assert!(!copy.dir.join("next.key").exists());
    assert_eq!(
        read(copy.dir.join("phrase.state")).unwrap(),
        read(store.dir.join("phrase.state")).unwrap()
    );
    let wrong = RecoveryPhrase::parse(OTHER).unwrap();
    assert!(matches!(
        copy.phrase_rotate(node(OWN), TIME, &pass(), &wrong),
        Err(Error::RecoveryMismatch)
    ));
    assert!(copy.check_phrase(&phrase(), TIME).unwrap());
    let report = copy
        .phrase_rotate(node(OWN), TIME, &pass(), &phrase())
        .unwrap();
    assert_eq!(report.root_seq(), 2);
    let log = copy.key_log().unwrap();
    assert_eq!(log.prefix(1), Some(store.key_log().unwrap()));
}

#[test]
fn a_backup_of_a_test_derivation_and_of_the_real_one_do_not_mix() {
    let dir = TempDir::new("backup-recipes");
    let log = KeyLog::from(InceptionRecord::new(&key(1).public(), &key(2).public()));
    let backup = |test| Backup {
        mode: BackupMode::Phrase { test },
        log: log.clone(),
        current: key(1),
        next: None,
    };

    let real = RootStore::new(&dir.file("real"));
    assert!(matches!(
        real.restore_backup(&backup(true).encode(), None, &pass()),
        Err(Error::TestIdentity { .. })
    ));
    assert!(!real.dir.exists());
    let cheap = RootStore::cheap(&dir.file("cheap"));
    assert!(matches!(
        cheap.restore_backup(&backup(false).encode(), None, &pass()),
        Err(Error::InvalidPhraseFile(NOT_TEST))
    ));
    assert!(!cheap.dir.exists());
    assert_eq!(backup(false).encode()[5], 0x01);
}

#[test]
fn a_quorum_has_no_backup_file() {
    let dir = TempDir::new("backup-quorum");
    let store = stored(&dir, "root");
    for seed in [3, 4] {
        let name = format!("device{seed}").parse().unwrap();
        store
            .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap();
    }
    store
        .quorum_start(node(OWN), TIME, &pass(), &phrase(), 2)
        .unwrap();

    assert!(matches!(
        store.backup_bytes(Some(&pass())),
        Err(Error::NoBackupInQuorumMode { .. })
    ));
    assert!(matches!(
        store.export(RootSlot::Current, Some(&pass())),
        Err(Error::BackupNeedsFile { .. })
    ));
}

#[test]
fn an_import_that_is_refused_writes_nothing() {
    let dir = TempDir::new("backup-refused");
    let store = stored(&dir, "root");
    let bytes = store.backup_bytes(Some(&pass())).unwrap();
    let copy = RootStore::cheap(&dir.file("copy"));
    let stranger = KeyLog::from(InceptionRecord::new(&key(5).public(), &key(6).public()));

    let weak = Passphrase::new("short".to_string());
    assert!(matches!(
        copy.restore_backup(&bytes, None, &weak),
        Err(Error::WeakPassphrase { .. })
    ));
    assert!(matches!(
        copy.restore_backup(&bytes, Some(&stranger.person_id()), &pass()),
        Err(Error::PersonMismatch { .. })
    ));
    let mut damaged = bytes.to_vec();
    damaged[40] ^= 1;
    assert!(matches!(
        copy.restore_backup(&damaged, None, &pass()),
        Err(Error::InvalidBackupFile(DAMAGED))
    ));
    assert!(!copy.dir.exists());

    let person = *store.status().unwrap().person_id();
    assert!(matches!(
        store.restore_backup(&bytes, None, &pass()),
        Err(Error::RecordExists { .. })
    ));
    assert_eq!(
        copy.restore_backup(&bytes, Some(&person), &pass()).unwrap(),
        person
    );
    assert!(matches!(
        store.backup_bytes(None),
        Err(Error::PassphraseRequired)
    ));
    let wrong = Passphrase::new("a wrong passphrase".to_string());
    assert!(matches!(
        store.backup_bytes(Some(&wrong)),
        Err(Error::WrongPassphrase)
    ));
}

#[test]
fn a_backup_goes_to_a_new_file_and_comes_back_from_it() {
    let dir = TempDir::new("backup-file");
    let store = stored(&dir, "root");
    store.rotate(node(OWN), TIME, &pass()).unwrap();
    let path = dir.file("identity.backup");

    store.export_backup(&path, Some(&pass())).unwrap();

    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes, *store.backup_bytes(Some(&pass())).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(matches!(
        store.export_backup(&path, Some(&pass())),
        Err(Error::WriteFile { .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    let copy = RootStore::cheap(&dir.file("copy"));
    assert!(matches!(
        copy.import_backup(&dir.file("missing"), None, &pass()),
        Err(Error::ReadFile { .. })
    ));
    let large = dir.file("large");
    std::fs::write(&large, vec![0u8; 256 * 1024 + 1]).unwrap();
    assert!(matches!(
        copy.import_backup(&large, None, &pass()),
        Err(Error::InvalidBackupFile(crate::backup::TOO_LARGE))
    ));
    assert!(!copy.dir.exists());
    let person = copy.import_backup(&path, None, &pass()).unwrap();
    assert_eq!(person, *store.status().unwrap().person_id());
    assert_eq!(copy.key_log().unwrap().root_seq(), 1);
}
