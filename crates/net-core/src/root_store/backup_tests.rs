use std::fs::read;

use super::{RootMode, RootStore, phrase::NOT_TEST};
use crate::{
    backup::{
        BAD_KEY, BAD_LOG, BAD_SEALING, Backup, BackupMode, CUT_SHORT, DAMAGED, FOREIGN_KEY, Head,
        NEXT_WITH_PHRASE, NOT_A_FILE, RootSlot, TOO_LARGE, TRAILING, UNKNOWN_MODE, UNKNOWN_VERSION,
    },
    device_cert::DeviceRole,
    domain::{BACKUP_FILE, hash},
    error::{Error, Result},
    fs::testing::TempDir,
    passphrase::Passphrase,
    person::InceptionRecord,
    phrase::RecoveryPhrase,
    revocation::testing::node,
    root::RootKey,
    rotation::KeyLog,
    sealed::{Policy, Sealing},
    share::testing::PHRASE,
};

const OWN: u8 = 7;
const TIME: u64 = 1_770_000_000;
const OTHER: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";
const PUBLIC: usize = 56 + 4 + 74;
const GOLDEN: &str = "746e6b620200010000001000000002010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0c0c0c0c0c0c\
                      0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000004a010045010021018a88e3dd7409f195\
                      fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c01fc42064cb84c9d0e7cd27498\
                      ce700ab521c1e4156d5ab8381cfa60169e04e59f000000000058a92fed5fb9ec8cc7e2853f\
                      7e5fbe806928666f362d335e4ff36c145500693f449e3c6ec2b0e16d5c56170a85875cd5ed\
                      c40faf3e450613bd600d4284e44649700e027d6b14d51e4913595b647138b7a378d73f487c\
                      ffcdb7ad8975fada220c7aa7861b64d2261a4e2a1c88b945da4a3ecf424ebb05a80063";

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn backup_pass() -> Passphrase {
    Passphrase::new("backup horse staple".to_string())
}

fn sealing() -> Sealing {
    Sealing::fixed(&Policy::cheap(), [0x0b; 16], [0x0c; 24])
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

fn encoded(backup: &Backup) -> Vec<u8> {
    backup.encode(&backup_pass(), sealing()).unwrap()
}

fn decode(bytes: &[u8]) -> Result<Backup> {
    Head::read(bytes, &Policy::cheap())?.open(&backup_pass())
}

fn sealed(mut body: Vec<u8>) -> Vec<u8> {
    let digest = hash(BACKUP_FILE, &body);
    body.extend_from_slice(&digest);
    body
}

fn body_of(backup: &Backup) -> Vec<u8> {
    let bytes = encoded(backup);
    bytes[..bytes.len() - 32].to_vec()
}

fn with_keys(plain: &[u8]) -> Vec<u8> {
    let mut body = body_of(&small());
    body.truncate(PUBLIC);
    let keys = sealing().seal(&backup_pass(), plain, &body).unwrap();
    body.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    body.extend_from_slice(&keys);
    sealed(body)
}

fn refused(bytes: &[u8], reason: &str) {
    match decode(bytes) {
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

fn bytes_of(store: &RootStore) -> Vec<u8> {
    store
        .backup_bytes(Some(&pass()), &backup_pass(), sealing())
        .unwrap()
}

fn restore(store: &RootStore, bytes: &[u8]) -> Result<crate::person::PersonId> {
    store.restore_backup(bytes, &backup_pass(), None, &pass())
}

fn holds(bytes: &[u8], secret: &[u8]) -> bool {
    bytes.windows(8).any(|window| {
        secret
            .windows(8)
            .any(|part| part == window && part != [part[0]; 8])
    })
}

#[test]
fn the_backup_file_of_fixed_keys_never_changes() {
    let bytes = encoded(&small());

    assert_eq!(hex(&bytes), GOLDEN);
    let body = &bytes[..bytes.len() - 32];
    assert_eq!(bytes[bytes.len() - 32..], hash(BACKUP_FILE, body));
    assert_eq!(&bytes[..6], b"tnkb\x02\x00");
    assert_eq!(bytes[6..16], [1, 0, 0, 0, 16, 0, 0, 0, 2, 1]);
    assert_eq!(bytes[16..32], [0x0b; 16]);
    assert_eq!(bytes[32..56], [0x0c; 24]);
    assert_eq!(bytes[56..60], [0, 0, 0, 74]);
    assert_eq!(
        bytes[60..PUBLIC],
        small().log.to_canonical_bytes()[..],
        "the key log is public"
    );
    assert_eq!(bytes[PUBLIC..PUBLIC + 4], [0, 0, 0, 2 * 36 + 16]);
    assert_eq!(bytes.len(), PUBLIC + 4 + 88 + 32);

    let read = decode(&bytes).unwrap();
    assert_eq!(read.mode, BackupMode::Stored);
    assert_eq!(read.log, small().log);
    assert_eq!(read.current.public(), key(1).public());
    assert_eq!(read.next.unwrap().public(), key(2).public());
}

#[test]
fn the_file_holds_no_root_key_in_plain_bytes() {
    let dir = TempDir::new("backup-sealed");
    let store = RootStore::cheap(&dir.file("root"));
    store.init(&pass()).unwrap();

    let bytes = bytes_of(&store);

    for load in [RootStore::load_current, RootStore::load_next] {
        let secret = load(&store, Some(&pass())).unwrap().to_secret_bytes();
        assert!(secret.len() > 32);
        assert!(!holds(&bytes, &secret));
    }
    let plain = [key(1).to_secret_bytes(), key(2).to_secret_bytes()];
    assert!(!holds(&encoded(&small()), &plain[0]));
    assert!(!holds(&encoded(&small()), &plain[1]));
}

#[test]
fn a_wrong_passphrase_of_the_backup_opens_nothing() {
    let bytes = encoded(&small());
    let wrong = Passphrase::new("backup horse staplf".to_string());

    let head = Head::read(&bytes, &Policy::cheap()).unwrap();
    assert!(matches!(head.open(&wrong), Err(Error::WrongPassphrase)));
    let head = Head::read(&bytes, &Policy::cheap()).unwrap();
    assert!(matches!(head.open(&pass()), Err(Error::WrongPassphrase)));
}

#[test]
fn each_changed_byte_of_a_backup_file_is_refused() {
    let bytes = encoded(&small());

    for place in 0..bytes.len() {
        for bit in [0x01, 0x80] {
            let mut changed = bytes.clone();
            changed[place] ^= bit;
            assert!(decode(&changed).is_err(), "byte {place}");
        }
    }
    for end in 0..bytes.len() {
        assert!(decode(&bytes[..end]).is_err(), "length {end}");
    }
    refused(&[&bytes[..], &[0]].concat(), DAMAGED);
    refused(b"tnk_aeaq-caib", NOT_A_FILE);
    refused(&[], NOT_A_FILE);
    refused(b"tnkb", CUT_SHORT);
}

#[test]
fn a_changed_byte_under_a_new_check_value_does_not_open() {
    let body = body_of(&small());

    for place in 0..body.len() {
        let mut changed = body.clone();
        changed[place] ^= 0x01;
        assert!(decode(&sealed(changed)).is_err(), "byte {place}");
    }
    for place in [5, 20, 40, 100, PUBLIC + 10] {
        let mut changed = body.clone();
        changed[place] ^= 0x01;
        let outcome = decode(&sealed(changed));
        assert!(
            matches!(outcome, Err(Error::WrongPassphrase)),
            "byte {place}"
        );
    }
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
    refused(&with(&|body| body[6] = 0x02), BAD_SEALING);
    refused(&with(&|body| body[7] = 0xFF), BAD_SEALING);
    refused(&with(&|body| body[15] = 0x09), BAD_SEALING);
    refused(&with(&|body| body[60] = 0x09), BAD_LOG);
    refused(&with(&|body| body.push(0)), TRAILING);
    refused(&with(&|body| body.truncate(body.len() - 1)), CUT_SHORT);

    let foreign = Backup {
        current: key(3),
        ..small()
    };
    refused(&encoded(&foreign), FOREIGN_KEY);
    let foreign = Backup {
        next: Some(key(3)),
        ..small()
    };
    refused(&encoded(&foreign), FOREIGN_KEY);
    let marked = Backup {
        mode: BackupMode::Phrase { test: true },
        ..small()
    };
    refused(&encoded(&marked), NEXT_WITH_PHRASE);
    let none = Backup {
        next: None,
        ..small()
    };
    assert!(decode(&encoded(&none)).unwrap().next.is_none());

    let current = key(1).to_secret_bytes();
    let mut one = vec![0, current.len() as u8];
    one.extend_from_slice(&current);
    refused(&with_keys(&[0, 0, 0, 0]), BAD_KEY);
    refused(&with_keys(&[&one[..], &[0, 0, 0]].concat()), TRAILING);
    refused(&with_keys(&one), CUT_SHORT);
    refused(&with_keys(&[0, 3, 9, 9, 9, 0, 0]), BAD_KEY);
    assert!(decode(&with_keys(&[&one[..], &[0, 0]].concat())).is_ok());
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

        let bytes = bytes_of(&store);
        let other = Passphrase::new("another long passphrase".to_string());
        let copy = RootStore::cheap(&dir.file("copy"));
        let person = copy
            .restore_backup(&bytes, &backup_pass(), None, &other)
            .unwrap();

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

    let bytes = bytes_of(&store);
    assert_eq!(bytes[5], 0xF1);
    let decoded = decode(&bytes).unwrap();
    assert!(decoded.next.is_none());
    assert_eq!(decoded.mode, BackupMode::Phrase { test: true });
    let copy = RootStore::cheap(&dir.file("copy"));
    let person = restore(&copy, &bytes).unwrap();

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
    let strong = Sealing::fixed(&Policy::standard(), [1; 16], [2; 24]);

    let real = RootStore::new(&dir.file("real"));
    let marked = backup(true).encode(&backup_pass(), strong).unwrap();
    assert!(matches!(
        real.restore_backup(&marked, &backup_pass(), None, &pass()),
        Err(Error::TestIdentity { .. })
    ));
    assert!(matches!(
        restore(&real, &encoded(&small())),
        Err(Error::InvalidBackupFile(BAD_SEALING))
    ));
    assert!(!real.dir.exists());
    let cheap = RootStore::cheap(&dir.file("cheap"));
    assert!(matches!(
        restore(&cheap, &encoded(&backup(false))),
        Err(Error::InvalidPhraseFile(NOT_TEST))
    ));
    assert!(!cheap.dir.exists());
    assert_eq!(encoded(&backup(false))[5], 0x01);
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
        store.backup_bytes(Some(&pass()), &backup_pass(), sealing()),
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
    let bytes = bytes_of(&store);
    let copy = RootStore::cheap(&dir.file("copy"));
    let stranger = KeyLog::from(InceptionRecord::new(&key(5).public(), &key(6).public()));

    let weak = Passphrase::new("short".to_string());
    assert!(matches!(
        copy.restore_backup(&bytes, &backup_pass(), None, &weak),
        Err(Error::WeakPassphrase { .. })
    ));
    assert!(matches!(
        copy.restore_backup(&bytes, &backup_pass(), Some(&stranger.person_id()), &pass()),
        Err(Error::PersonMismatch { .. })
    ));
    assert!(matches!(
        copy.restore_backup(&bytes, &pass(), None, &pass()),
        Err(Error::WrongBackupPassphrase)
    ));
    let mut damaged = bytes.clone();
    damaged[40] ^= 1;
    assert!(matches!(
        restore(&copy, &damaged),
        Err(Error::InvalidBackupFile(DAMAGED))
    ));
    assert!(!copy.dir.exists());

    let person = *store.status().unwrap().person_id();
    assert!(matches!(
        restore(&store, &bytes),
        Err(Error::RecordExists { .. })
    ));
    assert_eq!(
        copy.restore_backup(&bytes, &backup_pass(), Some(&person), &pass())
            .unwrap(),
        person
    );
    assert!(matches!(
        store.backup_bytes(None, &backup_pass(), sealing()),
        Err(Error::PassphraseRequired)
    ));
    let wrong = Passphrase::new("a wrong passphrase".to_string());
    assert!(matches!(
        store.backup_bytes(Some(&wrong), &backup_pass(), sealing()),
        Err(Error::WrongPassphrase)
    ));
}

#[test]
fn a_backup_goes_to_a_new_file_and_comes_back_from_it() {
    let dir = TempDir::new("backup-file");
    let store = stored(&dir, "root");
    store.rotate(node(OWN), TIME, &pass()).unwrap();
    let path = dir.file("identity.backup");
    let weak = Passphrase::new("short".to_string());
    assert!(matches!(
        store.export_backup(&path, Some(&pass()), &weak),
        Err(Error::WeakPassphrase { .. })
    ));
    assert!(!path.exists());

    store
        .export_backup(&path, Some(&pass()), &backup_pass())
        .unwrap();

    let bytes = read(&path).unwrap();
    assert_ne!(bytes, bytes_of(&store));
    assert_ne!(bytes[16..56], bytes_of(&store)[16..56]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(matches!(
        store.export_backup(&path, Some(&pass()), &backup_pass()),
        Err(Error::WriteFile { .. })
    ));
    assert_eq!(read(&path).unwrap(), bytes);

    let copy = RootStore::cheap(&dir.file("copy"));
    let info = copy.backup_info(&path).unwrap();
    assert_eq!(
        (*info.person_id(), info.root_seq(), info.mode()),
        (*store.status().unwrap().person_id(), 1, RootMode::Stored)
    );
    assert!(matches!(
        copy.backup_info(&dir.file("missing")),
        Err(Error::ReadFile { .. })
    ));
    assert!(matches!(
        copy.import_backup(&dir.file("missing"), &backup_pass(), None, &pass()),
        Err(Error::ReadFile { .. })
    ));
    let large = dir.file("large");
    std::fs::write(&large, vec![0u8; 256 * 1024 + 1]).unwrap();
    assert!(matches!(
        copy.import_backup(&large, &backup_pass(), None, &pass()),
        Err(Error::InvalidBackupFile(TOO_LARGE))
    ));
    assert!(matches!(
        copy.import_backup(&path, &pass(), None, &pass()),
        Err(Error::WrongBackupPassphrase)
    ));
    assert!(!copy.dir.exists());
    let person = copy
        .import_backup(&path, &backup_pass(), None, &pass())
        .unwrap();
    assert_eq!(person, *info.person_id());
    assert_eq!(copy.key_log().unwrap().root_seq(), 1);
}

#[test]
fn each_proper_prefix_of_a_backup_file_is_refused() {
    crate::short_input::each_proper_prefix_is_refused(&encoded(&small()), |prefix| {
        matches!(
            Head::read(prefix, &Policy::cheap()),
            Err(Error::InvalidBackupFile(_))
        )
    });
}
