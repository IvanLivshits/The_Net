use std::fs::{read, remove_file, write};

use ed25519_dalek::SigningKey;

use super::{
    CHECKED, DAY, FEW_ROTATIONS, REMIND_AFTER_DAYS, RecoveryStatus, RecoveryWarning, Restores,
    Severity,
};
use crate::{
    device_cert::DeviceRole,
    error::Error,
    fs::testing::TempDir,
    id::NodeId,
    passphrase::Passphrase,
    phrase::RecoveryPhrase,
    quorum::CollectedShares,
    revocation::testing::node,
    root::RootKey,
    root_store::{RootMode, RootStore},
    share::{load_pending, remove_pending, testing::PHRASE},
};

const OWN: u8 = 7;
const TIME: u64 = 1_770_000_000;
const OTHER: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

#[test]
fn a_device_is_named_with_its_short_key_and_alone_by_it_without_a_name() {
    let named = super::NamedDevice {
        node: node(3),
        name: Some("phone".parse().unwrap()),
    };
    let empty = super::NamedDevice {
        node: node(3),
        name: Some("".parse().unwrap()),
    };
    let bare = super::NamedDevice {
        node: node(3),
        name: None,
    };
    let short = node(3).short();

    assert_eq!(named.to_string(), format!("phone ({short})"));
    assert_eq!(empty.to_string(), short);
    assert_eq!(bare.to_string(), short);
}

#[test]
fn each_warning_says_what_is_wrong_with_its_numbers_and_devices() {
    let device = super::NamedDevice {
        node: node(3),
        name: Some("phone".parse().unwrap()),
    };
    let phone = format!("phone ({})", node(3).short());
    let texts = [
        (
            RecoveryWarning::NotRestorable { have: 1, need: 2 },
            "The next root key cannot be restored now, also with the phrase: your devices \
                 hold 1 of the 2 shares that a recovery needs."
                .to_string(),
        ),
        (
            RecoveryWarning::NoRotationsLeft,
            "The key log is full: the root key cannot rotate any more.".to_string(),
        ),
        (
            RecoveryWarning::ShareNotDelivered {
                device: device.clone(),
            },
            format!("{phone} has not taken its share."),
        ),
        (
            RecoveryWarning::NoShare {
                device: device.clone(),
            },
            format!("{phone} joined after the last set of shares and has none."),
        ),
        (
            RecoveryWarning::TooFewDevices { have: 1, need: 2 },
            "1 devices can hold a share, and a set needs 2. A rotation and a new set are \
                 refused until you pair more devices."
                .to_string(),
        ),
        (
            RecoveryWarning::RevokedHoldsShare { device },
            format!("{phone} is revoked and holds a share that still works."),
        ),
        (
            RecoveryWarning::FewRotationsLeft { left: 2 },
            "Only 2 of 16 rotations are left.".to_string(),
        ),
        (
            RecoveryWarning::NextKeyStored,
            "The next root key lies next to the current key. A thief of this machine with \
                 the passphrase has both."
                .to_string(),
        ),
        (
            RecoveryWarning::PhraseNeverChecked,
            "You never typed the recovery phrase on this machine after you got it.".to_string(),
        ),
        (
            RecoveryWarning::PhraseNotChecked { days: 120 },
            "You last typed the recovery phrase 120 days ago.".to_string(),
        ),
        (
            RecoveryWarning::DevicesAloneRestore { threshold: 3 },
            "Any 3 of your devices together restore the next root key without the phrase. \
                 Do not keep 3 of them in one place."
                .to_string(),
        ),
    ];

    for (warning, text) in texts {
        assert_eq!(warning.to_string(), text);
        assert!(!text.contains('`') && !text.contains("net "), "{text}");
    }
}

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn phrase() -> RecoveryPhrase {
    RecoveryPhrase::parse(PHRASE).unwrap()
}

fn typed() -> RecoveryPhrase {
    phrase().typed_by_person()
}

fn other() -> RecoveryPhrase {
    RecoveryPhrase::parse(OTHER).unwrap().typed_by_person()
}

fn issue(store: &RootStore, seed: u8) {
    let name = format!("device{seed}").parse().unwrap();
    store
        .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
        .unwrap();
}

fn stored(dir: &TempDir, devices: &[u8]) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
    store.create(&current, &next, &pass()).unwrap();
    issue(&store, OWN);
    for seed in devices {
        issue(&store, *seed);
    }
    store
}

fn quorum(dir: &TempDir, devices: &[u8], threshold: u8) -> RootStore {
    let store = stored(dir, devices);
    store
        .quorum_start(node(OWN), TIME, &pass(), &typed(), threshold)
        .unwrap();
    store
}

#[test]
fn a_status_without_a_node_of_this_machine_takes_no_device_as_this_machine() {
    let dir = TempDir::new("status-no-own");
    let store = quorum(&dir, &[3, 4], 2);
    deliver(&store, &[3, 4]);
    let without_share = |own: Option<NodeId>| -> Vec<NodeId> {
        let status = store.recovery_status(own, TIME).unwrap();
        let mut found = Vec::new();
        for warning in status.warnings() {
            if let RecoveryWarning::NoShare { device } = warning {
                found.push(device.node());
            }
        }
        found
    };

    assert!(without_share(Some(node(OWN))).is_empty());
    assert_eq!(without_share(None), [node(OWN)]);
    assert_eq!(
        store.recovery_status(None, TIME).unwrap().holders().len(),
        2
    );
}

fn in_phrase_mode(dir: &TempDir) -> RootStore {
    let store = RootStore::cheap(&dir.file("root"));
    store.init_with_phrase(&pass(), &typed(), TIME).unwrap();
    issue(&store, OWN);
    store
}

fn deliver(store: &RootStore, seeds: &[u8]) {
    for seed in seeds {
        remove_pending(&store.pending_shares(), node(*seed)).unwrap();
    }
}

fn collected(store: &RootStore, seeds: &[u8]) -> CollectedShares {
    let state = store.quorum().unwrap().unwrap();
    let log = store.key_log().unwrap();
    let held = |seed: &u8| {
        let message = load_pending(&store.pending_shares(), node(*seed))
            .unwrap()
            .unwrap();
        message.verify(&log).unwrap();
        message.open(&SigningKey::from_bytes(&[*seed; 32])).unwrap()
    };
    CollectedShares {
        root_seq: state.root_seq(),
        set: state.set(),
        shares: seeds.iter().map(held).collect(),
        from: seeds.iter().map(|seed| node(*seed)).collect(),
    }
}

fn status(store: &RootStore) -> RecoveryStatus {
    store.recovery_status(node(OWN), TIME).unwrap()
}

fn of(status: &RecoveryStatus, wanted: fn(&RecoveryWarning) -> bool) -> Vec<RecoveryWarning> {
    let found = status.warnings().iter().filter(|warning| wanted(warning));
    found.cloned().collect()
}

fn nodes(warnings: &[RecoveryWarning]) -> Vec<NodeId> {
    warnings
        .iter()
        .map(|warning| match warning {
            RecoveryWarning::ShareNotDelivered { device }
            | RecoveryWarning::NoShare { device }
            | RecoveryWarning::RevokedHoldsShare { device } => device.node(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_stored_identity_warns_only_about_the_next_key_next_to_the_current_one() {
    let dir = TempDir::new("status-stored");
    let store = stored(&dir, &[3]);

    let found = status(&store);

    assert_eq!(found.mode(), RootMode::Stored);
    assert_eq!(found.restores(), Restores::StoredNextKey);
    assert_eq!((found.set(), found.holders().len()), (None, 0));
    assert_eq!(found.rotations_left(), 16);
    assert_eq!(found.phrase_checked_at(), None);
    assert_eq!(found.warnings(), [RecoveryWarning::NextKeyStored]);

    remove_file(store.dir.join("next.key")).unwrap();
    assert!(status(&store).warnings().is_empty());
}

#[test]
fn phrase_mode_is_restored_by_the_phrase_and_reminds_of_the_check() {
    let dir = TempDir::new("status-phrase");
    let store = RootStore::cheap(&dir.file("root"));
    store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();

    let found = status(&store);
    assert_eq!(
        (found.mode(), found.restores()),
        (RootMode::Phrase, Restores::Phrase)
    );
    assert_eq!(found.warnings(), [RecoveryWarning::PhraseNeverChecked]);
    assert!(!store.dir.join(CHECKED).exists());

    assert!(store.check_phrase(&phrase(), TIME).unwrap());
    assert!(!store.dir.join(CHECKED).exists());
    assert!(!store.check_phrase(&other(), TIME).unwrap());
    assert!(!store.dir.join(CHECKED).exists());

    assert!(store.check_phrase(&typed(), TIME).unwrap());
    let found = status(&store);
    assert_eq!(found.phrase_checked_at(), Some(TIME));
    assert!(found.warnings().is_empty());

    let at = |days: u64, seconds: u64| {
        let now = TIME + days * DAY + seconds;
        store.recovery_status(node(OWN), now).unwrap()
    };
    assert!(at(REMIND_AFTER_DAYS - 1, DAY - 1).warnings().is_empty());
    assert_eq!(
        at(REMIND_AFTER_DAYS, 0).warnings(),
        [RecoveryWarning::PhraseNotChecked { days: 90 }]
    );
    assert_eq!(
        at(200, 5).warnings(),
        [RecoveryWarning::PhraseNotChecked { days: 200 }]
    );
    let early = store.recovery_status(node(OWN), TIME - 5).unwrap();
    assert!(early.warnings().is_empty());

    assert!(!store.check_phrase(&other(), TIME + DAY).unwrap());
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME));
    assert!(store.check_phrase(&typed(), TIME + DAY).unwrap());
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + DAY));
}

#[test]
fn the_check_file_holds_only_the_time() {
    let dir = TempDir::new("status-file");
    let store = in_phrase_mode(&dir);

    let bytes = read(store.dir.join(CHECKED)).unwrap();

    let mut expected = vec![0x01];
    expected.extend_from_slice(&TIME.to_be_bytes());
    assert_eq!(bytes, expected);
    let again = TempDir::new("status-file-other");
    let second = RootStore::cheap(&again.file("root"));
    second.init_with_phrase(&pass(), &other(), TIME).unwrap();
    assert_eq!(read(second.dir.join(CHECKED)).unwrap(), expected);
    assert!(!format!("{:?}", status(&store)).contains("abacus"));
}

#[test]
fn a_check_is_refused_outside_its_mode() {
    let dir = TempDir::new("status-wrong-mode");
    let store = stored(&dir, &[3, 4]);
    assert!(matches!(
        store.check_phrase(&typed(), TIME),
        Err(Error::NotPhraseMode { .. })
    ));

    store
        .quorum_start(node(OWN), TIME, &pass(), &phrase(), 2)
        .unwrap();
    assert!(matches!(
        store.check_phrase(&typed(), TIME),
        Err(Error::NotPhraseMode { .. })
    ));
    let phrase_dir = TempDir::new("status-wrong-mode-phrase");
    let in_phrase = in_phrase_mode(&phrase_dir);
    let shares = collected(&store, &[3]);
    assert!(matches!(
        in_phrase.quorum_check_phrase(&typed(), shares, TIME),
        Err(Error::NotQuorumMode { .. })
    ));
}

#[test]
fn a_quorum_names_its_holders_and_the_shares_that_wait() {
    let dir = TempDir::new("status-quorum");
    let store = quorum(&dir, &[3, 4, 5], 2);

    let found = status(&store);

    assert_eq!(found.mode(), RootMode::Quorum);
    assert_eq!(found.restores(), Restores::Quorum { threshold: 2 });
    assert_eq!(found.set(), Some(1));
    assert_eq!(found.rotations_left(), 15);
    assert_eq!(found.phrase_checked_at(), Some(TIME));
    let holders: Vec<_> = found
        .holders()
        .iter()
        .map(|holder| {
            let name = holder.device().name().unwrap().as_str().to_string();
            (
                holder.device().node(),
                name,
                holder.delivered(),
                holder.revoked(),
            )
        })
        .collect();
    assert_eq!(
        holders,
        [
            (node(3), "device3".to_string(), false, false),
            (node(4), "device4".to_string(), false, false),
            (node(5), "device5".to_string(), false, false),
        ]
    );
    assert_eq!(
        found.warnings()[0],
        RecoveryWarning::NotRestorable { have: 0, need: 1 }
    );
    let waiting = of(&found, |warning| {
        matches!(warning, RecoveryWarning::ShareNotDelivered { .. })
    });
    assert_eq!(nodes(&waiting), [node(3), node(4), node(5)]);
    assert_eq!(found.warnings().len(), 4);

    deliver(&store, &[3]);
    let found = status(&store);
    let waiting = of(&found, |warning| {
        matches!(warning, RecoveryWarning::ShareNotDelivered { .. })
    });
    assert_eq!(nodes(&waiting), [node(4), node(5)]);
    assert_eq!(found.warnings().len(), 2);
    assert!(found.holders()[0].delivered());

    deliver(&store, &[4, 5]);
    assert_eq!(
        status(&store).warnings(),
        [RecoveryWarning::DevicesAloneRestore { threshold: 2 }]
    );
}

#[test]
fn devices_restore_alone_only_when_as_many_hold_a_share_as_the_threshold() {
    let dir = TempDir::new("status-alone");
    let store = quorum(&dir, &[3, 4, 5], 3);
    let alone = |status: &RecoveryStatus| {
        of(status, |warning| {
            matches!(warning, RecoveryWarning::DevicesAloneRestore { .. })
        })
    };

    deliver(&store, &[3]);
    let found = status(&store);
    assert_eq!(
        found.warnings()[0],
        RecoveryWarning::NotRestorable { have: 1, need: 2 }
    );
    assert!(alone(&found).is_empty());

    deliver(&store, &[4]);
    let found = status(&store);
    assert!(alone(&found).is_empty());
    assert!(of(&found, |warning| warning.severity() == Severity::Critical).is_empty());

    deliver(&store, &[5]);
    assert_eq!(
        alone(&status(&store)),
        [RecoveryWarning::DevicesAloneRestore { threshold: 3 }]
    );
}

#[test]
fn a_new_device_has_no_share_and_a_revoked_one_holds_a_share_that_works() {
    let dir = TempDir::new("status-devices");
    let store = quorum(&dir, &[3, 4], 2);
    deliver(&store, &[3, 4]);
    issue(&store, 5);

    let found = status(&store);
    let none = of(&found, |warning| {
        matches!(warning, RecoveryWarning::NoShare { .. })
    });
    assert_eq!(nodes(&none), [node(5)]);
    assert_eq!(found.holders().len(), 2);

    store.revoke(node(4), node(OWN), Some(&pass())).unwrap();
    let found = status(&store);
    let revoked = of(&found, |warning| {
        matches!(warning, RecoveryWarning::RevokedHoldsShare { .. })
    });
    assert_eq!(nodes(&revoked), [node(4)]);
    assert!(found.holders()[1].revoked());
    assert!(
        of(&found, |warning| {
            matches!(
                warning,
                RecoveryWarning::TooFewDevices { .. } | RecoveryWarning::NotRestorable { .. }
            )
        })
        .is_empty()
    );

    store.revoke(node(5), node(OWN), Some(&pass())).unwrap();
    let found = status(&store);
    assert_eq!(
        of(&found, |warning| matches!(
            warning,
            RecoveryWarning::TooFewDevices { .. }
        )),
        [RecoveryWarning::TooFewDevices { have: 1, need: 2 }]
    );
    assert!(
        of(&found, |warning| matches!(
            warning,
            RecoveryWarning::NoShare { .. }
        ))
        .is_empty()
    );

    store.revoke(node(3), node(OWN), Some(&pass())).unwrap();
    let found = status(&store);
    assert_eq!(
        found.warnings()[0],
        RecoveryWarning::NotRestorable { have: 0, need: 1 }
    );
    assert_eq!(
        of(&found, |warning| matches!(
            warning,
            RecoveryWarning::TooFewDevices { .. }
        )),
        [RecoveryWarning::TooFewDevices { have: 0, need: 2 }]
    );
}

#[test]
fn the_phrase_of_a_quorum_is_checked_with_the_shares_of_devices() {
    let dir = TempDir::new("status-quorum-check");
    let store = stored(&dir, &[3, 4, 5]);
    store
        .quorum_start(node(OWN), TIME, &pass(), &phrase(), 3)
        .unwrap();
    assert!(!store.dir.join(CHECKED).exists());
    let before = read(store.dir.join("quorum.state")).unwrap();

    assert!(matches!(
        store.quorum_check_phrase(&typed(), collected(&store, &[3]), TIME),
        Err(Error::TooFewShares { have: 1, need: 2 })
    ));
    let shares = collected(&store, &[3, 4]);
    assert!(!store.quorum_check_phrase(&other(), shares, TIME).unwrap());
    assert!(!store.dir.join(CHECKED).exists());
    let shares = collected(&store, &[3, 4]);
    assert!(store.quorum_check_phrase(&phrase(), shares, TIME).unwrap());
    assert!(!store.dir.join(CHECKED).exists());

    let shares = collected(&store, &[4, 5]);
    assert!(
        store
            .quorum_check_phrase(&typed(), shares, TIME + 9)
            .unwrap()
    );
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 9));
    assert_eq!(read(store.dir.join("quorum.state")).unwrap(), before);

    let mut stale = collected(&store, &[3, 4]);
    stale.set = 2;
    assert!(store.quorum_check_phrase(&typed(), stale, TIME).is_err());
}

#[test]
fn few_rotations_are_a_warning_and_none_is_critical() {
    let dir = TempDir::new("status-rotations");
    let store = stored(&dir, &[]);
    let warned = |status: &RecoveryStatus| {
        of(status, |warning| {
            matches!(
                warning,
                RecoveryWarning::FewRotationsLeft { .. } | RecoveryWarning::NoRotationsLeft
            )
        })
    };

    for left in (0..16u8).rev() {
        store.rotate(node(OWN), TIME, &pass()).unwrap();
        let found = status(&store);
        assert_eq!(found.rotations_left(), left);
        let expected = match left {
            0 => vec![RecoveryWarning::NoRotationsLeft],
            left if left <= FEW_ROTATIONS => vec![RecoveryWarning::FewRotationsLeft { left }],
            _ => Vec::new(),
        };
        assert_eq!(warned(&found), expected, "{left}");
    }
    assert_eq!(
        status(&store).warnings()[0],
        RecoveryWarning::NoRotationsLeft
    );
    assert_eq!(FEW_ROTATIONS, 3);
}

#[test]
fn warnings_come_sorted_and_each_has_its_severity() {
    let device = super::named(&[], node(3));
    let critical = [
        RecoveryWarning::NotRestorable { have: 0, need: 1 },
        RecoveryWarning::NoRotationsLeft,
    ];
    let warning = [
        RecoveryWarning::ShareNotDelivered {
            device: device.clone(),
        },
        RecoveryWarning::NoShare {
            device: device.clone(),
        },
        RecoveryWarning::TooFewDevices { have: 1, need: 2 },
        RecoveryWarning::RevokedHoldsShare { device },
        RecoveryWarning::FewRotationsLeft { left: 1 },
        RecoveryWarning::NextKeyStored,
        RecoveryWarning::PhraseNeverChecked,
    ];
    let info = [
        RecoveryWarning::PhraseNotChecked { days: 90 },
        RecoveryWarning::DevicesAloneRestore { threshold: 2 },
    ];
    assert!(
        critical
            .iter()
            .all(|one| one.severity() == Severity::Critical)
    );
    assert!(
        warning
            .iter()
            .all(|one| one.severity() == Severity::Warning)
    );
    assert!(info.iter().all(|one| one.severity() == Severity::Info));
    assert!(Severity::Critical < Severity::Warning && Severity::Warning < Severity::Info);

    let dir = TempDir::new("status-sorted");
    let store = stored(&dir, &[3, 4]);
    store
        .quorum_start(node(OWN), TIME, &pass(), &phrase(), 2)
        .unwrap();
    let found = status(&store);
    let order: Vec<Severity> = found
        .warnings()
        .iter()
        .map(RecoveryWarning::severity)
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted);
    assert_eq!(order[0], Severity::Critical);
    assert!(
        found
            .warnings()
            .contains(&RecoveryWarning::PhraseNeverChecked)
    );
}

#[test]
fn a_damaged_check_file_stops_the_status_and_the_check_and_no_operation() {
    let dir = TempDir::new("status-damaged");
    let store = in_phrase_mode(&dir);
    issue(&store, 3);
    issue(&store, 4);
    let path = store.dir.join(CHECKED);
    let damaged = |bytes: &[u8]| write(&path, bytes).unwrap();
    let refused = |store: &RootStore| {
        assert!(matches!(
            store.recovery_status(node(OWN), TIME),
            Err(Error::InvalidCheckFile { .. })
        ));
    };

    for bytes in [
        &[][..],
        &[0x02, 0, 0, 0, 0, 0, 0, 0, 1],
        &[0x01, 1],
        &[0x01; 10],
    ] {
        damaged(bytes);
        refused(&store);
        assert!(matches!(
            store.check_phrase(&typed(), TIME),
            Err(Error::InvalidCheckFile { .. })
        ));
    }
    assert_eq!(store.mode().unwrap(), RootMode::Phrase);

    store
        .phrase_rotate(node(OWN), TIME + 1, &pass(), &typed())
        .unwrap();
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 1));

    damaged(b"x");
    store
        .phrase_rotate(node(OWN), TIME + 2, &pass(), &phrase())
        .unwrap();
    refused(&store);

    store
        .quorum_start(node(OWN), TIME + 3, &pass(), &typed(), 2)
        .unwrap();
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 3));

    damaged(b"x");
    let shares = collected(&store, &[3]);
    assert!(matches!(
        store.quorum_check_phrase(&typed(), shares, TIME),
        Err(Error::InvalidCheckFile { .. })
    ));
    let shares = collected(&store, &[3]);
    store
        .quorum_renew(node(OWN), TIME + 4, Some(&pass()), &typed(), shares)
        .unwrap();
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 4));

    damaged(b"x");
    let shares = collected(&store, &[3]);
    store
        .quorum_rotate(node(OWN), TIME + 5, &pass(), &typed(), shares)
        .unwrap();
    assert_eq!(status(&store).phrase_checked_at(), Some(TIME + 5));
}
