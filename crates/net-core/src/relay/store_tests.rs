use std::{
    fs::{read, read_dir, write},
    net::SocketAddr,
    path::PathBuf,
};

use super::{AddressRecord, OwnRelays, RelayKey, RelayList, RelaySecret};
use crate::{
    device_cert::DeviceRole, error::Error, fs::testing::TempDir, id::NodeId, identity::Identity,
    locations::Locations, passphrase::Passphrase, root_store::RootStore,
};

const TIME: u64 = 1_770_000_000;

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn secret(seed: u8) -> RelaySecret {
    RelaySecret::from_seed([seed; 32])
}

fn relay(seed: u8) -> RelayKey {
    secret(seed).public()
}

fn record(seed: u8, seq: u64, address: &str) -> AddressRecord {
    let address: SocketAddr = address.parse().unwrap();
    AddressRecord::sign(&secret(seed), seq, &[address]).unwrap()
}

struct Machine {
    dir: TempDir,
    store: RootStore,
    locations: Locations,
    own: NodeId,
}

impl Machine {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let store = RootStore::cheap(&dir.file("root"));
        store.init(&pass()).unwrap();
        let locations = Locations {
            key_file: dir.file("node.key"),
            root_dir: dir.file("root"),
        };
        let own = Identity::load_or_create(&locations.key_file).unwrap().id();
        let machine = Self {
            dir,
            store,
            locations,
            own,
        };
        machine
            .store
            .issue_device(
                own,
                DeviceRole::Full,
                "desk".parse().unwrap(),
                TIME,
                Some(&pass()),
            )
            .unwrap()
            .install(&machine.locations.proof_file(), &own)
            .unwrap();
        machine
    }

    fn set(&self, seeds: &[u8]) -> RelayList {
        let keys: Vec<RelayKey> = seeds.iter().map(|seed| relay(*seed)).collect();
        self.store.set_relays(&keys, Some(&pass())).unwrap()
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.dir.file(name);
        write(&path, bytes).unwrap();
        path
    }

    fn list_file(&self, list: &RelayList) -> PathBuf {
        self.file("import.list", &list.to_canonical_bytes())
    }

    fn record_file(&self, record: &AddressRecord) -> PathBuf {
        let name = format!("import-{}-{}.record", record.relay(), record.seq());
        self.file(&name, &record.to_canonical_bytes())
    }

    fn device_files(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<(String, Vec<u8>)> = read_dir(self.dir.file(""))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, read(entry.path()).unwrap())
            })
            .filter(|(name, _)| name.starts_with("node."))
            .collect();
        files.sort();
        files
    }
}

#[test]
fn the_store_signs_each_new_list_with_the_next_version() {
    let machine = Machine::new("relay-store-set");
    let store = &machine.store;
    let log = store.key_log().unwrap();
    assert_eq!(store.relay_list().unwrap(), None);

    let first = machine.set(&[7]);
    let second = machine.set(&[7, 9]);
    let third = machine.set(&[9]);

    assert_eq!(
        (first.version(), second.version(), third.version()),
        (1, 2, 3)
    );
    for list in [&first, &second, &third] {
        list.verify(&log).unwrap();
        assert_eq!(list.root_seq(), 0);
    }
    assert!(second.contains(&relay(7)) && second.contains(&relay(9)));
    assert_eq!(third.keys(), [relay(9)]);
    assert_eq!(store.relay_list().unwrap(), Some(third.clone()));
    assert_eq!(
        read(machine.dir.file("root").join("relays.list")).unwrap(),
        third.to_canonical_bytes()
    );
    assert_eq!(machine.set(&[]).version(), 4);
}

#[test]
fn a_change_of_the_list_that_fails_writes_nothing() {
    let machine = Machine::new("relay-store-refused");
    let store = &machine.store;
    let path = machine.dir.file("root").join("relays.list");
    let held = machine.set(&[7]);
    let stored = || read(&path).unwrap();

    let many: Vec<RelayKey> = (1..=9).map(relay).collect();
    assert!(matches!(
        store.set_relays(&many, Some(&pass())),
        Err(Error::RelayListFull)
    ));
    let wrong = Passphrase::new("another horse battery".to_string());
    assert!(store.set_relays(&[relay(9)], Some(&wrong)).is_err());
    assert!(store.set_relays(&[relay(9)], None).is_err());
    assert_eq!(stored(), held.to_canonical_bytes());
    assert_eq!(store.relay_list().unwrap(), Some(held.clone()));

    let tmp = machine.dir.file("root").join("relays.list.tmp");
    write(&tmp, b"left over").unwrap();
    let busy = store.set_relays(&[relay(9)], Some(&pass())).unwrap_err();
    assert!(
        matches!(&busy, Error::RelayListBusy { path } if *path == tmp),
        "{busy}"
    );
    assert_eq!(stored(), held.to_canonical_bytes());
    std::fs::remove_file(&tmp).unwrap();

    let mut damaged = held.to_canonical_bytes();
    *damaged.last_mut().unwrap() ^= 1;
    write(&path, &damaged).unwrap();
    assert!(matches!(
        store.relay_list(),
        Err(Error::InvalidRelayFile { .. })
    ));
    assert!(matches!(
        store.set_relays(&[relay(9)], Some(&pass())),
        Err(Error::InvalidRelayFile { .. })
    ));
    assert_eq!(stored(), damaged);
    assert!(!tmp.exists());
}

#[test]
fn a_rotation_signs_the_list_again_and_a_device_that_was_behind_keeps_its_relay() {
    let machine = Machine::new("relay-store-rotate");
    let store = &machine.store;
    machine.set(&[7]);
    let old = machine.set(&[7, 9]);
    let before = store.key_log().unwrap();
    let mut device = OwnRelays::default();
    device.take_list(old.clone(), &before).unwrap();
    device.take_record(record(7, 3, "203.0.113.7:443")).unwrap();

    store.rotate(machine.own, TIME + 1, &pass()).unwrap();

    let log = store.key_log().unwrap();
    let new = store.relay_list().unwrap().unwrap();
    new.verify(&log).unwrap();
    assert_eq!((new.root_seq(), new.version()), (1, 2));
    assert_eq!(new.keys(), old.keys());
    assert!(new.is_newer_than(&old));
    assert!(matches!(
        old.verify(&log),
        Err(Error::OutdatedRootSeq { .. })
    ));

    assert!(matches!(
        device.take_list(new.clone(), &before),
        Err(Error::UnknownRootSeq(1))
    ));
    assert_eq!(device.list(), Some(&old));
    assert!(device.is_usable());
    device.take_list(new.clone(), &log).unwrap();
    assert_eq!(device.list(), Some(&new));
    assert_eq!(device.records().len(), 1);
    assert_eq!(device.records()[0].seq(), 3);
    assert!(matches!(
        device.take_list(old, &log),
        Err(Error::OutdatedRootSeq { .. })
    ));

    assert_eq!(machine.set(&[7]).version(), 3);
    store.rotate(machine.own, TIME + 2, &pass()).unwrap();
    let again = store.relay_list().unwrap().unwrap();
    assert_eq!((again.root_seq(), again.version()), (2, 3));
}

#[test]
fn a_rotation_of_a_person_without_relays_makes_no_list() {
    let machine = Machine::new("relay-store-rotate-none");

    machine
        .store
        .rotate(machine.own, TIME + 1, &pass())
        .unwrap();

    assert_eq!(machine.store.relay_list().unwrap(), None);
    assert!(!machine.dir.file("root").join("relays.list").exists());
}

#[test]
fn a_crash_at_any_step_of_a_rotation_leaves_a_list_of_the_current_root_key() {
    let mut finished = false;
    for after in 1..40 {
        let machine = Machine::new(&format!("relay-store-crash-{after}"));
        let store = &machine.store;
        let held = machine.set(&[7, 9]);

        let outcome = store
            .stopping_after(after)
            .rotate(machine.own, TIME + 1, &pass());

        let log = store.key_log().unwrap();
        let list = store.relay_list().unwrap().unwrap();
        list.verify(&log).unwrap();
        assert_eq!(list.root_seq(), log.root_seq(), "step {after}");
        assert_eq!((list.version(), list.keys()), (1, held.keys()));
        if log.root_seq() == 0 {
            assert_eq!(list, held, "step {after}");
        }
        assert_eq!(machine.set(&[7]).version(), 2, "step {after}");
        if outcome.is_ok() {
            finished = true;
            break;
        }
    }
    assert!(finished);
}

#[test]
fn the_list_cannot_change_while_a_rotation_holds_the_store() {
    let machine = Machine::new("relay-store-guard");
    let store = &machine.store;
    let held = machine.set(&[7]);

    store
        .stopping_after(5)
        .rotate(machine.own, TIME + 1, &pass())
        .unwrap_err();
    let tmp = machine.dir.file("root").join("relays.list.tmp");
    assert!(tmp.exists());

    assert_eq!(store.relay_list().unwrap(), Some(held));
    assert!(!tmp.exists());
    assert_eq!(machine.set(&[7, 9]).version(), 2);
}

#[test]
fn the_files_of_the_relays_lie_next_to_the_key_file() {
    let at = |key: &str| Locations {
        key_file: key.into(),
        root_dir: "/k/root".into(),
    };

    let plain = at("/k/node.key");
    assert_eq!(plain.relays_file(), PathBuf::from("/k/node.relays"));
    assert_eq!(plain.addresses_file(), PathBuf::from("/k/node.addresses"));
    for taken in ["relays", "addresses"] {
        assert_eq!(
            at(&format!("/k/node.{taken}")).proof_file(),
            PathBuf::from(format!("/k/node.{taken}.proof"))
        );
    }
}

#[test]
fn an_import_stores_a_list_and_its_records_and_can_run_again() {
    let machine = Machine::new("relay-import");
    let locations = &machine.locations;
    assert_eq!(locations.own_relays().unwrap(), OwnRelays::default());
    let list = machine.set(&[7, 9]);
    let list_file = machine.list_file(&list);
    let records = [
        machine.record_file(&record(7, 3, "203.0.113.7:443")),
        machine.record_file(&record(9, 1, "203.0.113.9:443")),
    ];

    let only_list = locations.import_relays(&list_file, &[]).unwrap();
    assert_eq!(only_list.list(), Some(&list));
    assert!(!only_list.is_usable());

    let imported = locations.import_relays(&list_file, &records).unwrap();
    assert_eq!(imported.records().len(), 2);
    assert!(imported.is_usable());
    assert_eq!(locations.own_relays().unwrap(), imported);
    assert_eq!(
        read(locations.relays_file()).unwrap(),
        list.to_canonical_bytes()
    );

    let again = locations.import_relays(&list_file, &records).unwrap();
    assert_eq!(again, imported);

    let newer = machine.record_file(&record(7, 4, "198.51.100.7:443"));
    let moved = locations.import_relays(&list_file, &[newer]).unwrap();
    let seven = moved
        .records()
        .iter()
        .find(|record| record.relay() == relay(7))
        .unwrap();
    assert_eq!(seven.seq(), 4);
}

#[test]
fn an_import_that_is_refused_stores_nothing() {
    let machine = Machine::new("relay-import-refused");
    let locations = &machine.locations;
    let first = machine.set(&[7]);
    let second = machine.set(&[7, 9]);
    let good = machine.record_file(&record(7, 3, "203.0.113.7:443"));
    locations
        .import_relays(&machine.list_file(&second), std::slice::from_ref(&good))
        .unwrap();
    let before = machine.device_files();
    let list_file = machine.list_file(&second);

    let lower =
        locations.import_relays(&machine.file("old.list", &first.to_canonical_bytes()), &[]);
    assert!(matches!(
        lower,
        Err(Error::RelayListNotNewer { held: 2, found: 1 })
    ));

    let unlisted = machine.record_file(&record(11, 1, "203.0.113.11:443"));
    let newer = machine.record_file(&record(7, 9, "198.51.100.7:443"));
    let refused = locations.import_relays(&list_file, &[newer.clone(), unlisted]);
    assert!(matches!(
        refused,
        Err(Error::RelayNotListed { relay: key }) if key == relay(11)
    ));

    let older = machine.record_file(&record(7, 2, "198.51.100.7:443"));
    let refused = locations.import_relays(&list_file, &[newer, older]);
    assert!(matches!(
        refused,
        Err(Error::RelayRecordNotNewer { held: 9, found: 2 })
    ));

    let mut forged = record(7, 9, "198.51.100.7:443").to_canonical_bytes();
    *forged.last_mut().unwrap() ^= 1;
    let forged = machine.file("forged.record", &forged);
    assert!(matches!(
        locations.import_relays(&list_file, &[forged]),
        Err(Error::InvalidRelayRecord(_))
    ));

    let junk = machine.file("junk.list", b"junk");
    assert!(matches!(
        locations.import_relays(&junk, &[]),
        Err(Error::InvalidRelayFile { .. })
    ));
    assert!(matches!(
        locations.import_relays(&machine.dir.file("absent.list"), &[]),
        Err(Error::ReadFile { .. })
    ));
    assert!(matches!(
        locations.import_relays(&list_file, &[machine.dir.file("absent.record")]),
        Err(Error::ReadFile { .. })
    ));

    let stranger = Machine::new("relay-import-stranger");
    let foreign = stranger.set(&[7]);
    assert!(matches!(
        locations.import_relays(&machine.list_file(&foreign), &[]),
        Err(Error::RelayListPersonMismatch { .. })
    ));

    assert_eq!(machine.device_files(), before);
}

#[test]
fn an_import_needs_the_proof_of_the_device() {
    let machine = Machine::new("relay-import-no-proof");
    let list_file = machine.list_file(&machine.set(&[7]));
    std::fs::remove_file(machine.locations.proof_file()).unwrap();

    assert!(matches!(
        machine.locations.import_relays(&list_file, &[]),
        Err(Error::ProofMissing { .. })
    ));
    assert!(!machine.locations.relays_file().exists());
    assert_eq!(
        machine.locations.own_relays().unwrap(),
        OwnRelays::default()
    );
}

#[test]
fn the_root_machine_takes_the_list_of_its_store_and_keeps_its_records() {
    let machine = Machine::new("relay-seed");
    let (locations, store, own) = (&machine.locations, &machine.store, machine.own);
    assert!(!locations.seed_relays(store, own).unwrap());

    let first = machine.set(&[7, 9]);
    assert!(locations.seed_relays(store, own).unwrap());
    assert!(!locations.seed_relays(store, own).unwrap());
    assert_eq!(locations.own_relays().unwrap().list(), Some(&first));
    for seed in [7, 9] {
        let file = machine.record_file(&record(seed, 1, "203.0.113.7:443"));
        locations
            .import_relays(&machine.list_file(&first), &[file])
            .unwrap();
    }

    store.rotate(own, TIME + 1, &pass()).unwrap();
    assert!(locations.own_relays().unwrap().is_usable());
    let caught = locations.catch_up(store, own).unwrap();
    assert!(caught.proof_replaced && caught.relays_replaced);
    let held = locations.own_relays().unwrap();
    assert_eq!(held.list().unwrap().root_seq(), 1);
    assert_eq!(held.records().len(), 2);
    assert!(!locations.catch_up(store, own).unwrap().relays_replaced);

    machine.set(&[9]);
    assert!(locations.seed_relays(store, own).unwrap());
    let held = locations.own_relays().unwrap();
    assert_eq!(held.records().len(), 1);
    assert_eq!(held.records()[0].relay(), relay(9));

    let other = Identity::load_or_create(&machine.dir.file("other.key"))
        .unwrap()
        .id();
    machine.set(&[7, 9]);
    assert!(!locations.seed_relays(store, other).unwrap());
    assert_eq!(locations.own_relays().unwrap(), held);
}

#[test]
fn a_reset_of_the_device_removes_the_files_of_the_relays() {
    let machine = Machine::new("relay-reset");
    let locations = &machine.locations;
    let list = machine.set(&[7]);
    let file = machine.record_file(&record(7, 1, "203.0.113.7:443"));
    locations
        .import_relays(&machine.list_file(&list), &[file])
        .unwrap();
    assert!(locations.relays_file().exists() && locations.addresses_file().exists());

    locations.reset_device().unwrap();

    assert!(!locations.relays_file().exists() && !locations.addresses_file().exists());
    assert_eq!(locations.own_relays().unwrap(), OwnRelays::default());
}
