use std::{fs::write, net::SocketAddr, path::PathBuf};

use super::{
    AddressRecord, MAX_ADDRESSES, MAX_BOOK_BYTES, MAX_KEYS, MAX_LIST_BYTES, MAX_RECORD_BYTES,
    OwnRelays, RelayKey, RelayList, RelaySecret, encode_records,
};
use crate::{
    error::Error, fs::testing::TempDir, person::InceptionRecord, root::RootKey, rotation::KeyLog,
};

const GOLDEN_LIST: &str = concat!(
    "012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2600000000000000",
    "000000000302ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22cfd17",
    "24385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618004101ad0c3f99a38ee3",
    "a8afe94fee41f49419b86a7a3b58c10d09ce00b0ec6b2d900add5b2797520f40069dbbba7b19b486",
    "3b0fbf65ec7d841f02acb0dcedb922fe0d",
);
const GOLDEN_RECORD: &str = concat!(
    "01ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c00000000000000",
    "050204cb00710701bb0620010db800000000000000000000000720fb6d334038d393d8155e49ad5a",
    "b22e8c9fad0f23b75d9bc29e68570cf54fa29835cb9620b63b940e40253ec7004216384f792b26b7",
    "3d2a2294d5f79be9c87e2909",
);

struct Person {
    root: RootKey,
    next: RootKey,
    log: KeyLog,
}

fn person(seed: u8) -> Person {
    let root = RootKey::from_seed([seed; 32]);
    let next = RootKey::from_seed([seed.wrapping_add(2); 32]);
    let log = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
    Person { root, next, log }
}

fn rotated(person: Person) -> Person {
    let after = RootKey::from_seed([200; 32]);
    let log = person.log.rotate_to(&person.next, &after.public()).unwrap();
    Person {
        root: person.next,
        next: after,
        log,
    }
}

fn secret(seed: u8) -> RelaySecret {
    RelaySecret::from_seed([seed; 32])
}

fn relay(seed: u8) -> RelayKey {
    secret(seed).public()
}

fn list(person: &Person, version: u64, seeds: &[u8]) -> RelayList {
    let keys = seeds.iter().map(|seed| relay(*seed)).collect();
    RelayList::sign(&person.root, &person.log, version, keys).unwrap()
}

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn record(seed: u8, seq: u64, addresses: &[&str]) -> AddressRecord {
    let addresses: Vec<SocketAddr> = addresses.iter().map(|text| address(text)).collect();
    AddressRecord::sign(&secret(seed), seq, &addresses).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bad_list(bytes: &[u8]) -> &'static str {
    match RelayList::from_canonical_bytes(bytes) {
        Err(Error::InvalidRelayList(reason)) => reason,
        other => panic!("expected an invalid list, got {other:?}"),
    }
}

fn bad_record(bytes: &[u8]) -> &'static str {
    match AddressRecord::from_canonical_bytes(bytes) {
        Err(Error::InvalidRelayRecord(reason)) => reason,
        other => panic!("expected an invalid record, got {other:?}"),
    }
}

fn files(dir: &TempDir) -> (PathBuf, PathBuf) {
    (dir.file("node.relays"), dir.file("node.addresses"))
}

fn holding(person: &Person, version: u64, seeds: &[u8]) -> OwnRelays {
    let mut relays = OwnRelays::default();
    relays
        .take_list(list(person, version, seeds), &person.log)
        .unwrap();
    relays
}

#[test]
fn a_relay_key_survives_its_text_and_other_text_is_refused() {
    let key = relay(7);
    let text = key.to_string();

    assert!(text.starts_with("tnr_") && text.len() == 4 + 52, "{text}");
    assert_eq!(text.parse::<RelayKey>().unwrap(), key);
    assert_eq!(
        text.to_uppercase()
            .replace("TNR_", "tnr_")
            .parse::<RelayKey>()
            .unwrap(),
        key
    );
    assert_eq!(format!("{key:?}"), format!("RelayKey({text})"));
    for other in [
        "",
        "tnr_",
        &text[4..],
        &text[..text.len() - 1],
        &format!("{text}a"),
    ] {
        assert!(
            matches!(other.parse::<RelayKey>(), Err(Error::InvalidRelayKey)),
            "{other}"
        );
    }
}

#[test]
fn the_debug_form_of_a_relay_secret_shows_only_the_public_key() {
    let shown = format!("{:?}", secret(7));

    assert_eq!(shown, format!("RelaySecret({})", relay(7)));
    assert_ne!(
        RelaySecret::generate().unwrap().public(),
        RelaySecret::generate().unwrap().public()
    );
}

#[test]
fn the_bytes_of_a_list_are_the_golden_bytes() {
    let alice = person(1);
    let bytes = list(&alice, 3, &[7, 9]).to_canonical_bytes();

    assert_eq!(hex(&bytes), GOLDEN_LIST);
    let read = RelayList::from_canonical_bytes(&bytes).unwrap();
    read.verify(&alice.log).unwrap();
    assert_eq!(read.to_canonical_bytes(), bytes);
    assert_eq!((read.root_seq(), read.version()), (0, 3));
    assert_eq!(read.person_id(), alice.log.person_id());
    let mut keys = [relay(7), relay(9)];
    keys.sort();
    assert_eq!(read.keys(), keys);
}

#[test]
fn the_bytes_of_a_record_are_the_golden_bytes() {
    let bytes = record(7, 5, &["203.0.113.7:443", "[2001:db8::7]:8443"]).to_canonical_bytes();

    assert_eq!(hex(&bytes), GOLDEN_RECORD);
    let read = AddressRecord::from_canonical_bytes(&bytes).unwrap();
    read.verify().unwrap();
    assert_eq!(read.to_canonical_bytes(), bytes);
    assert_eq!((read.relay(), read.seq()), (relay(7), 5));
    assert_eq!(
        read.addresses(),
        [address("203.0.113.7:443"), address("[2001:db8::7]:8443")]
    );
}

#[test]
fn the_largest_list_and_the_largest_record_fit_their_limits() {
    let alice = person(1);
    let seeds: Vec<u8> = (1..=MAX_KEYS as u8).collect();
    let full = list(&alice, u64::MAX, &seeds);
    assert_eq!(full.keys().len(), MAX_KEYS);
    assert!(full.to_canonical_bytes().len() as u64 <= MAX_LIST_BYTES);

    let hybrid = RootKey::from_seeds([1; 32], [2; 32]);
    let next = RootKey::from_seeds([3; 32], [4; 32]);
    let log = KeyLog::from(InceptionRecord::new(&hybrid.public(), &next.public()));
    let keys = seeds.iter().map(|seed| relay(*seed)).collect();
    let largest = RelayList::sign(&hybrid, &log, u64::MAX, keys).unwrap();
    largest.verify(&log).unwrap();
    assert!(largest.to_canonical_bytes().len() as u64 <= MAX_LIST_BYTES);

    let wide = record(
        7,
        u64::MAX,
        &[
            "[2001:db8::1]:1",
            "[2001:db8::2]:2",
            "[2001:db8::3]:3",
            "[2001:db8::4]:4",
        ],
    );
    assert_eq!(wide.addresses().len(), MAX_ADDRESSES);
    assert_eq!(wide.to_canonical_bytes().len(), MAX_RECORD_BYTES);

    let mut relays = holding(&alice, 1, &seeds);
    for seed in &seeds {
        let addresses = [
            "[2001:db8::1]:1",
            "[2001:db8::2]:2",
            "[2001:db8::3]:3",
            "[2001:db8::4]:4",
        ];
        relays.take_record(record(*seed, 1, &addresses)).unwrap();
    }
    assert_eq!(
        encode_records(relays.records()).unwrap().len() as u64,
        MAX_BOOK_BYTES
    );
}

#[test]
fn a_list_takes_at_most_eight_keys_and_a_version_above_zero() {
    let alice = person(1);
    let keys = |count: u8| (1..=count).map(relay).collect::<Vec<_>>();

    assert!(matches!(
        RelayList::sign(&alice.root, &alice.log, 1, keys(9)),
        Err(Error::RelayListFull)
    ));
    assert!(matches!(
        RelayList::sign(&alice.root, &alice.log, 0, keys(1)),
        Err(Error::InvalidRelayList(_))
    ));
    assert!(matches!(
        RelayList::sign(&alice.next, &alice.log, 1, keys(1)),
        Err(Error::NotCurrentRoot)
    ));
    let repeated = RelayList::sign(&alice.root, &alice.log, 1, vec![relay(7), relay(7)]).unwrap();
    assert_eq!(repeated.keys(), [relay(7)]);
    let none = list(&alice, 1, &[]);
    none.verify(&alice.log).unwrap();
    assert!(none.keys().is_empty() && !none.contains(&relay(7)));
}

#[test]
fn a_list_verifies_only_for_its_person_its_root_key_and_its_bytes() {
    let alice = person(1);
    let signed = list(&alice, 3, &[7, 9]);
    signed.verify(&alice.log).unwrap();

    let bob = person(50);
    assert!(matches!(
        signed.verify(&bob.log),
        Err(Error::RelayListPersonMismatch { .. })
    ));

    let bytes = signed.to_canonical_bytes();
    for place in [33, 37, 45, 46, 78, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[place] ^= 1;
        let refused = match RelayList::from_canonical_bytes(&changed) {
            Ok(list) => list.verify(&alice.log).is_err(),
            Err(_) => true,
        };
        assert!(refused, "the byte {place}");
    }

    let forged = RelayList::sign(
        &alice.next,
        &KeyLog::from(InceptionRecord::new(
            &alice.next.public(),
            &alice.root.public(),
        )),
        3,
        vec![relay(7)],
    )
    .unwrap();
    assert!(forged.verify(&alice.log).is_err());
}

#[test]
fn a_list_of_an_old_root_key_is_outdated_and_stays_valid_as_a_stored_list() {
    let before = person(1);
    let old = list(&before, 3, &[7]);
    let alice = rotated(before);
    let new = list(&alice, 3, &[7]);

    assert!(matches!(
        old.verify(&alice.log),
        Err(Error::OutdatedRootSeq {
            found: 0,
            current: 1
        })
    ));
    old.verify_stored(&alice.log).unwrap();
    new.verify(&alice.log).unwrap();
    new.verify_stored(&alice.log).unwrap();
    assert!(new.is_newer_than(&old) && !old.is_newer_than(&new));

    let behind = person(1);
    assert!(matches!(
        new.verify(&behind.log),
        Err(Error::UnknownRootSeq(1))
    ));
    assert!(matches!(
        new.verify_stored(&behind.log),
        Err(Error::UnknownRootSeq(1))
    ));
    assert!(matches!(
        old.verify_stored(&person(50).log),
        Err(Error::RelayListPersonMismatch { .. })
    ));
}

#[test]
fn the_order_of_lists_is_the_root_key_and_then_the_version() {
    let before = person(1);
    let (two, three) = (list(&before, 2, &[7]), list(&before, 3, &[7]));
    let alice = rotated(before);
    let re_signed = list(&alice, 2, &[7]);

    assert!(three.is_newer_than(&two) && !two.is_newer_than(&three));
    assert!(!two.is_newer_than(&two));
    assert!(re_signed.is_newer_than(&three) && !three.is_newer_than(&re_signed));
    assert!(!list(&person(50), 9, &[7]).is_newer_than(&two));
}

#[test]
fn bytes_that_are_not_a_list_are_refused() {
    let alice = person(1);
    let bytes = list(&alice, 3, &[7, 9]).to_canonical_bytes();
    let end = bytes.len();

    assert_eq!(bad_list(&[]), "the bytes end too early");
    assert_eq!(bad_list(&bytes[..40]), "the bytes end too early");
    assert_eq!(bad_list(&bytes[..100]), "the bytes end too early");
    assert_eq!(
        bad_list(&bytes[..end - 1]),
        "the length of the signature is wrong"
    );
    assert_eq!(
        bad_list(&[&bytes[..], &[0]].concat()),
        "the length of the signature is wrong"
    );

    let mut other = bytes.clone();
    other[0] = 2;
    assert_eq!(bad_list(&other), "the version is not known");

    let mut zero = bytes.clone();
    zero[37..45].fill(0);
    assert_eq!(bad_list(&zero), "the list version is 0");

    let mut many = bytes.clone();
    many[45] = 9;
    assert_eq!(bad_list(&many), "the list holds too many relay keys");

    let mut swapped = bytes.clone();
    let (first, second) = (bytes[46..78].to_vec(), bytes[78..110].to_vec());
    swapped[46..78].copy_from_slice(&second);
    swapped[78..110].copy_from_slice(&first);
    assert_eq!(
        bad_list(&swapped),
        "the relay keys are not sorted and unique"
    );

    let mut twice = bytes.clone();
    twice[78..110].copy_from_slice(&first);
    assert_eq!(bad_list(&twice), "the relay keys are not sorted and unique");

    let mut broken = bytes.clone();
    broken.truncate(112);
    broken[110..112].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(bad_list(&broken), "the signature is not a root signature");
}

#[test]
fn a_record_takes_one_to_four_addresses_that_can_be_dialed() {
    let sign = |seq, addresses: &[&str]| {
        let addresses: Vec<SocketAddr> = addresses.iter().map(|text| address(text)).collect();
        match AddressRecord::sign(&secret(7), seq, &addresses) {
            Err(Error::InvalidRelayRecord(reason)) => reason,
            other => panic!("{other:?}"),
        }
    };

    assert_eq!(sign(0, &["203.0.113.7:443"]), "the sequence number is 0");
    assert_eq!(sign(1, &[]), "the record holds no address");
    assert_eq!(
        sign(
            1,
            &[
                "10.0.0.1:1",
                "10.0.0.2:1",
                "10.0.0.3:1",
                "10.0.0.4:1",
                "10.0.0.5:1"
            ]
        ),
        "the record holds too many addresses"
    );
    assert_eq!(
        sign(1, &["10.0.0.1:1", "10.0.0.1:1"]),
        "an address is there two times"
    );
    for bad in [
        "10.0.0.1:0",
        "0.0.0.0:443",
        "[::]:443",
        "224.0.0.1:443",
        "[::ffff:10.0.0.1]:443",
    ] {
        assert_eq!(sign(1, &[bad]), "an address cannot be dialed", "{bad}");
    }

    let kept = record(
        7,
        1,
        &["192.168.1.5:443", "203.0.113.7:443", "127.0.0.1:443"],
    );
    assert_eq!(kept.addresses()[0], address("192.168.1.5:443"));
    kept.verify().unwrap();
}

#[test]
fn a_record_verifies_only_with_the_key_that_signed_its_bytes() {
    let bytes = record(7, 5, &["203.0.113.7:443", "[2001:db8::7]:8443"]).to_canonical_bytes();

    for place in [40, 42, 46, 49, 52, 68, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[place] ^= 1;
        let refused = match AddressRecord::from_canonical_bytes(&changed) {
            Ok(record) => record.verify().is_err(),
            Err(_) => true,
        };
        assert!(refused, "the byte {place}");
    }

    let mut foreign = bytes.clone();
    foreign[1..33].copy_from_slice(relay(9).as_bytes());
    let foreign = AddressRecord::from_canonical_bytes(&foreign).unwrap();
    assert!(matches!(
        foreign.verify(),
        Err(Error::InvalidRelayRecord(
            "the relay key did not sign the record"
        ))
    ));
}

#[test]
fn bytes_that_are_not_a_record_are_refused() {
    let bytes = record(7, 5, &["203.0.113.7:443", "[2001:db8::7]:8443"]).to_canonical_bytes();
    let end = bytes.len();

    assert_eq!(bad_record(&[]), "the bytes end too early");
    assert_eq!(bad_record(&bytes[..20]), "the bytes end too early");
    assert_eq!(bad_record(&bytes[..45]), "the bytes end too early");
    assert_eq!(
        bad_record(&bytes[..end - 1]),
        "the length of the signature is wrong"
    );
    assert_eq!(
        bad_record(&[&bytes[..], &[0]].concat()),
        "the length of the signature is wrong"
    );

    let change = |place: usize, value: u8| {
        let mut changed = bytes.clone();
        changed[place] = value;
        changed
    };
    assert_eq!(bad_record(&change(0, 2)), "the version is not known");
    assert_eq!(
        bad_record(&change(41, 5)),
        "the record holds too many addresses"
    );
    assert_eq!(
        bad_record(&change(42, 5)),
        "the kind of an address is not known"
    );

    let mut zero = bytes.clone();
    zero[33..41].fill(0);
    assert_eq!(bad_record(&zero), "the sequence number is 0");

    let mut none = bytes[..42].to_vec();
    none[41] = 0;
    none.extend_from_slice(&[0; 64]);
    assert_eq!(bad_record(&none), "the record holds no address");

    let mut port = bytes.clone();
    port[47..49].fill(0);
    assert_eq!(bad_record(&port), "an address cannot be dialed");
}

#[test]
fn a_device_takes_a_list_only_of_the_current_root_key_and_only_a_newer_one() {
    let alice = person(1);
    let mut relays = holding(&alice, 2, &[7]);

    let lower = relays.take_list(list(&alice, 1, &[7, 9]), &alice.log);
    assert!(matches!(
        lower,
        Err(Error::RelayListNotNewer { held: 2, found: 1 })
    ));
    let same = relays.take_list(list(&alice, 2, &[7, 9]), &alice.log);
    assert!(matches!(
        same,
        Err(Error::RelayListNotNewer { held: 2, found: 2 })
    ));
    let foreign = relays.take_list(list(&person(50), 9, &[9]), &alice.log);
    assert!(matches!(
        foreign,
        Err(Error::RelayListPersonMismatch { .. })
    ));
    assert_eq!(relays, holding(&alice, 2, &[7]));

    relays
        .take_list(list(&alice, 3, &[7, 9]), &alice.log)
        .unwrap();
    assert_eq!(relays.list().unwrap().version(), 3);

    let old = list(&alice, 9, &[11]);
    let alice = rotated(alice);
    let by_old_key = relays.take_list(old, &alice.log);
    assert!(matches!(
        by_old_key,
        Err(Error::OutdatedRootSeq {
            found: 0,
            current: 1
        })
    ));
    assert_eq!(relays.list().unwrap().version(), 3);

    relays
        .take_list(list(&alice, 3, &[7, 9]), &alice.log)
        .unwrap();
    assert_eq!(relays.list().unwrap().root_seq(), 1);
}

#[test]
fn a_device_that_is_behind_a_rotation_keeps_its_list_and_refuses_the_new_one() {
    let alice = person(1);
    let mut relays = holding(&alice, 2, &[7]);
    relays
        .take_record(record(7, 1, &["203.0.113.7:443"]))
        .unwrap();
    let ahead = rotated(person(1));

    let early = relays.take_list(list(&ahead, 2, &[7]), &alice.log);

    assert!(matches!(early, Err(Error::UnknownRootSeq(1))));
    assert!(relays.is_usable());
    relays.take_list(list(&ahead, 2, &[7]), &ahead.log).unwrap();
    assert_eq!(relays.records().len(), 1);
    assert!(relays.is_usable());
}

#[test]
fn a_device_takes_a_record_only_of_a_listed_relay_and_only_a_newer_one() {
    let alice = person(1);
    let mut relays = OwnRelays::default();
    assert!(!relays.is_usable());

    let without_list = relays.take_record(record(7, 1, &["203.0.113.7:443"]));
    assert!(matches!(
        without_list,
        Err(Error::RelayNotListed { relay: key }) if key == relay(7)
    ));

    relays
        .take_list(list(&alice, 1, &[7, 9]), &alice.log)
        .unwrap();
    assert!(!relays.is_usable());
    let unlisted = relays.take_record(record(11, 1, &["203.0.113.11:443"]));
    assert!(matches!(
        unlisted,
        Err(Error::RelayNotListed { relay: key }) if key == relay(11)
    ));

    relays
        .take_record(record(7, 4, &["203.0.113.7:443"]))
        .unwrap();
    assert!(relays.is_usable());
    let older = relays.take_record(record(7, 3, &["198.51.100.7:443"]));
    assert!(matches!(
        older,
        Err(Error::RelayRecordNotNewer { held: 4, found: 3 })
    ));
    let same = relays.take_record(record(7, 4, &["198.51.100.7:443"]));
    assert!(matches!(
        same,
        Err(Error::RelayRecordNotNewer { held: 4, found: 4 })
    ));
    assert_eq!(
        relays.records()[0].addresses(),
        [address("203.0.113.7:443")]
    );

    let mut forged = record(7, 9, &["198.51.100.7:443"]).to_canonical_bytes();
    forged[1..33].copy_from_slice(relay(9).as_bytes());
    let forged = AddressRecord::from_canonical_bytes(&forged).unwrap();
    assert!(matches!(
        relays.take_record(forged),
        Err(Error::InvalidRelayRecord(_))
    ));
    assert_eq!(relays.records().len(), 1);

    relays
        .take_record(record(7, 5, &["198.51.100.7:443"]))
        .unwrap();
    relays
        .take_record(record(9, 1, &["203.0.113.9:443"]))
        .unwrap();
    assert_eq!(relays.records().len(), 2);
    let found = relays
        .records()
        .iter()
        .find(|record| record.relay() == relay(7))
        .unwrap();
    assert_eq!(
        (found.seq(), found.addresses()),
        (5, &[address("198.51.100.7:443")][..])
    );
    assert!(relays.records()[0].relay() < relays.records()[1].relay());
}

#[test]
fn a_list_that_leaves_a_relay_out_drops_its_record_for_good() {
    let alice = person(1);
    let mut relays = holding(&alice, 1, &[7, 9]);
    relays
        .take_record(record(7, 4, &["203.0.113.7:443"]))
        .unwrap();
    relays
        .take_record(record(9, 2, &["203.0.113.9:443"]))
        .unwrap();

    relays.take_list(list(&alice, 2, &[9]), &alice.log).unwrap();

    assert_eq!(relays.records().len(), 1);
    assert_eq!(relays.records()[0].relay(), relay(9));
    for seq in [4, 5, u64::MAX] {
        let again = relays.take_record(record(7, seq, &["203.0.113.7:443"]));
        assert!(matches!(
            again,
            Err(Error::RelayNotListed { relay: key }) if key == relay(7)
        ));
    }
    assert_eq!(relays.records().len(), 1);

    relays.take_list(list(&alice, 3, &[]), &alice.log).unwrap();
    assert!(relays.records().is_empty() && !relays.is_usable());
    assert!(relays.list().is_some());
}

#[test]
fn the_files_of_a_device_keep_the_list_and_the_records() {
    let dir = TempDir::new("relays-files");
    let (list_file, records_file) = files(&dir);
    let alice = person(1);

    let nothing = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();
    assert_eq!(nothing, OwnRelays::default());

    let mut relays = holding(&alice, 1, &[7, 9]);
    relays
        .take_record(record(7, 4, &["203.0.113.7:443", "192.168.1.5:443"]))
        .unwrap();
    relays
        .take_record(record(9, 2, &["[2001:db8::9]:443"]))
        .unwrap();
    relays.store(&list_file, &records_file).unwrap();

    assert_eq!(
        std::fs::read(&list_file).unwrap(),
        relays.list().unwrap().to_canonical_bytes()
    );
    assert_eq!(std::fs::read_dir(dir.file("")).unwrap().count(), 2);
    let loaded = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();
    assert_eq!(loaded, relays);

    relays.take_list(list(&alice, 2, &[9]), &alice.log).unwrap();
    relays.store(&list_file, &records_file).unwrap();
    let loaded = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();
    assert_eq!(loaded, relays);
    assert_eq!(loaded.records().len(), 1);

    let alice = rotated(alice);
    let kept = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();
    assert_eq!(kept, relays);
}

#[test]
fn a_crash_between_the_two_files_leaves_no_record_of_a_removed_relay() {
    let dir = TempDir::new("relays-crash");
    let (list_file, records_file) = files(&dir);
    let alice = person(1);
    let mut relays = holding(&alice, 1, &[7, 9]);
    relays
        .take_record(record(7, 4, &["203.0.113.7:443"]))
        .unwrap();
    relays
        .take_record(record(9, 2, &["203.0.113.9:443"]))
        .unwrap();
    relays.store(&list_file, &records_file).unwrap();

    write(&list_file, list(&alice, 2, &[9]).to_canonical_bytes()).unwrap();
    let loaded = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();

    assert_eq!(loaded.list().unwrap().version(), 2);
    assert_eq!(loaded.records().len(), 1);
    assert_eq!(loaded.records()[0].relay(), relay(9));

    std::fs::remove_file(&list_file).unwrap();
    let without_list = OwnRelays::load(&list_file, &records_file, &alice.log).unwrap();
    assert_eq!(without_list, OwnRelays::default());
}

#[test]
fn files_that_are_damaged_or_of_another_person_are_errors() {
    let dir = TempDir::new("relays-damaged");
    let (list_file, records_file) = files(&dir);
    let alice = person(1);
    let mut relays = holding(&alice, 1, &[7]);
    relays
        .take_record(record(7, 4, &["203.0.113.7:443"]))
        .unwrap();
    relays.store(&list_file, &records_file).unwrap();
    let good_list = std::fs::read(&list_file).unwrap();
    let good_records = std::fs::read(&records_file).unwrap();
    let refused = |path: &PathBuf| match OwnRelays::load(&list_file, &records_file, &alice.log) {
        Err(Error::InvalidRelayFile { path: found, .. }) => assert_eq!(&found, path),
        other => panic!("{other:?}"),
    };

    let mut changed = good_list.clone();
    *changed.last_mut().unwrap() ^= 1;
    for bytes in [
        &b"junk"[..],
        &changed,
        &vec![1; MAX_LIST_BYTES as usize + 1],
    ] {
        write(&list_file, bytes).unwrap();
        refused(&list_file);
    }
    write(&list_file, list(&person(50), 1, &[7]).to_canonical_bytes()).unwrap();
    refused(&list_file);
    write(&list_file, &good_list).unwrap();

    let mut changed = good_records.clone();
    *changed.last_mut().unwrap() ^= 1;
    let trailing = [&good_records[..], &[0]].concat();
    let mut other = good_records.clone();
    other[0] = 2;
    for bytes in [
        &b""[..],
        &b"junk"[..],
        &changed,
        &trailing,
        &other,
        &good_records[..good_records.len() - 1],
        &vec![1; MAX_BOOK_BYTES as usize + 1],
    ] {
        write(&records_file, bytes).unwrap();
        refused(&records_file);
    }

    let older = [
        record(7, 4, &["203.0.113.7:443"]),
        record(7, 3, &["203.0.113.8:443"]),
    ];
    write(&records_file, encode_records(&older).unwrap()).unwrap();
    refused(&records_file);

    assert!(matches!(RelayList::load(&dir.file("absent")), Ok(None)));
    assert!(matches!(
        AddressRecord::load(&dir.file("absent")),
        Err(Error::ReadFile { .. })
    ));
    let one = dir.file("one.record");
    write(
        &one,
        record(7, 4, &["203.0.113.7:443"]).to_canonical_bytes(),
    )
    .unwrap();
    assert_eq!(AddressRecord::load(&one).unwrap().seq(), 4);
    write(&one, b"junk").unwrap();
    assert!(matches!(
        AddressRecord::load(&one),
        Err(Error::InvalidRelayFile { .. })
    ));
}
