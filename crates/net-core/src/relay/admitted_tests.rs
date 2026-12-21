use std::fs::read;

use iroh::SecretKey;

use super::{
    AdmittedList, RelayList, RelayPack, RelaySecret,
    admitted::{MAX_ADMITTED_BYTES, MAX_PACK_BYTES},
};
use crate::{
    device_cert::DeviceRole, error::Error, fs::testing::TempDir, id::NodeId, identity::Identity,
    issued::MAX_DEVICES, locations::Locations, passphrase::Passphrase, person::InceptionRecord,
    revocation::RevocationList, root::RootKey, root_store::RootStore, rotation::KeyLog,
};

const TIME: u64 = 1_770_000_000;
const GOLDEN_ADMITTED: &str = concat!(
    "012efa001de0221c039eafd8a1b572bddd6bfbc3f53a3043fa149b97826af91e2600000000000000",
    "00000000030000000069800e800002ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b9242",
    "1eea691446d22cfd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f61800",
    "41012cd4fbc414a067cc7ec1c0096eeaefb1189dfc66e206430db6ca75aa42026a6470498c1fe9ea",
    "472b97097a7a3afd347c6ad53ac49a2786e86343f0970506810e",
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

fn rotated(person: &Person, after: u8) -> Person {
    let after = RootKey::from_seed([after; 32]);
    let log = person.log.rotate_to(&person.next, &after.public()).unwrap();
    Person {
        root: RootKey::from_seed([3; 32]),
        next: after,
        log,
    }
}

fn node(seed: u8) -> NodeId {
    NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
}

fn secret(seed: u8) -> RelaySecret {
    RelaySecret::from_seed([seed; 32])
}

fn admitted(person: &Person, version: u64, seeds: &[u8]) -> AdmittedList {
    let nodes = seeds.iter().map(|seed| node(*seed)).collect();
    AdmittedList::sign(&person.root, &person.log, version, TIME, nodes).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bad(bytes: &[u8]) -> &'static str {
    match AdmittedList::from_canonical_bytes(bytes) {
        Err(Error::InvalidAdmittedList(reason)) => reason,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_bytes_of_an_admitted_list_are_the_golden_bytes() {
    let alice = person(1);
    let bytes = admitted(&alice, 3, &[9, 7, 9]).to_canonical_bytes();

    assert_eq!(hex(&bytes), GOLDEN_ADMITTED);
    let read = AdmittedList::from_canonical_bytes(&bytes).unwrap();
    read.verify(&alice.log).unwrap();
    assert_eq!(read.to_canonical_bytes(), bytes);
    assert_eq!(
        (read.root_seq(), read.version(), read.signed_at()),
        (0, 3, TIME)
    );
    assert_eq!(read.person_id(), alice.log.person_id());
    assert_eq!(read.nodes().len(), 2);
    assert!(read.contains(&node(7)) && read.contains(&node(9)) && !read.contains(&node(8)));
    assert!(read.nodes()[0].as_bytes() < read.nodes()[1].as_bytes());
}

#[test]
fn an_admitted_list_is_checked_against_the_person_and_the_current_root_key() {
    let (alice, bob) = (person(1), person(50));
    let list = admitted(&alice, 1, &[7]);

    assert!(matches!(
        list.verify(&bob.log),
        Err(Error::RelayListPersonMismatch { .. })
    ));
    let later = rotated(&alice, 200);
    assert!(matches!(
        list.verify(&later.log),
        Err(Error::OutdatedRootSeq {
            found: 0,
            current: 1
        })
    ));
    let of_later = admitted(&later, 1, &[7]);
    of_later.verify(&later.log).unwrap();
    assert!(matches!(
        of_later.verify(&alice.log),
        Err(Error::UnknownRootSeq(1))
    ));
    assert!(matches!(
        AdmittedList::sign(&alice.root, &later.log, 1, TIME, vec![node(7)]),
        Err(Error::NotCurrentRoot)
    ));

    let mut bytes = list.to_canonical_bytes();
    let last_node_byte = 1 + 32 + 4 + 8 + 8 + 2 + 31;
    bytes[last_node_byte] ^= 1;
    if let Ok(changed) = AdmittedList::from_canonical_bytes(&bytes) {
        assert!(changed.verify(&alice.log).is_err());
    }
    let mut bytes = list.to_canonical_bytes();
    bytes[1 + 32 + 4 + 7] = 2;
    let raised = AdmittedList::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(raised.version(), 2);
    assert!(raised.verify(&alice.log).is_err());

    assert!(of_later.is_newer_than(&admitted(&alice, 9, &[7])));
    assert!(admitted(&alice, 2, &[7]).is_newer_than(&list));
    assert!(!list.is_newer_than(&list));
    assert!(!admitted(&bob, 9, &[7]).is_newer_than(&list));
}

#[test]
fn bytes_that_are_not_an_admitted_list_are_refused() {
    let alice = person(1);
    let good = admitted(&alice, 1, &[7, 9]).to_canonical_bytes();
    let head = 1 + 32 + 4 + 8 + 8;

    assert_eq!(bad(&[]), "the bytes end too early");
    assert_eq!(bad(&good[..head + 2 + 40]), "the bytes end too early");
    let mut other = good.clone();
    other[0] = 2;
    assert_eq!(bad(&other), "the version is not known");
    let mut zero = good.clone();
    zero[1 + 32 + 4..1 + 32 + 4 + 8].fill(0);
    assert_eq!(bad(&zero), "the list version is 0");
    let mut many = good.clone();
    many[head..head + 2].copy_from_slice(&(MAX_DEVICES as u16 + 1).to_be_bytes());
    assert_eq!(bad(&many), "the list holds too many node keys");

    let (first, second) = (head + 2, head + 2 + 32);
    let mut swapped = good.clone();
    let (one, two) = (
        good[first..second].to_vec(),
        good[second..second + 32].to_vec(),
    );
    swapped[first..second].copy_from_slice(&two);
    swapped[second..second + 32].copy_from_slice(&one);
    assert_eq!(bad(&swapped), "the node keys are not sorted and unique");
    let mut twice = good.clone();
    twice[second..second + 32].copy_from_slice(&one);
    assert_eq!(bad(&twice), "the node keys are not sorted and unique");

    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(bad(&longer), "the length of the signature is wrong");
    assert_eq!(
        bad(&good[..good.len() - 1]),
        "the length of the signature is wrong"
    );
    assert!(matches!(
        AdmittedList::sign(&alice.root, &alice.log, 0, TIME, vec![node(7)]),
        Err(Error::InvalidAdmittedList("the list version is 0"))
    ));
}

#[test]
fn the_largest_admitted_list_fits_its_limit_and_one_key_more_is_refused() {
    let hybrid = RootKey::from_seeds([1; 32], [2; 32]);
    let next = RootKey::from_seeds([3; 32], [4; 32]);
    let log = KeyLog::from(InceptionRecord::new(&hybrid.public(), &next.public()));
    let key = |index: usize| {
        let mut seed = [7u8; 32];
        seed[..8].copy_from_slice(&(index as u64).to_be_bytes());
        NodeId::new(SecretKey::from_bytes(&seed).public())
    };
    let nodes: Vec<NodeId> = (0..MAX_DEVICES).map(key).collect();

    let full = AdmittedList::sign(&hybrid, &log, u64::MAX, u64::MAX, nodes.clone()).unwrap();
    full.verify(&log).unwrap();
    assert_eq!(full.nodes().len(), MAX_DEVICES);
    let bytes = full.to_canonical_bytes();
    assert!(bytes.len() as u64 <= MAX_ADMITTED_BYTES);
    assert_eq!(AdmittedList::from_canonical_bytes(&bytes).unwrap(), full);

    let more = nodes.into_iter().chain([key(MAX_DEVICES)]).collect();
    assert!(matches!(
        AdmittedList::sign(&hybrid, &log, 1, TIME, more),
        Err(Error::InvalidAdmittedList(
            "the list holds too many node keys"
        ))
    ));
}

fn pack(person: &Person, version: u64, seeds: &[u8], revoked: &[u8]) -> RelayPack {
    let revoked = match revoked {
        [] => None,
        seeds => {
            let nodes = seeds.iter().map(|seed| node(*seed)).collect();
            Some(RevocationList::sign(&person.root, &person.log, version, nodes).unwrap())
        }
    };
    RelayPack {
        made_at: TIME + 5,
        log: person.log.clone(),
        relays: RelayList::sign(&person.root, &person.log, 1, vec![secret(7).public()]).unwrap(),
        admitted: admitted(person, version, seeds),
        revoked,
    }
}

#[test]
fn a_pack_keeps_its_parts_and_bytes_that_are_not_a_pack_are_refused() {
    let alice = person(1);
    let dir = TempDir::new("admitted-pack");
    for revoked in [&[][..], &[9][..]] {
        let made = pack(&alice, 2, &[7, 8, 9], revoked);
        made.verify().unwrap();
        let bytes = made.to_bytes();
        assert!(RelayPack::is_pack(&bytes));
        assert!(bytes.len() as u64 <= MAX_PACK_BYTES);
        assert_eq!(RelayPack::from_bytes(&bytes).unwrap(), made);

        let file = dir.file("relay.pack");
        made.store(&file).unwrap();
        made.store(&file).unwrap();
        let read = RelayPack::load(&file).unwrap();
        assert_eq!(read, made);
        assert_eq!(read.made_at(), TIME + 5);
        assert_eq!(read.person_id(), alice.log.person_id());
        assert_eq!(read.admitted().version(), 2);
        assert_eq!(read.relays().keys(), [secret(7).public()]);
        assert_eq!(read.revoked().is_some(), !revoked.is_empty());

        let reason = |bytes: &[u8]| match RelayPack::from_bytes(bytes) {
            Err(Error::InvalidRelayPack(reason)) => reason,
            other => panic!("{other:?}"),
        };
        assert_eq!(reason(&bytes[..3]), "the bytes end too early");
        assert_eq!(reason(&bytes[..bytes.len() - 1]), "the bytes end too early");
        let mut other = bytes.clone();
        other[4] = 2;
        assert_eq!(reason(&other), "the version is not known");
        let mut more = bytes.clone();
        more.push(0);
        assert_eq!(reason(&more), "bytes follow the last part");
        let mut huge = bytes.clone();
        huge[13..17].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(reason(&huge), "a part is cut short or too large");
    }
    let list = pack(&alice, 1, &[7], &[]).relays.to_canonical_bytes();
    assert!(!RelayPack::is_pack(&list));
    assert!(matches!(
        RelayPack::from_bytes(&list),
        Err(Error::InvalidRelayPack("the bytes do not start as a pack"))
    ));
    assert!(matches!(
        RelayPack::load(&dir.file("none")),
        Err(Error::ReadFile { .. })
    ));

    let bob = person(50);
    let mut mixed = pack(&alice, 1, &[7], &[]);
    mixed.admitted = admitted(&bob, 1, &[7]);
    assert!(mixed.verify().is_err());
    let mut mixed = pack(&alice, 1, &[7], &[]);
    mixed.revoked = pack(&bob, 1, &[7], &[9]).revoked;
    assert!(mixed.verify().is_err());
    let mut mixed = pack(&alice, 1, &[7], &[]);
    mixed.relays = pack(&bob, 1, &[7], &[]).relays;
    assert!(mixed.verify().is_err());
}

fn relay_machine(dir: &TempDir, seed: u8) -> Locations {
    let locations = Locations {
        key_file: dir.file("node.key"),
        root_dir: dir.file("no-root"),
    };
    let secret = secret(seed);
    let mut bytes = vec![0x01];
    bytes.extend_from_slice(secret.0.as_bytes());
    crate::fs::create(&locations.relay_key_file(), &bytes).unwrap();
    locations
}

fn files(dir: &TempDir) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.file(""))
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, read(entry.path()).unwrap())
        })
        .collect();
    found.sort();
    found
}

#[test]
fn a_relay_machine_takes_a_pack_and_serves_the_admitted_keys_that_are_not_revoked() {
    let alice = person(1);
    let dir = TempDir::new("admitted-import");
    let locations = relay_machine(&dir, 7);
    assert_eq!(locations.relay_lists().unwrap(), None);

    let lists = locations
        .import_relay_pack(&pack(&alice, 1, &[7, 8, 9], &[]), TIME + 9)
        .unwrap();
    assert_eq!(lists.person_id(), alice.log.person_id());
    assert_eq!(lists.taken_at(), TIME + 9);
    assert_eq!(lists.members().len(), 3);
    assert_eq!(lists.revoked(), None);
    assert_eq!(locations.relay_lists().unwrap(), Some(lists));
    let names: Vec<String> = files(&dir).into_iter().map(|(name, _)| name).collect();
    assert_eq!(
        names,
        [
            "node.addresses",
            "node.relay-admitted",
            "node.relay-key",
            "node.relay-trust",
            "node.relays"
        ]
    );
    assert!(!locations.proof_file().exists());

    let again = pack(&alice, 1, &[7, 8, 9], &[]);
    locations.import_relay_pack(&again, TIME + 10).unwrap();

    let lists = locations
        .import_relay_pack(&pack(&alice, 2, &[7, 8, 9], &[9]), TIME + 20)
        .unwrap();
    let mut members = lists.members();
    members.sort_by_key(|node| *node.as_bytes());
    let mut expected = vec![node(7), node(8)];
    expected.sort_by_key(|node| *node.as_bytes());
    assert_eq!(members, expected);
    assert_eq!(lists.admitted().version(), 2);
    assert_eq!(lists.revoked().unwrap().nodes(), [node(9)]);
    assert!(locations.relay_revoked_file().exists());

    let address: std::net::SocketAddr = "203.0.113.7:443".parse().unwrap();
    let record = locations
        .sign_relay_record(&secret(7), &[address], TIME)
        .unwrap()
        .unwrap();
    record.verify().unwrap();
    assert_eq!(record.addresses(), [address]);
    assert!(locations.addresses_file().exists());

    Identity::load_or_create(&locations.key_file).unwrap();
    locations.reset_device().unwrap();
    assert!(!locations.relay_trust_file().exists());
    assert!(!locations.admitted_file().exists());
    assert!(!locations.relay_revoked_file().exists());
}

#[test]
fn a_relay_machine_refuses_a_pack_that_does_not_continue_what_it_holds() {
    let alice = person(1);
    let dir = TempDir::new("admitted-refuse");
    let locations = relay_machine(&dir, 7);
    let untouched = files(&dir);

    let unlisted = relay_machine(&TempDir::new("admitted-unlisted"), 8)
        .import_relay_pack(&pack(&alice, 1, &[7], &[]), TIME);
    assert!(
        matches!(unlisted, Err(Error::RelayNotInPack { relay }) if relay == secret(8).public())
    );
    let mut forged = pack(&alice, 1, &[7], &[]);
    forged.admitted = admitted(&person(50), 1, &[7]);
    assert!(locations.import_relay_pack(&forged, TIME).is_err());
    assert_eq!(files(&dir), untouched);
    let no_key = Locations {
        key_file: dir.file("other.key"),
        root_dir: dir.file("no-root"),
    };
    assert!(matches!(
        no_key.import_relay_pack(&pack(&alice, 1, &[7], &[]), TIME),
        Err(Error::InvalidRelayKeyFile { .. })
    ));

    let later = rotated(&alice, 200);
    locations
        .import_relay_pack(&pack(&alice, 5, &[7, 8], &[9]), TIME)
        .unwrap();
    let held = files(&dir);
    let refused = |pack: RelayPack| {
        let error = locations.import_relay_pack(&pack, TIME + 1).unwrap_err();
        assert_eq!(files(&dir), held, "{error}");
        error
    };

    assert!(matches!(
        refused(pack(&alice, 4, &[7, 8], &[9])),
        Error::AdmittedListNotNewer { held: 5, found: 4 }
    ));
    let mut old_revoked = pack(&alice, 6, &[7, 8], &[]);
    old_revoked.revoked = pack(&alice, 4, &[7], &[9]).revoked;
    assert!(matches!(
        refused(old_revoked),
        Error::RevocationListNotNewer { held: 5, found: 4 }
    ));
    assert!(matches!(
        refused(pack(&alice, 6, &[7, 8], &[])),
        Error::RevocationListNotNewer { held: 5, found: 0 }
    ));
    assert!(matches!(
        refused(pack(&alice, 6, &[7, 8], &[10])),
        Error::RevocationListNotNewer { held: 5, found: 6 }
    ));
    assert!(matches!(
        refused(pack(&person(50), 9, &[7], &[])),
        Error::RelayTrustMismatch("it is the key log of another person")
    ));

    let lists = locations
        .import_relay_pack(&pack(&later, 5, &[7], &[9]), TIME + 2)
        .unwrap();
    assert_eq!(lists.admitted().root_seq(), 1);
    assert_eq!(lists.members(), [node(7)]);
    let held = files(&dir);
    let refused = |pack: RelayPack| {
        let error = locations.import_relay_pack(&pack, TIME + 3).unwrap_err();
        assert_eq!(files(&dir), held, "{error}");
        error
    };
    assert!(matches!(
        refused(pack(&alice, 9, &[7, 8], &[9])),
        Error::RelayTrustMismatch("it is shorter")
    ));
    assert!(matches!(
        refused(pack(&rotated(&alice, 201), 9, &[7], &[9])),
        Error::RelayTrustMismatch("it has another rotation at the same place")
    ));
}

fn pass() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

#[test]
fn the_root_store_signs_the_admitted_list_with_each_change_of_the_devices() {
    let dir = TempDir::new("admitted-store");
    let store = RootStore::cheap(&dir.file("root"));
    store.init(&pass()).unwrap();
    let name = |text: &str| text.parse().unwrap();
    let issue = |seed: u8, text: &str| {
        store
            .issue_device(
                node(seed),
                DeviceRole::Full,
                name(text),
                TIME,
                Some(&pass()),
            )
            .unwrap()
    };
    let nodes = |list: &AdmittedList| {
        let mut held = list.nodes().to_vec();
        held.sort_by_key(|node| *node.as_bytes());
        held
    };
    let sorted = |seeds: &[u8]| {
        let mut wanted: Vec<NodeId> = seeds.iter().map(|seed| node(*seed)).collect();
        wanted.sort_by_key(|node| *node.as_bytes());
        wanted
    };

    issue(1, "desk");
    assert_eq!(store.admitted_list().unwrap(), None);
    assert!(matches!(
        store.relay_pack(Some(&pass())),
        Err(Error::NoRelayListed)
    ));
    assert!(!store.relay_pack_needs_key().unwrap());

    store.add_relay(secret(7).public(), Some(&pass())).unwrap();
    let first = store.admitted_list().unwrap().unwrap();
    assert_eq!((first.version(), nodes(&first)), (1, sorted(&[1])));
    first.verify(&store.key_log().unwrap()).unwrap();

    issue(2, "phone");
    let second = store.admitted_list().unwrap().unwrap();
    assert_eq!((second.version(), nodes(&second)), (2, sorted(&[1, 2])));

    let proof = store
        .sign_device(
            node(3),
            DeviceRole::Full,
            name("tablet"),
            TIME,
            Some(&pass()),
        )
        .unwrap();
    assert_eq!(store.admitted_list().unwrap().unwrap(), second);
    assert!(store.relay_pack_needs_key().is_ok_and(|needs| !needs));
    assert!(store.record_device(&proof).unwrap());
    let third = store.admitted_list().unwrap().unwrap();
    assert_eq!((third.version(), nodes(&third)), (3, sorted(&[1, 2, 3])));
    assert!(!dir.file("root").join("admitted.next").exists());

    assert!(!store.relay_pack_needs_key().unwrap());
    let pack = store.relay_pack(None).unwrap();
    pack.verify().unwrap();
    assert_eq!(pack.admitted(), &third);
    assert_eq!(pack.revoked(), None);

    store.revoke(node(2), node(1), Some(&pass())).unwrap();
    let fourth = store.admitted_list().unwrap().unwrap();
    assert_eq!((fourth.version(), nodes(&fourth)), (4, sorted(&[1, 3])));
    let pack = store.relay_pack(None).unwrap();
    assert_eq!(pack.admitted(), &fourth);
    assert_eq!(pack.revoked().unwrap().nodes(), [node(2)]);

    let never_joined = store
        .sign_device(node(4), DeviceRole::Full, name("lost"), TIME, Some(&pass()))
        .unwrap();
    drop(never_joined);
    assert_eq!(store.admitted_list().unwrap().unwrap(), fourth);
    issue(5, "laptop");
    let sixth = store.admitted_list().unwrap().unwrap();
    assert_eq!((sixth.version(), nodes(&sixth)), (6, sorted(&[1, 3, 5])));

    std::fs::remove_file(dir.file("root").join("admitted.list")).unwrap();
    assert!(store.relay_pack_needs_key().unwrap());
    assert!(store.relay_pack(None).is_err());
    let pack = store.relay_pack(Some(&pass())).unwrap();
    assert_eq!(nodes(pack.admitted()), sorted(&[1, 3, 5]));
    assert_eq!(
        store.admitted_list().unwrap().as_ref(),
        Some(pack.admitted())
    );

    store
        .remove_relay(secret(7).public(), Some(&pass()))
        .unwrap();
    assert!(matches!(
        store.relay_pack(Some(&pass())),
        Err(Error::NoRelayListed)
    ));
}

#[test]
fn after_a_rotation_the_pack_holds_lists_of_the_new_root_key_and_the_relay_takes_it() {
    let dir = TempDir::new("admitted-rotation");
    let store = RootStore::cheap(&dir.file("root"));
    store.init(&pass()).unwrap();
    let own = Identity::load_or_create(&dir.file("node.key"))
        .unwrap()
        .id();
    store
        .issue_device(
            own,
            DeviceRole::Full,
            "desk".parse().unwrap(),
            TIME,
            Some(&pass()),
        )
        .unwrap();
    let relay_dir = TempDir::new("admitted-rotation-relay");
    let relay = Locations {
        key_file: relay_dir.file("node.key"),
        root_dir: relay_dir.file("no-root"),
    };
    let key = RelaySecret::load_or_create(&relay.relay_key_file()).unwrap();
    store.add_relay(key.public(), Some(&pass())).unwrap();
    let before = store.relay_pack(None).unwrap();
    relay.import_relay_pack(&before, TIME).unwrap();

    store.rotate(own, TIME + 1, &pass()).unwrap();
    assert_eq!(store.admitted_list().unwrap(), None);
    assert!(store.relay_pack_needs_key().unwrap());
    let after = store.relay_pack(Some(&pass())).unwrap();
    after.verify().unwrap();
    assert_eq!(after.admitted().root_seq(), 1);
    assert!(after.admitted().is_newer_than(before.admitted()));

    let lists = relay.import_relay_pack(&after, TIME + 2).unwrap();
    assert_eq!(lists.members(), [own]);
    assert!(matches!(
        relay.import_relay_pack(&before, TIME + 3),
        Err(Error::RelayTrustMismatch("it is shorter"))
    ));
}
