use iroh::SecretKey;
use sha2::{Digest, Sha256};

use super::{DeviceActions, DeviceCert, DeviceName, DeviceRole, Reader};
use crate::{
    error::Error,
    id::NodeId,
    person::InceptionRecord,
    root::{RootKey, RootSignature},
    rotation::KeyLog,
};

const ISSUED_AT: u64 = 1_765_000_000;
const PERSON_AT: usize = 1;
const ROOT_SEQ_AT: usize = 33;
const NODE_AT: usize = 37;
const ROLE_AT: usize = 69;
const NAME_LENGTH_AT: usize = 70;
const NAME_AT: usize = 72;
const SIGNED: usize = 86;
const GOLDEN_LENGTH: usize = 3462;
const GOLDEN_SHA256: &str = "b615cd71a4ddaad7c2e7a60ee26a2e83ee673add8e9be6e0af6d3bc16a7015f1";

struct Person {
    root: RootKey,
    next: RootKey,
    record: KeyLog,
}

impl Person {
    fn new(root: RootKey, next: RootKey) -> Self {
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        Self { root, next, record }
    }

    fn hybrid() -> Self {
        Self::new(
            RootKey::from_seeds([1; 32], [2; 32]),
            RootKey::from_seeds([3; 32], [3; 32]),
        )
    }

    fn classical() -> Self {
        Self::new(RootKey::from_seed([1; 32]), RootKey::from_seed([3; 32]))
    }

    fn other() -> Self {
        Self::new(
            RootKey::from_seeds([5; 32], [6; 32]),
            RootKey::from_seeds([7; 32], [7; 32]),
        )
    }

    fn issue(&self, role: DeviceRole, name: &str) -> DeviceCert {
        DeviceCert::issue(
            &self.root,
            &self.record,
            node(),
            role,
            name.parse().unwrap(),
            ISSUED_AT,
        )
        .unwrap()
    }

    fn cert(&self) -> DeviceCert {
        self.issue(DeviceRole::Full, "laptop")
    }
}

fn node() -> NodeId {
    NodeId::new(SecretKey::from_bytes(&[4; 32]).public())
}

fn limited() -> DeviceRole {
    DeviceRole::Limited(DeviceActions::none())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn with_name(name: &[u8]) -> Vec<u8> {
    let bytes = Person::classical().cert().to_canonical_bytes();

    let mut changed = bytes[..NAME_LENGTH_AT].to_vec();
    changed.extend_from_slice(&(name.len() as u16).to_be_bytes());
    changed.extend_from_slice(name);
    changed.extend_from_slice(&bytes[NAME_AT + "laptop".len()..]);
    changed
}

fn refused(bytes: &[u8]) -> &'static str {
    match DeviceCert::from_canonical_bytes(bytes).unwrap_err() {
        Error::InvalidDeviceCert(reason) => reason,
        other => panic!("{other}"),
    }
}

#[test]
fn a_certificate_verifies_with_the_record_of_its_person() {
    for person in [Person::hybrid(), Person::classical()] {
        let cert = person.cert();

        cert.verify(&person.record).unwrap();
        assert_eq!(
            cert.signature().algorithm(),
            person.record.current().algorithm()
        );
    }
}

#[test]
fn a_certificate_read_from_its_bytes_is_the_same_and_verifies() {
    for person in [Person::hybrid(), Person::classical()] {
        let cert = person.cert();
        let bytes = cert.to_canonical_bytes();

        let read = DeviceCert::from_canonical_bytes(&bytes).unwrap();

        assert_eq!(read, cert);
        assert_eq!(read.to_canonical_bytes(), bytes);
        read.verify(&person.record).unwrap();
    }
}

#[test]
fn the_getters_return_what_was_issued() {
    let person = Person::hybrid();

    let cert = person.cert();

    assert_eq!(cert.version(), 1);
    assert_eq!(cert.person_id(), person.record.person_id());
    assert_eq!(cert.root_seq(), 0);
    assert_eq!(cert.node(), node());
    assert_eq!(*cert.role(), DeviceRole::Full);
    assert_eq!(cert.name().as_str(), "laptop");
    assert_eq!(cert.issued_at(), ISSUED_AT);
    person
        .record
        .current()
        .verify(
            "thenet/device-cert/v1",
            &cert.to_canonical_bytes()[..SIGNED],
            cert.signature(),
        )
        .unwrap();
}

#[test]
fn the_bytes_are_the_signed_fields_in_order_and_then_the_signature() {
    let person = Person::hybrid();
    let cert = person.cert();
    let signature = cert.signature().to_canonical_bytes();

    let bytes = cert.to_canonical_bytes();

    assert_eq!(bytes[0], 0x01);
    assert_eq!(
        bytes[PERSON_AT..ROOT_SEQ_AT],
        *person.record.person_id().as_bytes()
    );
    assert_eq!(bytes[ROOT_SEQ_AT..NODE_AT], [0, 0, 0, 0]);
    assert_eq!(bytes[NODE_AT..ROLE_AT], *node().as_bytes());
    assert_eq!(bytes[ROLE_AT], 0x01);
    assert_eq!(bytes[NAME_LENGTH_AT..NAME_AT], [0, 6]);
    assert_eq!(bytes[NAME_AT..78], *b"laptop");
    assert_eq!(bytes[78..SIGNED], ISSUED_AT.to_be_bytes());
    assert_eq!(bytes[SIGNED..88], (signature.len() as u16).to_be_bytes());
    assert_eq!(bytes[88..], signature);
    assert_eq!(signature.len(), 3374);
}

#[test]
fn the_certificate_of_fixed_keys_never_changes() {
    let bytes = Person::hybrid().cert().to_canonical_bytes();

    assert_eq!(bytes.len(), GOLDEN_LENGTH);
    assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_SHA256);
}

#[test]
fn a_certificate_of_an_ed25519_root_is_153_bytes() {
    assert_eq!(
        Person::classical().cert().to_canonical_bytes().len(),
        SIGNED + 2 + 65
    );
    assert_eq!(SIGNED + 2 + 65, 153);
}

#[test]
fn a_change_of_any_signed_byte_never_verifies() {
    for person in [Person::hybrid(), Person::classical()] {
        let bytes = person.cert().to_canonical_bytes();

        for index in 0..SIGNED {
            for bit in [0x01, 0x80] {
                let mut changed = bytes.clone();
                changed[index] ^= bit;

                let verified = DeviceCert::from_canonical_bytes(&changed)
                    .and_then(|cert| cert.verify(&person.record));

                assert!(verified.is_err(), "byte {index}, bit {bit:#04x}");
            }
        }
    }
}

#[test]
fn a_change_of_the_signature_never_verifies() {
    let person = Person::classical();
    let bytes = person.cert().to_canonical_bytes();

    for index in SIGNED..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;

        let verified =
            DeviceCert::from_canonical_bytes(&changed).and_then(|cert| cert.verify(&person.record));

        assert!(verified.is_err(), "byte {index}");
    }
}

#[test]
fn a_certificate_does_not_verify_with_the_record_of_another_person() {
    let (person, other) = (Person::hybrid(), Person::other());

    let error = person.cert().verify(&other.record).unwrap_err();

    assert!(
        matches!(
            error,
            Error::CertPersonMismatch { expected, found }
                if expected == other.record.person_id()
                    && found == person.record.person_id()
        ),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "the certificate belongs to {}, not to {}",
            person.record.person_id(),
            other.record.person_id()
        )
    );
}

#[test]
fn a_certificate_of_another_root_with_this_person_patched_in_has_a_bad_signature() {
    let (person, other) = (Person::hybrid(), Person::other());
    let mut bytes = other.cert().to_canonical_bytes();
    bytes[PERSON_AT..ROOT_SEQ_AT].copy_from_slice(person.record.person_id().as_bytes());

    let cert = DeviceCert::from_canonical_bytes(&bytes).unwrap();
    let error = cert.verify(&person.record).unwrap_err();

    assert_eq!(cert.person_id(), person.record.person_id());
    assert!(matches!(error, Error::BadSignature), "{error}");
}

#[test]
fn a_root_that_the_record_does_not_name_as_current_issues_nothing() {
    let (person, other) = (Person::hybrid(), Person::other());

    for root in [&person.next, &other.root] {
        let error = DeviceCert::issue(
            root,
            &person.record,
            node(),
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            ISSUED_AT,
        )
        .unwrap_err();

        assert!(matches!(error, Error::NotCurrentRoot), "{error}");
    }
}

#[test]
fn a_root_number_other_than_zero_is_read_and_then_refused() {
    let person = Person::hybrid();
    let mut bytes = person.cert().to_canonical_bytes();
    bytes[ROOT_SEQ_AT..NODE_AT].copy_from_slice(&0x0102_0304u32.to_be_bytes());

    let cert = DeviceCert::from_canonical_bytes(&bytes).unwrap();
    let error = cert.verify(&person.record).unwrap_err();

    assert_eq!(cert.root_seq(), 0x0102_0304);
    assert!(
        matches!(error, Error::UnknownRootSeq(0x0102_0304)),
        "{error}"
    );
    assert_eq!(error.to_string(), "unknown root key number 16909060");
}

#[test]
fn a_limited_certificate_holds_an_empty_list_of_actions() {
    let person = Person::hybrid();
    let cert = person.issue(limited(), "sensor");

    let bytes = cert.to_canonical_bytes();
    let read = DeviceCert::from_canonical_bytes(&bytes).unwrap();

    assert_eq!(bytes[ROLE_AT..ROLE_AT + 3], [0x02, 0, 0]);
    assert_eq!(bytes.len(), GOLDEN_LENGTH + 2);
    assert_eq!(*read.role(), limited());
    assert_eq!(read, cert);
    read.verify(&person.record).unwrap();
}

#[test]
fn a_full_certificate_is_not_a_limited_one() {
    let person = Person::classical();

    assert_ne!(
        person.issue(DeviceRole::Full, "a"),
        person.issue(limited(), "a")
    );
    assert_ne!(DeviceRole::Full, limited());
    assert_eq!(DeviceActions::none(), DeviceActions::none());
    assert_eq!(DeviceActions::none().count(), 0);
}

#[test]
fn a_role_is_shown_by_its_name() {
    assert_eq!(DeviceRole::Full.to_string(), "full");
    assert_eq!(limited().to_string(), "limited");
}

#[test]
fn a_limited_certificate_with_actions_is_refused() {
    let mut bytes = Person::classical()
        .issue(limited(), "sensor")
        .to_canonical_bytes();
    bytes[ROLE_AT + 2] = 1;

    assert_eq!(refused(&bytes), "the list of actions is not empty");
}

#[test]
fn an_unknown_version_is_refused() {
    for version in [0x00, 0x02] {
        let mut bytes = Person::classical().cert().to_canonical_bytes();
        bytes[0] = version;

        assert_eq!(refused(&bytes), "the version is not known");
    }
}

#[test]
fn an_unknown_role_is_refused() {
    for role in [0x00, 0x03] {
        let mut bytes = Person::classical().cert().to_canonical_bytes();
        bytes[ROLE_AT] = role;

        assert_eq!(refused(&bytes), "the role is not known");
    }
}

#[test]
fn a_node_id_that_is_not_a_key_is_refused() {
    let mut bytes = Person::classical().cert().to_canonical_bytes();
    bytes[NODE_AT..ROLE_AT].fill(0x02);

    assert_eq!(refused(&bytes), "the node id is not a key");
}

#[test]
fn a_name_of_64_bytes_is_read_and_one_of_65_is_refused() {
    let cert = DeviceCert::from_canonical_bytes(&with_name(&[b'a'; 64])).unwrap();

    assert_eq!(cert.name().as_str(), "a".repeat(64));
    assert_eq!(
        refused(&with_name(&[b'a'; 65])),
        "the name is longer than 64 bytes"
    );
}

#[test]
fn a_name_with_a_control_character_is_refused() {
    for name in [&b"lap\x1b[2Jtop"[..], b"\n", b"a\0", "a\u{85}".as_bytes()] {
        assert_eq!(
            refused(&with_name(name)),
            "the name has a control character"
        );
    }
}

#[test]
fn a_name_that_is_not_utf8_is_refused() {
    assert_eq!(refused(&with_name(&[0xff, 0xfe])), "the name is not UTF-8");
    assert_eq!(refused(&with_name(&[0xc3])), "the name is not UTF-8");
}

#[test]
fn an_empty_name_is_read() {
    let person = Person::classical();
    let cert = person.issue(DeviceRole::Full, "");

    let read = DeviceCert::from_canonical_bytes(&cert.to_canonical_bytes()).unwrap();

    assert_eq!(read.name().as_str(), "");
    assert_eq!(read.to_canonical_bytes().len(), 153 - 6);
    read.verify(&person.record).unwrap();
}

#[test]
fn a_certificate_cut_short_at_any_byte_is_refused() {
    for person in [Person::hybrid(), Person::classical()] {
        let bytes = person.cert().to_canonical_bytes();

        for length in 0..bytes.len() {
            assert_eq!(
                refused(&bytes[..length]),
                "the bytes end too early",
                "{length} bytes"
            );
        }
    }
}

#[test]
fn bytes_after_the_signature_are_refused() {
    let mut bytes = Person::classical().cert().to_canonical_bytes();
    bytes.push(0);

    assert_eq!(refused(&bytes), "bytes follow the signature");
}

#[test]
fn a_signature_that_is_not_a_root_signature_is_refused() {
    let bytes = Person::classical().cert().to_canonical_bytes();
    let mut algorithm = bytes.clone();
    algorithm[SIGNED + 2] = 0x03;
    let mut short = bytes[..bytes.len() - 1].to_vec();
    short[SIGNED..SIGNED + 2].copy_from_slice(&64u16.to_be_bytes());
    let mut long = bytes.clone();
    long.push(0);
    long[SIGNED..SIGNED + 2].copy_from_slice(&66u16.to_be_bytes());

    for wrong in [algorithm, short, long] {
        assert_eq!(refused(&wrong), "the signature is not a root signature");
    }
    assert!(RootSignature::from_canonical_bytes(&bytes[SIGNED + 2..]).is_ok());
}

#[test]
fn a_name_is_at_most_64_bytes() {
    let longest = "a".repeat(64);

    assert_eq!(
        longest.parse::<DeviceName>().unwrap().as_str(),
        longest.as_str()
    );
    let error = "a".repeat(65).parse::<DeviceName>().unwrap_err();

    assert!(
        matches!(
            error,
            Error::InvalidDeviceName("the name is longer than 64 bytes")
        ),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "the name of a device is not valid: the name is longer than 64 bytes"
    );
}

#[test]
fn the_length_of_a_name_is_counted_in_bytes_and_not_in_characters() {
    assert!("й".repeat(32).parse::<DeviceName>().is_ok());
    assert!("й".repeat(33).parse::<DeviceName>().is_err());
}

#[test]
fn a_name_can_be_empty_and_can_hold_any_text_without_control_characters() {
    for name in [
        "",
        "laptop",
        "Ноутбук Ивана",
        "my phone 📱",
        " ",
        "a\u{200d}b",
    ] {
        assert_eq!(name.parse::<DeviceName>().unwrap().as_str(), name);
    }
}

#[test]
fn a_name_has_no_control_character() {
    for name in [
        "\x1b[2J", "a\nb", "tab\t", "\0", "a\x7f", "a\u{85}", "\u{9f}",
    ] {
        let error = name.parse::<DeviceName>().unwrap_err();

        assert!(
            matches!(
                error,
                Error::InvalidDeviceName("the name has a control character")
            ),
            "{name:?}: {error}"
        );
        assert!(!format!("{error} {error:?}").contains('\x1b'));
    }
}

#[test]
fn a_name_from_a_string_is_checked_like_a_parsed_one() {
    let name = DeviceName::try_from("laptop".to_string()).unwrap();

    assert_eq!(name, "laptop".parse().unwrap());
    assert_eq!(name.to_string(), "laptop");
    assert!(DeviceName::try_from("a\x1b".to_string()).is_err());
    assert!(DeviceName::try_from("a".repeat(65)).is_err());
}

#[test]
fn the_reader_takes_bytes_from_the_front_and_refuses_to_read_past_the_end() {
    let mut reader = Reader(&[1, 2, 3, 4, 5]);

    assert_eq!(reader.array::<2>().unwrap(), [1, 2]);
    assert_eq!(reader.bytes(2).unwrap(), [3, 4]);
    assert!(reader.bytes(2).is_err());
    assert!(reader.array::<2>().is_err());
    assert_eq!(reader.bytes(0).unwrap(), [0u8; 0]);
    assert_eq!(reader.array::<1>().unwrap(), [5]);
    assert!(reader.0.is_empty());
}

#[test]
fn errors_of_a_certificate_name_their_cause() {
    assert_eq!(
        Error::NotCurrentRoot.to_string(),
        "the root key is not the current root key of the inception record"
    );
    assert_eq!(refused(&[]), "the bytes end too early");
    assert_eq!(
        DeviceCert::from_canonical_bytes(&[])
            .unwrap_err()
            .to_string(),
        "the bytes are not a device certificate: the bytes end too early"
    );
}

fn rotated(person: &Person) -> (KeyLog, RootKey) {
    person.record.rotate(&person.next).unwrap()
}

#[test]
fn a_certificate_of_the_current_root_key_verifies_after_a_rotation() {
    let person = Person::classical();
    let (log, _) = rotated(&person);

    let cert = DeviceCert::issue(
        &person.next,
        &log,
        node(),
        DeviceRole::Full,
        "laptop".parse().unwrap(),
        ISSUED_AT,
    )
    .unwrap();

    assert_eq!(cert.root_seq(), 1);
    cert.verify(&log).unwrap();
}

#[test]
fn a_certificate_of_an_earlier_root_key_is_outdated() {
    let person = Person::classical();
    let (log, _) = rotated(&person);
    let cert = person.cert();
    cert.verify(&person.record).unwrap();

    let error = cert.verify(&log).unwrap_err();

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
    assert_eq!(
        error.to_string(),
        "root key number 0 is no longer in use: the current number is 1"
    );
}

#[test]
fn a_certificate_of_a_later_root_key_than_the_log_is_unknown() {
    let person = Person::classical();
    let (log, _) = rotated(&person);
    let cert = DeviceCert::issue(
        &person.next,
        &log,
        node(),
        DeviceRole::Full,
        "laptop".parse().unwrap(),
        ISSUED_AT,
    )
    .unwrap();

    let error = cert.verify(&person.record).unwrap_err();

    assert!(matches!(error, Error::UnknownRootSeq(1)), "{error}");
}

#[test]
fn the_old_root_key_issues_nothing_after_a_rotation() {
    let person = Person::classical();
    let (log, _) = rotated(&person);

    let error = DeviceCert::issue(
        &person.root,
        &log,
        node(),
        DeviceRole::Full,
        "laptop".parse().unwrap(),
        ISSUED_AT,
    )
    .unwrap_err();

    assert!(matches!(error, Error::NotCurrentRoot), "{error}");
}

#[test]
fn a_forged_number_of_the_current_root_key_does_not_verify() {
    let person = Person::classical();
    let (log, _) = rotated(&person);
    let mut bytes = person.cert().to_canonical_bytes();
    bytes[ROOT_SEQ_AT..NODE_AT].copy_from_slice(&1u32.to_be_bytes());

    let cert = DeviceCert::from_canonical_bytes(&bytes).unwrap();
    let error = cert.verify(&log).unwrap_err();

    assert!(matches!(error, Error::BadSignature), "{error}");
}
