use std::time::{Duration, Instant};

use super::{Cost, MIB, NONCE, Policy, SALT, open, public, seal, seal_with};

const HEADER: usize = 84;
const LENGTH: usize = 134;
use crate::{error::Error, passphrase::Passphrase, root::RootKey};

const GOLDEN: &str = "02010000001000000002010b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0c0c0c0c0c\
                          0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c018a88e3dd7409f195fd52db2d\
                          3cba5d72ca6709bf1d94121bf3748801b40f6f5c7c49fb2033426ec1abe560c9\
                          b98392cbc608b850e065228e5bce01c690fc139475919f5928490ec05f641477\
                          725010e6d347";

#[test]
fn a_sealing_opens_only_with_its_passphrase_its_bytes_and_its_associated_data() {
    use super::{SEALING, Sealing};
    let policy = Policy::cheap();
    let sealing = Sealing::fixed(&policy, [3; SALT], [4; NONCE]);
    let sealed = sealing.seal(&passphrase(), b"secret", b"public").unwrap();

    assert_eq!(sealed.len(), 6 + 16);
    assert!(!sealed.windows(6).any(|window| window == b"secret"));
    let opened = sealing.open(&passphrase(), &sealed, b"public").unwrap();
    assert_eq!(opened.as_slice(), b"secret");
    let other = Passphrase::new("correct horse batterz".to_string());
    assert!(matches!(
        sealing.open(&other, &sealed, b"public"),
        Err(Error::WrongPassphrase)
    ));
    assert!(matches!(
        sealing.open(&passphrase(), &sealed, b"publid"),
        Err(Error::WrongPassphrase)
    ));

    let bytes = sealing.to_bytes();
    assert_eq!(bytes.len(), SEALING);
    assert_eq!(bytes[..10], [1, 0, 0, 0, 16, 0, 0, 0, 2, 1]);
    assert_eq!(Sealing::from_bytes(&bytes, &policy), Some(sealing));
    assert_eq!(Sealing::from_bytes(&bytes, &Policy::standard()), None);
    let mut unknown = bytes;
    unknown[0] = 2;
    assert_eq!(Sealing::from_bytes(&unknown, &policy), None);

    let (first, second) = (
        Sealing::fresh(&policy).unwrap(),
        Sealing::fresh(&policy).unwrap(),
    );
    assert_ne!(first.to_bytes()[10..], second.to_bytes()[10..]);
    assert_eq!(first.to_bytes()[..10], bytes[..10]);
}

fn passphrase() -> Passphrase {
    Passphrase::new("correct horse battery".to_string())
}

fn key() -> RootKey {
    RootKey::from_seed([1; 32])
}

fn cost() -> Cost {
    Policy::cheap().cost
}

fn golden() -> Vec<u8> {
    seal_with(&key(), &passphrase(), cost(), &[0x0b; SALT], &[0x0c; NONCE]).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn the_file_has_the_fixed_layout() {
    let bytes = golden();

    assert_eq!(bytes.len(), 134);
    assert_eq!(bytes.len(), LENGTH);
    assert_eq!(hex(&bytes), GOLDEN);
}

#[test]
fn the_golden_file_opens_as_the_key_it_was_made_from() {
    let bytes: Vec<u8> = (0..GOLDEN.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&GOLDEN[index..index + 2], 16).unwrap())
        .collect();

    let opened = open(&bytes, &passphrase(), &Policy::cheap()).unwrap();

    assert_eq!(*opened.to_secret_bytes(), *key().to_secret_bytes());
}

#[test]
fn a_sealed_hybrid_key_is_2118_bytes_and_opens_with_its_passphrase() {
    let key = RootKey::from_seeds([1; 32], [2; 32]);
    let bytes = seal(&key, &passphrase(), &Policy::cheap()).unwrap();

    let opened = open(&bytes, &passphrase(), &Policy::cheap()).unwrap();

    assert_eq!(bytes.len(), 84 - 33 + 1985 + 66 + 16);
    assert_eq!(bytes.len(), 2118);
    assert_eq!(bytes[51..2036], key.public().to_canonical_bytes());
    assert_eq!(public(&bytes).unwrap(), key.public());
    assert_eq!(*opened.to_secret_bytes(), *key.to_secret_bytes());
}

#[test]
fn a_file_with_the_length_of_the_other_algorithm_is_rejected() {
    let hybrid = seal(
        &RootKey::from_seeds([1; 32], [2; 32]),
        &passphrase(),
        &Policy::cheap(),
    )
    .unwrap();
    let mut short = hybrid[..LENGTH].to_vec();
    let mut long = golden();
    long.resize(hybrid.len(), 0);

    for wrong in [
        &hybrid[..hybrid.len() - 1],
        &short[..],
        &long[..],
        &hybrid[..51],
    ] {
        let error = public(wrong).unwrap_err();

        assert!(
            matches!(error, Error::InvalidEncryptedRoot(text) if text.contains("wrong length")),
            "{error}"
        );
    }
    short[51] = 0x03;
    let error = public(&short).unwrap_err();
    assert!(
        matches!(error, Error::UnknownRootAlgorithm(0x03)),
        "{error}"
    );
}

#[test]
fn a_sealed_key_opens_with_its_passphrase() {
    let bytes = seal(&key(), &passphrase(), &Policy::cheap()).unwrap();

    let opened = open(&bytes, &passphrase(), &Policy::cheap()).unwrap();

    assert_eq!(opened.public(), key().public());
    assert_eq!(*opened.to_secret_bytes(), *key().to_secret_bytes());
}

#[test]
fn the_file_does_not_hold_the_plain_secret() {
    let bytes = seal(&key(), &passphrase(), &Policy::cheap()).unwrap();

    assert!(!bytes.windows(8).any(|window| window == [1; 8]));
}

#[test]
fn each_seal_uses_a_new_salt_and_a_new_nonce() {
    let first = seal(&key(), &passphrase(), &Policy::cheap()).unwrap();
    let second = seal(&key(), &passphrase(), &Policy::cheap()).unwrap();

    assert_ne!(first[11..11 + SALT], second[11..11 + SALT]);
    assert_ne!(first[27..27 + NONCE], second[27..27 + NONCE]);
    assert_ne!(first[HEADER..], second[HEADER..]);
}

#[test]
fn the_public_key_is_read_without_the_passphrase() {
    assert_eq!(public(&golden()).unwrap(), key().public());
}

#[test]
fn a_wrong_passphrase_does_not_open_the_key() {
    let other = Passphrase::new("correct horse batterz".to_string());

    let error = open(&golden(), &other, &Policy::cheap()).unwrap_err();

    assert!(matches!(error, Error::WrongPassphrase), "{error}");
}

#[test]
fn a_change_of_any_byte_stops_the_decryption() {
    let bytes = golden();

    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;

        assert!(
            open(&changed, &passphrase(), &Policy::cheap()).is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn a_change_of_each_header_field_stops_the_decryption() {
    let fields = [
        ("kdf id", 1, 0x02),
        ("memory", 5, 0x20),
        ("passes", 9, 0x03),
        ("lanes", 10, 0x02),
        ("salt", 11, 0xff),
        ("nonce", 27, 0xff),
    ];

    for (field, index, value) in fields {
        let mut changed = golden();
        changed[index] = value;

        let error = open(&changed, &passphrase(), &Policy::cheap()).unwrap_err();

        assert!(
            matches!(
                error,
                Error::WrongPassphrase | Error::InvalidEncryptedRoot(_)
            ),
            "{field}: {error}"
        );
    }
}

#[test]
fn a_public_key_of_another_key_stops_the_decryption() {
    let mut changed = golden();
    let other = RootKey::from_seed([9; 32]).public().to_canonical_bytes();
    changed[HEADER - other.len()..HEADER].copy_from_slice(&other);

    assert_eq!(
        public(&changed).unwrap(),
        RootKey::from_seed([9; 32]).public()
    );
    let error = open(&changed, &passphrase(), &Policy::cheap()).unwrap_err();
    assert!(matches!(error, Error::WrongPassphrase), "{error}");
}

#[test]
fn a_file_of_the_wrong_length_is_rejected() {
    let bytes = golden();

    for changed in [&bytes[..LENGTH - 1], &[&bytes[..], &[0]].concat(), &[]] {
        for error in [
            public(changed).unwrap_err(),
            open(changed, &passphrase(), &Policy::cheap()).unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::InvalidEncryptedRoot(text) if text.contains("wrong length")),
                "{error}"
            );
        }
    }
}

#[test]
fn a_file_of_another_format_or_another_hash_is_rejected() {
    let mut format = golden();
    format[0] = 0x03;
    let mut kdf = golden();
    kdf[1] = 0x02;

    let error = public(&format).unwrap_err();
    assert!(
        matches!(error, Error::UnknownRootSecretFormat(0x03)),
        "{error}"
    );
    let error = public(&kdf).unwrap_err();
    assert!(
        matches!(error, Error::InvalidEncryptedRoot(text) if text.contains("Argon2id")),
        "{error}"
    );
}

fn sealed_with(memory_kib: u32, passes: u32, lanes: u8) -> Vec<u8> {
    let mut bytes = golden();
    bytes[2..6].copy_from_slice(&memory_kib.to_be_bytes());
    bytes[6..10].copy_from_slice(&passes.to_be_bytes());
    bytes[10] = lanes;
    bytes
}

#[test]
fn a_cost_out_of_range_is_rejected_before_the_passphrase_is_hashed() {
    let policy = Policy::standard();
    let costs = [
        (19 * MIB - 1, 3, 1),
        (16, 2, 1),
        (0, 3, 1),
        (1024 * MIB + 1, 3, 1),
        (u32::MAX, 3, 1),
        (64 * MIB, 0, 1),
        (64 * MIB, 11, 1),
        (64 * MIB, u32::MAX, 1),
        (64 * MIB, 3, 0),
        (64 * MIB, 3, 5),
    ];

    for (memory_kib, passes, lanes) in costs {
        let bytes = sealed_with(memory_kib, passes, lanes);
        let started = Instant::now();

        let error = open(&bytes, &passphrase(), &policy).unwrap_err();

        assert!(
            matches!(error, Error::InvalidEncryptedRoot(text) if text.contains("out of range")),
            "{memory_kib} {passes} {lanes}: {error}"
        );
        assert!(started.elapsed() < Duration::from_millis(50));
    }
}

#[test]
fn the_standard_policy_accepts_its_bounds_and_its_own_cost() {
    let policy = Policy::standard();

    assert_eq!(
        policy.cost,
        Cost {
            memory_kib: 64 * MIB,
            passes: 3,
            lanes: 1
        }
    );
    assert!(policy.accepts(policy.cost));
    for (memory_kib, passes, lanes) in [(19 * MIB, 1, 1), (1024 * MIB, 10, 4)] {
        assert!(policy.accepts(Cost {
            memory_kib,
            passes,
            lanes
        }));
    }
}

#[test]
fn the_cheap_policy_differs_only_in_its_cost_and_its_smallest_memory() {
    let (cheap, standard) = (Policy::cheap(), Policy::standard());

    assert!(cheap.accepts(cheap.cost));
    assert!(!standard.accepts(cheap.cost));
    assert_eq!(cheap.passes, standard.passes);
    assert_eq!(cheap.lanes, standard.lanes);
    assert_eq!(cheap.memory_kib.end(), standard.memory_kib.end());
}

#[test]
fn errors_show_no_secret_and_no_passphrase() {
    let mut changed = golden();
    changed[40] ^= 1;
    let errors = [
        open(&changed, &passphrase(), &Policy::cheap()).unwrap_err(),
        open(&golden(), &passphrase(), &Policy::standard()).unwrap_err(),
        open(&golden()[..50], &passphrase(), &Policy::cheap()).unwrap_err(),
    ];

    for error in errors {
        let text = format!("{error} {error:?}");

        assert!(!text.contains("correct horse"), "{text}");
        assert!(!text.contains(&hex(&[1; 32])), "{text}");
    }
}

#[test]
fn each_proper_prefix_of_a_sealed_file_is_refused() {
    crate::short_input::each_proper_prefix_is_refused(&golden(), |prefix| {
        open(prefix, &passphrase(), &Policy::cheap()).is_err()
    });
}
