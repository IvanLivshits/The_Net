use ed25519_dalek::SigningKey;

use super::{
    ANOTHER_DEVICE, ANOTHER_PERSON, ANOTHER_ROOT_KEY, BAD_POSITION, BAD_THRESHOLD, COUNT_DIFFERS,
    CUT_SHORT, HEADER, NOT_OPENED, NOT_SIGNED, OTHER_SIGNER, SAME_DEVICE, SEALED, ShareMessage,
    TOO_LARGE, TRAILING, UNKNOWN_VERSION, agreed, load_pending, pending_path, remove_pending, seal,
    seal_pending, seal_pending_with, store_pending,
    testing::{Quorum, node_of},
    unseal,
};
use crate::{
    error::{Error, Result},
    fs::testing::TempDir,
    id::NodeId,
    person::InceptionRecord,
    root::RootKey,
    rotation::KeyLog,
    shamir::{PHRASE_X, SEED, Share},
};

const LIBSODIUM_SHARED: &str = "127830c8ed771f8f34de94eb5aeb4d6cf838623379147e35fb140e97d816f177";
const GOLDEN_SEALED: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c\
                                 d8c0420eb72bcccba279c944f4fe50560f0c345945bcf805a405e3d771ae563c\
                                 41ddeecd55bb4c3a55472071a4ed8863";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn device(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn fixed(byte: u8) -> impl FnMut(&mut [u8; SEED]) -> Result<()> {
    move |bytes| {
        bytes.fill(byte);
        Ok(())
    }
}

fn share(set: u32, x: u8) -> Share {
    Share::new(set, 2, x, zeroize::Zeroizing::new([0x5a; SEED])).unwrap()
}

fn message(quorum: &Quorum, set: u32, to: &SigningKey) -> ShareMessage {
    ShareMessage::seal(
        &share(set, 1),
        node_of(to),
        &quorum.log,
        &quorum.root,
        fixed(7),
    )
    .unwrap()
}

fn reason<T: std::fmt::Debug>(result: Result<T>) -> &'static str {
    match result.unwrap_err() {
        Error::InvalidShare(reason) => reason,
        Error::InvalidShareFile { reason, .. } => reason,
        other => panic!("another error: {other}"),
    }
}

#[test]
fn a_sealed_share_opens_only_with_the_key_of_its_device() {
    let own = device(3);
    let header = [9u8; HEADER];
    let sealed = seal(&[0x5a; SEED], node_of(&own), &header, fixed(7)).unwrap();

    assert_eq!(sealed.len(), 80);
    assert_eq!(hex(&sealed), GOLDEN_SEALED);
    assert_eq!(*unseal(&sealed, &own, &header).unwrap(), [0x5a; SEED]);
    assert_eq!(reason(unseal(&sealed, &device(4), &header)), NOT_OPENED);
    assert_eq!(reason(unseal(&sealed, &device(7), &header)), NOT_OPENED);
    assert_eq!(reason(unseal(&sealed, &own, &[8u8; HEADER])), NOT_OPENED);
}

#[test]
fn the_shared_secret_is_the_one_that_libsodium_gives_for_the_same_keys() {
    let shared = agreed(&device(3).verifying_key(), &device(7)).unwrap();
    assert_eq!(hex(shared.as_slice()), LIBSODIUM_SHARED);
    let back = agreed(&device(7).verifying_key(), &device(3)).unwrap();
    assert_eq!(*back, *shared);
}

#[test]
fn a_change_of_any_byte_of_a_sealed_share_stops_the_opening() {
    let own = device(3);
    let header = [9u8; HEADER];
    let sealed = seal(&[0x5a; SEED], node_of(&own), &header, fixed(7)).unwrap();

    for place in 0..SEALED {
        let mut changed = sealed;
        changed[place] ^= 1;
        assert_eq!(reason(unseal(&changed, &own, &header)), NOT_OPENED);
    }
}

#[test]
fn two_seals_of_one_share_differ_and_show_no_byte_of_the_share() {
    let own = device(3);
    let header = [9u8; HEADER];
    let y = std::array::from_fn(|place| place as u8 + 100);
    let first = seal(&y, node_of(&own), &header, fixed(7)).unwrap();
    let second = seal(&y, node_of(&own), &header, fixed(8)).unwrap();

    assert_ne!(first, second);
    assert!(
        !first
            .windows(8)
            .any(|window| y.windows(8).any(|part| part == window))
    );
    assert_eq!(*unseal(&second, &own, &header).unwrap(), y);
}

#[test]
fn a_seal_stops_when_no_random_bytes_come_or_the_shared_secret_is_empty() {
    let failing = |_: &mut [u8; SEED]| Err(Error::RecoveryDerivation);
    let own = node_of(&device(3));
    assert!(matches!(
        seal(&[1; SEED], own, &[0; HEADER], failing),
        Err(Error::RecoveryDerivation)
    ));

    let mut low_order = [0u8; 32];
    low_order[0] = 1;
    let weak = NodeId::from_bytes(&low_order).unwrap();
    assert!(seal(&[1; SEED], weak, &[0; HEADER], fixed(7)).is_err());
    let mut sealed = seal(&[1; SEED], own, &[0; HEADER], fixed(7)).unwrap();
    sealed[..32].copy_from_slice(&low_order);
    assert_eq!(
        reason(unseal(&sealed, &device(3), &[0; HEADER])),
        NOT_OPENED
    );
}

#[test]
fn a_message_goes_to_bytes_and_back_and_gives_the_share_to_its_device() {
    let (quorum, _) = Quorum::new(2, 1, 4);
    let own = device(3);
    let message = message(&quorum, 4, &own);
    let bytes = message.to_bytes();

    let read = ShareMessage::from_bytes(&bytes).unwrap();
    assert_eq!(read, message);
    assert_eq!(read.to_bytes(), bytes);
    assert_eq!(
        (read.root_seq(), read.set(), read.node()),
        (0, 4, node_of(&own))
    );
    read.verify(&quorum.log).unwrap();
    let share = read.open(&own).unwrap();
    assert_eq!((share.set(), share.threshold(), share.x()), (4, 2, 1));
    assert_eq!(*share.y(), [0x5a; SEED]);
    assert!(!format!("{read:?}").contains(&hex(&[0x5a; 4])));
}

#[test]
fn a_message_is_refused_with_the_keys_of_the_root_machine_or_of_another_device() {
    let (quorum, _) = Quorum::new(2, 1, 1);
    let own = device(3);
    let message = message(&quorum, 1, &own);

    assert_eq!(reason(message.open(&device(4))), ANOTHER_DEVICE);
    let root_seed = SigningKey::from_bytes(&[1; 32]);
    assert_eq!(reason(message.open(&root_seed)), ANOTHER_DEVICE);
    assert_eq!(
        reason(unseal(&message.sealed, &root_seed, &message.header())),
        NOT_OPENED
    );
}

#[test]
fn a_change_of_any_byte_of_a_message_is_refused() {
    let (quorum, _) = Quorum::new(2, 1, 1);
    let own = device(3);
    let bytes = message(&quorum, 1, &own).to_bytes();

    for place in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[place] ^= 1;
        let taken = ShareMessage::from_bytes(&changed).and_then(|message| {
            message.verify(&quorum.log)?;
            message.open(&own)
        });
        assert!(taken.is_err(), "byte {place}");
    }
}

#[test]
fn a_message_signed_by_another_key_is_refused() {
    let (quorum, _) = Quorum::new(2, 1, 1);
    let own = device(3);
    let good = message(&quorum, 1, &own);
    let signed_by = |signer: &RootKey| {
        let mut forged = good.clone();
        forged.signature = signer.sign(super::CONTEXT, &forged.signed()).unwrap();
        forged
    };

    let node_key = RootKey::from_seed([4; 32]);
    assert_eq!(reason(signed_by(&node_key).verify(&quorum.log)), NOT_SIGNED);
    assert_eq!(
        reason(signed_by(&quorum.next).verify(&quorum.log)),
        NOT_SIGNED
    );

    let after = RootKey::from_seed([50; 32]);
    let rotated = quorum.log.rotate_to(&quorum.next, &after.public()).unwrap();
    assert_eq!(reason(good.verify(&rotated)), ANOTHER_ROOT_KEY);
    let mut claimed = good.clone();
    claimed.root_seq = 1;
    claimed.signature = quorum.root.sign(super::CONTEXT, &claimed.signed()).unwrap();
    assert_eq!(reason(claimed.verify(&rotated)), NOT_SIGNED);

    let stranger = RootKey::from_seed([60; 32]);
    let other = KeyLog::from(InceptionRecord::new(&stranger.public(), &after.public()));
    assert_eq!(reason(good.verify(&other)), ANOTHER_PERSON);
}

#[test]
fn bytes_that_are_not_a_message_are_refused() {
    let (quorum, _) = Quorum::new(2, 1, 1);
    let bytes = message(&quorum, 1, &device(3)).to_bytes();
    let read = |bytes: &[u8]| reason(ShareMessage::from_bytes(bytes));

    assert_eq!(read(&[]), CUT_SHORT);
    assert_eq!(read(&bytes[..bytes.len() - 1]), CUT_SHORT);
    assert_eq!(read(&[&bytes[..], &[0]].concat()), TRAILING);
    let with = |place: usize, byte: u8| {
        let mut changed = bytes.clone();
        changed[place] = byte;
        changed
    };
    assert_eq!(read(&with(0, 2)), UNKNOWN_VERSION);
    assert_eq!(read(&with(41, 1)), BAD_THRESHOLD);
    assert_eq!(read(&with(42, 0)), BAD_POSITION);
    assert_eq!(read(&with(42, PHRASE_X)), BAD_POSITION);
}

#[test]
fn a_set_is_newer_by_the_root_key_number_and_then_by_the_set_number() {
    let (quorum, _) = Quorum::new(2, 1, 1);
    let own = device(3);
    let at = |root_seq: u32, set: u32| {
        let mut message = message(&quorum, set, &own);
        message.root_seq = root_seq;
        message
    };

    assert!(at(0, 2).is_newer_than(&at(0, 1)));
    assert!(!at(0, 1).is_newer_than(&at(0, 1)));
    assert!(!at(0, 1).is_newer_than(&at(0, 2)));
    assert!(at(1, 1).is_newer_than(&at(0, 9)));
    assert!(!at(0, 9).is_newer_than(&at(1, 1)));
}

#[test]
fn pending_shares_are_private_files_that_the_root_machine_cannot_open() {
    let dir = TempDir::new("share-pending");
    let pending = dir.file("pending-shares");
    let (quorum, shares) = Quorum::new(2, 3, 1);
    let keys = [device(3), device(4), device(5)];
    let nodes: Vec<NodeId> = keys.iter().map(node_of).collect();
    let plain: Vec<[u8; SEED]> = shares.iter().map(|share| *share.y()).collect();

    seal_pending(shares, &nodes, &quorum.log, &quorum.root, &pending).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &std::path::Path| path.metadata().unwrap().permissions().mode();
        assert_eq!(mode(&pending) & 0o777, 0o700);
        assert_eq!(mode(&pending_path(&pending, nodes[0])) & 0o777, 0o600);
    }
    assert_eq!(std::fs::read_dir(&pending).unwrap().count(), 3);
    for (place, key) in keys.iter().enumerate() {
        let bytes = std::fs::read(pending_path(&pending, nodes[place])).unwrap();
        let y = &plain[place];
        assert!(
            !bytes
                .windows(8)
                .any(|window| y.windows(8).any(|part| part == window))
        );
        let message = load_pending(&pending, nodes[place]).unwrap().unwrap();
        message.verify(&quorum.log).unwrap();
        for secret in [[1u8; 32], [2; 32]] {
            let machine = SigningKey::from_bytes(&secret);
            assert!(message.open(&machine).is_err());
            assert!(unseal(&message.sealed, &machine, &message.header()).is_err());
        }
        let share = message.open(key).unwrap();
        assert_eq!((share.x(), *share.y()), (place as u8 + 1, *y));
    }

    remove_pending(&pending, nodes[1]).unwrap();
    remove_pending(&pending, nodes[1]).unwrap();
    assert!(load_pending(&pending, nodes[1]).unwrap().is_none());
    assert!(load_pending(&pending, nodes[0]).unwrap().is_some());
}

#[test]
fn shares_are_sealed_only_by_the_current_root_key_and_one_for_each_device() {
    let dir = TempDir::new("share-seal-refused");
    let pending = dir.file("pending-shares");
    let (quorum, _) = Quorum::new(2, 2, 1);
    let nodes = [node_of(&device(3)), node_of(&device(4))];
    let two = || vec![share(1, 1), share(1, 2)];
    let sealed = |shares, nodes: &[NodeId], signer: &RootKey| {
        reason(seal_pending_with(
            shares,
            nodes,
            &quorum.log,
            signer,
            &pending,
            fixed(7),
        ))
    };

    assert_eq!(sealed(two(), &nodes, &quorum.next), OTHER_SIGNER);
    assert_eq!(sealed(two(), &nodes[..1], &quorum.root), COUNT_DIFFERS);
    assert_eq!(
        sealed(two(), &[nodes[0], nodes[0]], &quorum.root),
        SAME_DEVICE
    );
    assert!(!pending.exists());
}

#[test]
fn a_file_that_holds_no_message_is_refused_and_a_missing_file_is_no_share() {
    let dir = TempDir::new("share-file");
    let path = dir.file("node.share");
    assert!(ShareMessage::load(&path).unwrap().is_none());

    std::fs::write(&path, b"broken").unwrap();
    assert_eq!(reason(ShareMessage::load(&path)), UNKNOWN_VERSION);
    std::fs::write(&path, [1u8; 40]).unwrap();
    assert_eq!(reason(ShareMessage::load(&path)), CUT_SHORT);
    std::fs::write(&path, vec![0u8; super::MAX_BYTES + 1]).unwrap();
    assert_eq!(reason(ShareMessage::load(&path)), TOO_LARGE);

    let (quorum, _) = Quorum::new(2, 1, 1);
    let message = message(&quorum, 1, &device(3));
    message.store(&path).unwrap();
    assert_eq!(ShareMessage::load(&path).unwrap(), Some(message.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    store_pending(&dir.file("pending"), &message).unwrap();
    assert_eq!(
        load_pending(&dir.file("pending"), message.node()).unwrap(),
        Some(message)
    );
}

#[test]
fn each_proper_prefix_of_a_message_is_refused() {
    let (quorum, _) = Quorum::new(2, 1, 4);
    let bytes = message(&quorum, 4, &device(3)).to_bytes();

    crate::short_input::each_proper_prefix_is_refused(&bytes, |prefix| {
        ShareMessage::from_bytes(prefix).is_err()
    });
}
