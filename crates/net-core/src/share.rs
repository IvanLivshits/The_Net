use std::{
    io,
    path::{Path, PathBuf},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::{
    domain::{SHARE_NONCE, SHARE_SEAL, hash},
    error::{Error, Result},
    fs::{create_private_dir, promote, read_limited, remove_if_present, stage},
    id::NodeId,
    person::PersonId,
    root::{RootKey, RootSignature},
    rotation::KeyLog,
    shamir::{self, PHRASE_X, SEED, Share},
};

const VERSION: u8 = 0x01;
const CONTEXT: &str = "thenet/share/v1";
const KEY: usize = 32;
const TAG: usize = 16;
const NONCE: usize = 24;
pub(crate) const SEALED: usize = KEY + SEED + TAG;
const HEADER: usize = 1 + 32 + 4 + 4 + 1 + 1 + 32;
const EXTENSION: &str = "share";

pub(crate) const MAX_BYTES: usize = 8 * 1024;

pub(crate) const CUT_SHORT: &str = "the bytes end too early";
pub(crate) const UNKNOWN_VERSION: &str = "the version is not known";
pub(crate) const NOT_A_KEY: &str = "the node id is not a key";
pub(crate) const BAD_POSITION: &str = "the position of the share is not from 1 to 254";
pub(crate) const BAD_THRESHOLD: &str = "the threshold is below 2";
pub(crate) const TRAILING: &str = "bytes follow the signature";
pub(crate) const ANOTHER_PERSON: &str = "the share is of another person";
pub(crate) const ANOTHER_ROOT_KEY: &str = "the share is not of the current root key";
pub(crate) const NOT_SIGNED: &str = "the current root key did not sign the share";
pub(crate) const ANOTHER_DEVICE: &str = "the share is for another device";
pub(crate) const NOT_OPENED: &str = "the share cannot be opened with the key of this device";
pub(crate) const NOT_SEALED: &str = "the share could not be sealed";
pub(crate) const TOO_LARGE: &str = "the file is too large";
pub(crate) const OTHER_SIGNER: &str = "the key that signs is not the current root key";
pub(crate) const COUNT_DIFFERS: &str = "the number of shares is not the number of devices";
pub(crate) const SAME_DEVICE: &str = "a device is given two times";

fn invalid(reason: &'static str) -> Error {
    Error::InvalidShare(reason)
}

fn cipher(shared: &[u8; KEY], ephemeral: &[u8; KEY], node: NodeId) -> (XChaCha20Poly1305, XNonce) {
    let mut material = Zeroizing::new([0u8; 3 * KEY]);
    material[..KEY].copy_from_slice(shared);
    material[KEY..2 * KEY].copy_from_slice(ephemeral);
    material[2 * KEY..].copy_from_slice(node.as_bytes());
    let key = Zeroizing::new(hash(SHARE_SEAL, material.as_slice()));
    let mut nonce = [0u8; NONCE];
    nonce.copy_from_slice(&hash(SHARE_NONCE, &material[KEY..])[..NONCE]);
    (XChaCha20Poly1305::new((&*key).into()), XNonce::from(nonce))
}

fn agreed(point: &VerifyingKey, scalar: &SigningKey) -> Option<Zeroizing<[u8; KEY]>> {
    let scalar = Zeroizing::new(scalar.to_scalar_bytes());
    let shared = Zeroizing::new(point.to_montgomery().mul_clamped(*scalar).to_bytes());
    let empty = shared.iter().fold(0, |all, byte| all | byte) == 0;
    (!empty).then_some(shared)
}

pub(crate) fn seal(
    y: &[u8; SEED],
    node: NodeId,
    header: &[u8],
    mut random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
) -> Result<[u8; SEALED]> {
    let mut secret = Zeroizing::new([0u8; KEY]);
    random(&mut secret)?;
    let ephemeral = SigningKey::from_bytes(&secret);
    let public = ephemeral.verifying_key().to_bytes();
    let theirs = VerifyingKey::from_bytes(node.as_bytes()).map_err(|_| invalid(NOT_A_KEY))?;
    let shared = agreed(&theirs, &ephemeral).ok_or(invalid(NOT_SEALED))?;
    let (cipher, nonce) = cipher(&shared, &public, node);
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: y,
                aad: header,
            },
        )
        .map_err(|_| invalid(NOT_SEALED))?;

    let mut bytes = [0u8; SEALED];
    bytes[..KEY].copy_from_slice(&public);
    bytes[KEY..]
        .get_mut(..sealed.len())
        .filter(|_| sealed.len() == SEED + TAG)
        .ok_or(invalid(NOT_SEALED))?
        .copy_from_slice(&sealed);
    Ok(bytes)
}

pub(crate) fn unseal(
    sealed: &[u8; SEALED],
    own: &SigningKey,
    header: &[u8],
) -> Result<Zeroizing<[u8; SEED]>> {
    let refused = || invalid(NOT_OPENED);
    let (public, body) = sealed.split_first_chunk::<KEY>().ok_or_else(refused)?;
    let theirs = VerifyingKey::from_bytes(public).map_err(|_| refused())?;
    let shared = agreed(&theirs, own).ok_or_else(refused)?;
    let node = NodeId::from_bytes(&own.verifying_key().to_bytes()).ok_or_else(refused)?;
    let (cipher, nonce) = cipher(&shared, public, node);
    let opened = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: body,
                    aad: header,
                },
            )
            .map_err(|_| refused())?,
    );
    let mut y = Zeroizing::new([0u8; SEED]);
    if opened.len() != SEED {
        return Err(refused());
    }
    y.copy_from_slice(&opened);
    Ok(y)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShareMessage {
    person: PersonId,
    root_seq: u32,
    set: u32,
    threshold: u8,
    x: u8,
    node: NodeId,
    sealed: [u8; SEALED],
    signature: RootSignature,
}

impl ShareMessage {
    pub(crate) fn seal(
        share: &Share,
        node: NodeId,
        log: &KeyLog,
        signer: &RootKey,
        random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
    ) -> Result<Self> {
        let (threshold, x) = (share.threshold(), share.x());
        checked(threshold, x)?;
        let (person, root_seq, set) = (log.person_id(), log.root_seq(), share.set());
        let header = header(person, root_seq, set, threshold, x, node);
        let sealed = seal(share.y(), node, &header, random)?;
        let signature = signer.sign(CONTEXT, &[&header[..], &sealed[..]].concat())?;
        Ok(Self {
            person,
            root_seq,
            set,
            threshold,
            x,
            node,
            sealed,
            signature,
        })
    }

    fn header(&self) -> [u8; HEADER] {
        header(
            self.person,
            self.root_seq,
            self.set,
            self.threshold,
            self.x,
            self.node,
        )
    }

    fn signed(&self) -> Vec<u8> {
        let mut bytes = self.header().to_vec();
        bytes.extend_from_slice(&self.sealed);
        bytes
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let signature = self.signature.to_canonical_bytes();
        let mut bytes = self.signed();
        bytes.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&signature);
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let short = || invalid(CUT_SHORT);
        let (version, rest) = bytes.split_first().ok_or_else(short)?;
        if *version != VERSION {
            return Err(invalid(UNKNOWN_VERSION));
        }
        let (person, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (root_seq, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let (set, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
        let ([threshold, x], rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let (node, rest) = rest.split_first_chunk::<32>().ok_or_else(short)?;
        let (sealed, rest) = rest.split_first_chunk::<SEALED>().ok_or_else(short)?;
        let (length, rest) = rest.split_first_chunk::<2>().ok_or_else(short)?;
        let (signature, rest) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*length)))
            .ok_or_else(short)?;
        if !rest.is_empty() {
            return Err(invalid(TRAILING));
        }
        checked(*threshold, *x)?;
        Ok(Self {
            person: PersonId::from_bytes(*person),
            root_seq: u32::from_be_bytes(*root_seq),
            set: u32::from_be_bytes(*set),
            threshold: *threshold,
            x: *x,
            node: NodeId::from_bytes(node).ok_or(invalid(NOT_A_KEY))?,
            sealed: *sealed,
            signature: RootSignature::from_canonical_bytes(signature)?,
        })
    }

    pub(crate) fn verify(&self, log: &KeyLog) -> Result<()> {
        if self.person != log.person_id() {
            return Err(invalid(ANOTHER_PERSON));
        }
        if self.root_seq != log.root_seq() {
            return Err(invalid(ANOTHER_ROOT_KEY));
        }
        log.current()
            .verify(CONTEXT, &self.signed(), &self.signature)
            .map_err(|_| invalid(NOT_SIGNED))
    }

    pub(crate) fn open(&self, own: &SigningKey) -> Result<Share> {
        if own.verifying_key().as_bytes() != self.node.as_bytes() {
            return Err(invalid(ANOTHER_DEVICE));
        }
        let y = unseal(&self.sealed, own, &self.header())?;
        Share::new(self.set, self.threshold, self.x, y).map_err(|_| invalid(NOT_OPENED))
    }

    pub(crate) fn is_newer_than(&self, other: &Self) -> bool {
        (self.root_seq, self.set) > (other.root_seq, other.set)
    }

    pub(crate) fn node(&self) -> NodeId {
        self.node
    }

    pub(crate) fn root_seq(&self) -> u32 {
        self.root_seq
    }

    pub(crate) fn set(&self) -> u32 {
        self.set
    }

    pub(crate) fn load(path: &Path) -> Result<Option<Self>> {
        let refused = |reason| Error::InvalidShareFile {
            path: path.to_path_buf(),
            reason,
        };
        let bytes = match read_limited(path, MAX_BYTES as u64) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(refused(TOO_LARGE)),
                    _ => Err(Error::ReadFile {
                        path: path.to_path_buf(),
                        source,
                    }),
                };
            }
        };
        match Self::from_bytes(&bytes) {
            Ok(message) => Ok(Some(message)),
            Err(Error::InvalidShare(reason)) => Err(refused(reason)),
            Err(_) => Err(refused(NOT_SIGNED)),
        }
    }

    pub(crate) fn store(&self, path: &Path) -> Result<()> {
        let written = stage(path, &self.to_bytes()).and_then(|tmp| promote(&tmp, path));
        written.map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }
}

fn header(
    person: PersonId,
    root_seq: u32,
    set: u32,
    threshold: u8,
    x: u8,
    node: NodeId,
) -> [u8; HEADER] {
    let mut bytes = [0u8; HEADER];
    bytes[0] = VERSION;
    bytes[1..33].copy_from_slice(person.as_bytes());
    bytes[33..37].copy_from_slice(&root_seq.to_be_bytes());
    bytes[37..41].copy_from_slice(&set.to_be_bytes());
    bytes[41] = threshold;
    bytes[42] = x;
    bytes[43..].copy_from_slice(node.as_bytes());
    bytes
}

fn checked(threshold: u8, x: u8) -> Result<()> {
    if threshold < 2 {
        return Err(invalid(BAD_THRESHOLD));
    }
    if x == 0 || x == PHRASE_X {
        return Err(invalid(BAD_POSITION));
    }
    Ok(())
}

pub(crate) fn pending_path(dir: &Path, node: NodeId) -> PathBuf {
    dir.join(format!("{node}.{EXTENSION}"))
}

pub(crate) fn store_pending(dir: &Path, message: &ShareMessage) -> Result<()> {
    create_private_dir(dir).map_err(|source| Error::WriteFile {
        path: dir.to_path_buf(),
        source,
    })?;
    message.store(&pending_path(dir, message.node()))
}

pub(crate) fn seal_pending_with(
    shares: Vec<Share>,
    devices: &[NodeId],
    log: &KeyLog,
    signer: &RootKey,
    dir: &Path,
    mut random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
) -> Result<()> {
    if signer.public() != *log.current() {
        return Err(invalid(OTHER_SIGNER));
    }
    if shares.len() != devices.len() {
        return Err(invalid(COUNT_DIFFERS));
    }
    let twice = |(place, node): (usize, &NodeId)| devices[..place].contains(node);
    if devices.iter().enumerate().any(twice) {
        return Err(invalid(SAME_DEVICE));
    }
    let sealed = shares
        .iter()
        .zip(devices)
        .map(|(share, node)| ShareMessage::seal(share, *node, log, signer, &mut random))
        .collect::<Result<Vec<_>>>()?;
    drop(shares);
    sealed
        .iter()
        .try_for_each(|message| store_pending(dir, message))
}

pub(crate) fn seal_pending(
    shares: Vec<Share>,
    devices: &[NodeId],
    log: &KeyLog,
    signer: &RootKey,
    dir: &Path,
) -> Result<()> {
    seal_pending_with(shares, devices, log, signer, dir, shamir::os_random)
}

pub(crate) fn load_pending(dir: &Path, node: NodeId) -> Result<Option<ShareMessage>> {
    ShareMessage::load(&pending_path(dir, node))
}

pub(crate) fn remove_pending(dir: &Path, node: NodeId) -> Result<()> {
    let path = pending_path(dir, node);
    remove_if_present(&path).map_err(|source| Error::WriteFile { path, source })
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::Path;

    use ed25519_dalek::SigningKey;

    use crate::{
        device_cert::{DeviceCert, DeviceRole},
        device_proof::DeviceProof,
        id::NodeId,
        person::InceptionRecord,
        phrase::RecoveryPhrase,
        recovery::testing::create,
        root::RootKey,
        rotation::KeyLog,
        shamir::Share,
    };

    pub(crate) const PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt abdomen";

    pub(crate) struct Quorum {
        pub(crate) root: RootKey,
        pub(crate) next: RootKey,
        pub(crate) log: KeyLog,
    }

    impl Quorum {
        pub(crate) fn new(threshold: u8, devices: usize, set: u32) -> (Self, Vec<Share>) {
            let root = RootKey::from_seed([1; 32]);
            let xs: Vec<u8> = (1..=devices as u8).collect();
            let (next, shares) = create(&phrase(), &root.public(), threshold, &xs, set);
            let log = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
            (Self { root, next, log }, shares)
        }

        pub(crate) fn proof(&self, node: NodeId) -> DeviceProof {
            let name = "laptop".parse().unwrap();
            let cert = DeviceCert::issue(
                &self.root,
                &self.log,
                node,
                DeviceRole::Full,
                name,
                1_770_000_000,
            )
            .unwrap();
            DeviceProof::new(self.log.clone(), cert)
        }
    }

    pub(crate) fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::parse(PHRASE).unwrap()
    }

    pub(crate) fn node_key(key_file: &Path) -> SigningKey {
        let bytes: [u8; 32] = std::fs::read(key_file).unwrap().try_into().unwrap();
        SigningKey::from_bytes(&bytes)
    }

    pub(crate) fn node_of(key: &SigningKey) -> NodeId {
        NodeId::from_bytes(&key.verifying_key().to_bytes()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::{
        ANOTHER_DEVICE, ANOTHER_PERSON, ANOTHER_ROOT_KEY, BAD_POSITION, BAD_THRESHOLD,
        COUNT_DIFFERS, CUT_SHORT, HEADER, NOT_OPENED, NOT_SIGNED, OTHER_SIGNER, SAME_DEVICE,
        SEALED, ShareMessage, TOO_LARGE, TRAILING, UNKNOWN_VERSION, agreed, load_pending,
        pending_path, remove_pending, seal, seal_pending, seal_pending_with, store_pending,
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

    const LIBSODIUM_SHARED: &str =
        "127830c8ed771f8f34de94eb5aeb4d6cf838623379147e35fb140e97d816f177";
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
}
