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
    #[expect(
        clippy::indexing_slicing,
        reason = "the array has 3 * KEY bytes, and the ranges split it at KEY and at 2 * KEY"
    )]
    {
        material[..KEY].copy_from_slice(shared);
        material[KEY..2 * KEY].copy_from_slice(ephemeral);
        material[2 * KEY..].copy_from_slice(node.as_bytes());
    }
    let key = Zeroizing::new(hash(SHARE_SEAL, material.as_slice()));
    let mut nonce = [0u8; NONCE];
    #[expect(
        clippy::indexing_slicing,
        reason = "the array has 3 * KEY bytes, and a hash has 32 bytes, more than NONCE"
    )]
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
        let mut bytes = self.signed();
        self.signature.write_framed(&mut bytes);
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
    let twice =
        |(place, node): (usize, &NodeId)| devices.iter().take(place).any(|other| other == node);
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
mod tests;
