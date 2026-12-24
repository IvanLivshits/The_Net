use std::ops::RangeInclusive;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    passphrase::Passphrase,
    root::{RootAlgorithm, RootKey, RootPublicKey},
};

pub(crate) const FORMAT: u8 = 0x02;
const ARGON2ID: u8 = 0x01;
const SALT: usize = 16;
const NONCE: usize = 24;
const TAG: usize = 16;
const KEY: usize = 32;
const PUBLIC_AT: usize = 11 + SALT + NONCE;
const MIB: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cost {
    memory_kib: u32,
    passes: u32,
    lanes: u8,
}

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    cost: Cost,
    memory_kib: RangeInclusive<u32>,
    passes: RangeInclusive<u32>,
    lanes: RangeInclusive<u8>,
}

impl Policy {
    pub(crate) fn standard() -> Self {
        Self {
            cost: Cost {
                memory_kib: 64 * MIB,
                passes: 3,
                lanes: 1,
            },
            memory_kib: 19 * MIB..=1024 * MIB,
            passes: 1..=10,
            lanes: 1..=4,
        }
    }

    #[cfg(test)]
    pub(crate) fn cheap() -> Self {
        Self {
            cost: Cost {
                memory_kib: 16,
                passes: 2,
                lanes: 1,
            },
            memory_kib: 8..=1024 * MIB,
            ..Self::standard()
        }
    }

    fn accepts(&self, cost: Cost) -> bool {
        self.memory_kib.contains(&cost.memory_kib)
            && self.passes.contains(&cost.passes)
            && self.lanes.contains(&cost.lanes)
    }
}

pub(crate) const SEALING: usize = 10 + SALT + NONCE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sealing {
    cost: Cost,
    salt: [u8; SALT],
    nonce: [u8; NONCE],
}

impl Sealing {
    pub(crate) fn fresh(policy: &Policy) -> Result<Self> {
        let mut salt = [0u8; SALT];
        let mut nonce = [0u8; NONCE];
        for bytes in [&mut salt[..], &mut nonce[..]] {
            getrandom::fill(bytes).map_err(|source| Error::Random(Box::new(source)))?;
        }
        Ok(Self {
            cost: policy.cost,
            salt,
            nonce,
        })
    }

    #[cfg(test)]
    pub(crate) fn fixed(policy: &Policy, salt: [u8; SALT], nonce: [u8; NONCE]) -> Self {
        Self {
            cost: policy.cost,
            salt,
            nonce,
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; SEALING] {
        let mut bytes = [0u8; SEALING];
        bytes[0] = ARGON2ID;
        bytes[1..5].copy_from_slice(&self.cost.memory_kib.to_be_bytes());
        bytes[5..9].copy_from_slice(&self.cost.passes.to_be_bytes());
        bytes[9] = self.cost.lanes;
        bytes[10..10 + SALT].copy_from_slice(&self.salt);
        bytes[10 + SALT..].copy_from_slice(&self.nonce);
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8; SEALING], policy: &Policy) -> Option<Self> {
        let [kdf, m0, m1, m2, m3, t0, t1, t2, t3, lanes, random @ ..] = bytes;
        let (salt, nonce) = random.split_at_checked(SALT)?;
        let cost = Cost {
            memory_kib: u32::from_be_bytes([*m0, *m1, *m2, *m3]),
            passes: u32::from_be_bytes([*t0, *t1, *t2, *t3]),
            lanes: *lanes,
        };
        if *kdf != ARGON2ID || !policy.accepts(cost) {
            return None;
        }
        Some(Self {
            cost,
            salt: salt.try_into().ok()?,
            nonce: nonce.try_into().ok()?,
        })
    }

    pub(crate) fn seal(
        self,
        passphrase: &Passphrase,
        secret: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        cipher(passphrase, self.cost, &self.salt)?
            .encrypt(&XNonce::from(self.nonce), Payload { msg: secret, aad })
            .map_err(|_| Error::InvalidEncryptedRoot("the key could not be encrypted"))
    }

    pub(crate) fn open(
        self,
        passphrase: &Passphrase,
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        cipher(passphrase, self.cost, &self.salt)?
            .decrypt(&XNonce::from(self.nonce), Payload { msg: sealed, aad })
            .map(Zeroizing::new)
            .map_err(|_| Error::WrongPassphrase)
    }
}

pub(crate) fn seal(key: &RootKey, passphrase: &Passphrase, policy: &Policy) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT];
    let mut nonce = [0u8; NONCE];
    for bytes in [&mut salt[..], &mut nonce[..]] {
        getrandom::fill(bytes).map_err(|source| Error::Random(Box::new(source)))?;
    }
    seal_with(key, passphrase, policy.cost, &salt, &nonce)
}

fn seal_with(
    key: &RootKey,
    passphrase: &Passphrase,
    cost: Cost,
    salt: &[u8; SALT],
    nonce: &[u8; NONCE],
) -> Result<Vec<u8>> {
    let public = key.public();
    let mut bytes = Vec::with_capacity(length(public.algorithm()));
    bytes.push(FORMAT);
    bytes.push(ARGON2ID);
    bytes.extend_from_slice(&cost.memory_kib.to_be_bytes());
    bytes.extend_from_slice(&cost.passes.to_be_bytes());
    bytes.push(cost.lanes);
    bytes.extend_from_slice(salt);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&public.to_canonical_bytes());

    let secret = key.to_secret_bytes();
    let sealed = cipher(passphrase, cost, salt)?
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: &secret,
                aad: &bytes,
            },
        )
        .map_err(|_| Error::InvalidEncryptedRoot("the key could not be encrypted"))?;
    bytes.extend_from_slice(&sealed);
    Ok(bytes)
}

pub(crate) fn public(bytes: &[u8]) -> Result<RootPublicKey> {
    Ok(parse(bytes)?.public)
}

pub(crate) fn open(bytes: &[u8], passphrase: &Passphrase, policy: &Policy) -> Result<RootKey> {
    let file = parse(bytes)?;
    if !policy.accepts(file.cost) {
        return Err(Error::InvalidEncryptedRoot(
            "the cost of the passphrase hash is out of range",
        ));
    }

    let secret = cipher(passphrase, file.cost, file.salt)?
        .decrypt(
            &XNonce::from(*file.nonce),
            Payload {
                msg: file.sealed,
                aad: file.header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::WrongPassphrase)?;

    let key = RootKey::from_secret_bytes(&secret)?;
    if key.public() != file.public {
        return Err(Error::InvalidEncryptedRoot(
            "the secret key does not match the public key of the file",
        ));
    }
    Ok(key)
}

struct File<'a> {
    cost: Cost,
    salt: &'a [u8; SALT],
    nonce: &'a [u8; NONCE],
    public: RootPublicKey,
    header: &'a [u8],
    sealed: &'a [u8],
}

fn length(algorithm: RootAlgorithm) -> usize {
    PUBLIC_AT + algorithm.public_length() + algorithm.secret_length() + TAG
}

fn parse(bytes: &[u8]) -> Result<File<'_>> {
    let wrong_length = || Error::InvalidEncryptedRoot("the file has the wrong length");
    let (fixed, rest) = bytes.split_at_checked(PUBLIC_AT).ok_or_else(wrong_length)?;
    let [
        format,
        kdf,
        m0,
        m1,
        m2,
        m3,
        t0,
        t1,
        t2,
        t3,
        lanes,
        random @ ..,
    ] = fixed
    else {
        return Err(wrong_length());
    };
    if *format != FORMAT {
        return Err(Error::UnknownRootSecretFormat(*format));
    }
    if *kdf != ARGON2ID {
        return Err(Error::InvalidEncryptedRoot(
            "the passphrase hash is not Argon2id",
        ));
    }
    let (salt, nonce) = random.split_at_checked(SALT).ok_or_else(wrong_length)?;
    let (Ok(salt), Ok(nonce)) = (salt.try_into(), nonce.try_into()) else {
        return Err(wrong_length());
    };

    let algorithm = RootAlgorithm::from_id(*rest.first().ok_or_else(wrong_length)?)?;
    if bytes.len() != length(algorithm) {
        return Err(wrong_length());
    }
    let (header, sealed) = bytes
        .split_at_checked(PUBLIC_AT + algorithm.public_length())
        .ok_or_else(wrong_length)?;
    let public = header.get(PUBLIC_AT..).ok_or_else(wrong_length)?;

    Ok(File {
        cost: Cost {
            memory_kib: u32::from_be_bytes([*m0, *m1, *m2, *m3]),
            passes: u32::from_be_bytes([*t0, *t1, *t2, *t3]),
            lanes: *lanes,
        },
        salt,
        nonce,
        public: RootPublicKey::from_canonical_bytes(public)?,
        header,
        sealed,
    })
}

fn cipher(passphrase: &Passphrase, cost: Cost, salt: &[u8; SALT]) -> Result<XChaCha20Poly1305> {
    let invalid = Error::InvalidEncryptedRoot("the passphrase could not be hashed");
    let Ok(params) = Params::new(cost.memory_kib, cost.passes, cost.lanes.into(), Some(KEY)) else {
        return Err(invalid);
    };

    let mut key = Zeroizing::new([0u8; KEY]);
    if Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut_slice())
        .is_err()
    {
        return Err(invalid);
    }
    XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| invalid)
}

#[cfg(test)]
mod tests;
