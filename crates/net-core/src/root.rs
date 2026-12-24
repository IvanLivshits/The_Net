use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    domain::frame,
    error::{Error, Result},
};

const ED25519_ID: u8 = 0x01;
const HYBRID_ID: u8 = 0x02;
const PLAIN_FORMAT: u8 = 0x01;
const SEED: usize = 32;
const ED25519_PUBLIC: usize = 32;
const ED25519_SIGNATURE: usize = 64;
const ML_DSA_PUBLIC: usize = 1952;
const ML_DSA_SIGNATURE: usize = 3309;
const FINGERPRINT: usize = 16;

/// The signature scheme of a root key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RootAlgorithm {
    /// Ed25519 alone. Stores of older versions use it.
    Ed25519,
    /// Ed25519 and ML-DSA-65 together. A signature is valid only if both parts verify.
    Ed25519MlDsa65,
}

impl RootAlgorithm {
    pub(crate) const ALL: [Self; 2] = [Self::Ed25519, Self::Ed25519MlDsa65];

    /// The byte that names this algorithm in canonical bytes.
    pub fn id(self) -> u8 {
        match self {
            Self::Ed25519 => ED25519_ID,
            Self::Ed25519MlDsa65 => HYBRID_ID,
        }
    }

    pub(crate) fn from_id(id: u8) -> Result<Self> {
        match id {
            ED25519_ID => Ok(Self::Ed25519),
            HYBRID_ID => Ok(Self::Ed25519MlDsa65),
            other => Err(Error::UnknownRootAlgorithm(other)),
        }
    }

    pub(crate) fn public_length(self) -> usize {
        match self {
            Self::Ed25519 => 1 + ED25519_PUBLIC,
            Self::Ed25519MlDsa65 => 1 + ED25519_PUBLIC + ML_DSA_PUBLIC,
        }
    }

    pub(crate) fn secret_length(self) -> usize {
        match self {
            Self::Ed25519 => 2 + SEED,
            Self::Ed25519MlDsa65 => 2 + 2 * SEED,
        }
    }
}

impl fmt::Display for RootAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ed25519 => "ed25519",
            Self::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
        })
    }
}

/// The secret root key of a person. It never goes into the network and is never printed.
pub struct RootKey(Secret);

enum Secret {
    Ed25519(SigningKey),
    Hybrid {
        ed25519: SigningKey,
        ml_dsa: Box<ml_dsa::SigningKey<MlDsa65>>,
    },
}

impl RootKey {
    /// Creates a new hybrid root key that is not stored anywhere. The seeds come from the
    /// operating system.
    pub fn generate() -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; 2 * SEED]);
        getrandom::fill(seeds.as_mut_slice()).map_err(|source| Error::Random(Box::new(source)))?;
        let (ed25519, ml_dsa) = seeds.split_at(SEED);
        hybrid(ed25519, ml_dsa)
    }

    #[cfg(test)]
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        Self(Secret::Ed25519(SigningKey::from_bytes(&seed)))
    }

    pub(crate) fn hybrid_from_seeds(ed25519: &[u8; SEED], ml_dsa: &[u8; SEED]) -> Result<Self> {
        hybrid(ed25519, ml_dsa)
    }

    #[cfg(test)]
    pub(crate) fn from_seeds(ed25519: [u8; 32], ml_dsa: [u8; 32]) -> Self {
        Self::hybrid_from_seeds(&ed25519, &ml_dsa).unwrap()
    }

    pub(crate) fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let algorithm = self.algorithm();
        let mut bytes = Zeroizing::new(Vec::with_capacity(algorithm.secret_length()));
        bytes.push(PLAIN_FORMAT);
        bytes.push(algorithm.id());
        match &self.0 {
            Secret::Ed25519(key) => bytes.extend_from_slice(key.as_bytes()),
            Secret::Hybrid { ed25519, ml_dsa } => {
                bytes.extend_from_slice(ed25519.as_bytes());
                bytes.extend_from_slice(Zeroizing::new(ml_dsa.to_seed()).as_slice());
            }
        }
        bytes
    }

    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let (format, rest) = bytes.split_first().ok_or(Error::RootSecretLength)?;
        if *format != PLAIN_FORMAT {
            return Err(Error::UnknownRootSecretFormat(*format));
        }
        let (id, seeds) = rest.split_first().ok_or(Error::RootSecretLength)?;
        let algorithm = RootAlgorithm::from_id(*id)?;
        if bytes.len() != algorithm.secret_length() {
            return Err(Error::RootSecretLength);
        }
        match algorithm {
            RootAlgorithm::Ed25519 => {
                let seed = seeds.try_into().map_err(|_| Error::RootSecretLength)?;
                Ok(Self(Secret::Ed25519(SigningKey::from_bytes(seed))))
            }
            RootAlgorithm::Ed25519MlDsa65 => {
                let (ed25519, ml_dsa) = seeds
                    .split_at_checked(SEED)
                    .ok_or(Error::RootSecretLength)?;
                hybrid(ed25519, ml_dsa)
            }
        }
    }

    /// The public half of this key.
    pub fn public(&self) -> RootPublicKey {
        match &self.0 {
            Secret::Ed25519(key) => RootPublicKey(Public::Ed25519(key.verifying_key())),
            Secret::Hybrid { ed25519, ml_dsa } => {
                let mut encoded = [0u8; ML_DSA_PUBLIC];
                encoded.copy_from_slice(ml_dsa.expanded_key().verifying_key().encode().as_slice());
                RootPublicKey(Public::Hybrid {
                    ed25519: ed25519.verifying_key(),
                    ml_dsa: encoded,
                })
            }
        }
    }

    fn algorithm(&self) -> RootAlgorithm {
        match &self.0 {
            Secret::Ed25519(_) => RootAlgorithm::Ed25519,
            Secret::Hybrid { .. } => RootAlgorithm::Ed25519MlDsa65,
        }
    }

    pub(crate) fn sign(&self, context: &str, payload: &[u8]) -> Result<RootSignature> {
        let message = Zeroizing::new(frame(context, payload)?);
        match &self.0 {
            Secret::Ed25519(key) => Ok(RootSignature(Sig::Ed25519(key.sign(&message)))),
            Secret::Hybrid { ed25519, ml_dsa } => {
                let signature = ml_dsa
                    .expanded_key()
                    .sign_deterministic(&message, &[])
                    .map_err(|_| Error::InvalidRootSignature)?;
                Ok(RootSignature(Sig::Hybrid {
                    ed25519: ed25519.sign(&message),
                    ml_dsa: signature.encode().to_vec(),
                }))
            }
        }
    }
}

fn hybrid(ed25519: &[u8], ml_dsa: &[u8]) -> Result<RootKey> {
    let ed25519 = ed25519.try_into().map_err(|_| Error::RootSecretLength)?;
    let seed = Zeroizing::new(Seed::try_from(ml_dsa).map_err(|_| Error::RootSecretLength)?);
    Ok(RootKey(Secret::Hybrid {
        ed25519: SigningKey::from_bytes(ed25519),
        ml_dsa: Box::new(ml_dsa::SigningKey::from_seed(&seed)),
    }))
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootKey")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

/// The public root key of a person.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RootPublicKey(Public);

#[derive(Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the key stays `Copy`, as it was before the hybrid"
)]
enum Public {
    Ed25519(VerifyingKey),
    Hybrid {
        ed25519: VerifyingKey,
        ml_dsa: [u8; ML_DSA_PUBLIC],
    },
}

impl RootPublicKey {
    /// The signature scheme of this key.
    pub fn algorithm(&self) -> RootAlgorithm {
        match self.0 {
            Public::Ed25519(_) => RootAlgorithm::Ed25519,
            Public::Hybrid { .. } => RootAlgorithm::Ed25519MlDsa65,
        }
    }

    /// Checks that `signature` was made by this key for `payload` under `context`.
    ///
    /// A hybrid signature is valid only if its Ed25519 part and its ML-DSA part both verify.
    pub fn verify(&self, context: &str, payload: &[u8], signature: &RootSignature) -> Result<()> {
        let message = frame(context, payload)?;
        let valid = match (&self.0, &signature.0) {
            (Public::Ed25519(key), Sig::Ed25519(signature)) => {
                key.verify_strict(&message, signature).is_ok()
            }
            (
                Public::Hybrid { ed25519, ml_dsa },
                Sig::Hybrid {
                    ed25519: classical,
                    ml_dsa: lattice,
                },
            ) => {
                ed25519.verify_strict(&message, classical).is_ok()
                    && verify_ml_dsa(ml_dsa, &message, lattice)
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// The algorithm id followed by the key. A hybrid key is its Ed25519 part and then its
    /// ML-DSA part. The layout is fixed and the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Public::Ed25519(key) => tagged(self.algorithm(), &[key.as_bytes()]),
            Public::Hybrid { ed25519, ml_dsa } => {
                tagged(self.algorithm(), &[ed25519.as_bytes(), ml_dsa])
            }
        }
    }

    pub(crate) fn write_framed(&self, bytes: &mut Vec<u8>) {
        let key = self.to_canonical_bytes();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a public root key has 33 or 1985 bytes"
        )]
        let length = key.len() as u16;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&key);
    }

    /// Reads a key from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (id, body) = bytes.split_first().ok_or(Error::InvalidRootKey)?;
        let algorithm = RootAlgorithm::from_id(*id)?;
        if bytes.len() != algorithm.public_length() {
            return Err(Error::InvalidRootKey);
        }
        let (ed25519, ml_dsa) = body
            .split_at_checked(ED25519_PUBLIC)
            .ok_or(Error::InvalidRootKey)?;
        let ed25519 = ed25519.try_into().map_err(|_| Error::InvalidRootKey)?;
        let ed25519 = VerifyingKey::from_bytes(ed25519).map_err(|_| Error::InvalidRootKey)?;
        if ed25519.is_weak() {
            return Err(Error::InvalidRootKey);
        }
        match algorithm {
            RootAlgorithm::Ed25519 => Ok(Self(Public::Ed25519(ed25519))),
            RootAlgorithm::Ed25519MlDsa65 => Ok(Self(Public::Hybrid {
                ed25519,
                ml_dsa: ml_dsa.try_into().map_err(|_| Error::InvalidRootKey)?,
            })),
        }
    }

    /// A short name of this key for a check by eye: the first 16 bytes of the SHA-256 hash of
    /// its canonical bytes. It is not an id and nothing looks a key up by it.
    pub fn fingerprint(&self) -> [u8; 16] {
        let digest = Sha256::digest(self.to_canonical_bytes());
        let mut fingerprint = [0u8; FINGERPRINT];
        #[expect(
            clippy::indexing_slicing,
            reason = "a SHA-256 digest has 32 bytes, and FINGERPRINT is 16"
        )]
        fingerprint.copy_from_slice(&digest[..FINGERPRINT]);
        fingerprint
    }
}

fn verify_ml_dsa(key: &[u8; ML_DSA_PUBLIC], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = EncodedVerifyingKey::<MlDsa65>::try_from(&key[..]) else {
        return false;
    };
    let Ok(signature) = ml_dsa::Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, &[], &signature)
}

impl fmt::Debug for RootPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut output = f.debug_struct("RootPublicKey");
        output.field("algorithm", &self.algorithm());
        match &self.0 {
            Public::Ed25519(key) => output.field("key", &hex(key.as_bytes())),
            Public::Hybrid { .. } => output.field("fingerprint", &hex(&self.fingerprint())),
        };
        output.finish()
    }
}

/// A signature made by a root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature(Sig);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sig {
    Ed25519(Signature),
    Hybrid { ed25519: Signature, ml_dsa: Vec<u8> },
}

impl RootSignature {
    /// The signature scheme of this signature.
    pub fn algorithm(&self) -> RootAlgorithm {
        match self.0 {
            Sig::Ed25519(_) => RootAlgorithm::Ed25519,
            Sig::Hybrid { .. } => RootAlgorithm::Ed25519MlDsa65,
        }
    }

    /// The algorithm id followed by the signature. A hybrid signature is its Ed25519 part and
    /// then its ML-DSA part. The layout is fixed and the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Sig::Ed25519(signature) => tagged(self.algorithm(), &[&signature.to_bytes()]),
            Sig::Hybrid { ed25519, ml_dsa } => {
                tagged(self.algorithm(), &[&ed25519.to_bytes(), ml_dsa])
            }
        }
    }

    pub(crate) fn write_framed(&self, bytes: &mut Vec<u8>) {
        let signature = self.to_canonical_bytes();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a root signature has 65 or 3374 bytes"
        )]
        let length = signature.len() as u16;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&signature);
    }

    /// Reads a signature from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (id, body) = bytes.split_first().ok_or(Error::InvalidRootSignature)?;
        let algorithm = RootAlgorithm::from_id(*id)?;
        let (ed25519, ml_dsa) = body
            .split_at_checked(ED25519_SIGNATURE)
            .ok_or(Error::InvalidRootSignature)?;
        let ed25519 = Signature::from_bytes(
            ed25519
                .try_into()
                .map_err(|_| Error::InvalidRootSignature)?,
        );
        match algorithm {
            RootAlgorithm::Ed25519 if ml_dsa.is_empty() => Ok(Self(Sig::Ed25519(ed25519))),
            RootAlgorithm::Ed25519MlDsa65 if well_formed(ml_dsa) => Ok(Self(Sig::Hybrid {
                ed25519,
                ml_dsa: ml_dsa.to_vec(),
            })),
            _ => Err(Error::InvalidRootSignature),
        }
    }
}

fn well_formed(signature: &[u8]) -> bool {
    signature.len() == ML_DSA_SIGNATURE
        && EncodedSignature::<MlDsa65>::try_from(signature)
            .is_ok_and(|encoded| ml_dsa::Signature::<MlDsa65>::decode(&encoded).is_some())
}

fn tagged(algorithm: RootAlgorithm, parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + parts.iter().map(|part| part.len()).sum::<usize>());
    bytes.push(algorithm.id());
    for part in parts {
        bytes.extend_from_slice(part);
    }
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests;
