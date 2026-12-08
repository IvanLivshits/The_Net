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
                let (ed25519, ml_dsa) = seeds.split_at(SEED);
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

    /// Reads a key from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (id, body) = bytes.split_first().ok_or(Error::InvalidRootKey)?;
        let algorithm = RootAlgorithm::from_id(*id)?;
        if bytes.len() != algorithm.public_length() {
            return Err(Error::InvalidRootKey);
        }
        let (ed25519, ml_dsa) = body.split_at(ED25519_PUBLIC);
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
mod tests {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use ml_dsa::MlDsa65;
    use sha2::{Digest, Sha256};
    use zeroize::ZeroizeOnDrop;

    use super::{
        ED25519_PUBLIC, ED25519_SIGNATURE, ML_DSA_PUBLIC, ML_DSA_SIGNATURE, RootAlgorithm, RootKey,
        RootPublicKey, RootSignature, Secret, hex,
    };
    use crate::error::Error;

    const CONTEXT: &str = "thenet/test/v1";

    fn secret_bytes(key: &RootKey) -> [u8; 32] {
        match &key.0 {
            Secret::Ed25519(key) => key.to_bytes(),
            Secret::Hybrid { ed25519, .. } => ed25519.to_bytes(),
        }
    }

    #[test]
    fn a_signature_verifies_with_its_key_context_and_payload() {
        let key = RootKey::generate().unwrap();

        let signature = key.sign(CONTEXT, b"payload").unwrap();

        key.public()
            .verify(CONTEXT, b"payload", &signature)
            .unwrap();
    }

    #[test]
    fn verify_fails_for_another_context() {
        let key = RootKey::generate().unwrap();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        let error = key
            .public()
            .verify("thenet/other/v1", b"payload", &signature)
            .unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn verify_fails_for_a_changed_payload() {
        let key = RootKey::generate().unwrap();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        let error = key
            .public()
            .verify(CONTEXT, b"paylOad", &signature)
            .unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn verify_fails_for_another_key() {
        let signature = RootKey::generate()
            .unwrap()
            .sign(CONTEXT, b"payload")
            .unwrap();

        let error = RootKey::generate()
            .unwrap()
            .public()
            .verify(CONTEXT, b"payload", &signature)
            .unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn verify_fails_when_any_signature_byte_changes() {
        let key = RootKey::from_seed([7; 32]);
        let bytes = key.sign(CONTEXT, b"payload").unwrap().to_canonical_bytes();

        for index in 1..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;
            let signature = RootSignature::from_canonical_bytes(&changed).unwrap();

            let error = key
                .public()
                .verify(CONTEXT, b"payload", &signature)
                .unwrap_err();

            assert!(
                matches!(error, Error::BadSignature),
                "byte {index}: {error}"
            );
        }
    }

    #[test]
    fn the_border_between_context_and_payload_is_signed() {
        let key = RootKey::generate().unwrap();
        let signature = key.sign("ab", b"c").unwrap();

        key.public().verify("ab", b"c", &signature).unwrap();
        let error = key.public().verify("a", b"bc", &signature).unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn an_empty_context_is_rejected() {
        let key = RootKey::generate().unwrap();

        let error = key.sign("", b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn a_context_that_is_not_ascii_is_rejected() {
        let key = RootKey::generate().unwrap();

        let error = key.sign("thenet/тест/v1", b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn a_context_longer_than_255_bytes_is_rejected() {
        let key = RootKey::generate().unwrap();

        let error = key.sign(&"c".repeat(256), b"payload").unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn verify_rejects_a_bad_context_before_it_checks_the_signature() {
        let key = RootKey::generate().unwrap();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        let error = key.public().verify("", b"payload", &signature).unwrap_err();

        assert!(matches!(error, Error::InvalidContext), "{error}");
    }

    #[test]
    fn the_algorithm_id_of_ed25519_is_one() {
        assert_eq!(RootAlgorithm::Ed25519.id(), 0x01);
        assert_eq!(
            RootAlgorithm::from_id(0x01).unwrap(),
            RootAlgorithm::Ed25519
        );
    }

    #[test]
    fn key_and_signature_name_their_algorithm() {
        for (key, algorithm) in [
            (RootKey::from_seed([7; 32]), RootAlgorithm::Ed25519),
            (RootKey::generate().unwrap(), RootAlgorithm::Ed25519MlDsa65),
        ] {
            let signature = key.sign(CONTEXT, b"payload").unwrap();

            assert_eq!(key.public().algorithm(), algorithm);
            assert_eq!(signature.algorithm(), algorithm);
        }
    }

    #[test]
    fn public_key_bytes_are_the_algorithm_id_and_the_32_byte_key() {
        let key = RootKey::from_seed([7; 32]);
        let dalek = SigningKey::from_bytes(&secret_bytes(&key)).verifying_key();

        let bytes = key.public().to_canonical_bytes();

        assert_eq!(bytes.len(), 33);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1..], dalek.to_bytes());
    }

    #[test]
    fn public_key_bytes_round_trip() {
        let public = RootKey::generate().unwrap().public();

        let read = RootPublicKey::from_canonical_bytes(&public.to_canonical_bytes()).unwrap();

        assert_eq!(read, public);
        assert_eq!(read.to_canonical_bytes(), public.to_canonical_bytes());
    }

    #[test]
    fn a_key_read_from_bytes_verifies_signatures() {
        let key = RootKey::generate().unwrap();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        let read = RootPublicKey::from_canonical_bytes(&key.public().to_canonical_bytes()).unwrap();

        read.verify(CONTEXT, b"payload", &signature).unwrap();
    }

    #[test]
    fn public_key_bytes_with_an_unknown_algorithm_id_are_rejected() {
        let mut bytes = RootKey::generate().unwrap().public().to_canonical_bytes();
        bytes[0] = 0x03;

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x03)),
            "{error}"
        );
    }

    #[test]
    fn public_key_bytes_of_the_wrong_length_are_rejected() {
        let bytes = RootKey::from_seed([7; 32]).public().to_canonical_bytes();
        let mut long = bytes.clone();
        long.push(0);

        for wrong in [&[][..], &bytes[..1], &bytes[..32], &long[..]] {
            let error = RootPublicKey::from_canonical_bytes(wrong).unwrap_err();

            assert!(matches!(error, Error::InvalidRootKey), "{error}");
        }
    }

    #[test]
    fn public_key_bytes_that_are_not_a_curve_point_are_rejected() {
        let mut bytes = vec![0x01];
        bytes.extend_from_slice(&[0x02; 32]);

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn public_key_bytes_of_a_weak_key_are_rejected() {
        let mut bytes = vec![0x01, 0x01];
        bytes.extend_from_slice(&[0x00; 31]);
        let point: [u8; 32] = bytes[1..].try_into().unwrap();
        assert!(VerifyingKey::from_bytes(&point).unwrap().is_weak());

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn signature_bytes_are_the_algorithm_id_and_the_64_byte_signature() {
        let bytes = RootKey::from_seed([7; 32])
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();

        assert_eq!(bytes.len(), 65);
        assert_eq!(bytes[0], 0x01);
    }

    #[test]
    fn signature_bytes_round_trip() {
        let signature = RootKey::generate()
            .unwrap()
            .sign(CONTEXT, b"payload")
            .unwrap();

        let read = RootSignature::from_canonical_bytes(&signature.to_canonical_bytes()).unwrap();

        assert_eq!(read, signature);
    }

    #[test]
    fn signature_bytes_with_an_unknown_algorithm_id_are_rejected() {
        let mut bytes = RootKey::generate()
            .unwrap()
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        bytes[0] = 0x7f;

        let error = RootSignature::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x7f)),
            "{error}"
        );
    }

    #[test]
    fn signature_bytes_of_the_wrong_length_are_rejected() {
        let bytes = RootKey::from_seed([7; 32])
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        let mut long = bytes.clone();
        long.push(0);

        for wrong in [&[][..], &bytes[..1], &bytes[..64], &long[..]] {
            let error = RootSignature::from_canonical_bytes(wrong).unwrap_err();

            assert!(matches!(error, Error::InvalidRootSignature), "{error}");
        }
    }

    #[test]
    fn secret_bytes_are_the_format_the_algorithm_id_and_the_seed() {
        let key = RootKey::from_seed([7; 32]);

        let bytes = key.to_secret_bytes();

        assert_eq!(bytes.len(), 34);
        assert_eq!(bytes[..2], [0x01, 0x01]);
        assert_eq!(bytes[2..], [7; 32]);
    }

    #[test]
    fn secret_bytes_round_trip() {
        let key = RootKey::generate().unwrap();

        let read = RootKey::from_secret_bytes(&key.to_secret_bytes()).unwrap();

        assert_eq!(read.public(), key.public());
        assert_eq!(secret_bytes(&read), secret_bytes(&key));
    }

    #[test]
    fn secret_bytes_with_an_unknown_format_are_rejected() {
        let mut bytes = RootKey::from_seed([7; 32]).to_secret_bytes();
        bytes[0] = 0x02;

        let error = RootKey::from_secret_bytes(&bytes).err().unwrap();

        assert!(
            matches!(error, Error::UnknownRootSecretFormat(0x02)),
            "{error}"
        );
    }

    #[test]
    fn secret_bytes_with_an_unknown_algorithm_are_rejected() {
        let mut bytes = RootKey::from_seed([7; 32]).to_secret_bytes();
        bytes[1] = 0x03;

        let error = RootKey::from_secret_bytes(&bytes).err().unwrap();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x03)),
            "{error}"
        );
    }

    #[test]
    fn secret_bytes_of_the_wrong_length_are_rejected() {
        let bytes = RootKey::from_seed([7; 32]).to_secret_bytes();
        let mut long = bytes.to_vec();
        long.push(0);

        for wrong in [&[][..], &bytes[..1], &bytes[..2], &bytes[..33], &long[..]] {
            let error = RootKey::from_secret_bytes(wrong).err().unwrap();

            assert!(matches!(error, Error::RootSecretLength), "{error}");
        }
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(
            RootKey::generate().unwrap().public(),
            RootKey::generate().unwrap().public()
        );
    }

    #[test]
    fn public_is_the_public_half_of_the_secret() {
        let key = RootKey::from_seed([7; 32]);
        let dalek = SigningKey::from_bytes(&secret_bytes(&key)).verifying_key();

        assert_eq!(key.public().to_canonical_bytes()[1..], dalek.to_bytes());
    }

    #[test]
    fn debug_output_shows_the_public_key_and_not_the_secret() {
        let key = RootKey::from_seed([7; 32]);
        let public = hex(&key.public().to_canonical_bytes()[1..]);
        let secret = hex(&secret_bytes(&key));

        let text = format!("{key:?}");

        assert!(text.contains(&public), "{text}");
        assert!(text.contains("Ed25519"), "{text}");
        assert!(!text.contains(&secret));
    }

    const GOLDEN_PUBLIC_SHA256: &str =
        "1b07650ba0e1fd33f164cd8e9c9da4011395017d640e2d669f48238b8e47a90b";

    fn hybrid() -> RootKey {
        RootKey::from_seeds([1; 32], [2; 32])
    }

    fn other() -> RootKey {
        RootKey::from_seeds([3; 32], [4; 32])
    }

    fn rejected(public: &RootPublicKey, signature: &[u8]) {
        let signature = RootSignature::from_canonical_bytes(signature).unwrap();

        let error = public.verify(CONTEXT, b"payload", &signature).unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn an_ed25519_key_of_an_older_store_still_signs_and_verifies() {
        let key =
            RootKey::from_secret_bytes(&RootKey::from_seed([7; 32]).to_secret_bytes()).unwrap();

        let signature = key.sign(CONTEXT, b"payload").unwrap();

        assert_eq!(signature.algorithm(), RootAlgorithm::Ed25519);
        key.public()
            .verify(CONTEXT, b"payload", &signature)
            .unwrap();
    }

    #[test]
    fn a_new_key_is_a_hybrid_key() {
        let key = RootKey::generate().unwrap();

        assert_eq!(key.public().algorithm(), RootAlgorithm::Ed25519MlDsa65);
        assert_eq!(key.to_secret_bytes().len(), 66);
    }

    #[test]
    fn the_algorithm_id_of_the_hybrid_is_two() {
        assert_eq!(RootAlgorithm::Ed25519MlDsa65.id(), 0x02);
        assert_eq!(
            RootAlgorithm::from_id(0x02).unwrap(),
            RootAlgorithm::Ed25519MlDsa65
        );
    }

    #[test]
    fn every_algorithm_is_listed_and_reads_back_from_its_id() {
        assert_eq!(
            RootAlgorithm::ALL,
            [RootAlgorithm::Ed25519, RootAlgorithm::Ed25519MlDsa65]
        );
        for algorithm in RootAlgorithm::ALL {
            assert_eq!(RootAlgorithm::from_id(algorithm.id()).unwrap(), algorithm);
        }
    }

    #[test]
    fn the_lengths_follow_the_algorithm() {
        assert_eq!(RootAlgorithm::Ed25519.public_length(), 33);
        assert_eq!(RootAlgorithm::Ed25519.secret_length(), 34);
        assert_eq!(RootAlgorithm::Ed25519MlDsa65.public_length(), 1985);
        assert_eq!(RootAlgorithm::Ed25519MlDsa65.secret_length(), 66);
    }

    #[test]
    fn an_algorithm_is_shown_by_its_name() {
        assert_eq!(RootAlgorithm::Ed25519.to_string(), "ed25519");
        assert_eq!(
            RootAlgorithm::Ed25519MlDsa65.to_string(),
            "ed25519+ml-dsa-65"
        );
    }

    #[test]
    fn a_hybrid_signature_verifies_with_its_key() {
        let key = hybrid();

        let signature = key.sign(CONTEXT, b"payload").unwrap();

        key.public()
            .verify(CONTEXT, b"payload", &signature)
            .unwrap();
        let read = RootSignature::from_canonical_bytes(&signature.to_canonical_bytes()).unwrap();
        assert_eq!(read, signature);
        RootPublicKey::from_canonical_bytes(&key.public().to_canonical_bytes())
            .unwrap()
            .verify(CONTEXT, b"payload", &read)
            .unwrap();
    }

    #[test]
    fn a_hybrid_signature_fails_for_a_changed_payload_or_context() {
        let key = hybrid();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        for (context, payload) in [(CONTEXT, &b"paylOad"[..]), ("thenet/other/v1", b"payload")] {
            let error = key
                .public()
                .verify(context, payload, &signature)
                .unwrap_err();

            assert!(matches!(error, Error::BadSignature), "{error}");
        }
    }

    #[test]
    fn hybrid_public_key_bytes_are_the_id_the_ed25519_key_and_the_ml_dsa_key() {
        let bytes = hybrid().public().to_canonical_bytes();
        let ed25519 = RootKey::from_seed([1; 32]).public().to_canonical_bytes();

        assert_eq!(bytes.len(), 1 + ED25519_PUBLIC + ML_DSA_PUBLIC);
        assert_eq!(bytes.len(), 1985);
        assert_eq!(bytes[0], 0x02);
        assert_eq!(bytes[1..33], ed25519[1..]);
    }

    #[test]
    fn hybrid_signature_bytes_are_the_id_the_ed25519_part_and_the_ml_dsa_part() {
        let bytes = hybrid()
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        let ed25519 = RootKey::from_seed([1; 32])
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();

        assert_eq!(bytes.len(), 1 + ED25519_SIGNATURE + ML_DSA_SIGNATURE);
        assert_eq!(bytes.len(), 3374);
        assert_eq!(bytes[0], 0x02);
        assert_eq!(bytes[1..65], ed25519[1..]);
    }

    #[test]
    fn the_public_key_of_fixed_seeds_never_changes() {
        let bytes = hybrid().public().to_canonical_bytes();

        assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_PUBLIC_SHA256);
    }

    #[test]
    fn a_hybrid_signature_is_the_same_each_time() {
        let key = hybrid();

        assert_eq!(
            key.sign(CONTEXT, b"payload").unwrap(),
            key.sign(CONTEXT, b"payload").unwrap()
        );
    }

    #[test]
    fn a_hybrid_signature_with_a_broken_ed25519_part_fails() {
        let key = hybrid();
        let bytes = key.sign(CONTEXT, b"payload").unwrap().to_canonical_bytes();

        for index in [1, 32, 33, 64] {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            rejected(&key.public(), &changed);
        }
    }

    #[test]
    fn a_hybrid_signature_with_a_broken_ml_dsa_part_fails() {
        let key = hybrid();
        let bytes = key.sign(CONTEXT, b"payload").unwrap().to_canonical_bytes();

        for index in [65, 100, 112] {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            rejected(&key.public(), &changed);
        }
    }

    #[test]
    fn a_hybrid_signature_with_parts_of_two_keys_fails() {
        let key = hybrid();
        let own = key.sign(CONTEXT, b"payload").unwrap().to_canonical_bytes();
        let foreign = other()
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        let ed25519_is_foreign = [&own[..1], &foreign[1..65], &own[65..]].concat();
        let ml_dsa_is_foreign = [&own[..65], &foreign[65..]].concat();

        rejected(&key.public(), &ed25519_is_foreign);
        rejected(&key.public(), &ml_dsa_is_foreign);
        rejected(&other().public(), &ed25519_is_foreign);
        rejected(&other().public(), &ml_dsa_is_foreign);
    }

    #[test]
    fn a_hybrid_public_key_with_parts_of_two_keys_verifies_nothing() {
        let key = hybrid();
        let own = key.public().to_canonical_bytes();
        let foreign = other().public().to_canonical_bytes();
        let signature = key.sign(CONTEXT, b"payload").unwrap().to_canonical_bytes();

        for mixed in [
            [&own[..33], &foreign[33..]].concat(),
            [&own[..1], &foreign[1..33], &own[33..]].concat(),
        ] {
            let public = RootPublicKey::from_canonical_bytes(&mixed).unwrap();

            rejected(&public, &signature);
        }
    }

    #[test]
    fn a_signature_of_one_algorithm_fails_for_a_key_of_the_other() {
        let classical = RootKey::from_seed([1; 32]);
        let key = hybrid();

        let error = key
            .public()
            .verify(
                CONTEXT,
                b"payload",
                &classical.sign(CONTEXT, b"payload").unwrap(),
            )
            .unwrap_err();
        assert!(matches!(error, Error::BadSignature), "{error}");

        let error = classical
            .public()
            .verify(CONTEXT, b"payload", &key.sign(CONTEXT, b"payload").unwrap())
            .unwrap_err();
        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn hybrid_public_key_bytes_of_the_wrong_length_are_rejected() {
        let bytes = hybrid().public().to_canonical_bytes();
        let mut long = bytes.clone();
        long.push(0);

        for wrong in [&bytes[..1], &bytes[..33], &bytes[..1984], &long[..]] {
            let error = RootPublicKey::from_canonical_bytes(wrong).unwrap_err();

            assert!(matches!(error, Error::InvalidRootKey), "{error}");
        }
    }

    #[test]
    fn an_ed25519_key_under_the_hybrid_id_is_rejected() {
        let mut bytes = RootKey::from_seed([1; 32]).public().to_canonical_bytes();
        bytes[0] = 0x02;

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn a_hybrid_public_key_with_a_weak_ed25519_part_is_rejected() {
        let mut bytes = hybrid().public().to_canonical_bytes();
        bytes[1] = 0x01;
        bytes[2..33].fill(0x00);

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootKey), "{error}");
    }

    #[test]
    fn hybrid_signature_bytes_of_the_wrong_length_are_rejected() {
        let bytes = hybrid()
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        let mut long = bytes.clone();
        long.push(0);
        let mut classical = bytes[..65].to_vec();
        classical[0] = 0x01;

        for wrong in [&bytes[..64], &bytes[..65], &bytes[..3373], &long[..]] {
            let error = RootSignature::from_canonical_bytes(wrong).unwrap_err();

            assert!(matches!(error, Error::InvalidRootSignature), "{error}");
        }
        RootSignature::from_canonical_bytes(&classical).unwrap();
    }

    #[test]
    fn a_hybrid_signature_with_a_broken_structure_is_rejected() {
        let mut bytes = hybrid()
            .sign(CONTEXT, b"payload")
            .unwrap()
            .to_canonical_bytes();
        let last = bytes.len() - 1;
        bytes[last] = 0xff;

        let error = RootSignature::from_canonical_bytes(&bytes).unwrap_err();

        assert!(matches!(error, Error::InvalidRootSignature), "{error}");
    }

    #[test]
    fn hybrid_secret_bytes_are_the_format_the_id_and_the_two_seeds() {
        let bytes = hybrid().to_secret_bytes();

        assert_eq!(bytes.len(), 66);
        assert_eq!(bytes[..2], [0x01, 0x02]);
        assert_eq!(bytes[2..34], [1; 32]);
        assert_eq!(bytes[34..], [2; 32]);
    }

    #[test]
    fn hybrid_secret_bytes_round_trip() {
        let key = RootKey::generate().unwrap();

        let read = RootKey::from_secret_bytes(&key.to_secret_bytes()).unwrap();

        assert_eq!(read.public(), key.public());
        assert_eq!(read.to_secret_bytes(), key.to_secret_bytes());
    }

    #[test]
    fn hybrid_secret_bytes_of_the_wrong_length_are_rejected() {
        let bytes = hybrid().to_secret_bytes();
        let mut long = bytes.to_vec();
        long.push(0);

        for wrong in [&bytes[..2], &bytes[..34], &bytes[..65], &long[..]] {
            let error = RootKey::from_secret_bytes(wrong).err().unwrap();

            assert!(matches!(error, Error::RootSecretLength), "{error}");
        }
    }

    #[test]
    fn the_two_seeds_are_not_interchangeable() {
        assert_ne!(
            RootKey::from_seeds([1; 32], [2; 32]).public(),
            RootKey::from_seeds([2; 32], [1; 32]).public()
        );
    }

    #[test]
    fn the_fingerprint_is_the_first_16_bytes_of_the_hash_of_the_canonical_bytes() {
        for key in [RootKey::from_seed([1; 32]), hybrid()] {
            let public = key.public();

            assert_eq!(
                public.fingerprint(),
                Sha256::digest(public.to_canonical_bytes())[..16]
            );
        }
        assert_ne!(
            hybrid().public().fingerprint(),
            other().public().fingerprint()
        );
    }

    #[test]
    fn debug_output_of_a_hybrid_key_shows_the_fingerprint_and_no_secret() {
        let key = hybrid();
        let fingerprint = hex(&key.public().fingerprint());

        let text = format!("{key:?}");

        assert_eq!(
            text,
            format!(
                "RootKey {{ public: RootPublicKey {{ algorithm: Ed25519MlDsa65, fingerprint: {fingerprint:?} }}, .. }}"
            )
        );
        assert!(!text.contains(&hex(&[1; 32])));
        assert!(!text.contains(&hex(&[2; 32])));
    }

    #[test]
    fn hex_writes_two_lowercase_digits_per_byte() {
        assert_eq!(hex(&[0x00, 0x0a, 0xff]), "000aff");
    }

    #[test]
    fn the_secret_is_zeroized_on_drop() {
        fn zeroized_on_drop<T: ZeroizeOnDrop>() {}

        zeroized_on_drop::<SigningKey>();
        zeroized_on_drop::<ml_dsa::SigningKey<MlDsa65>>();
    }
}
