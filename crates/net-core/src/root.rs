use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::{
    domain::frame,
    error::{Error, Result},
};

const ED25519_ID: u8 = 0x01;
const PLAIN_FORMAT: u8 = 0x01;
const SECRET_LENGTH: usize = 34;

/// The signature scheme of a root key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RootAlgorithm {
    /// Ed25519 alone.
    Ed25519,
}

impl RootAlgorithm {
    /// The byte that names this algorithm in canonical bytes.
    pub fn id(self) -> u8 {
        match self {
            Self::Ed25519 => ED25519_ID,
        }
    }

    fn from_id(id: u8) -> Result<Self> {
        match id {
            ED25519_ID => Ok(Self::Ed25519),
            other => Err(Error::UnknownRootAlgorithm(other)),
        }
    }
}

/// The secret root key of a person. It never goes into the network and is never printed.
pub struct RootKey(Secret);

enum Secret {
    Ed25519(SigningKey),
}

impl RootKey {
    /// Creates a new root key that is not stored anywhere. The seed comes from the operating system.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|source| Error::Random(Box::new(source)))?;
        Ok(Self(Secret::Ed25519(SigningKey::from_bytes(&seed))))
    }

    #[cfg(test)]
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        Self(Secret::Ed25519(SigningKey::from_bytes(&seed)))
    }

    pub(crate) fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SECRET_LENGTH));
        bytes.push(PLAIN_FORMAT);
        match &self.0 {
            Secret::Ed25519(key) => {
                bytes.push(ED25519_ID);
                bytes.extend_from_slice(key.as_bytes());
            }
        }
        bytes
    }

    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let (format, rest) = bytes.split_first().ok_or(Error::RootSecretLength)?;
        if *format != PLAIN_FORMAT {
            return Err(Error::UnknownRootSecretFormat(*format));
        }
        let (id, seed) = rest.split_first().ok_or(Error::RootSecretLength)?;
        match RootAlgorithm::from_id(*id)? {
            RootAlgorithm::Ed25519 => {
                let seed = seed.try_into().map_err(|_| Error::RootSecretLength)?;
                Ok(Self(Secret::Ed25519(SigningKey::from_bytes(seed))))
            }
        }
    }

    /// The public half of this key.
    pub fn public(&self) -> RootPublicKey {
        match &self.0 {
            Secret::Ed25519(key) => RootPublicKey(Public::Ed25519(key.verifying_key())),
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the records of later tasks are signed with it")
    )]
    pub(crate) fn sign(&self, context: &str, payload: &[u8]) -> Result<RootSignature> {
        let message = Zeroizing::new(frame(context, payload)?);
        match &self.0 {
            Secret::Ed25519(key) => Ok(RootSignature(Sig::Ed25519(key.sign(&message)))),
        }
    }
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
enum Public {
    Ed25519(VerifyingKey),
}

impl RootPublicKey {
    /// The signature scheme of this key.
    pub fn algorithm(&self) -> RootAlgorithm {
        match self.0 {
            Public::Ed25519(_) => RootAlgorithm::Ed25519,
        }
    }

    /// Checks that `signature` was made by this key for `payload` under `context`.
    pub fn verify(&self, context: &str, payload: &[u8], signature: &RootSignature) -> Result<()> {
        let message = frame(context, payload)?;
        match (&self.0, &signature.0) {
            (Public::Ed25519(key), Sig::Ed25519(signature)) => key
                .verify_strict(&message, signature)
                .map_err(|_| Error::BadSignature),
        }
    }

    /// The algorithm id followed by the key. The layout is fixed and the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Public::Ed25519(key) => tagged(self.algorithm(), key.as_bytes()),
        }
    }

    /// Reads a key from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (id, body) = bytes.split_first().ok_or(Error::InvalidRootKey)?;
        match RootAlgorithm::from_id(*id)? {
            RootAlgorithm::Ed25519 => {
                let body = body.try_into().map_err(|_| Error::InvalidRootKey)?;
                let key = VerifyingKey::from_bytes(body).map_err(|_| Error::InvalidRootKey)?;
                if key.is_weak() {
                    return Err(Error::InvalidRootKey);
                }
                Ok(Self(Public::Ed25519(key)))
            }
        }
    }
}

impl fmt::Debug for RootPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Public::Ed25519(key) => f
                .debug_struct("RootPublicKey")
                .field("algorithm", &self.algorithm())
                .field("key", &hex(key.as_bytes()))
                .finish(),
        }
    }
}

/// A signature made by a root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature(Sig);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Sig {
    Ed25519(Signature),
}

impl RootSignature {
    /// The signature scheme of this signature.
    pub fn algorithm(&self) -> RootAlgorithm {
        match self.0 {
            Sig::Ed25519(_) => RootAlgorithm::Ed25519,
        }
    }

    /// The algorithm id followed by the signature. The layout is fixed and the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        match &self.0 {
            Sig::Ed25519(signature) => tagged(self.algorithm(), &signature.to_bytes()),
        }
    }

    /// Reads a signature from the bytes that `to_canonical_bytes` returns.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (id, body) = bytes.split_first().ok_or(Error::InvalidRootSignature)?;
        match RootAlgorithm::from_id(*id)? {
            RootAlgorithm::Ed25519 => {
                let body = body.try_into().map_err(|_| Error::InvalidRootSignature)?;
                Ok(Self(Sig::Ed25519(Signature::from_bytes(body))))
            }
        }
    }
}

fn tagged(algorithm: RootAlgorithm, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + body.len());
    bytes.push(algorithm.id());
    bytes.extend_from_slice(body);
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use zeroize::ZeroizeOnDrop;

    use super::{RootAlgorithm, RootKey, RootPublicKey, RootSignature, Secret, hex};
    use crate::error::Error;

    const CONTEXT: &str = "thenet/test/v1";

    fn secret_bytes(key: &RootKey) -> [u8; 32] {
        match &key.0 {
            Secret::Ed25519(key) => key.to_bytes(),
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
        let key = RootKey::generate().unwrap();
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
        let key = RootKey::generate().unwrap();
        let signature = key.sign(CONTEXT, b"payload").unwrap();

        assert_eq!(key.public().algorithm(), RootAlgorithm::Ed25519);
        assert_eq!(signature.algorithm(), RootAlgorithm::Ed25519);
    }

    #[test]
    fn public_key_bytes_are_the_algorithm_id_and_the_32_byte_key() {
        let key = RootKey::generate().unwrap();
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
        bytes[0] = 0x02;

        let error = RootPublicKey::from_canonical_bytes(&bytes).unwrap_err();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x02)),
            "{error}"
        );
    }

    #[test]
    fn public_key_bytes_of_the_wrong_length_are_rejected() {
        let bytes = RootKey::generate().unwrap().public().to_canonical_bytes();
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
        let bytes = RootKey::generate()
            .unwrap()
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
        let bytes = RootKey::generate()
            .unwrap()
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
        bytes[1] = 0x02;

        let error = RootKey::from_secret_bytes(&bytes).err().unwrap();

        assert!(
            matches!(error, Error::UnknownRootAlgorithm(0x02)),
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
        let key = RootKey::generate().unwrap();
        let dalek = SigningKey::from_bytes(&secret_bytes(&key)).verifying_key();

        assert_eq!(key.public().to_canonical_bytes()[1..], dalek.to_bytes());
    }

    #[test]
    fn debug_output_shows_the_public_key_and_not_the_secret() {
        let key = RootKey::generate().unwrap();
        let public = hex(&key.public().to_canonical_bytes()[1..]);
        let secret = hex(&secret_bytes(&key));

        let text = format!("{key:?}");

        assert!(text.contains(&public), "{text}");
        assert!(text.contains("Ed25519"), "{text}");
        assert!(!text.contains(&secret));
    }

    #[test]
    fn hex_writes_two_lowercase_digits_per_byte() {
        assert_eq!(hex(&[0x00, 0x0a, 0xff]), "000aff");
    }

    #[test]
    fn the_secret_is_zeroized_on_drop() {
        fn zeroized_on_drop<T: ZeroizeOnDrop>() {}

        zeroized_on_drop::<SigningKey>();
    }
}
