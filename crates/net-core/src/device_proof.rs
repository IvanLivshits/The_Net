use std::{fmt, io, path::Path, str::FromStr};

use data_encoding::BASE64URL_NOPAD;

use crate::{
    device_cert::DeviceCert,
    error::{Error, Result},
    fs::{promote, read_limited, stage, write_new},
    id::NodeId,
    person::InceptionRecord,
    rotation::{KeyLog, LOG_CUT_SHORT, LOG_TOO_LONG},
};

pub(crate) const MAX_BYTES: usize = 128 * 1024;
const VERSION: u8 = 0x02;
const RECORD_ONLY: u8 = 0x01;
const PREFIX: &str = "tnd_";
const NOT_LONGER: &str = "the key log of the proof does not continue the log of the stored proof";

/// What a device shows to prove that it belongs to a person: the key log of the person and
/// the certificate of the device. It is public, not a secret.
///
/// Its text form is `tnd_` followed by base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProof {
    log: KeyLog,
    cert: DeviceCert,
}

impl DeviceProof {
    pub(crate) fn new(log: KeyLog, cert: DeviceCert) -> Self {
        Self { log, cert }
    }

    /// The key log of the person: the inception record and the rotations after it.
    pub fn log(&self) -> &KeyLog {
        &self.log
    }

    /// The certificate of the device.
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// Checks that the person of the log issued the certificate with the current root key.
    pub fn verify(&self) -> Result<()> {
        self.cert.verify(&self.log)
    }

    /// The proof in its fixed layout: the version `0x02`, the inception record behind its
    /// length, the number of rotations, each rotation record behind its length, then the
    /// certificate behind its length. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let cert = self.cert.to_canonical_bytes();

        let mut bytes = vec![VERSION];
        self.log.encode_into(&mut bytes);
        bytes.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        bytes.extend_from_slice(&cert);
        bytes
    }

    /// Reads a proof from the bytes that `to_canonical_bytes` returns.
    ///
    /// The older layout with the version `0x01`, which holds the inception record in place
    /// of the key log, is also read: it gives a log without rotations. More than 128 KiB
    /// and a log with more than 16 rotations are refused.
    ///
    /// This checks the layout and the key log. Call [`DeviceProof::verify`] before the
    /// proof is trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("the proof is larger than 128 KiB"));
        }
        let (version, rest) = bytes.split_first().ok_or_else(cut_short)?;
        let (log, rest) = match *version {
            VERSION => KeyLog::decode(rest).map_err(|error| match error {
                Error::InvalidKeyLog(LOG_CUT_SHORT) => cut_short(),
                Error::InvalidKeyLog(LOG_TOO_LONG) => invalid(LOG_TOO_LONG),
                _ => invalid("the key log is not valid"),
            })?,
            RECORD_ONLY => {
                let (record, rest) = part(rest)?;
                let record = InceptionRecord::from_canonical_bytes(record)
                    .map_err(|_| invalid("the inception record is not valid"))?;
                (KeyLog::from(record), rest)
            }
            _ => return Err(invalid("the version is not known")),
        };
        let (cert, rest) = part(rest)?;
        if !rest.is_empty() {
            return Err(invalid("bytes follow the certificate"));
        }

        Ok(Self {
            log,
            cert: DeviceCert::from_canonical_bytes(cert)
                .map_err(|_| invalid("the certificate is not valid"))?,
        })
    }

    /// Reads a proof from a file that [`DeviceProof::save`] wrote, and verifies it.
    ///
    /// A file of more than 128 KiB is refused.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_limited(path, MAX_BYTES as u64).map_err(|source| match source.kind() {
            io::ErrorKind::NotFound => Error::ProofMissing {
                path: path.to_path_buf(),
            },
            io::ErrorKind::InvalidData => invalid("the file is too large"),
            _ => Error::ReadFile {
                path: path.to_path_buf(),
                source,
            },
        })?;

        let proof = Self::from_canonical_bytes(&bytes)?;
        proof.verify()?;
        Ok(proof)
    }

    /// Stores the proof on the device that it was issued for. `own` is the key of this device.
    ///
    /// The proof is verified first. A proof for another device is never stored. Then the
    /// proof is written as in [`DeviceProof::save`], which never replaces a file.
    pub fn install(&self, path: &Path, own: &NodeId) -> Result<()> {
        self.belongs_to(own)?;
        self.save(path)
    }

    /// Puts this proof in place of the proof that is stored at `path`, after a rotation of
    /// the root key. `own` is the key of this device.
    ///
    /// The proof is verified first, and it must be a proof for this device. The stored
    /// proof must be a valid proof for the same device and the same person, and the key log
    /// of this proof must be the stored log with more rotations after it. Any other proof
    /// is refused and the file stays. The file is replaced in one step, so a crash leaves
    /// the old proof or the new one.
    pub fn update(&self, path: &Path, own: &NodeId) -> Result<()> {
        self.belongs_to(own)?;
        let stored = Self::load(path)?;
        stored.belongs_to(own)?;
        if !self.log.is_longer_than(&stored.log) {
            return Err(invalid(NOT_LONGER));
        }

        let written = stage(path, &self.to_canonical_bytes()).and_then(|tmp| promote(&tmp, path));
        written.map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }

    pub(crate) fn belongs_to(&self, own: &NodeId) -> Result<()> {
        self.verify()?;

        let found = self.cert.node();
        if found != *own {
            return Err(Error::ProofForAnotherDevice {
                expected: *own,
                found,
            });
        }
        Ok(())
    }

    /// Writes the canonical bytes to a new file. It never replaces a file, and the
    /// directory of the file must exist.
    pub fn save(&self, path: &Path) -> Result<()> {
        write_new(path, &self.to_canonical_bytes()).map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }
}

impl fmt::Display for DeviceProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}{}",
            BASE64URL_NOPAD.encode(&self.to_canonical_bytes())
        )
    }
}

impl FromStr for DeviceProof {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let cleaned: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let encoded = cleaned
            .strip_prefix(PREFIX)
            .ok_or_else(|| invalid("the text does not start with `tnd_`"))?;
        let bytes = BASE64URL_NOPAD
            .decode(encoded.as_bytes())
            .map_err(|_| invalid("the text is not base64url"))?;
        Self::from_canonical_bytes(&bytes)
    }
}

fn part(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>().ok_or_else(cut_short)?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
        .ok_or_else(cut_short)
}

fn cut_short() -> Error {
    invalid("the bytes end too early")
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidDeviceProof(reason)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::DeviceProof;
    use crate::{
        bundle::RotationBundle,
        device_cert::{DeviceCert, DeviceRole},
        id::NodeId,
        person::InceptionRecord,
        revocation::RevocationList,
        root::RootKey,
        rotation::KeyLog,
    };

    pub(crate) fn proof_for(node: NodeId) -> DeviceProof {
        proof_of(1, node)
    }

    pub(crate) fn proof_of(person: u8, node: NodeId) -> DeviceProof {
        let root = RootKey::from_seed([person; 32]);
        let next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        let cert = DeviceCert::issue(
            &root,
            &record,
            node,
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            1_765_000_000,
        )
        .unwrap();
        DeviceProof::new(record, cert)
    }

    pub(crate) const ROTATED: u8 = 100;

    pub(crate) fn rotated(person: u8, branch: &[u8]) -> (KeyLog, RootKey) {
        let mut signer = RootKey::from_seed([person; 32]);
        let mut next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let mut log = KeyLog::from(InceptionRecord::new(&signer.public(), &next.public()));
        for seed in branch {
            let following = RootKey::from_seed([*seed; 32]);
            log = log.rotate_to(&next, &following.public()).unwrap();
            signer = next;
            next = following;
        }
        (log, signer)
    }

    pub(crate) fn cert_with(person: u8, branch: &[u8], node: NodeId) -> DeviceCert {
        let (log, root) = rotated(person, branch);
        let name = "laptop".parse().unwrap();
        DeviceCert::issue(&root, &log, node, DeviceRole::Full, name, 1_770_000_000).unwrap()
    }

    pub(crate) fn proof_with(person: u8, branch: &[u8], node: NodeId) -> DeviceProof {
        DeviceProof::new(rotated(person, branch).0, cert_with(person, branch, node))
    }

    pub(crate) fn proof_after_rotation(person: u8, node: NodeId) -> DeviceProof {
        proof_with(person, &[ROTATED], node)
    }

    pub(crate) fn bundle_with(person: u8, branch: &[u8], nodes: &[NodeId]) -> RotationBundle {
        let certs = nodes
            .iter()
            .map(|node| cert_with(person, branch, *node))
            .collect();
        RotationBundle::new(rotated(person, branch).0, certs)
    }

    pub(crate) fn list_with(
        person: u8,
        branch: &[u8],
        version: u64,
        nodes: &[NodeId],
    ) -> RevocationList {
        let (log, root) = rotated(person, branch);
        RevocationList::sign(&root, &log, version, nodes.to_vec()).unwrap()
    }
}

#[cfg(test)]
mod tests;
