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
mod tests {
    use std::{
        fs::{read, write},
        io,
    };

    use iroh::SecretKey;
    use sha2::{Digest, Sha256};

    use super::{DeviceProof, MAX_BYTES, part};
    use crate::{
        device_cert::{DeviceCert, DeviceRole},
        error::Error,
        fs::testing::TempDir,
        id::NodeId,
        person::InceptionRecord,
        root::RootKey,
        rotation::KeyLog,
    };

    const RECORD_AT: usize = 3;
    const CERT_AT: usize = RECORD_AT + CLASSICAL_RECORD + 2 + 2;
    const HYBRID_ROTATION: usize = 5465;
    const GOLDEN_SHA256: &str = "cad61ceece40526bd7368aefbcc96df3314d2dc5076402502e2287ece059b5f0";
    const CLASSICAL_RECORD: usize = 69;
    const CLASSICAL_CERT: usize = 153;
    const HYBRID_RECORD: usize = 2021;
    const HYBRID_CERT: usize = 3462;

    fn issue(root: RootKey, next: RootKey) -> DeviceProof {
        let record = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        let cert = DeviceCert::issue(
            &root,
            &record,
            NodeId::new(SecretKey::from_bytes(&[4; 32]).public()),
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            1_765_000_000,
        )
        .unwrap();
        DeviceProof::new(record, cert)
    }

    fn hybrid() -> DeviceProof {
        issue(
            RootKey::from_seeds([1; 32], [2; 32]),
            RootKey::from_seeds([3; 32], [3; 32]),
        )
    }

    fn rotated(root: RootKey, next: RootKey) -> DeviceProof {
        let log = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        let (log, _) = log.rotate(&next).unwrap();
        let cert = DeviceCert::issue(
            &next,
            &log,
            NodeId::new(SecretKey::from_bytes(&[4; 32]).public()),
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            1_765_000_000,
        )
        .unwrap();
        DeviceProof::new(log, cert)
    }

    fn version_1(proof: &DeviceProof) -> Vec<u8> {
        let record = proof.log().inception().to_canonical_bytes();
        let cert = proof.cert().to_canonical_bytes();
        [
            &[0x01][..],
            &(record.len() as u16).to_be_bytes(),
            &record,
            &(cert.len() as u16).to_be_bytes(),
            &cert,
        ]
        .concat()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn classical() -> DeviceProof {
        issue(RootKey::from_seed([1; 32]), RootKey::from_seed([3; 32]))
    }

    fn other() -> DeviceProof {
        issue(RootKey::from_seed([5; 32]), RootKey::from_seed([6; 32]))
    }

    fn refused(bytes: &[u8]) -> &'static str {
        reason(DeviceProof::from_canonical_bytes(bytes).unwrap_err())
    }

    fn reason(error: Error) -> &'static str {
        match error {
            Error::InvalidDeviceProof(reason) => reason,
            other => panic!("{other}"),
        }
    }

    #[test]
    fn a_proof_holds_its_record_and_its_certificate_and_verifies() {
        for proof in [hybrid(), classical()] {
            proof.verify().unwrap();
            proof.cert().verify(proof.log()).unwrap();
            assert_eq!(proof.cert().person_id(), proof.log().person_id());
        }
    }

    #[test]
    fn the_bytes_are_the_version_the_log_and_the_certificate_behind_their_lengths() {
        let proof = classical();
        let record = proof.log().inception().to_canonical_bytes();
        let cert = proof.cert().to_canonical_bytes();

        let bytes = proof.to_canonical_bytes();

        assert_eq!(bytes[0], 0x02);
        assert_eq!(bytes[1..RECORD_AT], [0, 69]);
        assert_eq!(bytes[RECORD_AT..72], record);
        assert_eq!(bytes[72..74], [0, 0]);
        assert_eq!(bytes[74..CERT_AT], [0, 153]);
        assert_eq!(bytes[CERT_AT..], cert);
        assert_eq!(bytes.len(), 7 + CLASSICAL_RECORD + CLASSICAL_CERT);
    }

    #[test]
    fn the_bytes_read_back_as_the_same_proof() {
        for proof in [hybrid(), classical()] {
            let bytes = proof.to_canonical_bytes();

            let read = DeviceProof::from_canonical_bytes(&bytes).unwrap();

            assert_eq!(read, proof);
            assert_eq!(read.to_canonical_bytes(), bytes);
            read.verify().unwrap();
        }
    }

    #[test]
    fn a_hybrid_proof_is_5490_bytes_and_7324_characters() {
        let proof = hybrid();

        assert_eq!(
            proof.to_canonical_bytes().len(),
            7 + HYBRID_RECORD + HYBRID_CERT
        );
        assert_eq!(proof.to_canonical_bytes().len(), 5490);
        assert_eq!(proof.to_string().len(), 7324);
    }

    #[test]
    fn the_golden_proof_has_fixed_bytes() {
        let bytes = hybrid().to_canonical_bytes();

        assert_eq!(hex(&Sha256::digest(&bytes)), GOLDEN_SHA256);
    }

    #[test]
    fn a_hybrid_proof_with_one_rotation_is_10957_bytes() {
        let proof = rotated(
            RootKey::from_seeds([1; 32], [2; 32]),
            RootKey::from_seeds([3; 32], [3; 32]),
        );

        let bytes = proof.to_canonical_bytes();

        assert_eq!(bytes.len(), 5490 + 2 + HYBRID_ROTATION);
        assert_eq!(bytes.len(), 10957);
        assert_eq!(proof.to_string().len(), 4 + 14610);
        assert_eq!(bytes[RECORD_AT + HYBRID_RECORD..][..4], [0, 1, 0x15, 0x59]);
    }

    #[test]
    fn a_proof_with_a_rotation_survives_its_bytes_and_its_text() {
        let proof = rotated(RootKey::from_seed([1; 32]), RootKey::from_seed([3; 32]));
        let bytes = proof.to_canonical_bytes();

        let read = DeviceProof::from_canonical_bytes(&bytes).unwrap();
        let parsed: DeviceProof = proof.to_string().parse().unwrap();

        assert_eq!(read, proof);
        assert_eq!(parsed, proof);
        assert_eq!(read.to_canonical_bytes(), bytes);
        assert_eq!(read.log().root_seq(), 1);
        assert_eq!(read.cert().root_seq(), 1);
        read.verify().unwrap();
    }

    #[test]
    fn a_proof_with_a_rotation_cut_short_at_any_byte_is_refused() {
        let bytes =
            rotated(RootKey::from_seed([1; 32]), RootKey::from_seed([3; 32])).to_canonical_bytes();

        for length in 0..bytes.len() {
            assert_eq!(
                refused(&bytes[..length]),
                "the bytes end too early",
                "{length} bytes"
            );
        }
        let mut longer = bytes;
        longer.push(0);
        assert_eq!(refused(&longer), "bytes follow the certificate");
    }

    #[test]
    fn a_rotation_inside_a_proof_that_does_not_follow_the_log_is_refused() {
        let proof = rotated(RootKey::from_seed([1; 32]), RootKey::from_seed([3; 32]));
        let bytes = proof.to_canonical_bytes();
        let rotation = RECORD_AT + CLASSICAL_RECORD + 2 + 2;
        let length = proof.log().rotations()[0].to_canonical_bytes().len();

        for index in rotation..rotation + length {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            assert_eq!(
                refused(&changed),
                "the key log is not valid",
                "byte {index}"
            );
        }
    }

    #[test]
    fn a_log_with_more_than_16_rotations_is_refused() {
        let bytes = classical().to_canonical_bytes();
        let count = RECORD_AT + CLASSICAL_RECORD;
        let mut most = bytes.clone();
        most[count + 1] = 16;
        let mut above = bytes;
        above[count + 1] = 17;

        assert_eq!(refused(&most), "the key log is not valid");
        assert_eq!(refused(&above), "the log has more than 16 rotations");
    }

    #[test]
    fn bytes_or_a_text_above_128_kib_are_refused() {
        let mut bytes = classical().to_canonical_bytes();
        bytes.resize(MAX_BYTES, 0);
        assert_eq!(refused(&bytes), "bytes follow the certificate");
        bytes.push(0);
        let text = format!("tnd_{}", data_encoding::BASE64URL_NOPAD.encode(&bytes));

        assert_eq!(MAX_BYTES, 128 * 1024);
        assert_eq!(refused(&bytes), "the proof is larger than 128 KiB");
        assert_eq!(
            reason(text.parse::<DeviceProof>().unwrap_err()),
            "the proof is larger than 128 KiB"
        );
    }

    #[test]
    fn a_proof_of_version_1_reads_as_a_log_without_rotations() {
        let dir = TempDir::new("proof-version-1");
        let path = dir.file("node.proof");

        for proof in [hybrid(), classical()] {
            let bytes = version_1(&proof);
            let text = format!("tnd_{}", data_encoding::BASE64URL_NOPAD.encode(&bytes));
            write(&path, &bytes).unwrap();

            let read = DeviceProof::from_canonical_bytes(&bytes).unwrap();
            let parsed: DeviceProof = text.parse().unwrap();
            let loaded = DeviceProof::load(&path).unwrap();

            assert_eq!(read, proof);
            assert_eq!(parsed, proof);
            assert_eq!(loaded, proof);
            assert_eq!(read.log().root_seq(), 0);
            read.verify().unwrap();
            assert_eq!(bytes.len() + 2, proof.to_canonical_bytes().len());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn a_proof_of_version_1_is_read_strictly() {
        let bytes = version_1(&classical());
        let mut record = bytes.clone();
        record[RECORD_AT] = 0x02;
        let mut longer = bytes.clone();
        longer.push(0);

        for length in 0..bytes.len() {
            assert_eq!(refused(&bytes[..length]), "the bytes end too early");
        }
        assert_eq!(refused(&record), "the inception record is not valid");
        assert_eq!(refused(&longer), "bytes follow the certificate");
    }

    #[test]
    fn the_text_is_the_prefix_and_base64url_without_padding() {
        let text = classical().to_string();

        assert_eq!(text.len(), 4 + 306);
        assert!(text.starts_with("tnd_"), "{text}");
        assert!(
            text[4..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "{text}"
        );
    }

    #[test]
    fn the_text_reads_back_as_the_same_proof() {
        for proof in [hybrid(), classical()] {
            let read: DeviceProof = proof.to_string().parse().unwrap();

            assert_eq!(read, proof);
            read.verify().unwrap();
        }
    }

    #[test]
    fn spaces_and_line_breaks_in_the_text_are_ignored() {
        let proof = classical();
        let text = proof.to_string();
        let spread: String = text
            .as_bytes()
            .chunks(40)
            .map(|line| format!("  {}\t\r\n", String::from_utf8_lossy(line)))
            .collect();

        assert_eq!(spread.parse::<DeviceProof>().unwrap(), proof);
        assert_eq!(
            text.replace('_', "_ ").parse::<DeviceProof>().unwrap(),
            proof
        );
    }

    #[test]
    fn a_text_without_the_exact_prefix_is_refused() {
        let text = classical().to_string();

        for wrong in [
            text[4..].to_string(),
            format!("TND_{}", &text[4..]),
            format!("tnk_{}", &text[4..]),
            format!("tnd{}", &text[4..]),
            String::new(),
        ] {
            let error = wrong.parse::<DeviceProof>().unwrap_err();

            assert_eq!(reason(error), "the text does not start with `tnd_`");
        }
    }

    #[test]
    fn a_text_that_is_not_base64url_is_refused() {
        let text = classical().to_string();

        for wrong in [
            format!("{text}="),
            format!("{text}!"),
            format!("{}+{}", &text[..10], &text[11..]),
            format!("{}\u{a0}{}", &text[..10], &text[10..]),
        ] {
            let error = wrong.parse::<DeviceProof>().unwrap_err();

            assert_eq!(reason(error), "the text is not base64url", "{wrong}");
        }
    }

    #[test]
    fn the_case_of_the_text_matters() {
        let text = classical().to_string();
        let changed = format!("tnd_{}", text[4..].to_ascii_lowercase());

        assert_ne!(changed, text);
        assert!(
            changed
                .parse::<DeviceProof>()
                .and_then(|proof| proof.verify())
                .is_err()
        );
    }

    #[test]
    fn a_changed_record_inside_a_proof_never_verifies() {
        let bytes = classical().to_canonical_bytes();

        for index in RECORD_AT..CERT_AT - 2 {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            let verified =
                DeviceProof::from_canonical_bytes(&changed).and_then(|proof| proof.verify());

            assert!(verified.is_err(), "byte {index}");
        }
    }

    #[test]
    fn a_changed_certificate_inside_a_proof_never_verifies() {
        let bytes = classical().to_canonical_bytes();

        for index in CERT_AT..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            let verified =
                DeviceProof::from_canonical_bytes(&changed).and_then(|proof| proof.verify());

            assert!(verified.is_err(), "byte {index}");
        }
    }

    #[test]
    fn the_record_of_one_person_with_the_certificate_of_another_is_read_and_does_not_verify() {
        let proof = DeviceProof::new(classical().log().clone(), other().cert().clone());

        let read = DeviceProof::from_canonical_bytes(&proof.to_canonical_bytes()).unwrap();
        let error = read.verify().unwrap_err();

        assert!(matches!(error, Error::CertPersonMismatch { .. }), "{error}");
    }

    #[test]
    fn a_proof_cut_short_at_any_byte_is_refused() {
        for proof in [hybrid(), classical()] {
            let bytes = proof.to_canonical_bytes();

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
    fn bytes_after_the_certificate_are_refused() {
        let mut bytes = classical().to_canonical_bytes();
        bytes.push(0);

        assert_eq!(refused(&bytes), "bytes follow the certificate");
    }

    #[test]
    fn an_unknown_version_is_refused() {
        for version in [0x00, 0x03] {
            let mut bytes = classical().to_canonical_bytes();
            bytes[0] = version;

            assert_eq!(refused(&bytes), "the version is not known");
        }
    }

    #[test]
    fn a_record_or_a_certificate_that_does_not_parse_is_refused() {
        let bytes = classical().to_canonical_bytes();
        let mut record = bytes.clone();
        record[RECORD_AT] = 0x02;
        let mut cert = bytes.clone();
        cert[CERT_AT] = 0x02;

        assert_eq!(refused(&record), "the key log is not valid");
        assert_eq!(refused(&cert), "the certificate is not valid");
        assert_eq!(
            DeviceProof::from_canonical_bytes(&cert)
                .unwrap_err()
                .to_string(),
            "the bytes are not a device proof: the certificate is not valid"
        );
    }

    #[test]
    fn part_splits_the_bytes_behind_a_length_from_the_rest() {
        assert_eq!(part(&[0, 2, 7, 8, 9]).unwrap(), (&[7u8, 8][..], &[9u8][..]));
        assert_eq!(part(&[0, 0]).unwrap(), (&[][..], &[][..]));
        assert_eq!(
            part(&[1, 0, 7]).unwrap_err().to_string(),
            super::cut_short().to_string()
        );
        assert!(part(&[0, 2, 7]).is_err());
        assert!(part(&[0]).is_err());
    }

    fn own() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[4; 32]).public())
    }

    fn stranger() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[8; 32]).public())
    }

    #[test]
    fn an_installed_proof_loads_as_the_same_proof() {
        let dir = TempDir::new("proof-install");
        let path = dir.file("node.proof");

        for proof in [hybrid(), classical()] {
            let _ = std::fs::remove_file(&path);

            proof.install(&path, &own()).unwrap();

            assert_eq!(DeviceProof::load(&path).unwrap(), proof);
            assert_eq!(read(&path).unwrap(), proof.to_canonical_bytes());
        }
    }

    #[test]
    fn a_proof_for_another_device_is_not_installed() {
        let dir = TempDir::new("proof-install-foreign");
        let path = dir.file("node.proof");

        let error = classical().install(&path, &stranger()).unwrap_err();

        assert!(
            matches!(
                &error,
                Error::ProofForAnotherDevice { expected, found }
                    if *expected == stranger() && *found == own()
            ),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the proof is for device {}, this device is {}",
                own(),
                stranger()
            )
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_proof_that_does_not_verify_is_not_installed() {
        let dir = TempDir::new("proof-install-invalid");
        let path = dir.file("node.proof");
        let mixed = DeviceProof::new(classical().log().clone(), other().cert().clone());

        let error = mixed.install(&path, &own()).unwrap_err();

        assert!(matches!(error, Error::CertPersonMismatch { .. }), "{error}");
        assert!(!path.exists());
    }

    #[test]
    fn install_never_replaces_a_file() {
        let dir = TempDir::new("proof-install-twice");
        let path = dir.file("node.proof");
        classical().install(&path, &own()).unwrap();

        let error = other().install(&path, &own()).unwrap_err();

        assert!(
            matches!(
                &error,
                Error::WriteFile { source, .. } if source.kind() == io::ErrorKind::AlreadyExists
            ),
            "{error}"
        );
        assert_eq!(DeviceProof::load(&path).unwrap(), classical());
    }

    #[test]
    fn load_verifies_the_proof() {
        let dir = TempDir::new("proof-load-tampered");
        let path = dir.file("node.proof");
        let mut bytes = classical().to_canonical_bytes();
        bytes[CERT_AT + 78] ^= 0x01;
        write(&path, &bytes).unwrap();

        let error = DeviceProof::load(&path).unwrap_err();

        assert!(DeviceProof::from_canonical_bytes(&bytes).is_ok());
        assert!(matches!(error, Error::BadSignature), "{error}");
    }

    #[test]
    fn load_reports_a_missing_file_a_broken_file_and_a_directory() {
        let dir = TempDir::new("proof-load-errors");
        let missing = dir.file("absent.proof");
        let broken = dir.file("broken.proof");
        write(&broken, b"not a proof").unwrap();

        let error = DeviceProof::load(&missing).unwrap_err();
        assert!(
            matches!(&error, Error::ProofMissing { path } if *path == missing),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!("{} does not exist", missing.display())
        );

        let error = DeviceProof::load(&broken).unwrap_err();
        assert!(matches!(error, Error::InvalidDeviceProof(_)), "{error}");

        let error = DeviceProof::load(&dir.file("")).unwrap_err();
        assert!(
            matches!(error, Error::ReadFile { .. })
                || (cfg!(windows) && matches!(error, Error::ProofMissing { .. })),
            "{error}"
        );
    }

    #[test]
    fn load_accepts_128_kib_and_refuses_a_larger_file() {
        let dir = TempDir::new("proof-load-large");
        let fits = dir.file("fits.proof");
        let large = dir.file("large.proof");
        let mut bytes = classical().to_canonical_bytes();
        bytes.resize(MAX_BYTES, 0);
        write(&fits, &bytes).unwrap();
        bytes.push(0);
        write(&large, &bytes).unwrap();

        assert_eq!(
            reason(DeviceProof::load(&fits).unwrap_err()),
            "bytes follow the certificate"
        );
        assert_eq!(
            reason(DeviceProof::load(&large).unwrap_err()),
            "the file is too large"
        );
    }

    #[test]
    fn the_test_proof_is_for_the_node_that_it_is_asked_for() {
        let proof = super::testing::proof_for(stranger());

        proof.belongs_to(&stranger()).unwrap();
        assert!(proof.belongs_to(&own()).is_err());
    }

    #[test]
    fn the_test_proofs_of_two_persons_differ() {
        let (first, second) = (
            super::testing::proof_of(1, own()),
            super::testing::proof_of(5, own()),
        );

        assert_eq!(first, super::testing::proof_for(own()));
        assert_ne!(first.log().person_id(), second.log().person_id());
        second.verify().unwrap();
    }

    #[test]
    fn save_writes_the_canonical_bytes_to_a_new_file() {
        let dir = TempDir::new("proof-save");
        let path = dir.file("laptop.proof");
        let proof = classical();

        proof.save(&path).unwrap();

        assert_eq!(read(&path).unwrap(), proof.to_canonical_bytes());
        assert_eq!(
            DeviceProof::from_canonical_bytes(&read(&path).unwrap()).unwrap(),
            proof
        );
    }

    #[test]
    fn save_never_replaces_a_file() {
        let dir = TempDir::new("proof-save-twice");
        let path = dir.file("laptop.proof");
        classical().save(&path).unwrap();

        let error = other().save(&path).unwrap_err();

        assert!(
            matches!(
                &error,
                Error::WriteFile { path: found, source }
                    if *found == path && source.kind() == io::ErrorKind::AlreadyExists
            ),
            "{error}"
        );
        assert_eq!(read(&path).unwrap(), classical().to_canonical_bytes());
    }

    #[test]
    fn save_into_a_missing_directory_fails() {
        let dir = TempDir::new("proof-save-missing");

        let error = classical()
            .save(&dir.file("absent").join("laptop.proof"))
            .unwrap_err();

        assert!(
            matches!(
                &error,
                Error::WriteFile { source, .. } if source.kind() == io::ErrorKind::NotFound
            ),
            "{error}"
        );
    }

    fn after_rotation(seed: u8, node: NodeId) -> DeviceProof {
        let (root, next) = (RootKey::from_seed([seed; 32]), RootKey::from_seed([3; 32]));
        let log = KeyLog::from(InceptionRecord::new(&root.public(), &next.public()));
        let (log, _) = log.rotate(&next).unwrap();
        let cert = DeviceCert::issue(
            &next,
            &log,
            node,
            DeviceRole::Full,
            "laptop".parse().unwrap(),
            1_770_000_000,
        )
        .unwrap();
        DeviceProof::new(log, cert)
    }

    #[test]
    fn update_puts_a_proof_with_a_longer_log_in_place_of_the_stored_one() {
        let dir = TempDir::new("proof-update");
        let path = dir.file("node.proof");
        classical().install(&path, &own()).unwrap();
        write(dir.file("node.proof.tmp"), b"left by a crash").unwrap();
        let new = after_rotation(1, own());

        new.update(&path, &own()).unwrap();

        assert_eq!(read(&path).unwrap(), new.to_canonical_bytes());
        assert_eq!(DeviceProof::load(&path).unwrap().log().root_seq(), 1);
        assert!(!dir.file("node.proof.tmp").exists());
    }

    #[test]
    fn update_refuses_a_proof_that_does_not_continue_the_stored_log() {
        let dir = TempDir::new("proof-update-refused");
        let path = dir.file("node.proof");
        let new = after_rotation(1, own());

        for (stored, offered) in [
            (classical(), classical()),
            (new.clone(), classical()),
            (new.clone(), new.clone()),
            (classical(), after_rotation(5, own())),
        ] {
            let _ = std::fs::remove_file(&path);
            stored.install(&path, &own()).unwrap();

            let error = offered.update(&path, &own()).unwrap_err();

            assert_eq!(
                reason(error),
                "the key log of the proof does not continue the log of the stored proof"
            );
            assert_eq!(DeviceProof::load(&path).unwrap(), stored);
        }
    }

    #[test]
    fn update_refuses_a_proof_or_a_stored_proof_for_another_device() {
        let dir = TempDir::new("proof-update-foreign");
        let path = dir.file("node.proof");
        classical().install(&path, &own()).unwrap();

        for (offered, device) in [
            (after_rotation(1, stranger()), own()),
            (after_rotation(1, stranger()), stranger()),
            (after_rotation(1, own()), stranger()),
        ] {
            let error = offered.update(&path, &device).unwrap_err();

            assert!(
                matches!(error, Error::ProofForAnotherDevice { .. }),
                "{error}"
            );
            assert_eq!(DeviceProof::load(&path).unwrap(), classical());
        }
    }

    #[test]
    fn update_needs_a_stored_proof_that_is_valid() {
        let dir = TempDir::new("proof-update-missing");
        let path = dir.file("node.proof");
        let new = after_rotation(1, own());

        let error = new.update(&path, &own()).unwrap_err();
        assert!(matches!(error, Error::ProofMissing { .. }), "{error}");
        assert!(!path.exists());

        write(&path, b"broken").unwrap();
        let error = new.update(&path, &own()).unwrap_err();
        assert!(matches!(error, Error::InvalidDeviceProof(_)), "{error}");
        assert_eq!(read(&path).unwrap(), b"broken");
    }

    #[test]
    fn update_refuses_a_proof_that_does_not_verify() {
        let dir = TempDir::new("proof-update-invalid");
        let path = dir.file("node.proof");
        classical().install(&path, &own()).unwrap();
        let mixed = DeviceProof::new(
            after_rotation(1, own()).log().clone(),
            classical().cert().clone(),
        );

        let error = mixed.update(&path, &own()).unwrap_err();

        assert!(matches!(error, Error::OutdatedRootSeq { .. }), "{error}");
        assert_eq!(DeviceProof::load(&path).unwrap(), classical());
    }
}
