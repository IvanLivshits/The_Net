use std::{fmt, io, path::Path, str::FromStr};

use data_encoding::BASE64URL_NOPAD;

use crate::{
    device_cert::DeviceCert,
    error::{Error, Result},
    fs::{read_limited, write_new},
    id::NodeId,
    person::InceptionRecord,
};

const MAX_FILE: u64 = 16 * 1024;
const VERSION: u8 = 0x01;
const PREFIX: &str = "tnd_";

/// What a device shows to prove that it belongs to a person: the inception record of the
/// person and the certificate of the device. It is public, not a secret.
///
/// Its text form is `tnd_` followed by base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProof {
    record: InceptionRecord,
    cert: DeviceCert,
}

impl DeviceProof {
    pub(crate) fn new(record: InceptionRecord, cert: DeviceCert) -> Self {
        Self { record, cert }
    }

    /// The inception record of the person.
    pub fn record(&self) -> &InceptionRecord {
        &self.record
    }

    /// The certificate of the device.
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// Checks that the person of the record issued the certificate.
    pub fn verify(&self) -> Result<()> {
        self.cert.verify(&self.record)
    }

    /// The proof in its fixed layout: the version, the record behind its length, then the
    /// certificate behind its length. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let record = self.record.to_canonical_bytes();
        let cert = self.cert.to_canonical_bytes();

        let mut bytes = Vec::with_capacity(1 + 2 + record.len() + 2 + cert.len());
        bytes.push(VERSION);
        for part in [&record, &cert] {
            bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        bytes
    }

    /// Reads a proof from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. Call [`DeviceProof::verify`] before the proof is trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (version, rest) = bytes.split_first().ok_or_else(cut_short)?;
        if *version != VERSION {
            return Err(invalid("the version is not known"));
        }
        let (record, rest) = part(rest)?;
        let (cert, rest) = part(rest)?;
        if !rest.is_empty() {
            return Err(invalid("bytes follow the certificate"));
        }

        Ok(Self {
            record: InceptionRecord::from_canonical_bytes(record)
                .map_err(|_| invalid("the inception record is not valid"))?,
            cert: DeviceCert::from_canonical_bytes(cert)
                .map_err(|_| invalid("the certificate is not valid"))?,
        })
    }

    /// Reads a proof from a file that [`DeviceProof::save`] wrote, and verifies it.
    ///
    /// A file of more than 16 KiB is refused.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_limited(path, MAX_FILE).map_err(|source| match source.kind() {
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
        device_cert::{DeviceCert, DeviceRole},
        id::NodeId,
        person::InceptionRecord,
        root::RootKey,
    };

    pub(crate) fn proof_for(node: NodeId) -> DeviceProof {
        proof_of(1, node)
    }

    pub(crate) fn proof_of(person: u8, node: NodeId) -> DeviceProof {
        let root = RootKey::from_seed([person; 32]);
        let next = RootKey::from_seed([person.wrapping_add(2); 32]);
        let record = InceptionRecord::new(&root.public(), &next.public());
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
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{read, write},
        io,
    };

    use iroh::SecretKey;

    use super::{DeviceProof, part};
    use crate::{
        device_cert::{DeviceCert, DeviceRole},
        error::Error,
        fs::testing::TempDir,
        id::NodeId,
        person::InceptionRecord,
        root::RootKey,
    };

    const RECORD_AT: usize = 3;
    const CLASSICAL_RECORD: usize = 69;
    const CLASSICAL_CERT: usize = 153;
    const HYBRID_RECORD: usize = 2021;
    const HYBRID_CERT: usize = 3462;

    fn issue(root: RootKey, next: RootKey) -> DeviceProof {
        let record = InceptionRecord::new(&root.public(), &next.public());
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
            proof.cert().verify(proof.record()).unwrap();
            assert_eq!(proof.cert().person_id(), proof.record().person_id());
        }
    }

    #[test]
    fn the_bytes_are_the_version_the_record_and_the_certificate_behind_their_lengths() {
        let proof = classical();
        let record = proof.record().to_canonical_bytes();
        let cert = proof.cert().to_canonical_bytes();

        let bytes = proof.to_canonical_bytes();

        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1..RECORD_AT], [0, 69]);
        assert_eq!(bytes[RECORD_AT..72], record);
        assert_eq!(bytes[72..74], [0, 153]);
        assert_eq!(bytes[74..], cert);
        assert_eq!(bytes.len(), 5 + CLASSICAL_RECORD + CLASSICAL_CERT);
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
    fn a_hybrid_proof_is_5488_bytes_and_7322_characters() {
        let proof = hybrid();

        assert_eq!(
            proof.to_canonical_bytes().len(),
            5 + HYBRID_RECORD + HYBRID_CERT
        );
        assert_eq!(proof.to_canonical_bytes().len(), 5488);
        assert_eq!(proof.to_string().len(), 7322);
    }

    #[test]
    fn the_text_is_the_prefix_and_base64url_without_padding() {
        let text = classical().to_string();

        assert_eq!(text.len(), 4 + 303);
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

        for index in RECORD_AT..RECORD_AT + CLASSICAL_RECORD {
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

        for index in RECORD_AT + CLASSICAL_RECORD + 2..bytes.len() {
            let mut changed = bytes.clone();
            changed[index] ^= 0x01;

            let verified =
                DeviceProof::from_canonical_bytes(&changed).and_then(|proof| proof.verify());

            assert!(verified.is_err(), "byte {index}");
        }
    }

    #[test]
    fn the_record_of_one_person_with_the_certificate_of_another_is_read_and_does_not_verify() {
        let proof = DeviceProof::new(classical().record().clone(), other().cert().clone());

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
        for version in [0x00, 0x02] {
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
        cert[RECORD_AT + CLASSICAL_RECORD + 2] = 0x02;

        assert_eq!(refused(&record), "the inception record is not valid");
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
        let mixed = DeviceProof::new(classical().record().clone(), other().cert().clone());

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
        bytes[RECORD_AT + CLASSICAL_RECORD + 2 + 78] ^= 0x01;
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
        assert!(matches!(error, Error::ReadFile { .. }), "{error}");
    }

    #[test]
    fn load_accepts_16_kib_and_refuses_a_larger_file() {
        let dir = TempDir::new("proof-load-large");
        let fits = dir.file("fits.proof");
        let large = dir.file("large.proof");
        write(&fits, vec![1u8; 16 * 1024]).unwrap();
        write(&large, vec![1u8; 16 * 1024 + 1]).unwrap();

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
        assert_ne!(first.record().person_id(), second.record().person_id());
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
}
