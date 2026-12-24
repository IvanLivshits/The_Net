use std::{io, path::Path};

use crate::{
    device_cert::DeviceCert,
    device_proof::{self, DeviceProof},
    error::{Error, Result},
    fs::{promote, read_limited, stage},
    id::NodeId,
    issued::MAX_DEVICES,
    rotation::KeyLog,
};

const VERSION: u8 = 0x01;
const MAX_CERT: u64 = 8 * 1024;
const CUT_SHORT: &str = "the bytes end too early";
const TOO_MANY: &str = "the bundle holds too many certificates";

pub(crate) const MAX_BYTES: u64 =
    1 + device_proof::MAX_BYTES as u64 + 2 + MAX_DEVICES as u64 * (2 + MAX_CERT);

type Outcome<T> = std::result::Result<T, &'static str>;

/// What the last rotation made for the devices of a person: the new key log and the new
/// certificate of each device that is not revoked. It holds no secrets.
///
/// The root machine keeps it in a file. A device takes its own new proof from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationBundle {
    log: KeyLog,
    certs: Vec<DeviceCert>,
}

impl RotationBundle {
    pub(crate) fn new(log: KeyLog, certs: Vec<DeviceCert>) -> Self {
        Self { log, certs }
    }

    /// The key log of the person after the rotation.
    pub fn log(&self) -> &KeyLog {
        &self.log
    }

    /// The new certificates, in the order of the registry of the root machine.
    pub fn certs(&self) -> &[DeviceCert] {
        &self.certs
    }

    /// The new proof of the device `node`, or `None` if the rotation made no certificate
    /// for it.
    pub fn proof_for(&self, node: NodeId) -> Option<DeviceProof> {
        self.cert_for(node)
            .map(|cert| DeviceProof::new(self.log.clone(), cert.clone()))
    }

    /// The number of the root key that signed the certificates: the version of the bundle.
    /// A bundle with a higher number replaces a bundle with a lower one.
    pub fn root_seq(&self) -> u32 {
        self.log.root_seq()
    }

    /// Reads the bundle from a file that [`RotationBundle::store`] wrote, and verifies each
    /// certificate with the key log of the bundle. `None` if the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let refused = |reason| Error::InvalidBundleFile {
            path: path.to_path_buf(),
            reason,
        };
        let bytes = match read_limited(path, MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    io::ErrorKind::NotFound => Ok(None),
                    io::ErrorKind::InvalidData => Err(refused("the file is too large")),
                    _ => Err(Error::ReadFile {
                        path: path.to_path_buf(),
                        source,
                    }),
                };
            }
        };
        Self::decode(&bytes).map(Some).map_err(refused)
    }

    /// Writes the bundle to `path`. A bundle that is stored there is replaced in one step,
    /// so a crash leaves the old bundle or the new one.
    pub fn store(&self, path: &Path) -> Result<()> {
        let bytes = self.encode().map_err(|reason| Error::InvalidBundleFile {
            path: path.to_path_buf(),
            reason,
        })?;
        let written = stage(path, &bytes).and_then(|tmp| promote(&tmp, path));
        written.map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })
    }

    pub(crate) fn cert_for(&self, node: NodeId) -> Option<&DeviceCert> {
        self.certs.iter().find(|cert| cert.node() == node)
    }

    pub(crate) fn encode(&self) -> Outcome<Vec<u8>> {
        let mut bytes = vec![VERSION];
        self.log.encode_into(&mut bytes);
        let count = u16::try_from(self.certs.len()).map_err(|_| TOO_MANY)?;
        bytes.extend_from_slice(&count.to_be_bytes());
        for cert in &self.certs {
            cert.write_framed(&mut bytes);
        }
        Ok(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Outcome<Self> {
        let (version, rest) = bytes.split_first().ok_or(CUT_SHORT)?;
        if *version != VERSION {
            return Err("the version is not known");
        }
        let (log, rest) = KeyLog::decode(rest).map_err(|_| "the key log is not valid")?;
        let (count, mut rest) = rest.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
        let count = usize::from(u16::from_be_bytes(*count));
        if count > MAX_DEVICES {
            return Err(TOO_MANY);
        }

        let mut certs = Vec::with_capacity(count);
        for _ in 0..count {
            let (length, after) = rest.split_first_chunk::<2>().ok_or(CUT_SHORT)?;
            let (cert, after) = after
                .split_at_checked(usize::from(u16::from_be_bytes(*length)))
                .ok_or(CUT_SHORT)?;
            let cert =
                DeviceCert::from_canonical_bytes(cert).map_err(|_| "a certificate is not valid")?;
            cert.verify(&log)
                .map_err(|_| "a certificate does not verify with the key log")?;
            certs.push(cert);
            rest = after;
        }
        if !rest.is_empty() {
            return Err("bytes follow the last certificate");
        }
        Ok(Self { log, certs })
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_BYTES, RotationBundle};
    use crate::{
        device_cert::{DeviceCert, DeviceRole},
        error::Error,
        fs::testing::TempDir,
        person::InceptionRecord,
        revocation::testing::node,
        root::RootKey,
        rotation::KeyLog,
    };

    fn rotated() -> (KeyLog, RootKey) {
        let next = RootKey::from_seed([2; 32]);
        let log = KeyLog::from(InceptionRecord::new(
            &RootKey::from_seed([1; 32]).public(),
            &next.public(),
        ));
        let log = log
            .rotate_to(&next, &RootKey::from_seed([3; 32]).public())
            .unwrap();
        (log, next)
    }

    fn cert(log: &KeyLog, root: &RootKey, seed: u8) -> DeviceCert {
        let name = format!("device {seed}").parse().unwrap();
        DeviceCert::issue(root, log, node(seed), DeviceRole::Full, name, 1_765_000_000).unwrap()
    }

    fn bundle() -> RotationBundle {
        let (log, root) = rotated();
        let certs = vec![cert(&log, &root, 7), cert(&log, &root, 8)];
        RotationBundle::new(log, certs)
    }

    #[test]
    fn a_bundle_is_stored_in_a_file_and_read_back() {
        let dir = TempDir::new("bundle-file");
        let path = dir.file("node.bundle");
        let bundle = bundle();
        let other = RotationBundle::new(rotated().0, Vec::new());

        assert_eq!(RotationBundle::load(&path).unwrap(), None);
        other.store(&path).unwrap();
        bundle.store(&path).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), bundle.encode().unwrap());
        assert_eq!(RotationBundle::load(&path).unwrap(), Some(bundle));
        assert_eq!(std::fs::read_dir(dir.file("")).unwrap().count(), 1);
    }

    #[test]
    fn a_file_that_is_not_a_bundle_is_refused_with_its_path() {
        let dir = TempDir::new("bundle-file-broken");
        let path = dir.file("node.bundle");
        let mut cut = bundle().encode().unwrap();
        cut.pop();

        for (bytes, expected) in [
            (cut, "the bytes end too early"),
            (b"\x02".to_vec(), "the version is not known"),
            (vec![0u8; MAX_BYTES as usize + 1], "the file is too large"),
        ] {
            std::fs::write(&path, bytes).unwrap();

            let error = RotationBundle::load(&path).unwrap_err();

            assert!(
                matches!(
                    &error,
                    Error::InvalidBundleFile { path: found, reason }
                        if *found == path && *reason == expected
                ),
                "{error}"
            );
        }
        let directory = RotationBundle::load(&dir.file(""));
        assert!(
            matches!(directory, Err(Error::ReadFile { .. }))
                || (cfg!(windows) && matches!(directory, Ok(None))),
            "{directory:?}"
        );
        assert!(matches!(
            bundle().store(&dir.file("absent").join("node.bundle")),
            Err(Error::WriteFile { .. })
        ));
    }

    #[test]
    fn a_bundle_has_the_number_of_its_key_log_and_finds_a_certificate_by_node() {
        let bundle = bundle();

        assert_eq!(bundle.root_seq(), 1);
        assert_eq!(
            RotationBundle::new(rotated().0.prefix(0).unwrap(), Vec::new()).root_seq(),
            0
        );
        assert_eq!(bundle.cert_for(node(8)), Some(&bundle.certs()[1]));
        assert_eq!(bundle.cert_for(node(9)), None);
    }

    #[test]
    fn the_bytes_round_trip() {
        let bundle = bundle();

        let read = RotationBundle::decode(&bundle.encode().unwrap()).unwrap();

        assert_eq!(read, bundle);
        assert_eq!(read.log().root_seq(), 1);
        assert_eq!(read.certs().len(), 2);
    }

    #[test]
    fn a_bundle_without_certificates_round_trips() {
        let bundle = RotationBundle::new(rotated().0, Vec::new());

        assert_eq!(
            RotationBundle::decode(&bundle.encode().unwrap()),
            Ok(bundle)
        );
    }

    #[test]
    fn a_device_gets_the_proof_with_its_own_certificate_and_the_new_log() {
        let bundle = bundle();

        let proof = bundle.proof_for(node(8)).unwrap();

        proof.verify().unwrap();
        assert_eq!(proof.cert().node(), node(8));
        assert_eq!(proof.cert().name().as_str(), "device 8");
        assert_eq!(proof.log(), bundle.log());
        assert_eq!(bundle.proof_for(node(9)), None);
    }

    #[test]
    fn the_layout_is_the_version_the_log_the_count_and_each_certificate_behind_its_length() {
        let bundle = bundle();
        let mut expected = vec![0x01];
        bundle.log().encode_into(&mut expected);
        expected.extend_from_slice(&[0, 2]);
        for cert in bundle.certs() {
            let cert = cert.to_canonical_bytes();
            expected.extend_from_slice(&(cert.len() as u16).to_be_bytes());
            expected.extend_from_slice(&cert);
        }

        assert_eq!(bundle.encode().unwrap(), expected);
    }

    #[test]
    fn bytes_that_are_cut_or_extended_do_not_parse() {
        let bytes = bundle().encode().unwrap();
        let mut longer = bytes.clone();
        longer.push(0);

        assert_eq!(RotationBundle::decode(&[]), Err("the bytes end too early"));
        assert_eq!(
            RotationBundle::decode(&bytes[..bytes.len() - 1]),
            Err("the bytes end too early")
        );
        assert_eq!(
            RotationBundle::decode(&longer),
            Err("bytes follow the last certificate")
        );
    }

    #[test]
    fn an_unknown_version_and_a_broken_log_are_refused() {
        let mut bytes = bundle().encode().unwrap();
        bytes[0] = 0x02;
        assert_eq!(
            RotationBundle::decode(&bytes),
            Err("the version is not known")
        );

        assert_eq!(
            RotationBundle::decode(&[0x01, 0, 1, 9]),
            Err("the key log is not valid")
        );
    }

    #[test]
    fn a_certificate_that_the_log_does_not_verify_is_refused() {
        let (log, root) = rotated();
        let before = KeyLog::from(log.inception().clone());
        let old = DeviceCert::issue(
            &RootKey::from_seed([1; 32]),
            &before,
            node(7),
            DeviceRole::Full,
            "old".parse().unwrap(),
            1,
        )
        .unwrap();
        let stale = RotationBundle::new(log.clone(), vec![old]);
        let mut changed = RotationBundle::new(log.clone(), vec![cert(&log, &root, 7)])
            .encode()
            .unwrap();
        let last = changed.len() - 1;
        changed[last] ^= 0x01;

        assert_eq!(
            RotationBundle::decode(&stale.encode().unwrap()),
            Err("a certificate does not verify with the key log")
        );
        assert!(RotationBundle::decode(&changed).is_err());
    }

    #[test]
    fn a_count_above_the_limit_is_refused() {
        let mut bytes = vec![0x01];
        rotated().0.encode_into(&mut bytes);
        bytes.extend_from_slice(&4097u16.to_be_bytes());

        assert_eq!(
            RotationBundle::decode(&bytes),
            Err("the bundle holds too many certificates")
        );
    }
}
