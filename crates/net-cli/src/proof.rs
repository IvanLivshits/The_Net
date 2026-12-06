use std::{
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use net_core::{DeviceProof, Discovery, Error, Identity, NodeConfig, NodeId, RelayAddr};

use crate::output::proof_refusal;

pub const TEXT_LIMIT: usize = 32 * 1024;

const EXTENSION: &str = "proof";

pub fn proof_path(key_file: &Path) -> PathBuf {
    if key_file
        .extension()
        .is_some_and(|extension| extension == EXTENSION)
    {
        let mut name = key_file.as_os_str().to_owned();
        name.push(".");
        name.push(EXTENSION);
        PathBuf::from(name)
    } else {
        key_file.with_extension(EXTENSION)
    }
}

pub fn read_text(input: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    input
        .take(TEXT_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| anyhow!("reading the input: {source}"))?;
    if bytes.len() > TEXT_LIMIT {
        bail!("the input is longer than {TEXT_LIMIT} bytes.");
    }
    String::from_utf8(bytes).map_err(|_| anyhow!("the input is not text."))
}

pub fn installed(path: &Path, own: Option<NodeId>) -> Result<Option<DeviceProof>> {
    let proof = match DeviceProof::load(path) {
        Ok(proof) => proof,
        Err(Error::ProofMissing { .. }) => return Ok(None),
        Err(error) => return Err(refuse_file(path, error)),
    };

    let found = proof.cert().node();
    if let Some(expected) = own
        && expected != found
    {
        return Err(refuse_file(
            path,
            Error::ProofForAnotherDevice { expected, found },
        ));
    }
    Ok(Some(proof))
}

pub fn node_config(
    identity: Identity,
    key_file: &Path,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> Result<NodeConfig> {
    let proof = installed(&proof_path(key_file), Some(identity.id()))?;
    Ok(NodeConfig {
        identity,
        discovery: Discovery::Public { relay },
        port,
        proof,
    })
}

pub fn refuse_proof(error: Error) -> anyhow::Error {
    match proof_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

fn refuse_file(path: &Path, error: Error) -> anyhow::Error {
    match proof_refusal(&error) {
        Some(text) => anyhow!("{}: {text}", path.display()),
        None => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::write,
        io::{self, Read},
        path::Path,
    };

    use net_core::{DeviceProof, DeviceRole, Discovery, Identity};

    use super::{TEXT_LIMIT, installed, node_config, proof_path, read_text, refuse_proof};
    use crate::testing::{TempDir, proof_for};

    struct Device {
        dir: TempDir,
        identity: Identity,
        proof: DeviceProof,
    }

    impl Device {
        fn new() -> Self {
            let dir = TempDir::new("device");
            let identity = Identity::load_or_create(&dir.file("node.key")).unwrap();
            let proof = proof_for(identity.id(), "laptop", DeviceRole::Full);
            Self {
                dir,
                identity,
                proof,
            }
        }

        fn key_file(&self) -> std::path::PathBuf {
            self.dir.file("node.key")
        }

        fn config(self) -> anyhow::Result<net_core::NodeConfig> {
            let key_file = self.key_file();
            node_config(
                self.identity,
                &key_file,
                Some("https://relay.example".parse().unwrap()),
                Some(4000),
            )
        }
    }

    fn stranger() -> DeviceProof {
        proof_for(Identity::generate().id(), "other", DeviceRole::Full)
    }

    #[test]
    fn the_proof_lies_next_to_the_key_under_the_same_name() {
        for (key, proof) in [
            ("/h/.thenet/node.key", "/h/.thenet/node.proof"),
            ("/h/.thenet/dev.key", "/h/.thenet/dev.proof"),
            ("/h/.thenet/node", "/h/.thenet/node.proof"),
            ("/h/.thenet/a.b.key", "/h/.thenet/a.b.proof"),
            ("node.key", "node.proof"),
        ] {
            assert_eq!(proof_path(Path::new(key)), Path::new(proof));
        }
    }

    #[test]
    fn a_key_file_that_ends_in_proof_does_not_share_its_path_with_the_proof() {
        assert_eq!(
            proof_path(Path::new("/h/node.proof")),
            Path::new("/h/node.proof.proof")
        );
    }

    #[test]
    fn a_node_without_a_proof_file_gets_a_configuration_without_a_proof() {
        let device = Device::new();
        let id = device.identity.id();

        let config = device.config().unwrap();

        assert_eq!(config.proof, None);
        assert_eq!(config.identity.id(), id);
        assert_eq!(config.port, Some(4000));
        assert!(matches!(
            config.discovery,
            Discovery::Public { relay: Some(relay) } if relay.to_string() == "https://relay.example/"
        ));
    }

    #[test]
    fn a_node_with_its_own_proof_gets_it_in_the_configuration() {
        let device = Device::new();
        let proof = device.proof.clone();
        proof
            .install(&device.dir.file("node.proof"), &device.identity.id())
            .unwrap();

        let config = device.config().unwrap();

        assert_eq!(config.proof, Some(proof));
    }

    #[test]
    fn the_proof_of_another_device_is_refused() {
        let device = Device::new();
        let path = device.dir.file("node.proof");
        let foreign = stranger();
        foreign.save(&path).unwrap();
        let own = device.identity.id().short();

        let text = device.config().unwrap_err().to_string();

        assert_eq!(
            text,
            format!(
                "{}: this proof is for device {}, this device is {}. Nothing was changed.",
                path.display(),
                foreign.cert().node().short(),
                own
            )
        );
    }

    #[test]
    fn a_proof_file_that_is_broken_is_refused() {
        let device = Device::new();
        let path = device.dir.file("node.proof");
        write(&path, b"not a proof").unwrap();

        let text = device.config().unwrap_err().to_string();

        assert_eq!(
            text,
            format!(
                "{}: this is not a device proof: the version is not known.",
                path.display()
            )
        );
    }

    #[test]
    fn a_proof_file_with_a_changed_byte_is_refused() {
        let device = Device::new();
        let path = device.dir.file("node.proof");
        let mut bytes = device.proof.to_canonical_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        write(&path, bytes).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert_eq!(
            text,
            format!(
                "{}: the device proof is not valid: the signature is not valid.",
                path.display()
            )
        );
    }

    #[test]
    fn a_proof_file_that_cannot_be_read_keeps_the_error_of_the_core() {
        let device = Device::new();
        std::fs::create_dir(device.dir.file("node.proof")).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert!(text.starts_with("reading "), "{text}");
    }

    #[test]
    fn an_installed_proof_is_read_without_the_key_of_the_device() {
        let device = Device::new();
        let path = device.dir.file("node.proof");
        device.proof.save(&path).unwrap();
        let other = Identity::generate().id();

        assert_eq!(installed(&path, None).unwrap(), Some(device.proof.clone()));
        assert_eq!(
            installed(&path, Some(device.identity.id())).unwrap(),
            Some(device.proof)
        );
        assert!(installed(&path, Some(other)).is_err());
        assert_eq!(
            installed(&device.dir.file("absent.proof"), None).unwrap(),
            None
        );
    }

    #[test]
    fn text_is_read_up_to_the_limit() {
        let fits = vec![b'a'; TEXT_LIMIT];
        let long = vec![b'a'; TEXT_LIMIT + 1];

        assert_eq!(read_text(&b"tnd_abc\n"[..]).unwrap(), "tnd_abc\n");
        assert_eq!(read_text(&fits[..]).unwrap().len(), TEXT_LIMIT);
        assert_eq!(
            read_text(&long[..]).unwrap_err().to_string(),
            "the input is longer than 32768 bytes."
        );
        assert_eq!(
            read_text(&[0xff, 0xfe][..]).unwrap_err().to_string(),
            "the input is not text."
        );
    }

    #[test]
    fn a_failed_read_is_reported() {
        struct Broken;

        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("pipe closed"))
            }
        }

        assert_eq!(
            read_text(Broken).unwrap_err().to_string(),
            "reading the input: pipe closed"
        );
    }

    #[test]
    fn an_error_without_a_special_text_keeps_its_own() {
        let error = "tnd".parse::<DeviceProof>().unwrap_err();

        assert_eq!(
            refuse_proof(error).to_string(),
            "this is not a device proof: the text does not start with `tnd_`."
        );
        assert_eq!(
            refuse_proof(net_core::Error::EchoMismatch).to_string(),
            "echo mismatch"
        );
    }
}
