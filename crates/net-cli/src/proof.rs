use std::{
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceProof, Discovery, Error, Identity, NodeConfig, NodeId, RelayAddr, RevocationList,
    RootStore,
};

use crate::output::{
    THIS_DEVICE_IS_REVOKED, list_without_proof, proof_refusal, revocation_refusal,
};

pub const TEXT_LIMIT: usize = 192 * 1024;

const EXTENSION: &str = "proof";
const REVOKED_EXTENSION: &str = "revoked";

pub fn proof_path(key_file: &Path) -> PathBuf {
    beside(key_file, EXTENSION)
}

pub fn revoked_path(key_file: &Path) -> PathBuf {
    beside(key_file, REVOKED_EXTENSION)
}

fn beside(key_file: &Path, wanted: &str) -> PathBuf {
    let taken = key_file
        .extension()
        .is_some_and(|extension| extension == EXTENSION || extension == REVOKED_EXTENSION);
    if taken {
        let mut name = key_file.as_os_str().to_owned();
        name.push(".");
        name.push(wanted);
        PathBuf::from(name)
    } else {
        key_file.with_extension(wanted)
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
    let own = identity.id();
    let proof = installed(&proof_path(key_file), Some(own))?;
    let revocation_file = std::path::absolute(revoked_path(key_file))?;
    let revocation = revocation(&revocation_file, proof.as_ref())?;
    if revocation.as_ref().is_some_and(|list| list.contains(&own)) {
        bail!(THIS_DEVICE_IS_REVOKED);
    }
    Ok(NodeConfig {
        identity,
        discovery: Discovery::Public { relay },
        port,
        proof,
        revocation,
        revocation_file: Some(revocation_file),
    })
}

pub fn revocation(path: &Path, proof: Option<&DeviceProof>) -> Result<Option<RevocationList>> {
    let list = match RevocationList::load(path) {
        Ok(list) => list,
        Err(Error::RevocationListMissing { .. }) => return Ok(None),
        Err(error) => return Err(refuse_list(path, error)),
    };
    let Some(proof) = proof else {
        bail!(list_without_proof(path));
    };
    list.verify(proof.log())
        .map_err(|error| refuse_list(path, error))?;
    Ok(Some(list))
}

pub fn own_copy(
    list: &RevocationList,
    key_file: &Path,
    path: &Path,
    own: NodeId,
) -> Result<bool, Error> {
    let proof = match DeviceProof::load(&proof_path(key_file)) {
        Ok(proof) => proof,
        Err(Error::ProofMissing { .. }) => return Ok(false),
        Err(error) => return Err(error),
    };
    if proof.cert().node() != own {
        return Ok(false);
    }
    list.verify(proof.log())?;
    list.store(path)?;
    Ok(true)
}

pub fn seed_list(
    store: &RootStore,
    key_file: &Path,
    own: NodeId,
) -> Result<Option<RevocationList>> {
    let Some(list) = store.revocation_list()? else {
        return Ok(None);
    };
    let path = std::path::absolute(revoked_path(key_file))?;
    let stale = match RevocationList::load(&path) {
        Ok(current) => list.is_newer_than(&current),
        Err(_) => true,
    };
    if stale && own_copy(&list, key_file, &path, own)? {
        return Ok(Some(list));
    }
    Ok(None)
}

fn refuse_list(path: &Path, error: Error) -> anyhow::Error {
    match revocation_refusal(&error) {
        Some(text) => anyhow!("{}: {text}", path.display()),
        None => error.into(),
    }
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

    use net_core::{DeviceProof, DeviceRole, Discovery, Error, Identity, RevocationList};

    use super::{
        TEXT_LIMIT, installed, node_config, own_copy, proof_path, read_text, refuse_proof,
        revoked_path, seed_list,
    };
    use crate::{
        output::{THIS_DEVICE_IS_REVOKED, list_without_proof},
        testing::{TempDir, plain_store, proof_for},
    };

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

    fn revoked(nodes: &[net_core::NodeId]) -> RevocationList {
        let dir = TempDir::new("root");
        let store = plain_store(&dir);
        let own = Identity::generate().id();
        nodes
            .iter()
            .map(|node| store.revoke(*node, own, None).unwrap())
            .next_back()
            .unwrap()
    }

    fn with_proof() -> Device {
        let device = Device::new();
        device
            .proof
            .install(&device.dir.file("node.proof"), &device.identity.id())
            .unwrap();
        device
    }

    #[test]
    fn the_machine_keeps_a_copy_of_a_new_list_only_with_its_own_proof() {
        let device = with_proof();
        let own = device.identity.id();
        let path = device.dir.file("node.revoked");
        let first = revoked(&[stranger().cert().node()]);
        let second = revoked(&[stranger().cert().node(), stranger().cert().node()]);

        assert!(own_copy(&first, &device.key_file(), &path, own).unwrap());
        assert_eq!(RevocationList::load(&path).unwrap(), first);
        assert!(own_copy(&second, &device.key_file(), &path, own).unwrap());
        assert_eq!(RevocationList::load(&path).unwrap(), second);

        let other = Identity::generate().id();
        assert!(!own_copy(&first, &device.key_file(), &path, other).unwrap());
        assert_eq!(RevocationList::load(&path).unwrap(), second);

        let bare = Device::new();
        let absent = bare.dir.file("node.revoked");
        assert!(!own_copy(&first, &bare.key_file(), &absent, bare.identity.id()).unwrap());
        assert!(!absent.exists());
    }

    #[test]
    fn the_root_machine_takes_the_list_of_the_root_directory_when_its_own_is_older() {
        let device = with_proof();
        let own = device.identity.id();
        let path = device.dir.file("node.revoked");
        let root = TempDir::new("seed-root");
        let store = plain_store(&root);

        assert_eq!(seed_list(&store, &device.key_file(), own).unwrap(), None);
        assert!(!path.exists());

        let first = store.revoke(stranger().cert().node(), own, None).unwrap();
        assert_eq!(
            seed_list(&store, &device.key_file(), own).unwrap().as_ref(),
            Some(&first)
        );
        assert_eq!(RevocationList::load(&path).unwrap(), first);
        assert_eq!(seed_list(&store, &device.key_file(), own).unwrap(), None);

        let second = store.revoke(stranger().cert().node(), own, None).unwrap();
        assert_eq!(
            seed_list(&store, &device.key_file(), own).unwrap().as_ref(),
            Some(&second)
        );
        assert_eq!(RevocationList::load(&path).unwrap(), second);

        std::fs::write(&path, b"broken").unwrap();
        assert_eq!(
            seed_list(&store, &device.key_file(), own).unwrap().as_ref(),
            Some(&second)
        );
        assert_eq!(RevocationList::load(&path).unwrap(), second);
    }

    #[test]
    fn a_machine_without_its_own_proof_takes_no_list_of_the_root_directory() {
        let bare = Device::new();
        let root = TempDir::new("seed-root-bare");
        let store = plain_store(&root);
        store
            .revoke(stranger().cert().node(), bare.identity.id(), None)
            .unwrap();

        let seeded = seed_list(&store, &bare.key_file(), bare.identity.id()).unwrap();

        assert_eq!(seeded, None);
        assert!(!bare.dir.file("node.revoked").exists());
    }

    #[test]
    fn a_copy_of_a_list_that_the_proof_does_not_verify_is_not_stored() {
        let device = with_proof();
        let own = device.identity.id();
        let path = device.dir.file("node.revoked");
        let mut bytes = revoked(&[stranger().cert().node()]).to_canonical_bytes();
        bytes[1] ^= 0x01;
        let foreign = RevocationList::from_canonical_bytes(&bytes).unwrap();
        write(device.dir.file("broken.proof"), b"not a proof").unwrap();

        let error = own_copy(&foreign, &device.key_file(), &path, own).unwrap_err();
        let broken = own_copy(&foreign, &device.dir.file("broken.key"), &path, own).unwrap_err();

        assert!(
            matches!(error, Error::RevocationPersonMismatch { .. }),
            "{error}"
        );
        assert!(matches!(broken, Error::InvalidDeviceProof(_)), "{broken}");
        assert!(!path.exists());
    }

    #[test]
    fn the_list_lies_next_to_the_key_under_the_same_name() {
        for (key, list) in [
            ("/h/.thenet/node.key", "/h/.thenet/node.revoked"),
            ("/h/.thenet/dev.key", "/h/.thenet/dev.revoked"),
            ("/h/.thenet/node", "/h/.thenet/node.revoked"),
            ("/h/node.revoked", "/h/node.revoked.revoked"),
            ("/h/node.proof", "/h/node.proof.revoked"),
        ] {
            assert_eq!(revoked_path(Path::new(key)), Path::new(list));
        }
        assert_eq!(
            proof_path(Path::new("/h/node.revoked")),
            Path::new("/h/node.revoked.proof")
        );
    }

    #[test]
    fn a_node_with_the_list_of_its_person_gets_it_in_the_configuration() {
        let device = with_proof();
        let list = revoked(&[stranger().cert().node(), stranger().cert().node()]);
        write(device.dir.file("node.revoked"), list.to_canonical_bytes()).unwrap();

        let config = device.config().unwrap();

        assert_eq!(config.revocation, Some(list));
    }

    #[test]
    fn the_configuration_names_the_file_of_the_list_also_when_there_is_none() {
        let device = with_proof();
        let path = device.dir.file("node.revoked");

        let config = device.config().unwrap();

        assert_eq!(config.revocation_file, Some(path));
        assert_eq!(config.revocation, None);
    }

    #[test]
    fn a_node_without_a_list_file_gets_a_configuration_without_a_list() {
        let config = with_proof().config().unwrap();

        assert!(config.proof.is_some());
        assert_eq!(config.revocation, None);
    }

    #[test]
    fn a_list_file_that_is_broken_is_refused() {
        let device = with_proof();
        let path = device.dir.file("node.revoked");
        write(&path, b"not a list").unwrap();

        let text = device.config().unwrap_err().to_string();

        assert!(
            text.starts_with(&format!(
                "{}: this is not a revocation list: ",
                path.display()
            )),
            "{text}"
        );
    }

    #[test]
    fn a_list_with_a_changed_signature_is_refused() {
        let device = with_proof();
        let path = device.dir.file("node.revoked");
        let mut bytes = revoked(&[stranger().cert().node()]).to_canonical_bytes();
        *bytes.last_mut().unwrap() ^= 0x01;
        write(&path, bytes).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert!(
            text.starts_with(&format!(
                "{}: the revocation list is not valid: ",
                path.display()
            )),
            "{text}"
        );
    }

    #[test]
    fn the_list_of_another_person_is_refused() {
        let device = with_proof();
        let own = device.proof.cert().person_id();
        let path = device.dir.file("node.revoked");
        let mut bytes = revoked(&[stranger().cert().node()]).to_canonical_bytes();
        bytes[1] ^= 0x01;
        let foreign = RevocationList::from_canonical_bytes(&bytes).unwrap();
        write(&path, bytes).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert_ne!(foreign.person_id(), own);
        assert_eq!(
            text,
            format!(
                "{}: this revocation list belongs to {}, this device belongs to {own}.",
                path.display(),
                foreign.person_id()
            )
        );
    }

    #[test]
    fn a_list_on_a_device_without_a_proof_is_refused() {
        let device = Device::new();
        let path = device.dir.file("node.revoked");
        let list = revoked(&[stranger().cert().node()]);
        write(&path, list.to_canonical_bytes()).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert_eq!(text, list_without_proof(&path));
    }

    #[test]
    fn a_device_that_its_list_names_does_not_get_a_configuration() {
        let device = with_proof();
        let list = revoked(&[stranger().cert().node(), device.identity.id()]);
        write(device.dir.file("node.revoked"), list.to_canonical_bytes()).unwrap();

        let text = device.config().unwrap_err().to_string();

        assert_eq!(text, THIS_DEVICE_IS_REVOKED);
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
            "the input is longer than 196608 bytes."
        );
        assert!(TEXT_LIMIT >= 4 + (128 * 1024usize).div_ceil(3) * 4);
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
