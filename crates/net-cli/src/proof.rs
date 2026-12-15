use std::{
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceProof, Discovery, Error, Identity, Invite, Locations, NodeConfig, NodeId, PublicServices,
    RelayAddr, RevocationList, RootStore,
};

use crate::{
    output::{THIS_DEVICE_IS_REVOKED, list_without_proof, proof_refusal, revocation_refusal},
    services::{REFUSAL, services_refusal},
};

pub const TEXT_LIMIT: usize = 192 * 1024;

pub fn beside(key_file: &Path) -> Locations {
    Locations {
        key_file: key_file.to_path_buf(),
        root_dir: PathBuf::new(),
    }
}

pub fn proof_path(key_file: &Path) -> PathBuf {
    beside(key_file).proof_file()
}

pub fn chosen_services(key_file: &Path) -> Result<Option<PublicServices>> {
    beside(key_file)
        .public_services()
        .map_err(|error| match services_refusal(&error) {
            Some(text) => anyhow!(text),
            None => error.into(),
        })
}

pub fn choose_services(key_file: &Path, choice: PublicServices) -> Result<()> {
    if let Some(dir) = key_file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    Ok(beside(key_file).set_public_services(choice)?)
}

pub fn require_services(key_file: &Path) -> Result<()> {
    if beside(key_file).own_relays()?.is_usable() {
        return Ok(());
    }
    match chosen_services(key_file)? {
        Some(PublicServices::On) => Ok(()),
        Some(PublicServices::Off) | None => Err(anyhow!(REFUSAL)),
    }
}

pub fn require_reach(key_file: &Path, invites: &[Invite]) -> Result<()> {
    if invites.iter().any(Invite::names_a_place) {
        return Ok(());
    }
    require_services(key_file)
}

pub fn revoked_path(key_file: &Path) -> PathBuf {
    beside(key_file).revocation_file()
}

#[cfg(test)]
pub fn bundle_path(key_file: &Path) -> PathBuf {
    beside(key_file).bundle_file()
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
    root_dir: &Path,
    key_file: &Path,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> Result<NodeConfig> {
    let locations = Locations {
        key_file: key_file.to_path_buf(),
        root_dir: root_dir.to_path_buf(),
    };
    let mut config = locations
        .node_config(identity, Discovery::Public { relay })
        .map_err(refuse_config)?;
    config.port = port;
    Ok(config)
}

pub fn join_config(
    identity: Identity,
    root_dir: &Path,
    key_file: &Path,
    relay: Option<RelayAddr>,
    port: Option<u16>,
    invites: &[Invite],
) -> Result<NodeConfig> {
    let locations = Locations {
        key_file: key_file.to_path_buf(),
        root_dir: root_dir.to_path_buf(),
    };
    let mut config = locations
        .node_config_for_join(identity, Discovery::Public { relay }, invites)
        .map_err(refuse_config)?;
    config.port = port;
    Ok(config)
}

fn refuse_config(error: Error) -> anyhow::Error {
    match error {
        Error::NodeFile { path, source } => match *source {
            source if path.extension().is_some_and(|found| found == "revoked") => {
                refuse_list(&path, source)
            }
            source => refuse_file(&path, source),
        },
        Error::ListWithoutProof { path } => anyhow!(list_without_proof(&path)),
        Error::ThisDeviceIsRevoked => anyhow!(THIS_DEVICE_IS_REVOKED),
        other => match services_refusal(&other) {
            Some(text) => anyhow!(text),
            None => other.into(),
        },
    }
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
    _path: &Path,
    own: NodeId,
) -> Result<bool, Error> {
    beside(key_file).keep_list(list, own)
}

pub fn seed_list(
    store: &RootStore,
    key_file: &Path,
    own: NodeId,
) -> Result<Option<RevocationList>> {
    Ok(beside(key_file).seed_list(store, own)?)
}

pub fn refresh_own(store: &RootStore, key_file: &Path, own: NodeId) -> Result<bool, Error> {
    beside(key_file).refresh_proof(store, own)
}

pub fn seed_bundle(store: &RootStore, key_file: &Path, own: NodeId) -> Result<bool, Error> {
    beside(key_file).seed_bundle(store, own)
}

pub fn catch_up(
    store: &RootStore,
    key_file: &Path,
    own: NodeId,
) -> Result<(bool, Option<RevocationList>)> {
    let caught = beside(key_file).catch_up(store, own)?;
    Ok((caught.proof_replaced, caught.list))
}

pub fn drop_outdated_list(key_file: &Path, proof: &DeviceProof) -> Result<bool> {
    let path = revoked_path(key_file);
    let outdated = match RevocationList::load(&path) {
        Ok(list) => list.verify(proof.log()).is_err(),
        Err(Error::RevocationListMissing { .. }) => false,
        Err(_) => true,
    };
    if outdated {
        std::fs::remove_file(&path)?;
    }
    Ok(outdated)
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

pub fn refuse_file(path: &Path, error: Error) -> anyhow::Error {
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

    use net_core::{
        DeviceProof, DeviceRole, Discovery, Error, Identity, Invite, PublicServices,
        RevocationList, RotationBundle,
    };

    use crate::services::REFUSAL;

    use super::{
        TEXT_LIMIT, beside, bundle_path, catch_up, choose_services, chosen_services,
        drop_outdated_list, installed, join_config, node_config, own_copy, proof_path, read_text,
        refresh_own, refuse_proof, require_reach, require_services, revoked_path, seed_bundle,
        seed_list,
    };
    use crate::{
        output::{THIS_DEVICE_IS_REVOKED, list_without_proof},
        testing::{TempDir, plain_store, proof_for, rotated, store_with_next},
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
                &self.dir.file("root"),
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
        assert!(matches!(config.discovery, Discovery::Off));
    }

    fn discovery_at(dir: &TempDir) -> anyhow::Result<Discovery> {
        let config = node_config(
            Identity::generate(),
            &dir.file("root"),
            &dir.file("node.key"),
            Some("https://relay.example".parse().unwrap()),
            None,
        )?;
        Ok(config.discovery)
    }

    #[test]
    fn the_relay_of_the_flag_is_used_only_while_the_public_services_are_on() {
        let dir = TempDir::new("services-flag");
        let key_file = dir.file("node.key");

        assert_eq!(chosen_services(&key_file).unwrap(), None);
        assert_eq!(
            require_services(&key_file).unwrap_err().to_string(),
            REFUSAL
        );

        choose_services(&key_file, PublicServices::On).unwrap();
        assert!(require_services(&key_file).is_ok());
        assert!(matches!(
            discovery_at(&dir).unwrap(),
            Discovery::Public { relay: Some(relay) } if relay.to_string() == "https://relay.example/"
        ));

        choose_services(&key_file, PublicServices::Off).unwrap();
        assert_eq!(
            require_services(&key_file).unwrap_err().to_string(),
            REFUSAL
        );
        assert!(matches!(discovery_at(&dir).unwrap(), Discovery::Off));
    }

    const PLAIN: &str = "tni_ahfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cf7a-tr4y";
    const WITH_RELAY: &str = "tni_alfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cecz-3ygo-swjb-ec2g-oteo-h7sf-bfzs-nsya-oedq-do6a-vaaq-libi-ptia-2ha";
    const LOCAL_ONLY: &str = "tni_alfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cecm-bkab-awqc-rzxe-itla";

    #[test]
    fn an_invite_that_names_a_place_needs_no_public_service() {
        let dir = TempDir::new("services-invite");
        let key_file = dir.file("node.key");
        let invite = |text: &str| Invite::parse(text).unwrap();
        let config = |invites: &[Invite]| {
            join_config(
                Identity::load_or_create(&key_file).unwrap(),
                &dir.file("root"),
                &key_file,
                None,
                Some(4433),
                invites,
            )
            .unwrap()
        };

        assert_eq!(
            require_reach(&key_file, &[invite(PLAIN)])
                .unwrap_err()
                .to_string(),
            REFUSAL
        );
        assert_eq!(
            require_reach(&key_file, &[]).unwrap_err().to_string(),
            REFUSAL
        );
        assert!(matches!(config(&[invite(PLAIN)]).discovery, Discovery::Off));
        for text in [WITH_RELAY, LOCAL_ONLY] {
            assert!(require_reach(&key_file, &[invite(PLAIN), invite(text)]).is_ok());
            let config = config(&[invite(text)]);
            assert!(matches!(config.discovery, Discovery::OwnRelays));
            assert!(!config.places.is_empty());
            assert_eq!(config.port, Some(4433));
        }
        assert!(invite(LOCAL_ONLY).is_local_only() && !invite(WITH_RELAY).is_local_only());

        choose_services(&key_file, PublicServices::On).unwrap();
        assert!(require_reach(&key_file, &[invite(PLAIN)]).is_ok());
        assert!(matches!(
            config(&[invite(PLAIN)]).discovery,
            Discovery::Public { .. }
        ));
        assert!(matches!(
            config(&[invite(WITH_RELAY)]).discovery,
            Discovery::OwnRelays
        ));
    }

    #[test]
    fn a_damaged_choice_is_refused_with_the_name_of_the_file() {
        let dir = TempDir::new("services-damaged-flag");
        let key_file = dir.file("node.key");
        std::fs::write(dir.file("node.services"), "on").unwrap();

        for error in [
            chosen_services(&key_file).unwrap_err(),
            require_services(&key_file).unwrap_err(),
            discovery_at(&dir).unwrap_err(),
        ] {
            let text = error.to_string();
            assert!(
                text.contains("node.services does not hold a choice"),
                "{text}"
            );
            assert!(text.contains("`net services on`"), "{text}");
        }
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

    struct RootMachine {
        root: TempDir,
        device: Device,
        store: net_core::RootStore,
    }

    fn root_machine() -> RootMachine {
        let root = TempDir::new("rotating-root");
        let store = store_with_next(&root);
        let mut device = Device::new();
        device.proof = store
            .issue_device(
                device.identity.id(),
                DeviceRole::Full,
                "desk".parse().unwrap(),
                1_765_000_000,
                None,
            )
            .unwrap();
        device
            .proof
            .install(&proof_path(&device.key_file()), &device.identity.id())
            .unwrap();
        RootMachine {
            root,
            device,
            store,
        }
    }

    #[test]
    fn the_bundle_lies_next_to_the_key_under_the_same_name() {
        assert_eq!(
            bundle_path(Path::new("/h/node.key")),
            Path::new("/h/node.bundle")
        );
        assert_eq!(
            bundle_path(Path::new("/h/node.bundle")),
            Path::new("/h/node.bundle.bundle")
        );
        assert_eq!(
            proof_path(Path::new("/h/node.bundle")),
            Path::new("/h/node.bundle.proof")
        );
        assert_eq!(
            revoked_path(Path::new("/h/node.bundle")),
            Path::new("/h/node.bundle.revoked")
        );
    }

    #[test]
    fn the_configuration_names_the_files_of_the_proof_and_the_bundle() {
        let device = with_proof();
        let (proof, bundle) = (
            device.dir.file("node.proof"),
            device.dir.file("node.bundle"),
        );

        let config = device.config().unwrap();

        assert_eq!(config.proof_file, Some(proof));
        assert_eq!(config.bundle_file, Some(bundle));
        assert_eq!(config.bundle, None);
    }

    #[test]
    fn the_root_machine_keeps_a_copy_of_the_bundle_next_to_its_key_after_a_rotation() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        let path = bundle_path(&key);

        assert!(!seed_bundle(&machine.store, &key, own).unwrap());
        rotated(&machine.store, own);
        assert!(!seed_bundle(&machine.store, &key, own).unwrap());
        assert!(!path.exists());
        assert!(catch_up(&machine.store, &key, own).unwrap().0);

        let bundle = machine.store.rotation_bundle().unwrap();
        assert_eq!(RotationBundle::load(&path).unwrap(), bundle);
        assert!(!seed_bundle(&machine.store, &key, own).unwrap());
        std::fs::write(&path, b"broken").unwrap();
        assert!(seed_bundle(&machine.store, &key, own).unwrap());
        assert_eq!(RotationBundle::load(&path).unwrap(), bundle);

        let config = node_config(
            net_core::Identity::load_or_create(&key).unwrap(),
            &machine.device.dir.file("root"),
            &key,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            config.share_file,
            Some(machine.device.dir.file("node.share"))
        );
        assert_eq!(
            config.pending_shares,
            Some(machine.device.dir.file("root").join("pending-shares"))
        );
        assert_eq!(config.bundle, bundle);
        assert_eq!(config.proof.unwrap().log().root_seq(), 1);
    }

    #[test]
    fn the_bundle_is_not_copied_for_another_node_or_without_a_proof() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        rotated(&machine.store, own);
        refresh_own(&machine.store, &key, own).unwrap();
        let stranger = net_core::Identity::generate().id();

        assert!(!seed_bundle(&machine.store, &key, stranger).unwrap());
        std::fs::remove_file(proof_path(&key)).unwrap();
        assert!(!seed_bundle(&machine.store, &key, own).unwrap());
        std::fs::write(proof_path(&key), b"broken").unwrap();
        assert!(seed_bundle(&machine.store, &key, own).is_err());
        assert!(!bundle_path(&key).exists());
    }

    #[test]
    fn a_broken_bundle_file_stops_the_configuration_and_a_reset_removes_the_file() {
        let device = with_proof();
        let path = device.dir.file("node.bundle");
        std::fs::write(&path, b"broken").unwrap();
        let key = device.key_file();

        let error = device.config().unwrap_err();

        assert!(
            error.to_string().contains("is not a valid rotation bundle"),
            "{error}"
        );
        Identity::load_or_create(&key).unwrap();
        beside(&key).reset_device().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn after_a_rotation_the_machine_takes_its_new_proof_from_the_bundle_once() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());

        assert!(!refresh_own(&machine.store, &key, own).unwrap());
        rotated(&machine.store, own);

        assert!(refresh_own(&machine.store, &key, own).unwrap());
        let stored = DeviceProof::load(&proof_path(&key)).unwrap();
        assert_eq!(stored.log().root_seq(), 1);
        assert_eq!(stored.cert().node(), own);
        assert_eq!(stored.cert().name().as_str(), "desk");
        assert!(!refresh_own(&machine.store, &key, own).unwrap());
        assert_eq!(DeviceProof::load(&proof_path(&key)).unwrap(), stored);
        assert!(machine.root.file("rotation.bundle").exists());
    }

    #[test]
    fn a_machine_that_lost_its_proof_file_takes_its_proof_from_the_root_directory() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        rotated(&machine.store, own);
        let path = proof_path(&key);
        let _ = std::fs::remove_file(&path);
        for name in ["node.bundle", "node.revoked"] {
            let _ = std::fs::remove_file(machine.device.dir.file(name));
        }

        let (replaced, _) = catch_up(&machine.store, &key, own).unwrap();

        assert!(replaced);
        let stored = DeviceProof::load(&path).unwrap();
        stored.verify().unwrap();
        assert_eq!((stored.cert().node(), stored.log().root_seq()), (own, 1));
        assert_eq!(
            RotationBundle::load(&bundle_path(&key)).unwrap(),
            machine.store.rotation_bundle().unwrap()
        );
        assert!(!catch_up(&machine.store, &key, own).unwrap().0);
        assert!(
            node_config(
                net_core::Identity::load_or_create(&key).unwrap(),
                &machine.device.dir.file("root"),
                &key,
                None,
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn a_machine_without_a_proof_or_without_a_new_certificate_keeps_its_files() {
        let machine = root_machine();
        let bare = Device::new();
        let outsider = Device::new();
        outsider
            .proof
            .install(&proof_path(&outsider.key_file()), &outsider.identity.id())
            .unwrap();
        rotated(&machine.store, machine.device.identity.id());

        assert!(!refresh_own(&machine.store, &bare.key_file(), bare.identity.id()).unwrap());
        assert!(!proof_path(&bare.key_file()).exists());
        assert!(
            !refresh_own(&machine.store, &outsider.key_file(), outsider.identity.id()).unwrap()
        );
        assert_eq!(
            DeviceProof::load(&proof_path(&outsider.key_file())).unwrap(),
            outsider.proof
        );
        assert!(
            !refresh_own(
                &machine.store,
                &machine.device.key_file(),
                bare.identity.id()
            )
            .unwrap()
        );
    }

    #[test]
    fn a_broken_proof_file_stops_the_refresh_and_stays() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        rotated(&machine.store, own);
        write(proof_path(&key), b"broken").unwrap();

        let error = refresh_own(&machine.store, &key, own).unwrap_err();

        assert!(matches!(error, Error::InvalidDeviceProof(_)), "{error}");
        assert_eq!(std::fs::read(proof_path(&key)).unwrap(), b"broken");
    }

    #[test]
    fn a_machine_without_root_keys_catches_up_with_nothing() {
        let device = Device::new();
        let nowhere = TempDir::new("no-root");
        let store = net_core::RootStore::new(&nowhere.file("root"));

        let caught = catch_up(&store, &device.key_file(), device.identity.id()).unwrap();

        assert_eq!(caught, (false, None));
        assert!(!nowhere.file("root").exists());
    }

    #[test]
    fn a_damaged_root_directory_is_reported_when_the_machine_catches_up() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        rotated(&machine.store, own);
        write(machine.root.file("rotation.bundle"), b"broken").unwrap();

        let error = catch_up(&machine.store, &key, own).unwrap_err();

        assert!(
            matches!(
                error.downcast_ref::<Error>(),
                Some(Error::InvalidBundleFile { .. })
            ),
            "{error}"
        );
    }

    #[test]
    fn catching_up_replaces_the_proof_and_the_list_of_the_machine() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        let lost = stranger().cert().node();
        let old = machine.store.revoke(lost, own, None).unwrap();
        assert!(own_copy(&old, &key, &revoked_path(&key), own).unwrap());
        rotated(&machine.store, own);

        let (replaced, list) = catch_up(&machine.store, &key, own).unwrap();

        let list = list.unwrap();
        assert!(replaced);
        assert_eq!((list.root_seq(), list.version()), (1, 2));
        assert_eq!(list.nodes(), [lost]);
        assert_eq!(RevocationList::load(&revoked_path(&key)).unwrap(), list);
        let proof = DeviceProof::load(&proof_path(&key)).unwrap();
        list.verify(proof.log()).unwrap();
        assert_eq!(catch_up(&machine.store, &key, own).unwrap(), (false, None));
    }

    #[test]
    fn catching_up_finishes_a_refresh_that_stopped_after_the_proof() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        let old = machine
            .store
            .revoke(stranger().cert().node(), own, None)
            .unwrap();
        assert!(own_copy(&old, &key, &revoked_path(&key), own).unwrap());
        rotated(&machine.store, own);
        assert!(refresh_own(&machine.store, &key, own).unwrap());

        let (replaced, list) = catch_up(&machine.store, &key, own).unwrap();

        assert!(!replaced);
        assert_eq!(list.unwrap().root_seq(), 1);
        assert_eq!(
            RevocationList::load(&revoked_path(&key))
                .unwrap()
                .root_seq(),
            1
        );
    }

    #[test]
    fn a_list_that_the_new_proof_does_not_verify_is_removed() {
        let machine = root_machine();
        let (key, own) = (machine.device.key_file(), machine.device.identity.id());
        let path = revoked_path(&key);
        let old = machine
            .store
            .revoke(stranger().cert().node(), own, None)
            .unwrap();
        let before = machine.device.proof.clone();

        assert!(!drop_outdated_list(&key, &before).unwrap());
        assert!(own_copy(&old, &key, &path, own).unwrap());
        assert!(!drop_outdated_list(&key, &before).unwrap());
        assert!(path.exists());

        rotated(&machine.store, own);
        let new = machine
            .store
            .rotation_bundle()
            .unwrap()
            .unwrap()
            .proof_for(own)
            .unwrap();
        assert!(drop_outdated_list(&key, &new).unwrap());
        assert!(!path.exists());

        write(&path, b"broken").unwrap();
        assert!(drop_outdated_list(&key, &new).unwrap());
        assert!(!path.exists());

        let current = machine.store.revocation_list().unwrap().unwrap();
        current.store(&path).unwrap();
        assert!(!drop_outdated_list(&key, &new).unwrap());
        assert_eq!(RevocationList::load(&path).unwrap(), current);
    }
}
