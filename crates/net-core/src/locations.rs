use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use crate::{
    bundle::RotationBundle,
    config::{Discovery, NodeConfig},
    device_proof::DeviceProof,
    error::{Error, Result},
    id::NodeId,
    identity::{DeviceReset, Identity},
    invite::Invite,
    passphrase::Passphrase,
    relay::{
        AddressRecord, InvitePlaces, OwnRelays, RelayKey, RelayList, RelayLists, RelayPack,
        RelaySecret, SharedRelay, lists::ListFiles, reach::RelayStatus,
    },
    revocation::RevocationList,
    root_store::RootStore,
    rotation::KeyLog,
    services::PublicServices,
    sound::SoundChoice,
};

const KEY_FILE: &str = "NET_KEY_FILE";
const ROOT_DIR: &str = "NET_ROOT_DIR";
const DIR: &str = ".thenet";
const PROOF: &str = "proof";
const REVOKED: &str = "revoked";
const BUNDLE: &str = "bundle";
const SHARE: &str = "share";
const FRIENDS: &str = "friends";
const DEVICES: &str = "devices";
const PENDING_SHARES: &str = "pending-shares";
const SERVICES: &str = "services";
const SOUND: &str = "sound";
const RELAYS: &str = "relays";
const ADDRESSES: &str = "addresses";
const RELAY_KEY: &str = "relay-key";
const RELAY_TRUST: &str = "relay-trust";
const RELAY_ADMITTED: &str = "relay-admitted";
const RELAY_REVOKED: &str = "relay-revoked";
const RUNNING: &str = "running";
const GUEST: &str = "guest";
const BESIDE: [&str; 9] = [
    PROOF,
    REVOKED,
    BUNDLE,
    SHARE,
    SERVICES,
    RELAYS,
    ADDRESSES,
    SOUND,
    crate::model::MODELS,
];

/// Where The Net keeps the files of this machine when nobody names another place.
///
/// Every program of The Net starts from these paths, so they all work on one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locations {
    /// The file with the secret key of this node.
    pub key_file: PathBuf,
    /// The directory with the root keys of the person.
    pub root_dir: PathBuf,
}

impl Locations {
    /// Reads the paths from the environment.
    ///
    /// `NET_KEY_FILE` names the key file and `NET_ROOT_DIR` names the root directory. A
    /// path without its variable is `.thenet/node.key` or `.thenet/root` in the home
    /// directory. The home directory is `HOME`, then `USERPROFILE`, then the current
    /// directory.
    pub fn from_env() -> Self {
        Self::from(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os(KEY_FILE),
            std::env::var_os(ROOT_DIR),
        )
    }

    /// The file of the device proof of this node. It lies next to the key file and has
    /// its name with the extension `proof`: `node.key` gives `node.proof`.
    ///
    /// The files that a node keeps next to its key have the extensions `proof`, `revoked`,
    /// `bundle`, `share`, `services`, `relays` and `addresses`. A key file that has one of them keeps its whole name, so
    /// `node.proof` gives `node.proof.proof` and no file takes the place of another.
    pub fn proof_file(&self) -> PathBuf {
        let taken = self
            .key_file
            .extension()
            .is_some_and(|extension| BESIDE.iter().any(|used| extension == *used));
        if taken {
            let mut name = self.key_file.as_os_str().to_owned();
            name.push(".");
            name.push(PROOF);
            PathBuf::from(name)
        } else {
            self.key_file.with_extension(PROOF)
        }
    }

    /// The file of the revocation list of this node: the name of [`Locations::proof_file`]
    /// with the extension `revoked`.
    pub fn revocation_file(&self) -> PathBuf {
        self.proof_file().with_extension(REVOKED)
    }

    /// The directory of the friends of the person on this device: the name of
    /// [`Locations::proof_file`] with the extension `friends`.
    pub fn friends_dir(&self) -> PathBuf {
        self.proof_file().with_extension(FRIENDS)
    }

    /// The file of the devices of the own person that this device met: the name of
    /// [`Locations::proof_file`] with the extension `devices`.
    pub fn devices_file(&self) -> PathBuf {
        self.proof_file().with_extension(DEVICES)
    }

    /// The file of the rotation bundle of this node: the name of [`Locations::proof_file`]
    /// with the extension `bundle`.
    pub fn bundle_file(&self) -> PathBuf {
        self.proof_file().with_extension(BUNDLE)
    }

    /// The file of the quorum share of this node: the name of [`Locations::proof_file`]
    /// with the extension `share`.
    pub fn share_file(&self) -> PathBuf {
        self.proof_file().with_extension(SHARE)
    }

    /// The file of the choice for the public services on this device: the name of
    /// [`Locations::proof_file`] with the extension `services`.
    pub fn services_file(&self) -> PathBuf {
        self.proof_file().with_extension(SERVICES)
    }

    /// The choice of the person for the public relays and the public lookup service on this
    /// device. `None` means that nobody asked the person yet.
    ///
    /// A damaged file is an [`Error::ServicesFile`] and never a choice. The call reads a
    /// file: do not make it on an async thread.
    pub fn public_services(&self) -> Result<Option<PublicServices>> {
        PublicServices::load(&self.services_file())
    }

    /// Stores the choice of the person for the public services on this device. A node that
    /// runs keeps its old choice until it starts again.
    pub fn set_public_services(&self, choice: PublicServices) -> Result<()> {
        choice.store(&self.services_file())
    }

    /// The file of the sound devices that the person chose on this device: the name of
    /// [`Locations::proof_file`] with the extension `sound`. Nothing sends it anywhere.
    pub fn sound_file(&self) -> PathBuf {
        self.proof_file().with_extension(SOUND)
    }

    /// The sound devices that the person chose on this device. The call reads a file: do
    /// not make it on an async thread.
    pub fn sound_choice(&self) -> Result<SoundChoice> {
        SoundChoice::load(&self.sound_file())
    }

    /// Stores the sound devices that the person chose on this device.
    pub fn set_sound_choice(&self, choice: &SoundChoice) -> Result<()> {
        choice.store(&self.sound_file())
    }

    /// The file with the relay list of the person. It lies next to the key file and has
    /// the extension `relays`.
    pub fn relays_file(&self) -> PathBuf {
        self.proof_file().with_extension(RELAYS)
    }

    /// The file with the address records of the relays of the person. It lies next to the
    /// key file and has the extension `addresses`.
    pub fn addresses_file(&self) -> PathBuf {
        self.proof_file().with_extension(ADDRESSES)
    }

    /// The file with the secret key of the relay that this machine runs. It lies next to
    /// the key file and has the extension `relay-key`.
    pub fn relay_key_file(&self) -> PathBuf {
        self.proof_file().with_extension(RELAY_KEY)
    }

    /// The base name of the marker of a running node. It lies next to the key file and has
    /// the extension `running`. A running node adds its process id and its start time to
    /// the name.
    pub fn running_file(&self) -> PathBuf {
        self.proof_file().with_extension(RUNNING)
    }

    /// The base name of the files that bring the guest token of an invite to the relay of
    /// this machine. It lies next to the key file and has the extension `guest`.
    pub fn guests_file(&self) -> PathBuf {
        self.proof_file().with_extension(GUEST)
    }

    /// What the relay of this machine said about itself last, and if a relay process runs
    /// now. `None` if this machine never ran a relay. A file that is damaged is an
    /// [`Error::InvalidRelayStatus`].
    pub fn relay_status(&self) -> Result<Option<RelayStatus>> {
        RelayStatus::load(&self.guests_file())
    }

    fn list_files(&self) -> ListFiles {
        ListFiles {
            trust: self.relay_trust_file(),
            admitted: self.admitted_file(),
            revoked: self.relay_revoked_file(),
            relays: self.relays_file(),
            records: self.addresses_file(),
        }
    }

    /// The file with the key log that the relay of this machine trusts, when the machine
    /// holds no root keys. It lies next to the key file and has the extension
    /// `relay-trust`.
    pub fn relay_trust_file(&self) -> PathBuf {
        self.proof_file().with_extension(RELAY_TRUST)
    }

    /// The file with the admitted list of the relay of this machine. It lies next to the
    /// key file and has the extension `relay-admitted`.
    pub fn admitted_file(&self) -> PathBuf {
        self.proof_file().with_extension(RELAY_ADMITTED)
    }

    /// The file with the revocation list of the relay of this machine. It lies next to
    /// the key file and has the extension `relay-revoked`.
    pub fn relay_revoked_file(&self) -> PathBuf {
        self.proof_file().with_extension(RELAY_REVOKED)
    }

    /// Takes a pack for a relay on a machine without the root keys, and stores its parts
    /// next to the key of this node. Returns what the relay holds after that.
    ///
    /// The first pack fixes the person of the relay. A later pack is taken only if its
    /// key log is the stored log or continues it: the log of another person, a shorter
    /// log and a log with another rotation at the same place give
    /// [`Error::RelayTrustMismatch`]. Each list must be signed by the current root key of
    /// the log. The relay list must hold the relay key of this machine:
    /// [`Error::RelayNotInPack`]. An admitted list or a revocation list that is older than
    /// the stored one gives [`Error::AdmittedListNotNewer`] or
    /// [`Error::RevocationListNotNewer`]. On an error nothing is stored. A machine without
    /// a relay key gives [`Error::InvalidRelayKeyFile`].
    pub fn import_relay_pack(&self, pack: &RelayPack, now: u64) -> Result<RelayLists> {
        let key_file = self.relay_key_file();
        let own = RelaySecret::load(&key_file)?
            .ok_or(Error::InvalidRelayKeyFile { path: key_file })?
            .public();
        RelayLists::take(&self.list_files(), pack, own, now).map(|(lists, _)| lists)
    }

    /// The lists of the relay of this machine, when the machine holds no root keys.
    /// `None` if no pack was imported. A file that is damaged or does not verify is an
    /// [`Error::InvalidRelayFile`].
    pub fn relay_lists(&self) -> Result<Option<RelayLists>> {
        RelayLists::load(&self.list_files())
    }

    /// The address record that the relay of this machine signed last, or `None` if the
    /// machine has no relay key or its relay signed no record yet.
    pub fn own_relay_record(&self) -> Result<Option<AddressRecord>> {
        match RelaySecret::load(&self.relay_key_file())? {
            Some(secret) => self.relay_record_of(secret.public()),
            None => Ok(None),
        }
    }

    pub(crate) fn relay_record_of(&self, relay: RelayKey) -> Result<Option<AddressRecord>> {
        let log = match self.trusted_log() {
            Err(Error::ProofMissing { .. }) => {
                return crate::relay::lone_record(&self.addresses_file(), relay);
            }
            log => log?,
        };
        let relays = OwnRelays::load(&self.relays_file(), &self.addresses_file(), &log)?;
        let record = relays.records().iter().find(|held| held.relay() == relay);
        Ok(record.cloned())
    }

    #[cfg(any(feature = "relay", test))]
    pub(crate) fn holds_relay_pack(&self, pack: &RelayPack) -> bool {
        let lists = self.relay_lists().ok().flatten();
        let relays = self
            .trusted_log()
            .and_then(|log| OwnRelays::load(&self.relays_file(), &self.addresses_file(), &log));
        lists.is_some_and(|lists| lists.holds(pack))
            && relays.is_ok_and(|relays| relays.list() == Some(pack.relays()))
    }

    fn trusted_log(&self) -> Result<KeyLog> {
        match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => Ok(proof.log().clone()),
            Err(Error::ProofMissing { path }) => {
                RelayLists::load_log(&self.list_files())?.ok_or(Error::ProofMissing { path })
            }
            Err(error) => Err(error),
        }
    }

    /// What this device knows about the relays of its person.
    ///
    /// The relay list is checked with the key log of the device proof. A device without a
    /// proof knows no relay. A file that is damaged is an [`Error::InvalidRelayFile`].
    pub fn own_relays(&self) -> Result<OwnRelays> {
        match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => OwnRelays::load(&self.relays_file(), &self.addresses_file(), proof.log()),
            Err(Error::ProofMissing { .. }) => Ok(OwnRelays::default()),
            Err(error) => Err(error),
        }
    }

    /// Takes a relay list and address records from files, and stores them next to the key
    /// of this node. Returns what the device knows after that.
    ///
    /// `list` holds the canonical bytes of a relay list, and each file of `records` holds
    /// the canonical bytes of one address record. The checks are those of
    /// [`OwnRelays::take_list`] and [`OwnRelays::take_record`], with the key log of the
    /// device proof. A list or a record that the device already holds is not an error.
    /// On an error nothing is stored. A device without a proof gives
    /// [`Error::ProofMissing`].
    pub fn import_relays(&self, list: &Path, records: &[PathBuf]) -> Result<OwnRelays> {
        let proof = DeviceProof::load(&self.proof_file())?;
        let (list_file, records_file) = (self.relays_file(), self.addresses_file());
        let mut relays = OwnRelays::load(&list_file, &records_file, proof.log())?;

        let list = RelayList::load(list)?.ok_or_else(|| Error::ReadFile {
            path: list.to_path_buf(),
            source: std::io::ErrorKind::NotFound.into(),
        })?;
        if relays.list() != Some(&list) {
            relays.take_list(list, proof.log())?;
        }
        for path in records {
            let record = AddressRecord::load(path)?;
            if !relays.records().contains(&record) {
                relays.take_record(record)?;
            }
        }
        relays.store(&list_file, &records_file)?;
        Ok(relays)
    }

    /// Stores the relay list of the root directory next to the key of this node, if it
    /// replaces the list that the node holds. Tells if it stored the list.
    ///
    /// Nothing is stored for a node without a proof, for a proof of another node and for a
    /// proof whose key log is not the key log of the list.
    pub fn seed_relays(&self, store: &RootStore, own: NodeId) -> Result<bool> {
        let Some(list) = store.relay_list()? else {
            return Ok(false);
        };
        let proof = match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => proof,
            Err(Error::ProofMissing { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        if proof.cert().node() != own {
            return Ok(false);
        }
        let (list_file, records_file) = (self.relays_file(), self.addresses_file());
        let mut relays = OwnRelays::load(&list_file, &records_file, proof.log())?;
        match relays.take_list(list, proof.log()) {
            Ok(()) => {}
            Err(
                Error::RelayListNotNewer { .. }
                | Error::UnknownRootSeq(_)
                | Error::OutdatedRootSeq { .. },
            ) => return Ok(false),
            Err(error) => return Err(error),
        }
        relays.store(&list_file, &records_file)?;
        Ok(true)
    }

    /// Makes the shared relay of the program a relay of the person, and brings its list
    /// and its address record to this device, so that the next node of the device starts
    /// on that relay.
    ///
    /// If the relay list of the person does not name the relay, the root key signs a new
    /// list with it, as [`RootStore::add_relay`] does, and `passphrase` opens the store for
    /// that. A list that names the relay already is not signed again. `own` is the key of
    /// the node of this device, which must hold its device proof. The errors are those of
    /// [`RootStore::add_relay`], [`Locations::seed_relays`] and [`Locations::keep_records`].
    pub fn use_shared_relay(
        &self,
        store: &RootStore,
        relay: &SharedRelay,
        own: NodeId,
        passphrase: Option<&Passphrase>,
    ) -> Result<()> {
        let listed = store
            .relay_list()?
            .is_some_and(|list| list.contains(&relay.key()));
        if !listed {
            store.add_relay(relay.key(), passphrase)?;
        }
        self.seed_relays(store, own)?;
        self.keep_records(std::slice::from_ref(relay.record()))?;
        Ok(())
    }

    /// Tells if this machine can run a shared relay: it holds no root key in `store` and
    /// no device proof. Otherwise the error is [`Error::SharedRelayNeedsOwnMachine`].
    #[cfg(any(feature = "relay", test))]
    pub fn check_for_shared_relay(&self, store: &RootStore) -> Result<()> {
        let has_root = !matches!(store.status(), Err(Error::NoRoot { .. }));
        let has_proof = self.proof_file().try_exists().unwrap_or(true);
        match has_root || has_proof {
            true => Err(Error::SharedRelayNeedsOwnMachine),
            false => Ok(()),
        }
    }

    /// Signs an address record of the relay of this machine with `addresses`, and stores
    /// it next to the key of this node. Returns the record, or `None` if the record that
    /// the node holds already names these addresses.
    ///
    /// The sequence number is `now`, in seconds, or one more than that of the record that
    /// the node holds, whichever is higher. The relay list of the node must name the
    /// relay: otherwise the error is [`Error::RelayNotListed`]. The list is checked with
    /// the key log of the device proof, or with the key log of an imported pack on a
    /// machine without a proof. A machine with neither is the machine of a shared relay:
    /// it holds no list, and its file holds the record of its own relay alone.
    pub fn sign_relay_record(
        &self,
        secret: &RelaySecret,
        addresses: &[SocketAddr],
        now: u64,
    ) -> Result<Option<AddressRecord>> {
        let (list_file, records_file) = (self.relays_file(), self.addresses_file());
        let log = match self.trusted_log() {
            Err(Error::ProofMissing { .. }) => {
                return crate::relay::sign_lone_record(&records_file, secret, addresses, now);
            }
            log => log?,
        };
        let mut relays = OwnRelays::load(&list_file, &records_file, &log)?;
        let relay = secret.public();
        let held = relays.records().iter().find(|held| held.relay() == relay);
        if held.is_some_and(|held| held.addresses() == addresses) {
            return Ok(None);
        }
        let seq = held.map_or(now, |held| now.max(held.seq().saturating_add(1)));
        let record = AddressRecord::sign(secret, seq, addresses)?;
        relays.take_record(record.clone())?;
        relays.store(&list_file, &records_file)?;
        Ok(Some(record))
    }

    /// Stores address records next to the key of this node, and returns how many it took.
    ///
    /// A record is taken if the relay list of the device names its relay and the device
    /// holds no record of that relay with the same sequence number or a higher one. Each
    /// other record is skipped. A record that does not verify is an
    /// [`Error::InvalidRelayRecord`], and nothing is stored then. A device without a
    /// proof takes no record.
    pub fn keep_records(&self, records: &[AddressRecord]) -> Result<usize> {
        let proof = match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => proof,
            Err(Error::ProofMissing { .. }) => return Ok(0),
            Err(error) => return Err(error),
        };
        let (list_file, records_file) = (self.relays_file(), self.addresses_file());
        let mut relays = OwnRelays::load(&list_file, &records_file, proof.log())?;
        let mut taken = 0;
        for record in records {
            match relays.take_record(record.clone()) {
                Ok(()) => taken += 1,
                Err(Error::RelayNotListed { .. } | Error::RelayRecordNotNewer { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        if taken > 0 {
            relays.store(&list_file, &records_file)?;
        }
        Ok(taken)
    }

    /// The directory of the root machine with the shares that wait for their devices.
    pub fn pending_shares(&self) -> PathBuf {
        self.root_dir.join(PENDING_SHARES)
    }

    /// The configuration of the node of this machine, with the files that lie next to its key.
    ///
    /// It reads the device proof, the rotation bundle and the revocation list. A proof for
    /// another node, or a file that is damaged or does not verify, is an
    /// [`Error::NodeFile`] that names the file. A revocation list without a proof is an
    /// [`Error::ListWithoutProof`]. If the list names this node, the result is
    /// [`Error::ThisDeviceIsRevoked`]. The port is not set. The call reads files: do not
    /// make it on an async thread.
    ///
    /// It also reads the relay list and the address records of the device. If the device
    /// holds a list and at least one record, a [`Discovery::Public`] becomes
    /// [`Discovery::OwnRelays`]: the node then uses only the own relays, also when the
    /// public services are on. A damaged file is an [`Error::InvalidRelayFile`].
    ///
    /// Without own relays it reads the choice for the public services. A
    /// [`Discovery::Public`] becomes [`Discovery::Off`] unless the person turned the public
    /// services on for this device. A damaged file of the choice is an
    /// [`Error::ServicesFile`]. Another discovery stays as it is.
    pub fn node_config(&self, identity: Identity, discovery: Discovery) -> Result<NodeConfig> {
        self.config_with(identity, discovery, InvitePlaces::default())
    }

    /// The configuration of a node that answers invites: for a new device that joins a
    /// person, and for a new machine that recovers an identity.
    ///
    /// If an invite names a relay or a local address, a [`Discovery::Public`] becomes
    /// [`Discovery::OwnRelays`]. The node then reaches the nodes of the invites through
    /// that relay and at that address, and through nothing else. It does not read the
    /// choice for the public services. If no invite names a place, the result is the result
    /// of [`Locations::node_config`].
    pub fn node_config_for_join(
        &self,
        identity: Identity,
        discovery: Discovery,
        invites: &[Invite],
    ) -> Result<NodeConfig> {
        self.config_with(identity, discovery, InvitePlaces::of(invites))
    }

    fn config_with(
        &self,
        identity: Identity,
        discovery: Discovery,
        places: InvitePlaces,
    ) -> Result<NodeConfig> {
        let own = identity.id();
        let proof_file = absolute(&self.proof_file())?;
        let bundle_file = absolute(&self.bundle_file())?;
        let revocation_file = absolute(&self.revocation_file())?;
        let relays_files = (
            absolute(&self.relays_file())?,
            absolute(&self.addresses_file())?,
        );
        let proof = own_proof(&proof_file, own)?;
        let relays = match &proof {
            Some(proof) => OwnRelays::load(&relays_files.0, &relays_files.1, proof.log())?,
            None => OwnRelays::default(),
        };
        let discovery = match discovery {
            Discovery::Public { .. } if relays.is_usable() || !places.is_empty() => {
                Discovery::OwnRelays
            }
            Discovery::Public { relay } => match self.public_services()? {
                Some(PublicServices::On) => Discovery::Public { relay },
                Some(PublicServices::Off) | None => Discovery::Off,
            },
            other => other,
        };
        let bundle = RotationBundle::load(&bundle_file)?;
        let revocation = own_list(&revocation_file, proof.as_ref())?;
        if revocation.as_ref().is_some_and(|list| list.contains(&own)) {
            return Err(Error::ThisDeviceIsRevoked);
        }
        Ok(NodeConfig {
            identity,
            discovery,
            port: None,
            proof,
            revocation,
            revocation_file: Some(revocation_file),
            proof_file: Some(proof_file),
            bundle,
            bundle_file: Some(bundle_file),
            share_file: Some(absolute(&self.share_file())?),
            pending_shares: Some(absolute(&self.pending_shares())?),
            registry_dir: Some(absolute(&self.root_dir)?),
            relays,
            relays_files: Some(relays_files),
            places,
            running_file: Some(self.running_file()),
            own_relay: RelaySecret::load(&self.relay_key_file())?
                .map(|secret| (secret.public(), self.guests_file())),
            shared_relay: None,
            friends_dir: Some(absolute(&self.friends_dir())?),
            devices_file: Some(absolute(&self.devices_file())?),
        })
    }

    /// Brings the files of this machine up to date with the root keys in `store`, after a
    /// rotation of the root key or a revocation that another program made. `own` is the key
    /// of this node. A program calls it before it starts a node on the root machine.
    ///
    /// It does [`Locations::refresh_proof`], [`Locations::seed_bundle`] and
    /// [`Locations::seed_list`], in that order. On a machine without root keys nothing
    /// changes. The call reads and writes files: do not make it on an async thread.
    pub fn catch_up(&self, store: &RootStore, own: NodeId) -> Result<CaughtUp> {
        let proof_replaced = match self.refresh_proof(store, own) {
            Ok(replaced) => replaced,
            Err(Error::NoRoot { .. }) => return Ok(CaughtUp::default()),
            Err(error) => return Err(error),
        };
        self.seed_bundle(store, own)?;
        Ok(CaughtUp {
            proof_replaced,
            list: self.seed_list(store, own)?,
            relays_replaced: self.seed_relays(store, own)?,
        })
    }

    /// Replaces the proof of this node with the proof that the last rotation in `store`
    /// made for it, if that proof has a longer key log. Returns `true` if the file changed.
    ///
    /// A machine with no proof file gets the new proof. A proof of another node stays.
    pub fn refresh_proof(&self, store: &RootStore, own: NodeId) -> Result<bool> {
        let Some(new) = store
            .rotation_bundle()?
            .and_then(|bundle| bundle.proof_for(own))
        else {
            return Ok(false);
        };
        let path = self.proof_file();
        let stored = match DeviceProof::load(&path) {
            Ok(stored) => stored,
            Err(Error::ProofMissing { .. }) => {
                new.install(&path, &own)?;
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        if stored.cert().node() != own || !new.log().is_longer_than(stored.log()) {
            return Ok(false);
        }
        new.update(&path, &own)?;
        Ok(true)
    }

    /// Stores the rotation bundle of `store` next to the key of this node, so that the node
    /// gives the other devices their new certificates. Returns `true` if the file changed.
    ///
    /// Nothing is stored without a proof of this node that holds the key log of the bundle.
    pub fn seed_bundle(&self, store: &RootStore, own: NodeId) -> Result<bool> {
        let Some(bundle) = store.rotation_bundle()? else {
            return Ok(false);
        };
        let proof = match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => proof,
            Err(Error::ProofMissing { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        if proof.cert().node() != own || proof.log() != bundle.log() {
            return Ok(false);
        }
        let path = self.bundle_file();
        if RotationBundle::load(&path).ok().flatten().as_ref() == Some(&bundle) {
            return Ok(false);
        }
        bundle.store(&path)?;
        Ok(true)
    }

    /// Stores the revocation list of `store` next to the key of this node, if it is newer
    /// than the list there. Returns the list if the file changed.
    ///
    /// Nothing is stored without a proof of this node, as in [`Locations::keep_list`].
    pub fn seed_list(&self, store: &RootStore, own: NodeId) -> Result<Option<RevocationList>> {
        let Some(list) = store.revocation_list()? else {
            return Ok(None);
        };
        let stale = match RevocationList::load(&absolute(&self.revocation_file())?) {
            Ok(current) => list.is_newer_than(&current),
            Err(_) => true,
        };
        if stale && self.keep_list(&list, own)? {
            return Ok(Some(list));
        }
        Ok(None)
    }

    /// Stores `list` next to the key of this node. Returns `false`, and stores nothing, if
    /// this machine has no proof of the node `own`.
    ///
    /// The list is verified with the key log of the proof first.
    pub fn keep_list(&self, list: &RevocationList, own: NodeId) -> Result<bool> {
        let proof = match DeviceProof::load(&self.proof_file()) {
            Ok(proof) => proof,
            Err(Error::ProofMissing { .. }) => return Ok(false),
            Err(error) => return Err(error),
        };
        if proof.cert().node() != own {
            return Ok(false);
        }
        list.verify(proof.log())?;
        list.store(&absolute(&self.revocation_file())?)?;
        Ok(true)
    }

    /// Resets this device, as [`Identity::reset`] does, and also removes its rotation bundle,
    /// its share of the quorum, its relay list with the address records, and the key of
    /// its relay. The root directory is not touched.
    pub fn reset_device(&self) -> Result<DeviceReset> {
        let reset = Identity::reset(&self.key_file, &self.proof_file(), &self.revocation_file())?;
        let _ = std::fs::remove_file(self.bundle_file());
        let _ = std::fs::remove_file(self.share_file());
        let _ = std::fs::remove_file(self.devices_file());
        let _ = std::fs::remove_dir_all(self.friends_dir());
        let _ = std::fs::remove_file(self.relays_file());
        let _ = std::fs::remove_file(self.addresses_file());
        let _ = std::fs::remove_file(self.relay_key_file());
        let _ = std::fs::remove_file(self.relay_trust_file());
        let _ = std::fs::remove_file(self.admitted_file());
        let _ = std::fs::remove_file(self.relay_revoked_file());
        let _ = std::fs::remove_file(crate::relay::reach::status_file(&self.guests_file()));
        let _ = std::fs::remove_file(crate::relay::reach::seen_file(&self.guests_file()));
        Ok(reset)
    }

    fn from(
        home: Option<OsString>,
        profile: Option<OsString>,
        key_file: Option<OsString>,
        root_dir: Option<OsString>,
    ) -> Self {
        let dir = home
            .or(profile)
            .map(PathBuf::from)
            .unwrap_or_else(|| ".".into())
            .join(DIR);
        Self {
            key_file: key_file
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.join("node.key")),
            root_dir: root_dir
                .map(PathBuf::from)
                .unwrap_or_else(|| dir.join("root")),
        }
    }
}

/// What [`Locations::catch_up`] changed on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaughtUp {
    /// The proof of this node was replaced with the proof of the last rotation.
    pub proof_replaced: bool,
    /// The revocation list that was stored next to the key of this node, if one was.
    pub list: Option<RevocationList>,
    /// The relay list of this node was replaced with the relay list of the root directory.
    pub relays_replaced: bool,
}

fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|source| Error::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

fn refused(path: &Path, source: Error) -> Error {
    Error::NodeFile {
        path: path.to_path_buf(),
        source: Box::new(source),
    }
}

fn own_proof(path: &Path, own: NodeId) -> Result<Option<DeviceProof>> {
    let proof = match DeviceProof::load(path) {
        Ok(proof) => proof,
        Err(Error::ProofMissing { .. }) => return Ok(None),
        Err(error) => return Err(refused(path, error)),
    };
    let found = proof.cert().node();
    if found != own {
        return Err(refused(
            path,
            Error::ProofForAnotherDevice {
                expected: own,
                found,
            },
        ));
    }
    Ok(Some(proof))
}

fn own_list(path: &Path, proof: Option<&DeviceProof>) -> Result<Option<RevocationList>> {
    let list = match RevocationList::load(path) {
        Ok(list) => list,
        Err(Error::RevocationListMissing { .. }) => return Ok(None),
        Err(error) => return Err(refused(path, error)),
    };
    let Some(proof) = proof else {
        return Err(Error::ListWithoutProof {
            path: path.to_path_buf(),
        });
    };
    list.verify(proof.log())
        .map_err(|error| refused(path, error))?;
    Ok(Some(list))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{KEY_FILE, Locations, ROOT_DIR};

    #[test]
    fn the_default_paths_are_inside_the_thenet_directory_of_home() {
        let locations = Locations::from(Some("/home/u".into()), None, None, None);

        assert_eq!(locations.key_file, Path::new("/home/u/.thenet/node.key"));
        assert_eq!(locations.root_dir, Path::new("/home/u/.thenet/root"));
    }

    #[test]
    fn the_home_directory_is_home_then_the_user_profile_then_the_current_directory() {
        let (unix, windows) = (Some("/home/u".into()), Some("C:/Users/u".into()));

        assert_eq!(
            Locations::from(unix, windows.clone(), None, None).root_dir,
            Path::new("/home/u/.thenet/root")
        );
        assert_eq!(
            Locations::from(None, windows, None, None).root_dir,
            Path::new("C:/Users/u/.thenet/root")
        );
        assert_eq!(
            Locations::from(None, None, None, None).root_dir,
            Path::new("./.thenet/root")
        );
    }

    #[test]
    fn a_variable_moves_only_its_own_path() {
        let home = || Some("/home/u".into());

        let moved_key = Locations::from(home(), None, Some("/keys/a.key".into()), None);
        let moved_root = Locations::from(home(), None, None, Some("/roots/a".into()));

        assert_eq!(moved_key.key_file, Path::new("/keys/a.key"));
        assert_eq!(moved_key.root_dir, Path::new("/home/u/.thenet/root"));
        assert_eq!(moved_root.key_file, Path::new("/home/u/.thenet/node.key"));
        assert_eq!(moved_root.root_dir, Path::new("/roots/a"));
    }

    #[test]
    fn the_proof_file_lies_next_to_the_key_file() {
        let at = |key: &str| {
            Locations::from(None, None, Some(key.into()), None)
                .proof_file()
                .to_string_lossy()
                .into_owned()
        };

        assert_eq!(at("/k/node.key"), "/k/node.proof");
        assert_eq!(at("/k/node"), "/k/node.proof");
        assert_eq!(at("/k/laptop.v2.key"), "/k/laptop.v2.proof");
    }

    #[test]
    fn the_services_file_lies_next_to_the_key_file() {
        let at = |key: &str| {
            Locations::from(None, None, Some(key.into()), None)
                .services_file()
                .to_string_lossy()
                .into_owned()
        };

        assert_eq!(at("/k/node.key"), "/k/node.services");
        assert_eq!(at("/k/node.services"), "/k/node.services.services");
    }

    #[test]
    fn a_key_file_with_an_extension_of_its_own_files_keeps_its_name() {
        let at = |key: &str| {
            Locations::from(None, None, Some(key.into()), None)
                .proof_file()
                .to_string_lossy()
                .into_owned()
        };

        for taken in ["proof", "revoked", "bundle", "share", "services"] {
            assert_eq!(
                at(&format!("/k/node.{taken}")),
                format!("/k/node.{taken}.proof")
            );
        }
    }

    #[test]
    fn the_environment_gives_the_paths() {
        let expected = Locations::from(
            std::env::var_os("HOME"),
            std::env::var_os("USERPROFILE"),
            std::env::var_os(KEY_FILE),
            std::env::var_os(ROOT_DIR),
        );

        assert_eq!(Locations::from_env(), expected);
    }
}
