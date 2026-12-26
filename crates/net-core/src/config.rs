use std::{fmt, path::PathBuf, str::FromStr};

use iroh::{EndpointAddr, EndpointId, RelayUrl, address_lookup::MemoryLookup};

use crate::{
    bundle::RotationBundle,
    device_proof::DeviceProof,
    error::Error,
    identity::Identity,
    relay::{InvitePlaces, OwnRelays, RelayKey},
    revocation::RevocationList,
};

/// What a node needs to start.
#[derive(Debug)]
pub struct NodeConfig {
    /// The secret key of the node.
    pub identity: Identity,
    /// How this node and its peers find each other by key.
    pub discovery: Discovery,
    /// The UDP port to bind. A free one is picked when not set.
    pub port: Option<u16>,
    /// The proof that this node is a device of a person. It must be a proof for this node.
    pub proof: Option<DeviceProof>,
    /// The revocation list of the person of the node. Only a node with a proof takes one.
    pub revocation: Option<RevocationList>,
    /// The file of the revocation list. The node stores each newer list that it takes
    /// there, and takes a newer list that appears there. Without it, the node does neither.
    pub revocation_file: Option<PathBuf>,
    /// The file of the proof. The node stores there the newer proof that it takes from a
    /// device of its person after a rotation of the root key, and takes a newer proof that
    /// appears there. Without it, the node keeps a newer proof only in memory.
    pub proof_file: Option<PathBuf>,
    /// The rotation bundle of the person of the node. The node keeps it only if its key log
    /// is the key log of the proof.
    pub bundle: Option<RotationBundle>,
    /// The file of the rotation bundle. The node stores each newer bundle that it takes
    /// there, and takes a newer bundle that appears there. Without it, the node does neither.
    pub bundle_file: Option<PathBuf>,
    /// The file of the share of this node in the quorum that restores the next root key.
    /// The node stores there the share that the machine with the root keys sends it. Without
    /// it, the node refuses a share.
    pub share_file: Option<PathBuf>,
    /// The directory of the shares that wait for their devices, on the machine that made
    /// them. The node sends each device its share after the hello and removes the file when
    /// the device has stored the share. Without it, the node sends no share.
    pub pending_shares: Option<PathBuf>,
    /// The directory with the root keys of the person, on the machine that holds them. After
    /// a hello with a device of the person that the list of devices there does not hold, the
    /// node writes the device into that list, as [`RootStore::record_device`] does. Without
    /// it, the node writes nothing.
    ///
    /// [`RootStore::record_device`]: crate::RootStore::record_device
    pub registry_dir: Option<PathBuf>,
    /// What the device knows about the own relays of its person: the relay list and the
    /// address records. Only a node with a proof keeps them. A node with
    /// [`Discovery::OwnRelays`] runs on them. Each node gives them to the devices of its
    /// person and takes newer ones from them.
    pub relays: OwnRelays,
    /// The file of the relay list and the file of the address records. The node stores
    /// there each newer list and record that it takes, and takes newer ones that appear
    /// there. Without them, the node keeps what it takes only in memory.
    pub relays_files: Option<(PathBuf, PathBuf)>,
    /// Where a new device finds the nodes that invited it. A node with
    /// [`Discovery::OwnRelays`] and no relay list reaches those nodes through the relay
    /// and at the local address that their invites name. The default value names no place.
    pub places: InvitePlaces,
    /// The base name of the marker of a running node, next to the key file. The node puts
    /// a marker there while it runs, and it is paused while another process with the same
    /// key file started a node after it: see [`Node::is_paused`](crate::Node::is_paused).
    /// Without it, the node puts no marker and is never paused.
    pub running_file: Option<PathBuf>,
    /// The key of the relay that this machine runs, and the base name of the files that
    /// bring the guest token of an invite to the relay process. With them,
    /// [`Node::announce_invite`](crate::Node::announce_invite) tells the relay about an
    /// invite that names it.
    pub own_relay: Option<(RelayKey, PathBuf)>,
    /// The key of the shared relay that the program names, if it names one. A node whose
    /// relays are this relay alone says so in [`Node::own_relay_state`](crate::Node::own_relay_state).
    /// The node brings no list of the person and no report to that relay.
    pub shared_relay: Option<RelayKey>,
    /// The directory of the friends of the person, one file for each friend. The node
    /// reads the friends from it and stores there each change that it makes or takes.
    /// Without it, the node keeps its friends only in memory.
    pub friends_dir: Option<PathBuf>,
    /// The file where the node remembers the keys of the devices of its own person that it
    /// met in a hello. After a change of the friends the node dials each of them one time,
    /// gives them the change and closes. Without the file the node remembers no device and
    /// dials none by itself.
    pub devices_file: Option<PathBuf>,
}

/// The service that turns a node key into a way to reach that node.
#[derive(Debug, Clone)]
pub enum Discovery {
    /// The public lookup servers and relays, optionally with a relay of your own.
    Public {
        /// A relay to use instead of the default ones.
        relay: Option<RelayAddr>,
    },
    /// The own relays of the person, as [`NodeConfig::relays`] gives them: no relay of
    /// another party and no lookup service. The node pins the keys of the relay list in
    /// the TLS check, uses one address of each relay, and dials a device at its node key
    /// with those addresses. It makes no DNS query.
    OwnRelays,
    /// No service at all: no relay, no lookup and no port mapping. The node contacts no
    /// server. It cannot find another node and no node can find it. This is the state of a
    /// device whose person did not turn the public services on.
    Off,
    /// A directory shared by nodes of one process. No internet is used.
    Local(LocalDirectory),
}

impl Default for Discovery {
    fn default() -> Self {
        Self::Public { relay: None }
    }
}

/// A directory in memory. Nodes that share a copy of it find each other by key.
#[derive(Debug, Clone, Default)]
pub struct LocalDirectory(MemoryLookup);

impl LocalDirectory {
    /// Creates an empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn lookup(&self) -> MemoryLookup {
        self.0.clone()
    }

    pub(crate) fn register(&self, addr: EndpointAddr) {
        self.0.add_endpoint_info(addr);
    }

    pub(crate) fn remove(&self, id: EndpointId) {
        self.0.remove_endpoint_info(id);
    }

    #[cfg(test)]
    fn knows(&self, id: EndpointId) -> bool {
        self.0.get_endpoint_info(id).is_some()
    }
}

/// The address of a relay server, for example `https://relay.example`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAddr(RelayUrl);

impl RelayAddr {
    pub(crate) fn new(url: RelayUrl) -> Self {
        Self(url)
    }

    pub(crate) fn url(&self) -> RelayUrl {
        self.0.clone()
    }
}

impl fmt::Display for RelayAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::relay::names::shown(&self.0))
    }
}

impl FromStr for RelayAddr {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse()
            .map(Self)
            .map_err(|_| Error::InvalidRelayAddr(text.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use iroh::{EndpointAddr, RelayUrl, SecretKey, TransportAddr};

    use super::{Discovery, LocalDirectory, RelayAddr};
    use crate::error::Error;

    fn addr() -> EndpointAddr {
        let ip = SocketAddr::from(([127, 0, 0, 1], 4000));
        EndpointAddr::from_parts(SecretKey::generate().public(), [TransportAddr::Ip(ip)])
    }

    #[test]
    fn discovery_is_public_without_a_relay_by_default() {
        assert!(matches!(
            Discovery::default(),
            Discovery::Public { relay: None }
        ));
    }

    #[test]
    fn a_new_directory_knows_nobody() {
        assert!(!LocalDirectory::new().knows(addr().id));
    }

    #[test]
    fn a_registered_node_is_known_to_every_copy_of_the_directory() {
        let directory = LocalDirectory::new();
        let copy = directory.clone();
        let addr = addr();

        directory.register(addr.clone());

        assert!(copy.knows(addr.id));
        assert!(copy.lookup().get_endpoint_info(addr.id).is_some());
    }

    #[test]
    fn a_removed_node_is_forgotten() {
        let directory = LocalDirectory::new();
        let addr = addr();
        directory.register(addr.clone());

        directory.remove(addr.id);

        assert!(!directory.knows(addr.id));
    }

    #[test]
    fn parses_a_relay_address() {
        let addr: RelayAddr = "https://relay.example".parse().unwrap();
        let url: RelayUrl = "https://relay.example".parse().unwrap();

        assert_eq!(addr.url(), url);
    }

    #[test]
    fn wraps_a_relay_url_and_prints_it_unchanged() {
        let url: RelayUrl = "https://relay.example".parse().unwrap();

        let addr = RelayAddr::new(url.clone());

        assert_eq!(addr.url(), url);
        assert_eq!(addr.to_string(), url.to_string());
    }

    #[test]
    fn rejects_text_that_is_not_an_address() {
        let error = "not an address".parse::<RelayAddr>().unwrap_err();

        assert!(matches!(error, Error::InvalidRelayAddr(text) if text == "not an address"));
    }
}
