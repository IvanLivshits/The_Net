use std::net::SocketAddr;

use iroh::endpoint::{ConnectionError, TransportErrorCode};
use tokio::sync::broadcast::{self, error::RecvError};

use crate::{
    config::RelayAddr,
    device_cert::DeviceName,
    id::NodeId,
    pair::{PairCode, PairFailure},
    person::PersonId,
    relay::RelayKey,
};

const NO_APPLICATION_PROTOCOL: u8 = 120;

/// Why an incoming connection failed before it was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionFailure {
    /// The peer asked for a protocol that this node does not accept now.
    NoProtocol,
    /// The peer did not answer in time.
    TimedOut,
    /// The handshake failed for another reason.
    Other,
}

impl ConnectionFailure {
    pub(crate) fn of(error: &ConnectionError) -> Self {
        let no_protocol = TransportErrorCode::crypto(NO_APPLICATION_PROTOCOL);
        match error {
            ConnectionError::TransportError(error) if error.code == no_protocol => Self::NoProtocol,
            ConnectionError::ConnectionClosed(close) if close.error_code == no_protocol => {
                Self::NoProtocol
            }
            ConnectionError::TimedOut => Self::TimedOut,
            _ => Self::Other,
        }
    }
}

/// Which side opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Direction {
    /// The peer dialed this node.
    Incoming,
    /// This node dialed the peer.
    Outgoing,
}

/// Something that happened inside a node.
///
/// Every connection gives its events in this order: `Connected`, then one of
/// `PeerIdentified`, `HelloFailed`, `PeerRejected`, `RejectedByPeer`, `KeyLogConflict`,
/// `CaughtUp`, `PeerCaughtUp` and `NotReissued`, then `Disconnected`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetEvent {
    /// The node runs in local mode, with a [`LocalDirectory`](crate::LocalDirectory). Only
    /// the nodes of the same directory find it. It uses no relay and no address lookup of
    /// the internet.
    LocalMode,
    /// The node reached its relays and can be found by key. A node that is online with no
    /// relay has an empty list.
    Online {
        /// The relays this node is reachable through.
        relays: Vec<RelayAddr>,
    },
    /// No relay answered in time. Other nodes cannot find this one by key.
    RelayUnreachable,
    /// The public services are off for this device, so the node uses no relay and no
    /// lookup service. It contacts no server, it cannot find another node, and no node can
    /// find it. This is a choice of the person and not a failure of the network.
    PublicServicesOff,
    /// The node runs on the own relays of its person, and these relays answer. The node uses
    /// no lookup service and no relay of another party. The event comes again when the set
    /// of the relays that answer changes.
    OwnRelayOnline {
        /// The relays that answer.
        relays: Vec<RelayKey>,
    },
    /// The node runs on the own relays of its person, and no relay answers. It cannot
    /// reach another device now. It tries again, with a pause that grows.
    OwnRelayUnreachable,
    /// The node took a newer relay list or a newer address record of a relay.
    OwnRelaysUpdated {
        /// The peer that gave them. `None`: the node read them from its files.
        from: Option<NodeId>,
    },
    /// The list of friends of the person changed: a friend was added or removed.
    FriendsChanged {
        /// The device of the person that gave the change. `None`: this node made it.
        from: Option<NodeId>,
    },
    /// The node started without a file of its directory of friends: the file could not be
    /// read, has a version that this build does not know, or does not verify. The file
    /// stays where it is. The node holds no friend from it.
    FriendFileSkipped {
        /// The file.
        path: std::path::PathBuf,
        /// What is wrong with the file.
        reason: String,
    },
    /// The exchange of the list of friends with a device of the person failed.
    FriendSyncFailed {
        /// The peer of the exchange.
        peer: NodeId,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
    },
    /// The node did not take a relay list or an address record that a peer sent.
    OwnRelaySyncFailed {
        /// The peer of the exchange.
        peer: NodeId,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
    },
    /// A relay on a machine without the root keys took the lists that this node sent: the
    /// admitted list and the revocation list of the root directory of this machine. The
    /// relay now serves each device of the admitted list that is not revoked.
    RelayTookLists {
        /// The relay.
        relay: RelayKey,
        /// The version of the admitted list.
        admitted: u64,
        /// The version of the revocation list. 0: the person revoked no device.
        revoked: u64,
    },
    /// A relay on a machine without the root keys answered, and it did not take the lists
    /// that this node sent. It holds newer lists, or lists of another person.
    RelayRefusedLists {
        /// The relay.
        relay: RelayKey,
    },
    /// The node joined a person through an invite that says where the root machine is, and
    /// it holds no relay list with an address record after that: the answer carried none,
    /// or the list in it was damaged or did not pass its check. The pairing itself ended
    /// well. [`OwnRelays::NOT_TAKEN`](crate::OwnRelays::NOT_TAKEN) is the sentence for the
    /// person.
    RelayListNotTaken {
        /// The machine that issued the proof.
        peer: NodeId,
    },
    /// Another process on this machine started a node with the same key after this node.
    /// A relay sends everything for the key to that process, so this node is paused: it
    /// gets no connection and its dials can fail. [`Node::PAUSED`](crate::Node::PAUSED) is
    /// the sentence for the person.
    NodePaused,
    /// The other process ended, and this node works again.
    NodeResumed,
    /// A connection with a peer opened. The hello comes next.
    Connected {
        /// The key of the peer.
        peer: NodeId,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The hello with a peer was good, and this node admits the peer.
    PeerIdentified {
        /// The key of the peer.
        peer: NodeId,
        /// The person that the peer belongs to, if the peer sent a proof.
        person: Option<PersonId>,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The hello with a peer failed. The connection was closed.
    HelloFailed {
        /// The key of the peer.
        peer: NodeId,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// This node turned a peer away after a good hello, because of its access policy.
    /// The connection was closed.
    PeerRejected {
        /// The key of the peer.
        peer: NodeId,
        /// The person that the peer named in the hello, if it named one. The node did not
        /// check the name if it turned the peer away before the peer showed a certificate.
        person: Option<PersonId>,
        /// Why the peer was turned away. The text holds nothing that the peer sent.
        reason: &'static str,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The peer turned this node away, because of its access policy. The connection was closed.
    RejectedByPeer {
        /// The key of the peer.
        peer: NodeId,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The peer is a device of the person of this node, and the two key logs have different
    /// rotations with the same number. Somebody else holds a root key of the person. The
    /// connection was closed and nothing was taken from the peer.
    KeyLogConflict {
        /// The key of the peer.
        peer: NodeId,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// This node missed a rotation of the root key. It took the new rotation records and its
    /// new certificate from the peer, and its proof is now the new one. The connection was
    /// closed after the transfer.
    CaughtUp {
        /// The key of the peer.
        peer: NodeId,
        /// The number of the root key of the new proof.
        root_seq: u32,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The peer missed a rotation of the root key. This node gave it the new rotation records
    /// and its new certificate. The connection was closed after the transfer.
    PeerCaughtUp {
        /// The key of the peer.
        peer: NodeId,
        /// The number of the root key that the peer now knows.
        root_seq: u32,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// This node missed a rotation of the root key, and the peer has no new certificate for
    /// it. Nothing was stored. The device must be paired again.
    NotReissued {
        /// The key of the peer.
        peer: NodeId,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// The node took a newer proof of its own from its proof file.
    ProofUpdated {
        /// The number of the root key of the new proof.
        root_seq: u32,
    },
    /// The node took a newer rotation bundle.
    RotationBundleUpdated {
        /// The peer that gave the bundle. `None`: the node read the bundle from its file.
        from: Option<NodeId>,
        /// The number of the root key of the bundle.
        root_seq: u32,
    },
    /// The node did not take a rotation bundle or a proof, or took it and could not store it.
    RotationSyncFailed {
        /// The peer of the exchange. `None`: the bundle or the proof came from a file.
        peer: Option<NodeId>,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
    },
    /// The node stored its share of the quorum that restores the next root key.
    ShareStored {
        /// The peer that sent the share.
        from: NodeId,
        /// The number of the root key that signed the share.
        root_seq: u32,
        /// The number of the set of shares.
        set: u32,
    },
    /// A device stored the share that this node kept for it. The node removed its copy.
    ShareDelivered {
        /// The device that has its share now.
        peer: NodeId,
        /// The number of the root key that signed the share.
        root_seq: u32,
        /// The number of the set of shares.
        set: u32,
    },
    /// The person approved a request, and the node gave its share to the machine that
    /// holds the root keys.
    ShareGiven {
        /// The node that got the share.
        to: NodeId,
        /// The number of the root key of the share.
        root_seq: u32,
        /// The number of the set of shares.
        set: u32,
    },
    /// A share did not reach its device, or the node did not take a share.
    ShareSyncFailed {
        /// The peer of the exchange.
        peer: NodeId,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
    },
    /// A connection with a peer closed. It comes one time for each `Connected`.
    Disconnected {
        /// The key of the peer.
        peer: NodeId,
        /// Which side opened the connection.
        direction: Direction,
    },
    /// A device proved the secret of the invite that this node hosts. It waits for the person.
    PairRequested {
        /// The key of the device.
        peer: NodeId,
        /// The name that the device proposes.
        name: DeviceName,
        /// The 6 digits that the device also shows.
        code: PairCode,
    },
    /// This node issued a certificate for a device and sent it.
    Paired {
        /// The key of the device.
        peer: NodeId,
        /// The name in the certificate.
        name: DeviceName,
    },
    /// This node gave a machine what it needs to recover the identity of the person: the
    /// key log, the revocation list, the rotation bundle and the share of this node.
    RecoveryHelped {
        /// The key of the machine.
        peer: NodeId,
    },
    /// A device did not join through the invite that this node hosts, or a machine did not
    /// get help with a recovery. Nothing was issued or given.
    PairFailed {
        /// The key of the device.
        peer: NodeId,
        /// What went wrong.
        reason: PairFailure,
    },
    /// An incoming connection failed before it was established. The peer is not known.
    ConnectionFailed {
        /// The kind of the failure.
        failure: ConnectionFailure,
        /// What went wrong, as the full text of the error.
        reason: String,
    },
    /// One exchange with a connected peer failed. The connection stays open.
    StreamFailed {
        /// The key of the peer.
        peer: NodeId,
        /// What went wrong, as text.
        reason: String,
    },
    /// The node wrote a device of its person into the list of the devices, on the machine
    /// that holds the root keys. The device held a valid certificate that the list did not
    /// hold: its pairing ended before the machine got the confirmation.
    DeviceRecorded {
        /// The key of the device.
        peer: NodeId,
        /// The name of the device in its certificate.
        name: DeviceName,
    },
    /// The node took a newer revocation list.
    RevocationListUpdated {
        /// The peer that gave the list. `None`: the node read the list from its file.
        from: Option<NodeId>,
        /// The version of the new list.
        version: u64,
    },
    /// The node did not take a revocation list, or took it and could not store it.
    RevocationSyncFailed {
        /// The peer of the exchange. `None`: the list came from the file of the node.
        peer: Option<NodeId>,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
    },
    /// The node took a revocation list that names the node itself, and stopped. It closed
    /// its connections, and it accepts and dials no more.
    ThisDeviceRevoked {
        /// The version of the list.
        version: u64,
    },
    /// A new route to the peer became available.
    RouteOpened {
        /// The key of the peer.
        peer: NodeId,
        /// The route in question.
        route: Route,
    },
    /// A route to the peer stopped working.
    RouteClosed {
        /// The key of the peer.
        peer: NodeId,
        /// The route in question.
        route: Route,
    },
    /// Traffic to the peer now goes over this route.
    RouteSelected {
        /// The key of the peer.
        peer: NodeId,
        /// The route in question.
        route: Route,
    },
    /// Some route changes of the peer were not reported.
    RouteEventsMissed {
        /// The key of the peer.
        peer: NodeId,
        /// How many route changes were lost.
        missed: u64,
    },
    /// The reader was too slow and this many events were dropped.
    EventsMissed {
        /// How many events were lost.
        missed: u64,
    },
}

/// How packets travel to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// Straight to the peer.
    Direct(SocketAddr),
    /// Through the relay with this address.
    Relay(RelayAddr),
    /// Over a transport this version does not know.
    Other(String),
}

/// The stream of events of a node.
#[derive(Debug)]
pub struct Events(broadcast::Receiver<NetEvent>);

impl Events {
    pub(crate) fn new(receiver: broadcast::Receiver<NetEvent>) -> Self {
        Self(receiver)
    }

    /// Waits for the next event. Returns `None` once the node is closed.
    pub async fn next(&mut self) -> Option<NetEvent> {
        match self.0.recv().await {
            Ok(event) => Some(event),
            Err(RecvError::Lagged(missed)) => Some(NetEvent::EventsMissed { missed }),
            Err(RecvError::Closed) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast;

    use iroh::endpoint::{ConnectionError, TransportError, TransportErrorCode};

    use super::{ConnectionFailure, Events, NetEvent};

    #[test]
    fn a_timeout_and_other_failures_of_a_handshake_have_their_own_kinds() {
        assert_eq!(
            ConnectionFailure::of(&ConnectionError::TimedOut),
            ConnectionFailure::TimedOut
        );
        assert_eq!(
            ConnectionFailure::of(&ConnectionError::LocallyClosed),
            ConnectionFailure::Other
        );
        assert_eq!(
            ConnectionFailure::of(&ConnectionError::Reset),
            ConnectionFailure::Other
        );
        let transport =
            |code| ConnectionError::TransportError(TransportError::new(code, String::new()));
        assert_eq!(
            ConnectionFailure::of(&transport(TransportErrorCode::crypto(120))),
            ConnectionFailure::NoProtocol
        );
        assert_eq!(
            ConnectionFailure::of(&transport(TransportErrorCode::crypto(40))),
            ConnectionFailure::Other
        );
        assert_eq!(
            ConnectionFailure::of(&transport(TransportErrorCode::PROTOCOL_VIOLATION)),
            ConnectionFailure::Other
        );
    }

    #[tokio::test]
    async fn next_returns_events_in_the_order_they_were_sent() {
        let (sender, receiver) = broadcast::channel(8);
        let mut events = Events::new(receiver);
        sender.send(NetEvent::RelayUnreachable).unwrap();
        sender
            .send(NetEvent::Online { relays: Vec::new() })
            .unwrap();

        assert_eq!(events.next().await, Some(NetEvent::RelayUnreachable));
        assert_eq!(
            events.next().await,
            Some(NetEvent::Online { relays: Vec::new() })
        );
    }

    #[tokio::test]
    async fn next_returns_none_once_the_sender_is_gone() {
        let (sender, receiver) = broadcast::channel::<NetEvent>(8);
        let mut events = Events::new(receiver);
        drop(sender);

        assert_eq!(events.next().await, None);
    }

    #[tokio::test]
    async fn next_reports_events_lost_to_a_full_buffer_and_then_goes_on() {
        let (sender, receiver) = broadcast::channel(1);
        let mut events = Events::new(receiver);
        sender.send(NetEvent::RelayUnreachable).unwrap();
        sender.send(NetEvent::RelayUnreachable).unwrap();
        sender
            .send(NetEvent::Online { relays: Vec::new() })
            .unwrap();

        assert_eq!(
            events.next().await,
            Some(NetEvent::EventsMissed { missed: 2 })
        );
        assert_eq!(
            events.next().await,
            Some(NetEvent::Online { relays: Vec::new() })
        );
    }
}
