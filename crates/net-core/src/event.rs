use std::net::SocketAddr;

use iroh::endpoint::{ConnectionError, TransportErrorCode};
use tokio::sync::broadcast::{self, error::RecvError};

use crate::{
    config::RelayAddr,
    device_cert::DeviceName,
    id::NodeId,
    pair::{PairCode, PairFailure},
    person::PersonId,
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
/// Every connection gives the same events on both sides, in this order: `Connected`, then
/// one of `PeerIdentified`, `HelloFailed`, `PeerRejected` and `RejectedByPeer`, then
/// `Disconnected`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetEvent {
    /// The node reached its relays and can be found by key.
    Online {
        /// The relays this node is reachable through.
        relays: Vec<RelayAddr>,
    },
    /// No relay answered in time. Other nodes cannot find this one by key.
    RelayUnreachable,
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
        /// The person that the peer belongs to, if the peer sent a proof.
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
    /// A device did not join through the invite that this node hosts. Nothing was issued.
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
