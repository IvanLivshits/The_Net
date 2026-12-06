use std::net::SocketAddr;

use tokio::sync::broadcast::{self, error::RecvError};

use crate::{config::RelayAddr, id::NodeId, person::PersonId};

/// Something that happened inside a node.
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
    /// A peer connected to this node.
    Connected {
        /// The key of the peer.
        peer: NodeId,
    },
    /// A peer that connected to this node sent a good hello.
    PeerIdentified {
        /// The key of the peer.
        peer: NodeId,
        /// The person that the peer belongs to, if the peer sent a proof.
        person: Option<PersonId>,
    },
    /// The hello of a peer that connected to this node failed. The connection was closed.
    HelloFailed {
        /// The key of the peer.
        peer: NodeId,
        /// What went wrong. The text holds nothing that the peer sent.
        reason: &'static str,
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
    },
    /// A peer that had connected to this node went away.
    Disconnected {
        /// The key of the peer.
        peer: NodeId,
    },
    /// An incoming connection failed before it was established.
    ConnectionFailed {
        /// What went wrong, as text.
        reason: String,
    },
    /// One exchange with a connected peer failed. The connection stays open.
    StreamFailed {
        /// The key of the peer.
        peer: NodeId,
        /// What went wrong, as text.
        reason: String,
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

    use super::{Events, NetEvent};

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
