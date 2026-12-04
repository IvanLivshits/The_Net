use std::net::SocketAddr;

use tokio::sync::broadcast::{self, error::RecvError};

use crate::id::NodeId;

/// Something that happened inside a node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetEvent {
    /// The node reached its relays and can be found by key.
    Online { relays: Vec<String> },
    /// No relay answered in time. Other nodes cannot find this one by key.
    RelayUnreachable,
    /// A peer connected to this node.
    Connected { peer: NodeId },
    /// A peer that had connected to this node went away.
    Disconnected { peer: NodeId },
    /// An incoming connection failed.
    ConnectionFailed { reason: String },
    /// A new route to the peer became available.
    RouteOpened { peer: NodeId, route: Route },
    /// A route to the peer stopped working.
    RouteClosed { peer: NodeId, route: Route },
    /// Traffic to the peer now goes over this route.
    RouteSelected { peer: NodeId, route: Route },
    /// Some route changes of the peer were not reported.
    RouteEventsMissed { peer: NodeId, missed: u64 },
}

/// How packets travel to a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// Straight to the peer.
    Direct(SocketAddr),
    /// Through the relay with this address.
    Relay(String),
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
        loop {
            match self.0.recv().await {
                Ok(event) => return Some(event),
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return None,
            }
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
    async fn next_skips_over_events_lost_to_a_full_buffer() {
        let (sender, receiver) = broadcast::channel(1);
        let mut events = Events::new(receiver);
        sender.send(NetEvent::RelayUnreachable).unwrap();
        sender
            .send(NetEvent::Online { relays: Vec::new() })
            .unwrap();

        assert_eq!(
            events.next().await,
            Some(NetEvent::Online { relays: Vec::new() })
        );
    }
}
