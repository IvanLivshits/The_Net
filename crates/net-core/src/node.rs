use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Mutex,
    time::Duration,
};

use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, TransportAddr, endpoint::presets};
use tokio::{sync::broadcast, task::JoinHandle};

use crate::{
    config::{Discovery, LocalDirectory, NodeConfig, RelayAddr},
    connection::Connection,
    device_proof::DeviceProof,
    error::{Error, Result, report},
    event::{Events, NetEvent},
    id::NodeId,
    paths::watch_paths,
    ping::{ALPN, serve},
};

const ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const EVENT_BUFFER: usize = 256;

/// A running node: it accepts connections from other nodes and can dial them by key.
#[derive(Debug)]
pub struct Node {
    endpoint: Endpoint,
    directory: Option<LocalDirectory>,
    events: broadcast::Sender<NetEvent>,
    backlog: Mutex<Option<broadcast::Receiver<NetEvent>>>,
    accepting: JoinHandle<()>,
    announcing: Option<JoinHandle<()>>,
    proof: Option<DeviceProof>,
}

impl Node {
    /// Starts a node with the given configuration.
    ///
    /// A proof in the configuration is verified first. The node does not start with a proof
    /// that is not valid or that was issued for another node.
    pub async fn bind(config: NodeConfig) -> Result<Self> {
        if let Some(proof) = &config.proof {
            proof.belongs_to(&config.identity.id())?;
        }

        let secret = config.identity.into_secret();
        let (events, backlog) = broadcast::channel(EVENT_BUFFER);
        let (endpoint, directory, announcing) = match config.discovery {
            Discovery::Public { relay } => {
                let endpoint = bind_public(secret, relay, config.port).await?;
                let announcing = tokio::spawn(announce(endpoint.clone(), events.clone()));
                (endpoint, None, Some(announcing))
            }
            Discovery::Local(directory) => {
                let endpoint = bind_local(secret, &directory, config.port).await?;
                let _ = events.send(NetEvent::Online { relays: Vec::new() });
                (endpoint, Some(directory), None)
            }
        };

        Ok(Self {
            accepting: tokio::spawn(accept(endpoint.clone(), events.clone())),
            announcing,
            backlog: Mutex::new(Some(backlog)),
            directory,
            endpoint,
            events,
            proof: config.proof,
        })
    }

    /// The proof that this node is a device of a person, if the node has one.
    pub fn proof(&self) -> Option<&DeviceProof> {
        self.proof.as_ref()
    }

    /// The key other nodes use to reach this one.
    pub fn id(&self) -> NodeId {
        NodeId::new(self.endpoint.id())
    }

    /// Connects to the node with the given key.
    pub async fn dial(&self, id: NodeId) -> Result<Connection> {
        let conn = self.connect(id).await?;
        watch_paths(&conn, id, self.events.clone());
        Ok(Connection::new(conn, id))
    }

    /// The events of this node. The first caller also gets everything that happened since `bind`.
    pub fn events(&self) -> Events {
        let backlog = self.backlog.lock().ok().and_then(|mut slot| slot.take());
        Events::new(backlog.unwrap_or_else(|| self.events.subscribe()))
    }

    /// Stops the node and closes its connections.
    pub async fn close(self) {
        if let Some(directory) = &self.directory {
            directory.remove(self.endpoint.id());
        }
        self.accepting.abort();
        if let Some(announcing) = &self.announcing {
            announcing.abort();
        }
        self.endpoint.close().await;
    }

    pub(crate) async fn connect(&self, id: NodeId) -> Result<iroh::endpoint::Connection> {
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(id.endpoint_id(), ALPN),
        )
        .await
        .map_err(|_| Error::ConnectTimeout)?
        .map_err(Error::connect)
    }
}

async fn bind_public(
    secret: SecretKey,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()]);

    if let Some(relay) = relay {
        builder = builder.relay_mode(RelayMode::Custom(relay.url().into()));
    }

    if let Some(port) = port {
        builder = builder
            .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .map_err(Error::bind)?;
    }

    builder.bind().await.map_err(Error::bind)
}

async fn bind_local(
    secret: SecretKey,
    directory: &LocalDirectory,
    port: Option<u16>,
) -> Result<Endpoint> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(directory.lookup())
        .secret_key(secret)
        .alpns(vec![ALPN.to_vec()])
        .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap_or(0))))
        .map_err(Error::bind)?
        .bind()
        .await
        .map_err(Error::bind)?;

    let sockets = endpoint
        .bound_sockets()
        .into_iter()
        .filter(|socket| socket.ip().is_loopback())
        .map(TransportAddr::Ip);
    directory.register(EndpointAddr::from_parts(endpoint.id(), sockets));

    Ok(endpoint)
}

async fn announce(endpoint: Endpoint, events: broadcast::Sender<NetEvent>) {
    let online = tokio::time::timeout(ONLINE_TIMEOUT, endpoint.online()).await;
    let event = match online {
        Ok(()) => NetEvent::Online {
            relays: endpoint
                .addr()
                .relay_urls()
                .cloned()
                .map(RelayAddr::new)
                .collect(),
        },
        Err(_) => NetEvent::RelayUnreachable,
    };
    let _ = events.send(event);
}

async fn accept(endpoint: Endpoint, events: broadcast::Sender<NetEvent>) {
    while let Some(incoming) = endpoint.accept().await {
        let events = events.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => serve(conn, events).await,
                Err(error) => {
                    let _ = events.send(NetEvent::ConnectionFailed {
                        reason: report(&error),
                    });
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::Node;
    use crate::{
        config::{Discovery, LocalDirectory, NodeConfig},
        device_proof::{DeviceProof, testing::proof_for},
        error::Error,
        identity::Identity,
    };

    fn config(identity: Identity, proof: Option<DeviceProof>) -> NodeConfig {
        NodeConfig {
            identity,
            discovery: Discovery::Local(LocalDirectory::new()),
            port: None,
            proof,
        }
    }

    #[tokio::test]
    async fn a_node_without_a_proof_has_none() {
        let node = Node::bind(config(Identity::generate(), None))
            .await
            .unwrap();

        assert_eq!(node.proof(), None);
    }

    #[tokio::test]
    async fn a_node_keeps_the_proof_that_was_issued_for_it() {
        let identity = Identity::generate();
        let proof = proof_for(identity.id());

        let node = Node::bind(config(identity, Some(proof.clone())))
            .await
            .unwrap();

        assert_eq!(node.proof(), Some(&proof));
        assert_eq!(node.proof().unwrap().cert().node(), node.id());
    }

    #[tokio::test]
    async fn a_node_does_not_start_with_the_proof_of_another_node() {
        let identity = Identity::generate();
        let own = identity.id();
        let stranger = Identity::generate().id();

        let error = Node::bind(config(identity, Some(proof_for(stranger))))
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                Error::ProofForAnotherDevice { expected, found }
                    if expected == own && found == stranger
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_node_does_not_start_with_a_proof_that_does_not_verify() {
        let identity = Identity::generate();
        let good = proof_for(identity.id());
        let mut bytes = good.to_canonical_bytes();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let forged = DeviceProof::from_canonical_bytes(&bytes).unwrap();

        let error = Node::bind(config(identity, Some(forged)))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::BadSignature), "{error}");
    }
}
