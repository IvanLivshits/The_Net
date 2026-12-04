use std::{net::SocketAddr, sync::Mutex, time::Duration};

use iroh::{Endpoint, RelayMode, endpoint::presets};
use tokio::{sync::broadcast, task::JoinHandle};

use crate::{
    config::NodeConfig,
    connection::Connection,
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
    events: broadcast::Sender<NetEvent>,
    backlog: Mutex<Option<broadcast::Receiver<NetEvent>>>,
    accepting: JoinHandle<()>,
    announcing: JoinHandle<()>,
}

impl Node {
    /// Starts a node with the given configuration.
    pub async fn bind(config: NodeConfig) -> Result<Self> {
        let mut builder = Endpoint::builder(presets::N0)
            .secret_key(config.identity.into_secret())
            .alpns(vec![ALPN.to_vec()]);

        if let Some(relay) = &config.relay {
            builder = builder.relay_mode(RelayMode::Custom(relay.url().into()));
        }

        if let Some(port) = config.port {
            builder = builder
                .bind_addr(SocketAddr::from(([0, 0, 0, 0], port)))
                .map_err(Error::bind)?;
        }

        let endpoint = builder.bind().await.map_err(Error::bind)?;
        let (events, backlog) = broadcast::channel(EVENT_BUFFER);

        Ok(Self {
            accepting: tokio::spawn(accept(endpoint.clone(), events.clone())),
            announcing: tokio::spawn(announce(endpoint.clone(), events.clone())),
            backlog: Mutex::new(Some(backlog)),
            endpoint,
            events,
        })
    }

    /// The key other nodes use to reach this one.
    pub fn id(&self) -> NodeId {
        NodeId::new(self.endpoint.id())
    }

    /// Connects to the node with the given key.
    pub async fn dial(&self, id: NodeId) -> Result<Connection> {
        let _ = tokio::time::timeout(ONLINE_TIMEOUT, self.endpoint.online()).await;

        let conn = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(id.endpoint_id(), ALPN),
        )
        .await
        .map_err(|_| Error::ConnectTimeout)?
        .map_err(Error::connect)?;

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
        self.accepting.abort();
        self.announcing.abort();
        self.endpoint.close().await;
    }
}

async fn announce(endpoint: Endpoint, events: broadcast::Sender<NetEvent>) {
    let online = tokio::time::timeout(ONLINE_TIMEOUT, endpoint.online()).await;
    let event = match online {
        Ok(()) => NetEvent::Online {
            relays: endpoint
                .addr()
                .relay_urls()
                .map(|url| url.to_string())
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
            let served = match incoming.await {
                Ok(conn) => serve(conn, events.clone()).await,
                Err(error) => Err(Error::connect(error)),
            };
            if let Err(error) = served {
                let _ = events.send(NetEvent::ConnectionFailed {
                    reason: report(&error),
                });
            }
        });
    }
}
