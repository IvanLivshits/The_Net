use std::time::{Duration, Instant};

use crate::{error::Result, event::Route, id::NodeId, paths::current_route, ping::ping};

/// An open connection to another node.
#[derive(Debug)]
pub struct Connection {
    conn: iroh::endpoint::Connection,
    peer: NodeId,
    seq: u32,
}

impl Connection {
    pub(crate) fn new(conn: iroh::endpoint::Connection, peer: NodeId) -> Self {
        Self { conn, peer, seq: 0 }
    }

    /// The node on the other end.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The route traffic takes right now, if one is selected.
    pub fn route(&self) -> Option<Route> {
        current_route(&self.conn)
    }

    /// Sends one ping and returns how long the reply took.
    pub async fn ping(&mut self) -> Result<Duration> {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let started = Instant::now();
        ping(&self.conn, seq).await?;
        Ok(started.elapsed())
    }

    /// Closes the connection.
    pub fn close(self) {
        self.conn.close(0u32.into(), b"bye");
    }
}
