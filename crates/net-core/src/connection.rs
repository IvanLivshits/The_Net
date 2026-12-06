use std::time::{Duration, Instant};

use crate::{
    error::Result, event::Route, hello::CLOSED_NORMALLY, paths::current_route, peer::Peer,
    ping::ping,
};

/// An open connection to another node.
#[derive(Debug)]
pub struct Connection {
    conn: iroh::endpoint::Connection,
    peer: Peer,
    seq: u32,
}

impl Connection {
    pub(crate) fn new(conn: iroh::endpoint::Connection, peer: Peer) -> Self {
        Self { conn, peer, seq: 0 }
    }

    /// The node on the other end, as its hello showed it.
    pub fn peer(&self) -> &Peer {
        &self.peer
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

    /// Closes the connection. Dropping the connection does the same.
    pub fn close(self) {}
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.conn.close(CLOSED_NORMALLY.into(), b"bye");
    }
}
