use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use iroh::endpoint::Connection;

use crate::{
    event::Direction,
    hello::{CLOSED_AFTER_REJECTION, friend::now},
    id::NodeId,
    own_devices::OwnDevices,
    person::PersonId,
    revocation::RevocationList,
};

pub(crate) const REVOKED: &str = "the peer is a revoked device";

#[derive(Debug, Default)]
pub(crate) struct Registry {
    state: Mutex<State>,
    devices: Arc<OwnDevices>,
}

#[derive(Debug, Default)]
struct State {
    list: Option<Arc<RevocationList>>,
    last_id: u64,
    open: HashMap<u64, Open>,
}

#[derive(Debug)]
pub(crate) enum Replaced {
    Done(Vec<Open>),
    NotNewer,
    Drops,
}

#[derive(Debug)]
pub(crate) struct Open {
    pub(crate) peer: NodeId,
    pub(crate) person: Option<PersonId>,
    pub(crate) direction: Direction,
    friend: bool,
    full: bool,
    conn: Connection,
}

impl Open {
    pub(crate) fn reject(&self) {
        self.conn.close(CLOSED_AFTER_REJECTION.into(), b"rejected");
    }
}

#[derive(Debug)]
pub(crate) struct Entry {
    registry: Arc<Registry>,
    id: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.registry.state().open.remove(&self.id);
    }
}

impl Registry {
    pub(crate) fn new(list: Option<RevocationList>) -> Self {
        Self {
            state: Mutex::new(State {
                list: list.map(Arc::new),
                ..State::default()
            }),
            devices: Arc::default(),
        }
    }

    /// The same registry, which remembers in `file` each device of the own person that
    /// enters it.
    pub(crate) fn remembering(mut self, file: Option<PathBuf>) -> Self {
        let list = self.list();
        let revoked = |node: &NodeId| list.as_ref().is_some_and(|list| list.contains(node));
        self.devices = Arc::new(OwnDevices::load(file, revoked));
        self
    }

    pub(crate) fn devices(&self) -> &Arc<OwnDevices> {
        &self.devices
    }

    fn write_devices(&self) {
        let devices = self.devices.clone();
        tokio::task::spawn_blocking(move || devices.store());
    }

    pub(crate) fn list(&self) -> Option<Arc<RevocationList>> {
        self.state().list.clone()
    }

    pub(crate) fn revokes(&self, node: &NodeId) -> bool {
        self.state()
            .list
            .as_ref()
            .is_some_and(|list| list.contains(node))
    }

    pub(crate) fn enter(
        self: &Arc<Self>,
        conn: &Connection,
        peer: NodeId,
        person: Option<PersonId>,
        direction: Direction,
        friend: bool,
        full: bool,
    ) -> Option<Entry> {
        let mut state = self.state();
        if state.list.as_ref().is_some_and(|list| list.contains(&peer)) {
            return None;
        }
        if person.is_some() && !friend && self.devices.met(peer, now()) {
            self.write_devices();
        }
        state.last_id += 1;
        let id = state.last_id;
        state.open.insert(
            id,
            Open {
                peer,
                person,
                direction,
                friend,
                full,
                conn: conn.clone(),
            },
        );
        Some(Entry {
            registry: self.clone(),
            id,
        })
    }

    pub(crate) fn replace(&self, list: RevocationList) -> Replaced {
        let mut state = self.state();
        if let Some(current) = &state.list {
            if !list.is_newer_than(current) {
                return Replaced::NotNewer;
            }
            if list.drops_from(current) {
                return Replaced::Drops;
            }
        }

        let revoked: Vec<u64> = state
            .open
            .iter()
            .filter(|(_, open)| list.contains(&open.peer))
            .map(|(id, _)| *id)
            .collect();
        let closed = revoked
            .into_iter()
            .filter_map(|id| state.open.remove(&id))
            .collect();
        if self.devices.forget(|node| list.contains(node)) {
            self.write_devices();
        }
        state.list = Some(Arc::new(list));
        Replaced::Done(closed)
    }

    pub(crate) fn connections(&self) -> Vec<(NodeId, Connection)> {
        let state = self.state();
        state
            .open
            .values()
            .filter(|open| !open.friend)
            .map(|open| (open.peer, open.conn.clone()))
            .collect()
    }

    pub(crate) fn has_full_role(&self, peer: &NodeId) -> bool {
        let state = self.state();
        state
            .open
            .values()
            .any(|open| open.peer == *peer && open.full && !open.friend)
    }

    pub(crate) fn close_friend(&self, person: PersonId, keep: impl Fn(&NodeId) -> bool) {
        let state = self.state();
        for open in state.open.values() {
            if open.friend && open.person == Some(person) && !keep(&open.peer) {
                open.reject();
            }
        }
    }

    pub(crate) fn all_connections(&self) -> Vec<(NodeId, Connection)> {
        let state = self.state();
        state
            .open
            .values()
            .map(|open| (open.peer, open.conn.clone()))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn open(&self) -> usize {
        self.state().open.len()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests;
