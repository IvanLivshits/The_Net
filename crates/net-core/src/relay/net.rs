use std::{
    fmt,
    net::{SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayUrl, Watcher,
    endpoint::{BeforeConnectOutcome, EndpointHooks},
};
use n0_future::StreamExt;
use tokio::{
    sync::{Notify, broadcast, watch},
    task::JoinSet,
};
use zeroize::Zeroizing;

use super::{
    AddressRecord, OwnRelays, RelayKey, RelayList,
    names::{Names, url_of},
    tls::{self, Trusted},
};
use crate::{
    config::RelayAddr,
    error::{Error, Result},
    event::{NetEvent, Route},
    hello::CLOSED_NORMALLY,
    id::NodeId,
    invite::{Invite, Pin},
    paths::current_route,
    registry::Registry,
    rotation::KeyLog,
};

#[cfg(not(test))]
const ANSWER_LIMIT: Duration = Duration::from_secs(10);
#[cfg(test)]
const ANSWER_LIMIT: Duration = Duration::from_secs(2);
#[cfg(not(test))]
const HEALTH: Duration = Duration::from_secs(30);
#[cfg(test)]
const HEALTH: Duration = Duration::from_millis(300);
#[cfg(not(test))]
const FIRST_PAUSE: Duration = Duration::from_secs(1);
#[cfg(test)]
const FIRST_PAUSE: Duration = Duration::from_millis(100);
#[cfg(not(test))]
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
#[cfg(test)]
const LONGEST_PAUSE: Duration = Duration::from_millis(400);
#[cfg(not(test))]
const GAP: Duration = Duration::from_secs(1);
#[cfg(test)]
const GAP: Duration = Duration::from_millis(50);

const FIRST_LOOK: Duration = Duration::from_secs(15);
const LOCAL_LOOK: Duration = Duration::from_secs(3);

pub(crate) const NOT_VALID: &str = "the relay list is not valid";
pub(crate) const ANOTHER_PERSON: &str = "the relay list belongs to another person";
pub(crate) const RECORD_NOT_VALID: &str = "an address record is not valid";
pub(crate) const NOT_STORED: &str =
    "the relay list is in use, but it could not be stored in its file";
pub(crate) const NOT_CHECKED: &str = "the relay list could not be checked";

/// The state of a node that runs on the own relays of its person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnRelayState {
    /// At least one own relay answers, and the node uses it.
    Online,
    /// No own relay answers. The node tries again, with a pause that grows.
    Unreachable,
    /// The shared relay of the program answers, and the node uses no other relay.
    SharedOnline,
    /// The relays of the node are the shared relay of the program alone, and it does not
    /// answer. The node tries again, with a pause that grows.
    SharedUnreachable,
}

impl OwnRelayState {
    /// One sentence for the person. It names no command and no button.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Online => "This device is online through your own relay.",
            Self::Unreachable => {
                "This device cannot reach its relay. \
                 It cannot reach your other devices until it can."
            }
            Self::SharedOnline => "This device is online through the relay of The Net project.",
            Self::SharedUnreachable => {
                "This device cannot reach the relay of The Net project. \
                 It cannot reach your other devices and your friends until it can."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Active {
    who: Who,
    address: SocketAddr,
    url: RelayUrl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Key(RelayKey),
    Pin(Pin),
}

impl Who {
    fn trusted(self) -> Trusted {
        match self {
            Self::Key(key) => Trusted::One(key),
            Self::Pin(pin) => Trusted::Pinned(pin),
        }
    }
}

struct Place {
    root: NodeId,
    relay: Option<(Pin, SocketAddr)>,
    local: Option<SocketAddrV4>,
    token: Zeroizing<String>,
}

/// Where a new device finds the nodes that invited it. [`Locations::node_config_for_join`]
/// (crate::Locations::node_config_for_join) makes it from the invites. The default value
/// names no place.
#[derive(Default)]
pub struct InvitePlaces(Vec<Place>);

impl InvitePlaces {
    pub(crate) fn of(invites: &[Invite]) -> Self {
        Self(
            invites
                .iter()
                .filter(|invite| invite.names_a_place())
                .map(|invite| Place {
                    root: invite.root(),
                    relay: invite.relay(),
                    local: invite.local(),
                    token: invite.guest_token(),
                })
                .collect(),
        )
    }

    /// Tells if no invite names a place.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for InvitePlaces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let roots: Vec<NodeId> = self.0.iter().map(|place| place.root).collect();
        f.debug_struct("InvitePlaces")
            .field("roots", &roots)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    pub(crate) from_files: bool,
    pub(crate) from_sent: bool,
    pub(crate) refused: Option<&'static str>,
    pub(crate) unread: bool,
}

impl Taken {
    pub(crate) fn changed(&self) -> bool {
        self.from_files || self.from_sent
    }

    pub(crate) fn sources(&self, sender: Option<NodeId>) -> Vec<Option<NodeId>> {
        let mut sources = Vec::new();
        if self.from_files {
            sources.push(None);
        }
        if self.from_sent && !sources.contains(&sender) {
            sources.push(sender);
        }
        sources
    }

    pub(crate) fn offered_to(&self, peer: NodeId, sender: Option<NodeId>) -> bool {
        self.changed() && (self.from_files || Some(peer) != sender)
    }
}

#[derive(Debug)]
pub(crate) struct Relays {
    places: InvitePlaces,
    known: Mutex<OwnRelays>,
    taking: Mutex<()>,
    files: Option<(PathBuf, PathBuf)>,
    listed: Arc<RwLock<Vec<RelayKey>>>,
    active: RwLock<Vec<Active>>,
    own_mode: bool,
    shared: Option<RelayKey>,
    resting: AtomicBool,
    changed: Notify,
    settled: watch::Sender<bool>,
    names: Names,
}

fn keys_of(relays: &OwnRelays) -> Vec<RelayKey> {
    relays
        .list()
        .map(|list| list.keys().to_vec())
        .unwrap_or_default()
}

fn refusal(error: &Error) -> Option<&'static str> {
    match error {
        Error::RelayListNotNewer { .. }
        | Error::RelayRecordNotNewer { .. }
        | Error::RelayNotListed { .. }
        | Error::UnknownRootSeq(_)
        | Error::OutdatedRootSeq { .. } => None,
        Error::RelayListPersonMismatch { .. } => Some(ANOTHER_PERSON),
        Error::InvalidRelayRecord(_) => Some(RECORD_NOT_VALID),
        _ => Some(NOT_VALID),
    }
}

fn merge(
    into: &mut OwnRelays,
    list: Option<RelayList>,
    records: Vec<AddressRecord>,
    log: &KeyLog,
) -> Option<&'static str> {
    let mut refused = None;
    if let Some(list) = list
        && into.list() != Some(&list)
        && let Err(error) = into.take_list(list, log)
    {
        refused = refusal(&error);
    }
    for record in records {
        if !into.records().contains(&record)
            && let Err(error) = into.take_record(record)
        {
            refused = refused.or(refusal(&error));
        }
    }
    refused
}

impl Relays {
    pub(crate) fn new(
        known: OwnRelays,
        files: Option<(PathBuf, PathBuf)>,
        (own_mode, shared): (bool, Option<RelayKey>),
        places: InvitePlaces,
    ) -> Arc<Self> {
        Arc::new(Self {
            places,
            listed: Arc::new(RwLock::new(keys_of(&known))),
            known: Mutex::new(known),
            taking: Mutex::new(()),
            files,
            active: RwLock::new(Vec::new()),
            own_mode,
            shared,
            resting: AtomicBool::new(false),
            changed: Notify::new(),
            settled: watch::Sender::new(false),
            names: Names::default(),
        })
    }

    pub(crate) fn rest(&self, resting: bool) {
        self.resting.store(resting, Ordering::SeqCst);
        self.changed.notify_one();
    }

    pub(crate) fn known(&self) -> OwnRelays {
        self.known
            .lock()
            .map(|known| known.clone())
            .unwrap_or_default()
    }

    pub(crate) fn files(&self) -> Option<&(PathBuf, PathBuf)> {
        self.files.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn forget(&self) {
        *self.known.lock().unwrap() = OwnRelays::default();
    }

    #[cfg(test)]
    pub(crate) fn trusted(&self) -> Vec<RelayKey> {
        self.listed.read().unwrap().clone()
    }

    pub(crate) fn names(&self) -> &Names {
        &self.names
    }

    pub(crate) fn trust(&self) -> iroh::tls::CaTlsConfig {
        let pins: Vec<Pin> = self
            .places
            .0
            .iter()
            .filter_map(|place| place.relay.map(|(pin, _)| pin))
            .collect();
        tls::trust(self.listed.clone(), pins.into())
    }

    fn active(&self) -> Vec<Active> {
        self.active
            .read()
            .map(|active| active.clone())
            .unwrap_or_default()
    }

    pub(crate) fn in_use(&self) -> Vec<(RelayKey, SocketAddr)> {
        self.active()
            .into_iter()
            .filter_map(|one| match one.who {
                Who::Key(key) => Some((key, one.address)),
                Who::Pin(_) => None,
            })
            .collect()
    }

    pub(crate) fn online(&self) -> Vec<RelayKey> {
        self.active()
            .into_iter()
            .filter_map(|one| match one.who {
                Who::Key(key) => Some(key),
                Who::Pin(_) => None,
            })
            .collect()
    }

    pub(crate) async fn first_look(&self) -> Option<OwnRelayState> {
        if self.own_mode {
            let mut settled = self.settled.subscribe();
            let _ = tokio::time::timeout(FIRST_LOOK, settled.wait_for(|done| *done)).await;
        }
        self.state()
    }

    pub(crate) fn own_mode(&self) -> bool {
        self.own_mode
    }

    pub(crate) fn first_online(&self) -> Option<(RelayKey, SocketAddr)> {
        self.active().into_iter().find_map(|one| match one.who {
            Who::Key(key) => Some((key, one.address)),
            Who::Pin(_) => None,
        })
    }

    pub(crate) fn is_shared(&self, key: &RelayKey) -> bool {
        Some(*key) == self.shared
    }

    pub(crate) fn desks(
        &self,
        wanted: impl Fn(&RelayKey) -> bool,
    ) -> Vec<(RelayKey, EndpointAddr)> {
        let desk = |one: Active| match one.who {
            Who::Key(key) if wanted(&key) => {
                let id = iroh::PublicKey::from_bytes(key.as_bytes()).ok()?;
                Some((key, EndpointAddr::new(id).with_relay_url(one.url)))
            }
            _ => None,
        };
        self.active().into_iter().filter_map(desk).collect()
    }

    fn local_of(&self, id: NodeId) -> Option<SocketAddrV4> {
        let place = self.places.0.iter().find(|place| place.root == id)?;
        place.local
    }

    pub(crate) fn state(&self) -> Option<OwnRelayState> {
        if !self.own_mode {
            return None;
        }
        let shared = |key: &RelayKey| Some(*key) == self.shared;
        let active = self.active();
        let through_shared = active
            .iter()
            .all(|one| matches!(&one.who, Who::Key(key) if shared(key)));
        let listed = self
            .listed
            .read()
            .map(|keys| keys.clone())
            .unwrap_or_default();
        Some(match (active.is_empty(), through_shared) {
            (true, _) if !listed.is_empty() && listed.iter().all(shared) => {
                OwnRelayState::SharedUnreachable
            }
            (true, _) => OwnRelayState::Unreachable,
            (false, true) => OwnRelayState::SharedOnline,
            (false, false) => OwnRelayState::Online,
        })
    }

    pub(crate) fn address(&self, id: NodeId) -> EndpointAddr {
        let mut address = EndpointAddr::new(id.endpoint_id());
        if self.own_mode {
            for one in self.active() {
                address = address.with_relay_url(one.url);
            }
            if let Some(local) = self.local_of(id) {
                address = address.with_ip_addr(SocketAddr::V4(local));
            }
        }
        address
    }

    pub(crate) async fn dial_address(&self, id: NodeId) -> Result<EndpointAddr> {
        if self.own_mode {
            let local = self.local_of(id).is_some();
            let limit = if local { LOCAL_LOOK } else { FIRST_LOOK };
            let mut settled = self.settled.subscribe();
            let _ = tokio::time::timeout(limit, settled.wait_for(|done| *done)).await;
            if self.active().is_empty() && !local {
                return Err(Error::OwnRelayUnreachable);
            }
        }
        Ok(self.address(id))
    }

    fn admits(&self, address: &EndpointAddr) -> bool {
        if !self.own_mode {
            return true;
        }
        let active = self.active();
        address
            .relay_urls()
            .all(|url| active.iter().any(|one| one.url == *url))
    }

    pub(crate) fn take(
        &self,
        list: Option<RelayList>,
        records: Vec<AddressRecord>,
        log: &KeyLog,
    ) -> Taken {
        let not_checked = Taken {
            from_files: false,
            from_sent: false,
            refused: Some(NOT_CHECKED),
            unread: true,
        };
        let Ok(_one_at_a_time) = self.taking.lock() else {
            return not_checked;
        };
        let held = self.known();
        let mut next = held.clone();
        let mut unread = false;
        if let Some((list_file, records_file)) = &self.files {
            match OwnRelays::load(list_file, records_file, log) {
                Ok(stored) => {
                    let (list, records) = (stored.list().cloned(), stored.records().to_vec());
                    merge(&mut next, list, records, log);
                }
                Err(_) => unread = true,
            }
        }
        let in_files = next.clone();
        let mut refused = merge(&mut next, list, records, log);
        if next == held {
            return Taken {
                from_files: false,
                from_sent: false,
                refused,
                unread,
            };
        }
        if next != in_files
            && let Some((list_file, records_file)) = &self.files
            && next.store(list_file, records_file).is_err()
        {
            refused = refused.or(Some(NOT_STORED));
        }
        if let Ok(mut listed) = self.listed.write() {
            *listed = keys_of(&next);
        }
        let (from_files, from_sent) = (in_files != held, next != in_files);
        match self.known.lock() {
            Ok(mut known) => *known = next,
            Err(_) => return not_checked,
        }
        self.changed.notify_one();
        Taken {
            from_files,
            from_sent,
            refused,
            unread,
        }
    }

    pub(crate) async fn run(
        self: Arc<Self>,
        endpoint: Endpoint,
        registry: Arc<Registry>,
        events: broadcast::Sender<NetEvent>,
    ) {
        let mut network = std::pin::pin!(endpoint.watch_addr().stream_updates_only());
        let mut status = std::pin::pin!(endpoint.home_relay_status().stream_updates_only());
        let mut said: Option<(Vec<RelayKey>, bool)> = None;
        let mut pause = FIRST_PAUSE;
        while !endpoint.is_closed() {
            if self.resting.load(Ordering::SeqCst) {
                for one in self.active() {
                    leave(&endpoint, &registry, &one.url).await;
                }
                self.set_active(&[]);
                said = None;
                tokio::select! {
                    () = self.changed.notified() => {}
                    _ = endpoint.closed() => return,
                }
                continue;
            }
            let complete = self.settle(&endpoint, &registry).await;
            self.settled.send_replace(true);

            let now = (self.online(), self.active().is_empty());
            if said.as_ref() != Some(&now) {
                let _ = events.send(match now.1 {
                    true => NetEvent::OwnRelayUnreachable,
                    false => NetEvent::OwnRelayOnline {
                        relays: now.0.clone(),
                    },
                });
                said = Some(now);
            }

            let wait = if complete {
                pause = FIRST_PAUSE;
                HEALTH
            } else {
                let wait = pause;
                pause = (pause * 2).min(LONGEST_PAUSE);
                wait
            };
            tokio::time::sleep(GAP).await;
            tokio::select! {
                () = self.changed.notified() => {}
                _ = network.next() => {}
                _ = status.next() => {}
                () = tokio::time::sleep(wait) => {}
                _ = endpoint.closed() => return,
            }
        }
    }

    async fn settle(&self, endpoint: &Endpoint, registry: &Registry) -> bool {
        let records = self.known().records().to_vec();
        let mut kept = Vec::new();
        let mut checks = JoinSet::new();
        for one in self.active() {
            let listed = match one.who {
                Who::Key(key) => records.iter().any(|record| {
                    record.relay() == key && record.addresses().contains(&one.address)
                }),
                Who::Pin(pin) => self.invited().contains(&(pin, one.address)),
            };
            if !listed {
                leave(endpoint, registry, &one.url).await;
                continue;
            }
            checks.spawn_blocking(move || {
                let alive = tls::answers_to(one.address, one.who.trusted(), ANSWER_LIMIT);
                (one, alive)
            });
        }
        while let Some(checked) = checks.join_next().await {
            match checked {
                Ok((one, true)) => kept.push(one),
                Ok((one, false)) => {
                    let in_use = endpoint
                        .home_relay_status()
                        .get()
                        .iter()
                        .any(|status| status.is_connected() && *status.url() == one.url);
                    match in_use {
                        true => kept.push(one),
                        false => leave(endpoint, registry, &one.url).await,
                    }
                }
                Err(_) => {}
            }
        }
        self.set_active(&kept);

        let mut searches = JoinSet::new();
        let mut wanted = 0;
        for record in records {
            let held = kept.iter().any(|one| {
                one.who == Who::Key(record.relay()) || record.addresses().contains(&one.address)
            });
            if held {
                continue;
            }
            wanted += 1;
            searches.spawn(first_answer(
                Who::Key(record.relay()),
                record.addresses().to_vec(),
            ));
        }
        for (pin, address) in self.invited() {
            if kept.iter().any(|one| one.address == address) {
                continue;
            }
            wanted += 1;
            searches.spawn(first_answer(Who::Pin(pin), vec![address]));
        }
        while let Some(found) = searches.join_next().await {
            let Ok(Some(one)) = found else {
                continue;
            };
            let mut config = RelayConfig::new(one.url.clone(), Some(Default::default()));
            if let Some(quic) = config.quic.as_mut() {
                quic.port = one.address.port();
            }
            let config = match self.token_for(one.address) {
                Some(token) => config.with_auth_token(token.as_str()),
                None => config,
            };
            endpoint
                .insert_relay(one.url.clone(), Arc::new(config))
                .await;
            kept.push(one);
            self.set_active(&kept);
            wanted -= 1;
        }
        wanted == 0
    }

    fn invited(&self) -> Vec<(Pin, SocketAddr)> {
        let mut invited: Vec<(Pin, SocketAddr)> = Vec::new();
        for relay in self.places.0.iter().filter_map(|place| place.relay) {
            if !invited.iter().any(|held| held.1 == relay.1) {
                invited.push(relay);
            }
        }
        invited
    }

    fn token_for(&self, address: SocketAddr) -> Option<&Zeroizing<String>> {
        let place = self
            .places
            .0
            .iter()
            .find(|place| place.relay.is_some_and(|relay| relay.1 == address))?;
        Some(&place.token)
    }

    fn set_active(&self, kept: &[Active]) {
        if let Ok(mut active) = self.active.write() {
            *active = kept.to_vec();
        }
    }
}

async fn leave(endpoint: &Endpoint, registry: &Registry, url: &RelayUrl) {
    endpoint.remove_relay(url).await;
    let left = Route::Relay(RelayAddr::new(url.clone()));
    for (_peer, conn) in registry.all_connections() {
        if current_route(&conn).as_ref() == Some(&left) {
            conn.close(CLOSED_NORMALLY.into(), b"relay");
        }
    }
}

async fn first_answer(who: Who, addresses: Vec<SocketAddr>) -> Option<Active> {
    let mut probes = JoinSet::new();
    for address in addresses {
        probes.spawn_blocking(move || {
            let answered = tls::answers_to(address, who.trusted(), ANSWER_LIMIT);
            (address, answered)
        });
    }
    while let Some(probed) = probes.join_next().await {
        if let Ok((address, true)) = probed
            && let Some(url) = url_of(address)
        {
            probes.detach_all();
            return Some(Active { who, address, url });
        }
    }
    None
}

#[derive(Debug)]
pub(crate) struct Guard(pub(crate) Arc<Relays>);

impl EndpointHooks for Guard {
    async fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        _alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        match self.0.admits(remote_addr) {
            true => BeforeConnectOutcome::Accept,
            false => BeforeConnectOutcome::Reject,
        }
    }
}
