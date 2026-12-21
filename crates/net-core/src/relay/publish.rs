use std::{
    net::{IpAddr, SocketAddr, SocketAddrV4},
    num::NonZeroU16,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use portmapper::{Client, Config, Protocol};
use tokio::sync::{oneshot, watch};

use super::{
    RelayKey, RelaySecret,
    guests::now,
    reach::{AddressSource, RelayListsStatus, RelayReach, RelayStatus, Seen, find, is_outside},
};
use crate::{id::NodeId, locations::Locations, pair::routed};

type Outside = Option<SocketAddrV4>;

#[cfg(not(test))]
const EVERY: Duration = Duration::from_secs(1);
#[cfg(test)]
const EVERY: Duration = Duration::from_millis(40);
#[cfg(not(test))]
const ROUTER_WAIT: Duration = Duration::from_secs(10);
#[cfg(test)]
const ROUTER_WAIT: Duration = Duration::from_millis(300);
const RELEASE_WAIT: Duration = Duration::from_secs(3);
const PROBE_WAIT: Duration = Duration::from_secs(5);
const ASK_AGAIN: Duration = Duration::from_secs(60);

/// How a relay gets a port on the router of its network.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum PortMapping {
    /// Ask the router of the local network to open the TCP port and the UDP port, with
    /// UPnP, NAT-PMP and PCP. The requests go only to that router.
    Router,
    /// Ask no router.
    #[default]
    Off,
    #[cfg(test)]
    #[doc(hidden)]
    Fake(FakeRouter),
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub struct FakeRouter {
    pub(crate) tcp: watch::Receiver<Outside>,
    pub(crate) udp: watch::Receiver<Outside>,
    pub(crate) asked: Arc<std::sync::Mutex<Vec<(&'static str, u16)>>>,
    pub(crate) routed: Option<IpAddr>,
}

#[derive(Debug)]
struct Mapper {
    tcp: watch::Receiver<Outside>,
    udp: watch::Receiver<Outside>,
    clients: Vec<(Client, NonZeroU16)>,
    idle: Option<watch::Sender<Outside>>,
    routed: Option<Option<IpAddr>>,
}

impl Mapper {
    fn start(mapping: PortMapping, tcp_port: u16, udp_port: u16, asks: bool) -> Self {
        let off = || {
            let (idle, nothing) = watch::channel(None);
            Self {
                tcp: nothing.clone(),
                udp: nothing,
                clients: Vec::new(),
                idle: Some(idle),
                routed: None,
            }
        };
        match mapping {
            #[cfg(test)]
            PortMapping::Fake(router) if !asks => Self {
                routed: Some(router.routed),
                ..off()
            },
            #[cfg(test)]
            PortMapping::Fake(router) => {
                if let Ok(mut asked) = router.asked.lock() {
                    asked.push(("tcp", tcp_port));
                    asked.push(("udp", udp_port));
                }
                Self {
                    tcp: router.tcp,
                    udp: router.udp,
                    clients: Vec::new(),
                    idle: None,
                    routed: Some(router.routed),
                }
            }
            _ if !asks || cfg!(test) => off(),
            PortMapping::Off => off(),
            PortMapping::Router => {
                let (Some(tcp_port), Some(udp_port)) =
                    (NonZeroU16::new(tcp_port), NonZeroU16::new(udp_port))
                else {
                    return off();
                };
                let client = |protocol| {
                    Client::new(Config {
                        enable_upnp: true,
                        enable_pcp: true,
                        enable_nat_pmp: true,
                        protocol,
                    })
                };
                let (tcp, udp) = (client(Protocol::Tcp), client(Protocol::Udp));
                Self {
                    tcp: tcp.watch_external_address(),
                    udp: udp.watch_external_address(),
                    clients: vec![(tcp, tcp_port), (udp, udp_port)],
                    idle: None,
                    routed: None,
                }
            }
        }
    }

    fn asks_a_router(&self) -> bool {
        self.idle.is_none()
    }

    fn lacks_a_port(&self) -> bool {
        !self.clients.is_empty() && (self.tcp.borrow().is_none() || self.udp.borrow().is_none())
    }

    async fn ask(&self) {
        for (client, port) in &self.clients {
            let _ = tokio::time::timeout(PROBE_WAIT, client.probe()).await;
            client.update_local_port(*port);
            client.procure_mapping();
        }
    }

    fn current(&self) -> (Outside, Outside) {
        (*self.tcp.borrow(), *self.udp.borrow())
    }

    async fn changed(&mut self) {
        let waiting = async {
            tokio::select! {
                changed = self.tcp.changed() => changed,
                changed = self.udp.changed() => changed,
            }
        };
        if waiting.await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    async fn release(mut self) {
        if self.clients.is_empty() {
            return;
        }
        for (client, _) in &self.clients {
            client.deactivate();
        }
        let released = async {
            while self.tcp.borrow().is_some() || self.udp.borrow().is_some() {
                self.changed().await;
            }
        };
        let _ = tokio::time::timeout(RELEASE_WAIT, released).await;
    }
}

#[derive(Debug, Clone, Default)]
struct Signed {
    addresses: Vec<SocketAddr>,
    seq: u64,
}

#[derive(Debug)]
pub(crate) struct Publisher {
    pub(crate) key: RelayKey,
    pub(crate) secret: Arc<RelaySecret>,
    pub(crate) locations: Option<Locations>,
    pub(crate) given: Vec<SocketAddr>,
    pub(crate) port: u16,
    pub(crate) udp_port: u16,
    by_lists: bool,
    mapper: Mapper,
    signed: Signed,
    confirmed: Option<(NodeId, u64, SocketAddr)>,
    written: Option<RelayStatus>,
    status: watch::Sender<RelayStatus>,
    #[cfg(test)]
    pub(crate) passes: Arc<std::sync::atomic::AtomicU64>,
}

struct Step {
    routed: Option<IpAddr>,
    signed: Signed,
    seen: Option<Seen>,
    lists: Option<RelayListsStatus>,
}

fn base_of(locations: &Option<Locations>) -> Option<PathBuf> {
    locations.as_ref().map(Locations::guests_file)
}

fn step(
    locations: Option<Locations>,
    secret: &RelaySecret,
    wanted: impl FnOnce(Option<IpAddr>) -> Vec<SocketAddr>,
    mut signed: Signed,
    routed_as: Option<Option<IpAddr>>,
    by_lists: bool,
) -> Step {
    let routed = routed_as.unwrap_or_else(routed);
    let wanted = wanted(routed);
    let Some(locations) = locations else {
        return Step {
            routed,
            signed: Signed {
                addresses: wanted,
                seq: 0,
            },
            seen: None,
            lists: None,
        };
    };
    if !wanted.is_empty()
        && wanted != signed.addresses
        && locations.sign_relay_record(secret, &wanted, now()).is_ok()
    {
        let held = locations
            .relay_record_of(secret.public())
            .ok()
            .flatten()
            .filter(|record| record.addresses() == wanted)
            .map(|record| record.seq());
        if let Some(seq) = held {
            signed = Signed {
                addresses: wanted,
                seq,
            };
        }
    }
    let lists = match by_lists {
        true => locations
            .relay_lists()
            .ok()
            .flatten()
            .as_ref()
            .map(Into::into),
        false => None,
    };
    Step {
        routed,
        signed,
        seen: Seen::take(&locations.guests_file()),
        lists,
    }
}

impl Publisher {
    pub(crate) fn new(
        secret: RelaySecret,
        locations: Option<Locations>,
        given: Vec<SocketAddr>,
        mapping: PortMapping,
        (port, udp_port): (u16, u16),
        by_lists: bool,
    ) -> (Self, watch::Receiver<RelayStatus>) {
        let key = secret.public();
        let (status, watching) = watch::channel(RelayStatus {
            key,
            port,
            udp_port,
            addresses: Vec::new(),
            reach: RelayReach::NotReachable,
            direct_hint: true,
            running: true,
            lists: None,
        });
        let publisher = Self {
            key,
            secret: Arc::new(secret),
            locations,
            port,
            udp_port,
            by_lists,
            mapper: Mapper::start(mapping, port, udp_port, given.is_empty()),
            given,
            signed: Signed::default(),
            confirmed: None,
            written: None,
            status,
            #[cfg(test)]
            passes: Arc::default(),
        };
        (publisher, watching)
    }

    pub(crate) async fn first(&mut self) {
        self.mapper.ask().await;
        if self.mapper.asks_a_router() {
            let answered = async {
                while self.mapper.current().0.is_none() {
                    self.mapper.changed().await;
                }
            };
            let _ = tokio::time::timeout(ROUTER_WAIT, answered).await;
        }
        self.pass().await;
    }

    async fn pass(&mut self) {
        self.look().await;
        #[cfg(test)]
        self.passes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    async fn look(&mut self) {
        let (tcp, udp) = self.mapper.current();
        let (given, port) = (self.given.clone(), self.port);
        let (locations, secret, signed) = (
            self.locations.clone(),
            self.secret.clone(),
            self.signed.clone(),
        );
        let (routed_as, by_lists) = (self.mapper.routed, self.by_lists);
        let stepped = tokio::task::spawn_blocking(move || {
            let wanted = |routed| find(&given, routed, tcp, port).addresses;
            step(locations, &secret, wanted, signed, routed_as, by_lists)
        })
        .await;
        let Ok(stepped) = stepped else {
            return;
        };
        let found = find(&self.given, stepped.routed, tcp, self.port);
        self.signed = stepped.signed;
        let published = self.signed.addresses == found.addresses;

        if let Some(seen) = stepped.seen
            && published
            && seen.relay == self.key
            && seen.record == self.signed.seq
            && self.signed.addresses.contains(&seen.address)
            && is_outside(seen.address.ip())
        {
            self.confirmed = Some((seen.by, now(), seen.address));
        }
        if self
            .confirmed
            .is_some_and(|(_, _, address)| !published || !found.addresses.contains(&address))
        {
            self.confirmed = None;
        }

        let reach = match (found.source, self.confirmed) {
            (None, _) => RelayReach::NotReachable,
            (Some(_), Some((by, at, _))) => RelayReach::Confirmed { by, at },
            (Some(source), None) => RelayReach::NotTested { source },
        };
        let direct_hint = match found.source {
            Some(AddressSource::Router) => udp.is_some() && udp == tcp,
            _ => true,
        };
        let status = RelayStatus {
            key: self.key,
            port: self.port,
            udp_port: self.udp_port,
            addresses: match published {
                true => found.addresses,
                false => Vec::new(),
            },
            reach,
            direct_hint,
            running: true,
            lists: stepped.lists,
        };
        if self.written.as_ref() != Some(&status) {
            if let Some(base) = base_of(&self.locations) {
                let writing = status.clone();
                let _ = tokio::task::spawn_blocking(move || writing.store(&base)).await;
            }
            self.written = Some(status.clone());
            self.status.send_replace(status);
        }
    }

    pub(crate) async fn run(mut self, mut stop: oneshot::Receiver<()>) {
        let mut ask_at = tokio::time::Instant::now() + ASK_AGAIN;
        loop {
            tokio::select! {
                _ = &mut stop => break,
                () = self.mapper.changed() => {}
                () = tokio::time::sleep(EVERY) => {}
            }
            if self.mapper.lacks_a_port() && tokio::time::Instant::now() >= ask_at {
                tokio::select! {
                    _ = &mut stop => break,
                    () = self.mapper.ask() => {}
                }
                ask_at = tokio::time::Instant::now() + ASK_AGAIN;
            }
            self.pass().await;
        }
        self.mapper.release().await;
    }
}

#[cfg(test)]
mod tests {
    use super::{Mapper, PortMapping};

    #[test]
    fn a_test_build_never_asks_a_real_router() {
        let mapper = Mapper::start(PortMapping::Router, 7842, 7842, true);
        assert!(!mapper.asks_a_router());
        assert!(mapper.clients.is_empty());
        assert_eq!(mapper.current(), (None, None));
    }
}
