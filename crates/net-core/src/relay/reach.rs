use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use super::{MAX_ADDRESSES, RelayKey, RelayLists};
use crate::{
    error::{Error, Result},
    fs::{promote, read_limited, stage},
    id::NodeId,
    running,
};

const STATUS_HEAD: &str = "thenet-relay-status v1";
const SEEN_HEAD: &str = "thenet-relay-seen v1";
const LIMIT: u64 = 4096;
const SEEN: &str = "relay-seen";
const STATUS: &str = "relay-status";
const RUNNING: &str = "relay-running";

/// Where the outside address of a relay comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressSource {
    /// The router of the local network opened a port for the relay.
    Router,
    /// The machine itself has a public address.
    Interface,
    /// The person gave the addresses.
    Person,
}

/// What a relay knows about its reach from outside its network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayReach {
    /// The relay has no outside address: no router opened a port, or the address that the
    /// router gave is a private one or one of a carrier NAT. Devices on the same network
    /// still use the relay through its local address.
    NotReachable,
    /// The relay has an outside address, and no device confirmed it from outside.
    NotTested {
        /// Where the address comes from.
        source: AddressSource,
    },
    /// A device of the person reached the relay through its outside address, and that
    /// device was not on the network of the relay. The state ends after
    /// [`RelayReach::CONFIRMED_FOR`], when the relay starts again, and when the address
    /// changes.
    Confirmed {
        /// The device that reached the relay.
        by: NodeId,
        /// When the relay took the report, in seconds since 1970.
        at: u64,
    },
}

impl RelayReach {
    /// How long a confirmation holds without a new report of a device: 24 hours.
    pub const CONFIRMED_FOR: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

    /// One sentence for the person. It names no command and no button, and it claims no
    /// more than the relay knows.
    pub fn explain(&self) -> &'static str {
        match self {
            Self::NotReachable => {
                "This relay works only for devices on this network: \
                 no one outside your network can reach it."
            }
            Self::NotTested {
                source: AddressSource::Router,
            } => "A port is open on your router. This is not tested from outside.",
            Self::NotTested {
                source: AddressSource::Interface,
            } => "This machine has a public address. This is not tested from outside.",
            Self::NotTested {
                source: AddressSource::Person,
            } => {
                "The relay uses the addresses that you gave. They are not tested yet: \
                 a device of yours confirms them when it connects from another network."
            }
            Self::Confirmed { .. } => {
                "A device of yours reached this relay from outside your network."
            }
        }
    }
}

/// A limit of a relay that the person must know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayNote {
    /// Each outside address of the relay is an IPv6 address.
    Ipv6Only,
    /// The relay found the IPv6 address of the machine itself, and it cannot tell that
    /// the address is a stable one.
    Ipv6MayChange,
    /// This system does not serve IPv4 and IPv6 on one port, and the relay serves IPv6.
    /// It publishes no IPv4 address.
    Ipv4NotServed,
    /// The relay does not serve IPv6 on this system. It publishes no IPv6 address.
    Ipv6NotServed,
}

impl RelayNote {
    /// One or two sentences for the person. They name no command and no button.
    pub fn explain(self) -> &'static str {
        match self {
            Self::Ipv6Only => {
                "The relay has only an IPv6 address for the outside. \
                 A device on a network without IPv6 cannot reach it."
            }
            Self::Ipv6MayChange => {
                "The IPv6 address of this machine can change often. \
                 A device away from this network loses the relay when the address changes, \
                 until it meets a device that knows the new address."
            }
            Self::Ipv4NotServed => {
                "This system does not serve IPv4 and IPv6 on one port. \
                 The relay serves only IPv6 and publishes no IPv4 address."
            }
            Self::Ipv6NotServed => {
                "The relay does not serve IPv6 on this system. \
                 It serves only IPv4 and publishes no IPv6 address."
            }
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Ipv6Only => "ipv6-only",
            Self::Ipv6MayChange => "ipv6-may-change",
            Self::Ipv4NotServed => "ipv4-not-served",
            Self::Ipv6NotServed => "ipv6-not-served",
        }
    }

    fn of(word: &str) -> Option<Self> {
        [
            Self::Ipv6Only,
            Self::Ipv6MayChange,
            Self::Ipv4NotServed,
            Self::Ipv6NotServed,
        ]
        .into_iter()
        .find(|note| note.word() == word)
    }
}

/// What the relay of this machine says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayStatus {
    /// The key of the relay.
    pub key: RelayKey,
    /// The TCP port that the relay listens on.
    pub port: u16,
    /// The UDP port that the relay listens on.
    pub udp_port: u16,
    /// The addresses of the address record that the relay signed last. Empty if the
    /// relay found no address.
    pub addresses: Vec<SocketAddr>,
    /// What the relay knows about its reach from outside.
    pub reach: RelayReach,
    /// `false` if the router gave the UDP port another outside number than the TCP port.
    /// A device outside the network then gets no hint for a direct path from this relay.
    pub direct_hint: bool,
    /// Tells if a relay process runs now. `false` means that the other fields are what
    /// the last process wrote.
    pub running: bool,
    /// The lists of a relay on a machine without the root keys. `None` for a relay that
    /// reads the registry of the root directory.
    pub lists: Option<RelayListsStatus>,
    /// The limits of the relay that the person must know. Empty if there is none.
    pub notes: Vec<RelayNote>,
    /// The clients of a shared relay. `None` for a relay of one person.
    pub shared: Option<SharedStatus>,
}

/// What a shared relay says about its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedStatus {
    /// How many node keys were connected when the relay wrote its status.
    pub connected: usize,
    /// How many node keys the relay serves at one time.
    pub places: usize,
}

impl SharedStatus {
    /// One sentence for the person about a shared relay. It names no command and no
    /// button.
    pub const SERVES: &str = "This relay serves the devices of each person.";

    /// One sentence for the person about the addresses of a shared relay that the person
    /// gave. It names no command and no button.
    pub const NOT_TESTED: &str =
        "The relay uses the addresses that you gave. No device tests them from outside.";

    /// One sentence for the person: how many node keys are connected out of the places of
    /// the relay. It names no command and no button.
    pub fn explain(&self) -> String {
        let are = match self.connected {
            1 => "node key is",
            _ => "node keys are",
        };
        format!("{} of {} {are} connected now.", self.connected, self.places)
    }
}

/// The lists that a relay on a machine without the root keys holds, as numbers for the
/// person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayListsStatus {
    /// The version of the admitted list.
    pub admitted_version: u64,
    /// When the admitted list was signed, in seconds since 1970.
    pub admitted_signed_at: u64,
    /// How many devices the relay serves: those of the admitted list that the revocation
    /// list does not hold.
    pub devices: usize,
    /// The version of the revocation list. 0 if the relay holds none.
    pub revoked_version: u64,
    /// How many devices the revocation list holds.
    pub revoked: usize,
    /// When the relay machine received the lists that it holds, from a file or from a
    /// device, in seconds since 1970 by its own clock. The revocation list and the relay
    /// list carry no date of their own.
    pub taken_at: u64,
    /// The version of the relay list.
    pub relays_version: u64,
}

impl From<&RelayLists> for RelayListsStatus {
    fn from(lists: &RelayLists) -> Self {
        let revoked = lists.revoked();
        Self {
            admitted_version: lists.admitted().version(),
            admitted_signed_at: lists.admitted().signed_at(),
            devices: lists.members().len(),
            revoked_version: revoked.map_or(0, |list| list.version()),
            revoked: revoked.map_or(0, |list| list.nodes().len()),
            taken_at: lists.taken_at(),
            relays_version: lists.relays_version(),
        }
    }
}

impl RelayStatus {
    /// One sentence for the person when [`RelayStatus::direct_hint`] is `false`. It names
    /// no command and no button.
    pub const NO_DIRECT_HINT: &str = "The UDP port on your router has another number than the TCP port. \
         Devices outside your network get no hint for a direct path from this relay, \
         so their traffic can stay on the relay.";

    /// One sentence for the person when no relay process runs. It names no command and
    /// no button.
    pub const NOT_RUNNING: &str = "The relay of this machine does not run now.";

    /// One sentence for the person about the reach of this relay. For a shared relay it
    /// says nothing about a device of the person, because no device reports to such a
    /// relay. It names no command and no button.
    pub fn explain_reach(&self) -> &'static str {
        match (self.shared, self.reach) {
            (
                Some(_),
                RelayReach::NotTested {
                    source: AddressSource::Person,
                },
            ) => SharedStatus::NOT_TESTED,
            _ => self.reach.explain(),
        }
    }

    /// One sentence for the person when the relay found no address at all. It names no
    /// command and no button.
    pub const NO_ADDRESS: &str =
        "The relay found no address of this machine, so no device can find it.";

    /// What the person must know about a relay on a machine without the root keys. It
    /// names no command and no button.
    pub const LISTS_LAG: &str = "This relay learns of a new device and of a revoked device from the machine with your root keys, \
         while that machine is online, or from a file. Until then it serves a device that you revoked.";

    #[cfg(any(feature = "relay", test))]
    fn to_text(&self) -> String {
        let mut lines = vec![
            STATUS_HEAD.to_string(),
            format!("relay: {}", self.key),
            format!("port: {}", self.port),
            format!("udp-port: {}", self.udp_port),
            format!(
                "direct-hint: {}",
                if self.direct_hint { "yes" } else { "no" }
            ),
        ];
        lines.push(match self.reach {
            RelayReach::NotReachable => "state: not-reachable".to_string(),
            RelayReach::NotTested { source } => format!("state: not-tested {source}"),
            RelayReach::Confirmed { by, at } => format!("state: confirmed {by} {at}"),
        });
        if let Some(lists) = &self.lists {
            lines.push(format!(
                "lists: {} {} {} {} {} {} {}",
                lists.admitted_version,
                lists.admitted_signed_at,
                lists.devices,
                lists.revoked_version,
                lists.revoked,
                lists.taken_at,
                lists.relays_version
            ));
        }
        if !self.notes.is_empty() {
            let words: Vec<&str> = self.notes.iter().map(|note| note.word()).collect();
            lines.push(format!("notes: {}", words.join(" ")));
        }
        if let Some(shared) = &self.shared {
            lines.push(format!("shared: {} {}", shared.connected, shared.places));
        }
        for address in &self.addresses {
            lines.push(format!("address: {address}"));
        }
        lines.join("\n") + "\n"
    }

    fn from_text(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != STATUS_HEAD {
            return None;
        }
        let (mut key, mut port, mut udp_port, mut hint, mut reach) = (None, None, None, None, None);
        let mut addresses = Vec::new();
        let mut lists = None;
        let mut notes = Vec::new();
        let mut shared = None;
        for line in lines {
            let (name, value) = line.split_once(": ")?;
            match name {
                "relay" => key = Some(value.parse().ok()?),
                "port" => port = Some(value.parse().ok()?),
                "udp-port" => udp_port = Some(value.parse().ok()?),
                "direct-hint" => hint = Some(yes_or_no(value)?),
                "state" => reach = Some(reach_of(value)?),
                "lists" => lists = Some(lists_of(value)?),
                "notes" => {
                    notes = value.split(' ').map(RelayNote::of).collect::<Option<_>>()?;
                }
                "shared" => shared = Some(shared_of(value)?),
                "address" if addresses.len() < MAX_ADDRESSES => addresses.push(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(Self {
            key: key?,
            port: port?,
            udp_port: udp_port?,
            addresses,
            reach: reach?,
            direct_hint: hint?,
            running: false,
            lists,
            notes,
            shared,
        })
    }

    #[cfg(any(feature = "relay", test))]
    pub(crate) fn store(&self, base: &Path) -> std::io::Result<()> {
        let path = status_file(base);
        stage(&path, self.to_text().as_bytes()).and_then(|tmp| promote(&tmp, &path))
    }

    pub(crate) fn load(base: &Path) -> Result<Option<Self>> {
        let path = status_file(base);
        let bytes = match read_limited(&path, LIMIT) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Error::ReadFile { path, source }),
        };
        let status = String::from_utf8(bytes)
            .ok()
            .and_then(|text| Self::from_text(&text))
            .ok_or(Error::InvalidRelayStatus { path })?;
        Ok(Some(Self {
            running: !running::live(&running_file(base)).is_empty(),
            ..status
        }))
    }
}

impl fmt::Display for AddressSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Router => "router",
            Self::Interface => "interface",
            Self::Person => "person",
        })
    }
}

fn lists_of(value: &str) -> Option<RelayListsStatus> {
    let numbers: Vec<u64> = value
        .split(' ')
        .map(|word| word.parse().ok())
        .collect::<Option<_>>()?;
    let (
        [
            version,
            signed_at,
            devices,
            revoked_version,
            revoked,
            taken_at,
        ],
        relays_version,
    ) = match numbers[..] {
        [a, b, c, d, e, f] => ([a, b, c, d, e, f], 0),
        [a, b, c, d, e, f, relays] => ([a, b, c, d, e, f], relays),
        _ => return None,
    };
    Some(RelayListsStatus {
        admitted_version: version,
        admitted_signed_at: signed_at,
        devices: usize::try_from(devices).ok()?,
        revoked_version,
        revoked: usize::try_from(revoked).ok()?,
        taken_at,
        relays_version,
    })
}

fn shared_of(value: &str) -> Option<SharedStatus> {
    let (connected, places) = value.split_once(' ')?;
    Some(SharedStatus {
        connected: connected.parse().ok()?,
        places: places.parse().ok()?,
    })
}

fn yes_or_no(value: &str) -> Option<bool> {
    match value {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

fn reach_of(value: &str) -> Option<RelayReach> {
    let mut words = value.split(' ');
    let reach = match (words.next()?, words.next(), words.next()) {
        ("not-reachable", None, None) => RelayReach::NotReachable,
        ("not-tested", Some(source), None) => RelayReach::NotTested {
            source: match source {
                "router" => AddressSource::Router,
                "interface" => AddressSource::Interface,
                "person" => AddressSource::Person,
                _ => return None,
            },
        },
        ("confirmed", Some(by), Some(at)) => RelayReach::Confirmed {
            by: by.parse().ok()?,
            at: at.parse().ok()?,
        },
        _ => return None,
    };
    words.next().is_none().then_some(reach)
}

fn beside(base: &Path, extension: &str) -> PathBuf {
    base.with_extension(extension)
}

pub(crate) fn status_file(base: &Path) -> PathBuf {
    beside(base, STATUS)
}

pub(crate) fn running_file(base: &Path) -> PathBuf {
    beside(base, RUNNING)
}

pub(crate) fn seen_file(base: &Path) -> PathBuf {
    beside(base, SEEN)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) relay: RelayKey,
    pub(crate) address: SocketAddr,
    pub(crate) record: u64,
    pub(crate) by: NodeId,
    pub(crate) at: u64,
}

impl Seen {
    fn to_text(self) -> String {
        format!(
            "{SEEN_HEAD}\nrelay: {}\naddress: {}\nrecord: {}\nby: {}\nat: {}\n",
            self.relay, self.address, self.record, self.by, self.at
        )
    }

    #[cfg(any(feature = "relay", test))]
    fn from_text(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != SEEN_HEAD {
            return None;
        }
        let mut value = |name: &str| lines.next()?.strip_prefix(name)?.strip_prefix(": ");
        let seen = Self {
            relay: value("relay")?.parse().ok()?,
            address: value("address")?.parse().ok()?,
            record: value("record")?.parse().ok()?,
            by: value("by")?.parse().ok()?,
            at: value("at")?.parse().ok()?,
        };
        lines.next().is_none().then_some(seen)
    }

    pub(crate) fn store(self, base: &Path) -> std::io::Result<()> {
        let path = seen_file(base);
        stage(&path, self.to_text().as_bytes()).and_then(|tmp| promote(&tmp, &path))
    }

    #[cfg(any(feature = "relay", test))]
    pub(crate) fn take(base: &Path) -> Option<Self> {
        let path = seen_file(base);
        let bytes = read_limited(&path, LIMIT).ok()?;
        let _ = std::fs::remove_file(&path);
        Self::from_text(&String::from_utf8(bytes).ok()?)
    }
}

const CARRIER_NAT: (Ipv4Addr, u32) = (Ipv4Addr::new(100, 64, 0, 0), 10);

fn in_v4(ip: Ipv4Addr, (net, bits): (Ipv4Addr, u32)) -> bool {
    let mask = u32::MAX << (32 - bits);
    u32::from(ip) & mask == u32::from(net) & mask
}

pub(crate) fn is_outside(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || in_v4(ip, CARRIER_NAT))
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80)
        }
    }
}

fn same_network(one: IpAddr, other: IpAddr) -> bool {
    let prefix = |ip: Ipv6Addr| -> [u16; 4] {
        let segments = ip.segments();
        [segments[0], segments[1], segments[2], segments[3]]
    };
    match (one, other) {
        (IpAddr::V4(one), IpAddr::V4(other)) => one == other,
        (IpAddr::V6(one), IpAddr::V6(other)) => prefix(one) == prefix(other),
        _ => false,
    }
}

pub(crate) fn sees_from_outside(relay: SocketAddr, own: &[IpAddr]) -> bool {
    let mut outside = own.iter().copied().filter(|ip| is_outside(*ip)).peekable();
    is_outside(relay.ip())
        && outside.peek().is_some()
        && !outside.any(|ip| same_network(ip, relay.ip()))
}

#[cfg(any(feature = "relay", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) addresses: Vec<SocketAddr>,
    pub(crate) source: Option<AddressSource>,
    pub(crate) notes: Vec<RelayNote>,
}

#[cfg(any(feature = "relay", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Served {
    pub(crate) v4: bool,
    pub(crate) v6: bool,
}

#[cfg(any(feature = "relay", test))]
impl Served {
    pub(crate) const BOTH: Self = Self { v4: true, v6: true };
    pub(crate) const V4: Self = Self {
        v4: true,
        v6: false,
    };
}

#[cfg(any(feature = "relay", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OwnV6 {
    pub(crate) ip: Ipv6Addr,
    pub(crate) stable: bool,
}

#[cfg(any(feature = "relay", test))]
const TEMPORARY: u8 = 0x01;
#[cfg(any(feature = "relay", test))]
const NOT_READY: u8 = 0x20 | 0x40;

#[cfg(any(feature = "relay", test))]
pub(crate) fn stable_v6(table: &str, routed: Ipv6Addr) -> Option<Ipv6Addr> {
    let rows: Vec<(Ipv6Addr, u8, u8, &str)> = table
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let ip = u128::from_str_radix(words.next()?, 16).ok()?;
            let _index = words.next()?;
            let _prefix = words.next()?;
            let scope = u8::from_str_radix(words.next()?, 16).ok()?;
            let flags = u8::from_str_radix(words.next()?, 16).ok()?;
            Some((Ipv6Addr::from(ip), scope, flags, words.next()?))
        })
        .collect();
    let interface = rows.iter().find(|row| row.0 == routed)?.3;
    rows.iter()
        .find(|(ip, scope, flags, name)| {
            *name == interface
                && *scope == 0
                && flags & (TEMPORARY | NOT_READY) == 0
                && is_outside(IpAddr::V6(*ip))
        })
        .map(|row| row.0)
}

#[cfg(any(feature = "relay", test))]
const OUTSIDE_V6: (Ipv6Addr, u16) = (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9);
#[cfg(any(feature = "relay", test))]
const V6_TABLE: &str = "/proc/net/if_inet6";

#[cfg(any(feature = "relay", test))]
pub(crate) fn own_v6() -> Option<OwnV6> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(OUTSIDE_V6).ok()?;
    let IpAddr::V6(routed) = socket.local_addr().ok()?.ip() else {
        return None;
    };
    if !is_outside(IpAddr::V6(routed)) {
        return None;
    }
    let table = read_limited(Path::new(V6_TABLE), 1024 * 1024).ok();
    let stable = table
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|table| stable_v6(&table, routed));
    Some(match stable {
        Some(ip) => OwnV6 { ip, stable: true },
        None => OwnV6 {
            ip: routed,
            stable: false,
        },
    })
}

#[cfg(any(feature = "relay", test))]
pub(crate) fn find_with(
    given: &[SocketAddr],
    routed: Option<IpAddr>,
    mapped: Option<std::net::SocketAddrV4>,
    port: u16,
    own: Option<OwnV6>,
    served: Served,
) -> Found {
    let mut found = find(given, routed, mapped, port);
    let own = own.filter(|own| given.is_empty() && is_outside(IpAddr::V6(own.ip)));
    if let Some(own) = own
        && served.v6
        && found.addresses.len() < MAX_ADDRESSES
    {
        found.addresses.push(SocketAddr::from((own.ip, port)));
        found.source = found.source.or(Some(AddressSource::Interface));
        if !own.stable {
            found.notes.push(RelayNote::Ipv6MayChange);
        }
    }
    let wanted_v6 = own.is_some() || given.iter().any(SocketAddr::is_ipv6);
    found.addresses.retain(|address| match address {
        SocketAddr::V4(_) => served.v4,
        SocketAddr::V6(_) => served.v6,
    });
    if !served.v4 {
        found.notes.push(RelayNote::Ipv4NotServed);
    }
    if !served.v6 && wanted_v6 {
        found.notes.push(RelayNote::Ipv6NotServed);
    }
    let mut outside = found
        .addresses
        .iter()
        .filter(|address| is_outside(address.ip()))
        .peekable();
    if outside.peek().is_some() && outside.all(SocketAddr::is_ipv6) {
        found.notes.push(RelayNote::Ipv6Only);
    }
    if !found
        .addresses
        .iter()
        .any(|address| is_outside(address.ip()))
        && given.is_empty()
    {
        found.source = None;
    }
    if found.addresses.is_empty() {
        found.source = None;
    }
    found
}

#[cfg(any(feature = "relay", test))]
pub(crate) fn find(
    given: &[SocketAddr],
    routed: Option<IpAddr>,
    mapped: Option<std::net::SocketAddrV4>,
    port: u16,
) -> Found {
    let local = match routed {
        Some(IpAddr::V4(ip)) if ip.is_private() => Some(SocketAddr::from((ip, port))),
        _ => None,
    };
    if !given.is_empty() {
        let mut addresses: Vec<SocketAddr> = Vec::new();
        for address in given {
            if !addresses.contains(address) {
                addresses.push(*address);
            }
        }
        let has_local = addresses.iter().any(|address| !is_outside(address.ip()));
        if let Some(local) = local
            && !has_local
            && addresses.len() < MAX_ADDRESSES
        {
            addresses.push(local);
        }
        return Found {
            addresses,
            source: Some(AddressSource::Person),
            notes: Vec::new(),
        };
    }
    if let Some(ip) = routed.filter(|ip| is_outside(*ip)) {
        return Found {
            addresses: vec![SocketAddr::from((ip, port))],
            source: Some(AddressSource::Interface),
            notes: Vec::new(),
        };
    }
    match mapped.filter(|mapped| is_outside(IpAddr::V4(*mapped.ip()))) {
        Some(mapped) => Found {
            addresses: std::iter::once(SocketAddr::V4(mapped))
                .chain(local)
                .collect(),
            source: Some(AddressSource::Router),
            notes: Vec::new(),
        },
        None => Found {
            addresses: local.into_iter().collect(),
            source: None,
            notes: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests;
