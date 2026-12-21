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
    /// device was not on the network of the relay.
    Confirmed {
        /// The device that reached the relay.
        by: NodeId,
        /// When the relay took the report, in seconds since 1970.
        at: u64,
    },
}

impl RelayReach {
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
    /// When the relay machine took the lists from a file, in seconds since 1970.
    pub taken_at: u64,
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

    /// One sentence for the person when the relay found no address at all. It names no
    /// command and no button.
    pub const NO_ADDRESS: &str =
        "The relay found no address of this machine, so no device can find it.";

    /// What the person must know about a relay on a machine without the root keys. It
    /// names no command and no button.
    pub const LISTS_LAG: &str = "This relay learns of a new device and of a revoked device from the machine with your root keys, \
         while that machine is online, or from a file. Until then it serves a device that you revoked.";

    /// One sentence for the person about the reach of the relay. It is
    /// [`RelayReach::explain`], except for a relay on a machine without the root keys
    /// whose addresses are not tested: no device can report to such a relay, so the
    /// sentence does not promise a confirmation.
    pub fn reach_text(&self) -> &'static str {
        match (self.lists.is_some(), self.reach) {
            (
                true,
                RelayReach::NotTested {
                    source: AddressSource::Person,
                },
            ) => {
                "The relay uses the addresses that you gave. This relay cannot test them: \
                 they work if a device of yours on another network connects through it."
            }
            (
                true,
                RelayReach::NotTested {
                    source: AddressSource::Interface,
                },
            ) => {
                "This machine has a public address. This relay cannot test it: \
                 it works if a device of yours on another network connects through it."
            }
            (
                true,
                RelayReach::NotTested {
                    source: AddressSource::Router,
                },
            ) => {
                "A port is open on your router. This relay cannot test it: \
                 it works if a device of yours on another network connects through it."
            }
            _ => self.reach.explain(),
        }
    }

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
                "lists: {} {} {} {} {} {}",
                lists.admitted_version,
                lists.admitted_signed_at,
                lists.devices,
                lists.revoked_version,
                lists.revoked,
                lists.taken_at
            ));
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
        for line in lines {
            let (name, value) = line.split_once(": ")?;
            match name {
                "relay" => key = Some(value.parse().ok()?),
                "port" => port = Some(value.parse().ok()?),
                "udp-port" => udp_port = Some(value.parse().ok()?),
                "direct-hint" => hint = Some(yes_or_no(value)?),
                "state" => reach = Some(reach_of(value)?),
                "lists" => lists = Some(lists_of(value)?),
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
    let [
        version,
        signed_at,
        devices,
        revoked_version,
        revoked,
        taken_at,
    ] = numbers[..]
    else {
        return None;
    };
    Some(RelayListsStatus {
        admitted_version: version,
        admitted_signed_at: signed_at,
        devices: usize::try_from(devices).ok()?,
        revoked_version,
        revoked: usize::try_from(revoked).ok()?,
        taken_at,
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
        };
    }
    if let Some(ip) = routed.filter(|ip| is_outside(*ip)) {
        return Found {
            addresses: vec![SocketAddr::from((ip, port))],
            source: Some(AddressSource::Interface),
        };
    }
    match mapped.filter(|mapped| is_outside(IpAddr::V4(*mapped.ip()))) {
        Some(mapped) => Found {
            addresses: std::iter::once(SocketAddr::V4(mapped))
                .chain(local)
                .collect(),
            source: Some(AddressSource::Router),
        },
        None => Found {
            addresses: local.into_iter().collect(),
            source: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr, SocketAddrV4};

    use super::{
        AddressSource, Found, RelayListsStatus, RelayReach, RelayStatus, Seen, find, is_outside,
        running_file, seen_file, sees_from_outside, status_file,
    };
    use crate::{
        error::Error, fs::testing::TempDir, id::NodeId, relay::testing::relay_key, running::Marker,
    };

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn v4(text: &str) -> SocketAddrV4 {
        text.parse().unwrap()
    }

    fn node(seed: u8) -> NodeId {
        NodeId::new(iroh::SecretKey::from_bytes(&[seed; 32]).public())
    }

    #[test]
    fn private_carrier_and_local_addresses_are_not_outside() {
        for inside in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.139",
            "127.0.0.1",
            "169.254.3.4",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "::",
            "fe80::1",
            "fd12:3456::1",
            "fc00::1",
            "ff02::1",
        ] {
            assert!(!is_outside(ip(inside)), "{inside}");
        }
        for outside in [
            "203.0.113.7",
            "100.63.255.255",
            "100.128.0.1",
            "8.8.8.8",
            "172.32.0.1",
            "2001:db8::1",
            "2a00:1450::5",
        ] {
            assert!(is_outside(ip(outside)), "{outside}");
        }
    }

    #[test]
    fn a_device_confirms_a_relay_only_from_another_network() {
        let relay = at("203.0.113.7:7842");

        assert!(sees_from_outside(relay, &[ip("198.51.100.4")]));
        assert!(sees_from_outside(
            relay,
            &[ip("192.168.1.20"), ip("198.51.100.4"), ip("2001:db8::9")]
        ));

        assert!(!sees_from_outside(relay, &[]));
        assert!(!sees_from_outside(relay, &[ip("192.168.1.20")]));
        assert!(!sees_from_outside(relay, &[ip("100.64.3.3")]));
        assert!(!sees_from_outside(relay, &[ip("203.0.113.7")]));
        assert!(!sees_from_outside(
            relay,
            &[ip("198.51.100.4"), ip("203.0.113.7")]
        ));
        assert!(!sees_from_outside(
            at("192.168.1.139:7842"),
            &[ip("198.51.100.4")]
        ));

        let relay6 = at("[2001:db8:1:2::7]:7842");
        assert!(sees_from_outside(relay6, &[ip("2001:db8:1:3::9")]));
        assert!(!sees_from_outside(relay6, &[ip("2001:db8:1:2:aaaa::9")]));
        assert!(sees_from_outside(relay6, &[ip("198.51.100.4")]));
    }

    #[test]
    fn the_addresses_of_a_relay_come_from_the_person_the_interface_or_the_router() {
        let home = Some(ip("192.168.1.139"));
        let mapped = Some(v4("203.0.113.7:40001"));
        let found = |addresses: &[&str], source| Found {
            addresses: addresses.iter().map(|text| at(text)).collect(),
            source,
        };

        assert_eq!(
            find(&[], home, mapped, 7842),
            found(
                &["203.0.113.7:40001", "192.168.1.139:7842"],
                Some(AddressSource::Router)
            )
        );
        assert_eq!(
            find(&[], home, None, 7842),
            found(&["192.168.1.139:7842"], None)
        );
        for not_outside in ["100.64.1.1:40001", "192.168.0.1:40001", "10.0.0.1:1"] {
            assert_eq!(
                find(&[], home, Some(v4(not_outside)), 7842),
                found(&["192.168.1.139:7842"], None),
                "{not_outside}"
            );
        }
        assert_eq!(find(&[], None, None, 7842), found(&[], None));
        assert_eq!(
            find(&[], Some(ip("100.64.1.5")), None, 7842),
            found(&[], None)
        );

        assert_eq!(
            find(&[], Some(ip("203.0.113.9")), mapped, 443),
            found(&["203.0.113.9:443"], Some(AddressSource::Interface))
        );

        let person = Some(AddressSource::Person);
        assert_eq!(
            find(&[at("198.51.100.1:443")], home, mapped, 7842),
            found(&["198.51.100.1:443", "192.168.1.139:7842"], person)
        );
        assert_eq!(
            find(
                &[at("198.51.100.1:443"), at("198.51.100.1:443")],
                None,
                None,
                7842
            ),
            found(&["198.51.100.1:443"], person)
        );
        assert_eq!(
            find(
                &[at("198.51.100.1:443"), at("192.168.1.50:7842")],
                home,
                None,
                7842
            ),
            found(&["198.51.100.1:443", "192.168.1.50:7842"], person)
        );
        let four = [
            "198.51.100.1:1",
            "198.51.100.1:2",
            "198.51.100.1:3",
            "198.51.100.1:4",
        ];
        let given: Vec<SocketAddr> = four.iter().map(|text| at(text)).collect();
        assert_eq!(find(&given, home, None, 7842), found(&four, person));
    }

    #[test]
    fn each_state_has_its_own_sentence_that_names_no_command() {
        let states = [
            RelayReach::NotReachable,
            RelayReach::NotTested {
                source: AddressSource::Router,
            },
            RelayReach::NotTested {
                source: AddressSource::Interface,
            },
            RelayReach::NotTested {
                source: AddressSource::Person,
            },
            RelayReach::Confirmed { by: node(1), at: 5 },
        ];
        let texts: std::collections::HashSet<&str> =
            states.iter().map(RelayReach::explain).collect();

        assert_eq!(texts.len(), states.len());
        for text in texts.into_iter().chain([
            RelayStatus::NO_DIRECT_HINT,
            RelayStatus::NOT_RUNNING,
            RelayStatus::NO_ADDRESS,
        ]) {
            assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));
        }
        assert_eq!(
            RelayReach::NotReachable.explain(),
            "This relay works only for devices on this network: no one outside your network can reach it."
        );
        assert_eq!(
            states[1].explain(),
            "A port is open on your router. This is not tested from outside."
        );
        assert!(
            states[2]
                .explain()
                .ends_with("This is not tested from outside.")
        );
        assert_eq!(
            states[3].explain(),
            "The relay uses the addresses that you gave. They are not tested yet: \
             a device of yours confirms them when it connects from another network."
        );
    }

    #[test]
    fn a_relay_without_the_root_keys_promises_no_confirmation_and_says_how_its_lists_come() {
        let lists = RelayListsStatus {
            admitted_version: 3,
            admitted_signed_at: 1_700_000_000,
            devices: 2,
            revoked_version: 1,
            revoked: 1,
            taken_at: 1_700_000_500,
        };
        for source in [
            AddressSource::Router,
            AddressSource::Interface,
            AddressSource::Person,
        ] {
            let mut only = status(RelayReach::NotTested { source });
            let with_root = only.reach_text();
            assert_eq!(with_root, only.reach.explain());
            only.lists = Some(lists);
            let text = only.reach_text();
            assert_ne!(text, with_root);
            assert!(text.contains("This relay cannot test"), "{text}");
            assert!(!text.contains("confirm"), "{text}");
            assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));
        }
        let mut inside = status(RelayReach::NotReachable);
        inside.lists = Some(lists);
        assert_eq!(inside.reach_text(), RelayReach::NotReachable.explain());
        let text = RelayStatus::LISTS_LAG;
        assert!(
            text.contains("revoked")
                && text.contains("while that machine is online, or from a file")
        );
        assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));

        let dir = TempDir::new("reach-status-lists");
        let base = dir.file("node.guest");
        only_lists(&base, lists);
    }

    fn only_lists(base: &std::path::Path, lists: RelayListsStatus) {
        let mut stored = status(RelayReach::NotTested {
            source: AddressSource::Person,
        });
        stored.lists = Some(lists);
        stored.store(base).unwrap();
        assert_eq!(RelayStatus::load(base).unwrap(), Some(stored));
    }

    fn status(reach: RelayReach) -> RelayStatus {
        RelayStatus {
            key: relay_key(7),
            port: 7842,
            udp_port: 7842,
            addresses: vec![at("203.0.113.7:40001"), at("192.168.1.139:7842")],
            reach,
            direct_hint: false,
            running: false,
            lists: None,
        }
    }

    #[test]
    fn the_status_file_keeps_each_state_and_tells_if_a_relay_runs() {
        let dir = TempDir::new("reach-status");
        let base = dir.file("node.guest");
        assert_eq!(status_file(&base), dir.file("node.relay-status"));
        assert_eq!(running_file(&base), dir.file("node.relay-running"));
        assert_eq!(seen_file(&base), dir.file("node.relay-seen"));
        assert_eq!(RelayStatus::load(&base).unwrap(), None);

        for reach in [
            RelayReach::NotReachable,
            RelayReach::NotTested {
                source: AddressSource::Router,
            },
            RelayReach::NotTested {
                source: AddressSource::Interface,
            },
            RelayReach::NotTested {
                source: AddressSource::Person,
            },
            RelayReach::Confirmed {
                by: node(3),
                at: 1_800_000_000,
            },
        ] {
            let written = status(reach);
            written.store(&base).unwrap();
            assert_eq!(RelayStatus::load(&base).unwrap(), Some(written));
        }
        let mut bare = status(RelayReach::NotReachable);
        bare.addresses.clear();
        bare.direct_hint = true;
        bare.store(&base).unwrap();
        assert_eq!(RelayStatus::load(&base).unwrap(), Some(bare.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(status_file(&base))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let marker = Marker::place(&running_file(&base)).unwrap();
        assert!(RelayStatus::load(&base).unwrap().unwrap().running);
        drop(marker);
        assert!(!RelayStatus::load(&base).unwrap().unwrap().running);

        let text = std::fs::read_to_string(status_file(&base)).unwrap();
        for damaged in [
            "broken".to_string(),
            text.replace("v1", "v2"),
            text.replace("port: 7842", "port: x"),
            text.replace("state: not-reachable", "state: fine"),
            text.replace("state: not-reachable", "state: not-reachable now"),
            format!("{text}extra: 1\n"),
            text.replace("direct-hint: yes\n", ""),
        ] {
            std::fs::write(status_file(&base), &damaged).unwrap();
            assert!(
                matches!(
                    RelayStatus::load(&base),
                    Err(Error::InvalidRelayStatus { .. })
                ),
                "{damaged}"
            );
        }
    }

    #[test]
    fn a_report_of_a_device_is_read_once_and_a_damaged_one_is_dropped() {
        let dir = TempDir::new("reach-seen");
        let base = dir.file("node.guest");
        let seen = Seen {
            relay: relay_key(7),
            address: at("203.0.113.7:40001"),
            record: 12,
            by: node(4),
            at: 99,
        };
        assert_eq!(Seen::take(&base), None);

        seen.store(&base).unwrap();
        assert_eq!(Seen::take(&base), Some(seen));
        assert_eq!(Seen::take(&base), None);
        assert!(!seen_file(&base).exists());

        let text = seen.to_text();
        for damaged in [
            "x".to_string(),
            text.replace("record: 12", "record: twelve"),
            format!("{text}more: 1\n"),
            text.replace("by: ", "from: "),
        ] {
            std::fs::write(seen_file(&base), damaged).unwrap();
            assert_eq!(Seen::take(&base), None);
            assert!(!seen_file(&base).exists());
        }
    }
}
