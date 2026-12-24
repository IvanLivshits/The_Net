use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
};

use data_encoding::BASE32_NOPAD_NOCASE;
use zeroize::Zeroizing;

use crate::{
    domain::{INVITE, RELAY_ADMIT, RELAY_PIN, hash},
    error::{Error, Result},
    id::NodeId,
    relay::RelayKey,
};

const VERSION: u8 = 0x01;
const VERSION_2: u8 = 0x02;
const PREFIX: &str = "tni_";
const NODE_LENGTH: usize = 32;
pub(crate) const SECRET_LENGTH: usize = 18;
pub(crate) const PIN_LENGTH: usize = 16;
const CHECKSUM_LENGTH: usize = 4;
const BODY_LENGTH: usize = 1 + NODE_LENGTH + SECRET_LENGTH;
const LENGTH: usize = BODY_LENGTH + CHECKSUM_LENGTH;
const LONGEST: usize = LENGTH + 1 + PIN_LENGTH + 18 + 6;
const GROUP: usize = 4;
const RELAY_V4: u8 = 0x01;
const RELAY_V6: u8 = 0x02;
const LOCAL: u8 = 0x04;

pub(crate) type Pin = [u8; PIN_LENGTH];

pub(crate) fn pin_of(relay: &RelayKey) -> Pin {
    pin_of_bytes(relay.as_bytes())
}

pub(crate) fn pin_of_bytes(relay: &[u8; 32]) -> Pin {
    let digest = hash(RELAY_PIN, relay);
    let mut pin = [0u8; PIN_LENGTH];
    pin.copy_from_slice(&digest[..PIN_LENGTH]);
    pin
}

/// An invitation for one new device to join a person.
///
/// It names the node that issues the certificate and holds a secret for one use. The text
/// form is a plain secret until it is used: show it only to the person who pairs the device.
///
/// A node that runs on the own relays of its person makes an invite of version 2. Such an
/// invite also says where the new device finds that node: a short hash of the key of one
/// relay with one address of that relay, and one local address of the node. An invite
/// with neither is an invite of version 1.
pub struct Invite {
    root: NodeId,
    secret: Zeroizing<[u8; SECRET_LENGTH]>,
    relay: Option<(Pin, SocketAddr)>,
    local: Option<SocketAddrV4>,
}

impl Invite {
    /// How long an invite works. It also ends after one use.
    pub const LIFETIME: std::time::Duration = crate::pair::LIFETIME;

    /// One sentence for the person who shows an invite that [`Invite::is_local_only`]. It
    /// names no command and no button.
    pub const LOCAL_ONLY: &str =
        "This device cannot reach your relay. Pair the device on the same local network.";

    /// Makes an invite of the node `root` with a new random secret from the operating system.
    pub fn generate(root: NodeId) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; SECRET_LENGTH]);
        getrandom::fill(secret.as_mut_slice()).map_err(|source| Error::Random(Box::new(source)))?;
        Ok(Self {
            root,
            secret,
            relay: None,
            local: None,
        })
    }

    /// The node that made the invite. The new device dials this node.
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// Tells if the invite names a local address and no relay. The new device then reaches
    /// the node only on the same local network.
    pub fn is_local_only(&self) -> bool {
        self.relay.is_none() && self.local.is_some()
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_LENGTH] {
        &self.secret
    }

    pub(crate) fn relay(&self) -> Option<(Pin, SocketAddr)> {
        self.relay
    }

    pub(crate) fn local(&self) -> Option<SocketAddrV4> {
        self.local
    }

    /// Tells if the invite says where the new device finds the node: a relay, a local
    /// address, or both. A device with such an invite needs no public service to join.
    pub fn names_a_place(&self) -> bool {
        self.relay.is_some() || self.local.is_some()
    }

    pub(crate) fn with_relay(mut self, relay: &RelayKey, address: SocketAddr) -> Self {
        self.relay = Some((pin_of(relay), address));
        self
    }

    pub(crate) fn with_local(mut self, address: SocketAddrV4) -> Self {
        self.local = Some(address);
        self
    }

    pub(crate) fn guest_token(&self) -> Zeroizing<String> {
        let digest = Zeroizing::new(hash(RELAY_ADMIT, self.secret.as_slice()));
        Zeroizing::new(data_encoding::HEXLOWER.encode(digest.as_slice()))
    }

    #[cfg(test)]
    pub(crate) fn with_secret(root: NodeId, secret: [u8; SECRET_LENGTH]) -> Self {
        Self {
            root,
            secret: Zeroizing::new(secret),
            relay: None,
            local: None,
        }
    }

    fn parts(&self) -> u8 {
        let relay = match self.relay {
            Some((_, SocketAddr::V4(_))) => RELAY_V4,
            Some((_, SocketAddr::V6(_))) => RELAY_V6,
            None => 0,
        };
        relay | self.local.map_or(0, |_| LOCAL)
    }

    /// Writes the invite as text that a person can copy: `tni_` and lowercase base32 in
    /// groups of 4. An invite of version 1 has 88 characters of base32. An invite of
    /// version 2 has up to 157. The text is a plain secret.
    pub fn to_text(&self) -> Zeroizing<String> {
        let parts = self.parts();
        let mut bytes = Zeroizing::new(Vec::with_capacity(LONGEST));
        bytes.push(if parts == 0 { VERSION } else { VERSION_2 });
        bytes.extend_from_slice(self.root.as_bytes());
        bytes.extend_from_slice(self.secret.as_slice());
        if parts != 0 {
            bytes.push(parts);
        }
        if let Some((pin, address)) = &self.relay {
            bytes.extend_from_slice(pin);
            match address.ip() {
                IpAddr::V4(ip) => bytes.extend_from_slice(&ip.octets()),
                IpAddr::V6(ip) => bytes.extend_from_slice(&ip.octets()),
            }
            bytes.extend_from_slice(&address.port().to_be_bytes());
        }
        if let Some(local) = &self.local {
            bytes.extend_from_slice(&local.ip().octets());
            bytes.extend_from_slice(&local.port().to_be_bytes());
        }
        let checksum = checksum(&bytes);
        bytes.extend_from_slice(&checksum);

        let mut encoded = Zeroizing::new(vec![0u8; BASE32_NOPAD_NOCASE.encode_len(bytes.len())]);
        BASE32_NOPAD_NOCASE.encode_mut(&bytes, &mut encoded);
        encoded.make_ascii_lowercase();

        let mut text = Zeroizing::new(String::with_capacity(
            PREFIX.len() + encoded.len() + encoded.len() / GROUP,
        ));
        text.push_str(PREFIX);
        for (index, group) in encoded.chunks(GROUP).enumerate() {
            if index > 0 {
                text.push('-');
            }
            text.extend(group.iter().map(|byte| char::from(*byte)));
        }
        text
    }

    /// Reads an invite from its text. Case, `-` and ASCII white space are ignored.
    ///
    /// A mistyped character gives [`Error::InviteChecksum`]. Any other damage gives
    /// [`Error::InvalidInvite`].
    pub fn parse(text: &str) -> Result<Self> {
        let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
        cleaned.extend(
            text.chars()
                .filter(|c| *c != '-' && !c.is_ascii_whitespace()),
        );

        let (prefix, encoded) = cleaned
            .split_at_checked(PREFIX.len())
            .ok_or(Error::InvalidInvite)?;
        if !prefix.eq_ignore_ascii_case(PREFIX) {
            return Err(Error::InvalidInvite);
        }
        let length = BASE32_NOPAD_NOCASE
            .decode_len(encoded.len())
            .map_err(|_| Error::InvalidInvite)?;
        if !(LENGTH..=LONGEST).contains(&length) {
            return Err(Error::InvalidInvite);
        }
        let mut bytes = Zeroizing::new(vec![0u8; length]);
        BASE32_NOPAD_NOCASE
            .decode_mut(encoded.as_bytes(), bytes.as_mut_slice())
            .map_err(|_| Error::InvalidInvite)?;

        let (body, found) = length
            .checked_sub(CHECKSUM_LENGTH)
            .and_then(|at| bytes.split_at_checked(at))
            .ok_or(Error::InvalidInvite)?;
        if checksum(body) != found {
            return Err(Error::InviteChecksum);
        }
        let (version, rest) = body.split_first().ok_or(Error::InvalidInvite)?;
        let (node, rest) = rest
            .split_first_chunk::<NODE_LENGTH>()
            .ok_or(Error::InvalidInvite)?;
        let root = NodeId::from_bytes(node).ok_or(Error::InvalidInvite)?;
        let (secret, rest) = rest
            .split_first_chunk::<SECRET_LENGTH>()
            .ok_or(Error::InvalidInvite)?;
        let secret = Zeroizing::new(*secret);
        let (relay, local) = match (*version, rest) {
            (VERSION, []) => (None, None),
            (VERSION_2, [parts, rest @ ..]) => places(*parts, rest).ok_or(Error::InvalidInvite)?,
            _ => return Err(Error::InvalidInvite),
        };
        Ok(Self {
            root,
            secret,
            relay,
            local,
        })
    }
}

type Places = (Option<(Pin, SocketAddr)>, Option<SocketAddrV4>);

fn port(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let (port, rest) = bytes.split_first_chunk::<2>()?;
    let port = u16::from_be_bytes(*port);
    (port != 0).then_some((port, rest))
}

fn places(parts: u8, rest: &[u8]) -> Option<Places> {
    if parts == 0 || parts & !(RELAY_V4 | RELAY_V6 | LOCAL) != 0 {
        return None;
    }
    let (relay, rest) = match parts & (RELAY_V4 | RELAY_V6) {
        0 => (None, rest),
        RELAY_V4 => {
            let (pin, rest) = rest.split_first_chunk::<PIN_LENGTH>()?;
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            let (port, rest) = port(rest)?;
            (Some((*pin, SocketAddr::from((*ip, port)))), rest)
        }
        RELAY_V6 => {
            let (pin, rest) = rest.split_first_chunk::<PIN_LENGTH>()?;
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            let (port, rest) = port(rest)?;
            (Some((*pin, SocketAddr::from((*ip, port)))), rest)
        }
        _ => return None,
    };
    let (local, rest) = match parts & LOCAL {
        0 => (None, rest),
        _ => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            let (port, rest) = port(rest)?;
            (Some(SocketAddrV4::new(Ipv4Addr::from(*ip), port)), rest)
        }
    };
    rest.is_empty().then_some((relay, local))
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("root", &self.root)
            .field("relay", &self.relay.map(|(_, address)| address))
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

fn checksum(body: &[u8]) -> [u8; CHECKSUM_LENGTH] {
    let digest = hash(INVITE, body);
    [digest[0], digest[1], digest[2], digest[3]]
}

#[cfg(test)]
mod tests;
