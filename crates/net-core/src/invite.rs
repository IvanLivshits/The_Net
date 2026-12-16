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

        let (body, found) = bytes.split_at(length - CHECKSUM_LENGTH);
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
mod tests {
    use data_encoding::BASE32_NOPAD_NOCASE;
    use iroh::SecretKey;
    use zeroize::Zeroizing;

    use super::{Invite, LENGTH, LONGEST, checksum, pin_of};
    use std::net::{SocketAddr, SocketAddrV4};

    use crate::{
        domain::{INVITE, hash},
        error::{Error, report},
        id::NodeId,
        relay::RelayKey,
    };

    const GOLDEN: &str = "tni_ahfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cf7a-tr4y";
    const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";
    const SECRET: [u8; 18] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11,
    ];

    fn root() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[4; 32]).public())
    }

    fn golden() -> Invite {
        Invite {
            root: root(),
            secret: Zeroizing::new(SECRET),
            relay: None,
            local: None,
        }
    }

    fn text_of(bytes: &[u8]) -> String {
        format!("tni_{}", BASE32_NOPAD_NOCASE.encode(bytes).to_lowercase())
    }

    fn with_checksum(body: &[u8]) -> String {
        text_of(&[body, &checksum(body)[..]].concat())
    }

    fn body(version: u8, node: &[u8; 32]) -> Vec<u8> {
        [&[version][..], node, &SECRET].concat()
    }

    #[test]
    fn the_golden_invite_has_a_fixed_text() {
        assert_eq!(golden().to_text().as_str(), GOLDEN);
    }

    #[test]
    fn an_invite_is_the_prefix_and_22_groups_of_4_lowercase_base32_characters() {
        let text = golden().to_text();
        let groups: Vec<&str> = text.strip_prefix("tni_").unwrap().split('-').collect();

        assert_eq!(LENGTH, 55);
        assert_eq!(text.len(), 113);
        assert_eq!(text.replace('-', "").len(), 92);
        assert_eq!(groups.len(), 22);
        for group in groups {
            assert_eq!(group.len(), 4);
            assert!(group.chars().all(|c| ALPHABET.contains(c)), "{group}");
        }
    }

    #[test]
    fn the_bytes_are_the_version_the_node_the_secret_and_the_checksum() {
        let text = golden().to_text().replace('-', "");
        let bytes = BASE32_NOPAD_NOCASE
            .decode(text.strip_prefix("tni_").unwrap().as_bytes())
            .unwrap();

        assert_eq!(bytes.len(), 55);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[1..33], *root().as_bytes());
        assert_eq!(bytes[33..51], SECRET);
        assert_eq!(bytes[51..], hash(INVITE, &bytes[..51])[..4]);
    }

    #[test]
    fn a_generated_invite_survives_the_text_form() {
        let invite = Invite::generate(root()).unwrap();

        let parsed = Invite::parse(&invite.to_text()).unwrap();

        assert_eq!(parsed.root(), root());
        assert_eq!(invite.root(), root());
        assert_eq!(*parsed.secret, *invite.secret);
        assert_eq!(*parsed.to_text(), *invite.to_text());
    }

    #[test]
    fn two_invites_have_different_secrets_that_are_not_zero() {
        let (first, second) = (
            Invite::generate(root()).unwrap(),
            Invite::generate(root()).unwrap(),
        );

        assert_ne!(*first.secret, *second.secret);
        assert_ne!(*first.secret, [0u8; 18]);
        assert_ne!(*first.to_text(), *second.to_text());
    }

    #[test]
    fn the_golden_text_parses_to_the_golden_invite() {
        let invite = Invite::parse(GOLDEN).unwrap();

        assert_eq!(invite.root(), root());
        assert_eq!(*invite.secret, SECRET);
    }

    #[test]
    fn upper_case_no_dashes_and_extra_white_space_are_accepted() {
        let plain = GOLDEN.replace('-', "");
        let spaced = format!("  {} \n", GOLDEN.replace('-', " \t"));

        for text in [
            GOLDEN.to_uppercase(),
            plain.clone(),
            spaced,
            plain.to_uppercase(),
        ] {
            let invite = Invite::parse(&text).unwrap();

            assert_eq!(invite.root(), root(), "{text}");
            assert_eq!(*invite.secret, SECRET, "{text}");
        }
    }

    #[test]
    fn every_changed_character_is_a_checksum_error() {
        let plain = GOLDEN.replace('-', "");
        let mut tried = 0;

        for index in 4..plain.len() {
            for replacement in ALPHABET.chars() {
                if plain[index..].starts_with(replacement) {
                    continue;
                }
                let mut changed = plain.clone();
                changed.replace_range(index..=index, &replacement.to_string());

                let error = Invite::parse(&changed).unwrap_err();

                assert!(matches!(error, Error::InviteChecksum), "{index} {error}");
                tried += 1;
            }
        }
        assert_eq!(tried, 88 * 31);
    }

    #[test]
    fn a_missing_or_wrong_prefix_is_not_an_invite() {
        let plain = GOLDEN.replace('-', "");

        for text in [
            plain[4..].to_string(),
            plain.replace("tni_", "tnk_"),
            plain.replace("tni_", "tni"),
            plain.replace("tni_", "tni_tni_"),
            String::new(),
            "tni".to_string(),
            "tni_".to_string(),
            "ёёёё".to_string(),
        ] {
            let error = Invite::parse(&text).unwrap_err();

            assert!(matches!(error, Error::InvalidInvite), "{text}: {error}");
        }
    }

    #[test]
    fn a_wrong_length_is_not_an_invite() {
        let plain = GOLDEN.replace('-', "");
        let long = body(0x01, root().as_bytes());

        for text in [
            plain[..plain.len() - 1].to_string(),
            format!("{plain}a"),
            plain[..plain.len() - 8].to_string(),
            format!("{plain}{}", "a".repeat(72)),
            with_checksum(&[&long[..], &[0u8; 5]].concat()),
            with_checksum(&long[..long.len() - 5]),
        ] {
            let error = Invite::parse(&text).unwrap_err();

            assert!(matches!(error, Error::InvalidInvite), "{text}: {error}");
        }

        let possible = Invite::parse(&format!("{plain}aaaaaaaa")).unwrap_err();
        assert!(matches!(possible, Error::InviteChecksum), "{possible}");
    }

    #[test]
    fn a_character_outside_base32_is_not_an_invite() {
        let plain = GOLDEN.replace('-', "");

        for bad in ['1', '0', '8', '9', '=', '_', '!', 'é'] {
            let mut changed = plain.clone();
            changed.replace_range(10..=10, &bad.to_string());

            let error = Invite::parse(&changed).unwrap_err();

            assert!(matches!(error, Error::InvalidInvite), "{bad}: {error}");
        }
    }

    #[test]
    fn an_unknown_version_with_a_good_checksum_is_not_an_invite() {
        for version in [0x00, 0x02, 0xff] {
            let text = with_checksum(&body(version, root().as_bytes()));

            let error = Invite::parse(&text).unwrap_err();

            assert!(matches!(error, Error::InvalidInvite), "{version}: {error}");
        }
        Invite::parse(&with_checksum(&body(0x01, root().as_bytes()))).unwrap();
    }

    #[test]
    fn bytes_that_are_not_a_node_key_are_not_an_invite() {
        let not_a_point = (0u8..=255)
            .map(|first| {
                let mut bytes = [0xff; 32];
                bytes[0] = first;
                bytes
            })
            .find(|bytes| NodeId::from_bytes(bytes).is_none())
            .unwrap();

        let error = Invite::parse(&with_checksum(&body(0x01, &not_a_point))).unwrap_err();

        assert!(matches!(error, Error::InvalidInvite), "{error}");
    }

    #[test]
    fn debug_shows_the_root_and_not_the_secret() {
        let invite = golden();
        let debug = format!("{invite:?}");
        let encoded = GOLDEN.replace('-', "");

        assert!(debug.contains(&root().to_string()), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
        assert!(!debug.contains(&format!("{SECRET:?}")), "{debug}");
        assert!(!debug.contains("0, 1, 2"), "{debug}");
        assert!(!debug.contains(&encoded[60..80]), "{debug}");
        assert!(!debug.contains("tni_"), "{debug}");
    }

    #[test]
    fn the_errors_never_hold_the_invite() {
        let plain = GOLDEN.replace('-', "");
        let mut mistyped = plain.clone();
        mistyped.replace_range(70..=70, if &plain[70..=70] == "a" { "b" } else { "a" });
        let cut = &plain[..plain.len() - 1];

        for (text, wanted) in [
            (
                mistyped.as_str(),
                "the invite has a mistyped character: its checksum does not match",
            ),
            (cut, "the text is not an invite"),
        ] {
            let error = Invite::parse(text).unwrap_err();

            assert_eq!(error.to_string(), wanted);
            for shown in [report(&error), format!("{error:?}")] {
                assert!(!shown.contains(&text[4..12]), "{shown}");
                assert!(!shown.contains(&text[60..70]), "{shown}");
            }
        }
    }

    const GOLDEN_2: &str = "tni_alfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cecz-3ygo-swjb-ec2g-oteo-h7sf-bfzs-nsya-oedq-do6a-vaaq-libi-ptia-2ha";

    fn relay_key() -> RelayKey {
        crate::relay::RelaySecret::from_seed([7; 32]).public()
    }

    fn v4() -> SocketAddr {
        "203.0.113.7:443".parse().unwrap()
    }

    fn v6() -> SocketAddr {
        "[2001:db8::7]:8443".parse().unwrap()
    }

    fn lan() -> SocketAddrV4 {
        "192.168.1.5:41000".parse().unwrap()
    }

    fn decoded(invite: &Invite) -> Vec<u8> {
        let text = invite.to_text().replace('-', "");
        BASE32_NOPAD_NOCASE
            .decode(text.strip_prefix("tni_").unwrap().as_bytes())
            .unwrap()
    }

    #[test]
    fn an_invite_of_version_2_has_fixed_bytes_and_a_fixed_text() {
        let invite = golden().with_relay(&relay_key(), v4()).with_local(lan());
        let bytes = decoded(&invite);

        assert_eq!(bytes.len(), 84);
        assert_eq!(bytes[0], 0x02);
        assert_eq!(bytes[1..33], *root().as_bytes());
        assert_eq!(bytes[33..51], SECRET);
        assert_eq!(bytes[51], 0x05);
        assert_eq!(bytes[52..68], pin_of(&relay_key()));
        assert_eq!(
            bytes[52..68],
            hash(crate::domain::RELAY_PIN, relay_key().as_bytes())[..16]
        );
        assert_eq!(bytes[68..74], [203, 0, 113, 7, 0x01, 0xbb]);
        assert_eq!(bytes[74..80], [192, 168, 1, 5, 0xa0, 0x28]);
        assert_eq!(bytes[80..], hash(INVITE, &bytes[..80])[..4]);
        assert_eq!(invite.to_text().as_str(), GOLDEN_2);
    }

    #[test]
    fn each_form_of_an_invite_has_its_size_and_survives_the_text() {
        let forms = [
            (golden(), 55, 92),
            (golden().with_local(lan()), 62, 104),
            (golden().with_relay(&relay_key(), v4()), 78, 129),
            (
                golden().with_relay(&relay_key(), v4()).with_local(lan()),
                84,
                139,
            ),
            (golden().with_relay(&relay_key(), v6()), 90, 148),
            (
                golden().with_relay(&relay_key(), v6()).with_local(lan()),
                96,
                158,
            ),
        ];
        assert_eq!(LONGEST, 96);

        for (invite, bytes, in_qr) in forms {
            let text = invite.to_text();
            assert_eq!(decoded(&invite).len(), bytes);
            assert_eq!(text.replace('-', "").len(), in_qr);
            assert!(text.len() <= in_qr + in_qr / 4);

            let parsed = Invite::parse(&text.to_uppercase()).unwrap();
            assert_eq!(parsed.root(), root());
            assert_eq!(*parsed.secret, SECRET);
            assert_eq!(parsed.relay(), invite.relay());
            assert_eq!(parsed.local(), invite.local());
            assert_eq!(*parsed.to_text(), *text);
            assert_eq!(parsed.names_a_place(), bytes != 55);
        }
        assert!(golden().with_local(lan()).is_local_only());
        assert!(!golden().is_local_only());
        assert!(
            !golden()
                .with_relay(&relay_key(), v4())
                .with_local(lan())
                .is_local_only()
        );
    }

    #[test]
    fn an_invite_of_version_2_with_wrong_parts_is_refused() {
        let head = body(0x02, root().as_bytes());
        let pin = [9u8; 16];
        let v4 = [203, 0, 113, 7, 1, 187];
        let local = [192, 168, 1, 5, 160, 40];
        let with = |parts: u8, rest: &[&[u8]]| {
            let body = [&head[..], &[parts], &rest.concat()].concat();
            Invite::parse(&with_checksum(&body))
        };

        assert!(with(0x05, &[&pin, &v4, &local]).is_ok());
        assert!(with(0x04, &[&local]).is_ok());
        for refused in [
            with(0x00, &[]),
            with(0x03, &[&pin, &v4]),
            with(0x08, &[&local]),
            with(0x0c, &[&local]),
            with(0x05, &[&pin, &v4]),
            with(0x01, &[&pin, &v4, &local]),
            with(0x04, &[&local, &[0]]),
            with(0x01, &[&pin, &[203, 0, 113, 7, 0, 0]]),
            with(0x04, &[&[192, 168, 1, 5, 0, 0]]),
            with(0x02, &[&pin, &v4]),
        ] {
            assert!(matches!(refused, Err(Error::InvalidInvite)), "{refused:?}");
        }
        let one_more = [&body(0x01, root().as_bytes())[..], &[0x04], &local].concat();
        assert!(matches!(
            Invite::parse(&with_checksum(&one_more)),
            Err(Error::InvalidInvite)
        ));
        let too_long = [&head[..], &[0x07], &[0u8; 48]].concat();
        assert!(matches!(
            Invite::parse(&with_checksum(&too_long)),
            Err(Error::InvalidInvite)
        ));
    }

    #[test]
    fn the_guest_token_is_a_tagged_hash_of_the_secret_and_stays_out_of_the_debug_form() {
        let invite = golden().with_relay(&relay_key(), v4()).with_local(lan());
        let token = invite.guest_token();

        assert_eq!(
            token.as_str(),
            data_encoding::HEXLOWER.encode(&hash(crate::domain::RELAY_ADMIT, &SECRET))
        );
        assert_eq!(token.len(), 64);
        assert_ne!(*token, *Invite::with_secret(root(), [1; 18]).guest_token());
        let debug = format!("{invite:?}");
        assert!(debug.contains("203.0.113.7:443") && debug.contains("192.168.1.5:41000"));
        assert!(!debug.contains(token.as_str()));
        assert!(!debug.to_lowercase().contains("secret"));
    }
}
