use std::fmt;

use data_encoding::BASE32_NOPAD_NOCASE;
use zeroize::Zeroizing;

use crate::{
    domain::{INVITE, hash},
    error::{Error, Result},
    id::NodeId,
};

const VERSION: u8 = 0x01;
const PREFIX: &str = "tni_";
const NODE_LENGTH: usize = 32;
pub(crate) const SECRET_LENGTH: usize = 18;
const CHECKSUM_LENGTH: usize = 4;
const BODY_LENGTH: usize = 1 + NODE_LENGTH + SECRET_LENGTH;
const LENGTH: usize = BODY_LENGTH + CHECKSUM_LENGTH;
const ENCODED_LENGTH: usize = LENGTH / 5 * 8;
const GROUP: usize = 4;

/// An invitation for one new device to join a person.
///
/// It names the node that issues the certificate and holds a secret for one use. The text
/// form is a plain secret until it is used: show it only to the person who pairs the device.
pub struct Invite {
    root: NodeId,
    secret: Zeroizing<[u8; SECRET_LENGTH]>,
}

impl Invite {
    /// How long an invite works. It also ends after one use.
    pub const LIFETIME: std::time::Duration = crate::pair::LIFETIME;

    /// Makes an invite of the node `root` with a new random secret from the operating system.
    pub fn generate(root: NodeId) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; SECRET_LENGTH]);
        getrandom::fill(secret.as_mut_slice()).map_err(|source| Error::Random(Box::new(source)))?;
        Ok(Self { root, secret })
    }

    /// The node that made the invite. The new device dials this node.
    pub fn root(&self) -> NodeId {
        self.root
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_LENGTH] {
        &self.secret
    }

    #[cfg(test)]
    pub(crate) fn with_secret(root: NodeId, secret: [u8; SECRET_LENGTH]) -> Self {
        Self {
            root,
            secret: Zeroizing::new(secret),
        }
    }

    /// Writes the invite as text that a person can copy: `tni_` and 88 characters of
    /// lowercase base32 in groups of 4. The text is a plain secret.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(LENGTH));
        bytes.push(VERSION);
        bytes.extend_from_slice(self.root.as_bytes());
        bytes.extend_from_slice(self.secret.as_slice());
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
        if !prefix.eq_ignore_ascii_case(PREFIX) || encoded.len() != ENCODED_LENGTH {
            return Err(Error::InvalidInvite);
        }
        let mut bytes = Zeroizing::new([0u8; LENGTH]);
        BASE32_NOPAD_NOCASE
            .decode_mut(encoded.as_bytes(), bytes.as_mut_slice())
            .map_err(|_| Error::InvalidInvite)?;

        let (body, found) = bytes.split_at(BODY_LENGTH);
        if checksum(body) != found {
            return Err(Error::InviteChecksum);
        }
        let (version, rest) = body.split_first().ok_or(Error::InvalidInvite)?;
        if *version != VERSION {
            return Err(Error::InvalidInvite);
        }
        let (node, secret) = rest
            .split_first_chunk::<NODE_LENGTH>()
            .ok_or(Error::InvalidInvite)?;
        let root = NodeId::from_bytes(node).ok_or(Error::InvalidInvite)?;
        let mut kept = Zeroizing::new([0u8; SECRET_LENGTH]);
        if secret.len() != SECRET_LENGTH {
            return Err(Error::InvalidInvite);
        }
        kept.copy_from_slice(secret);
        Ok(Self { root, secret: kept })
    }
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("root", &self.root)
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

    use super::{ENCODED_LENGTH, Invite, LENGTH, checksum};
    use crate::{
        domain::{INVITE, hash},
        error::{Error, report},
        id::NodeId,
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
        assert_eq!(ENCODED_LENGTH, 88);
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
            format!("{plain}aaaaaaaa"),
            with_checksum(&[&long[..], &[0u8; 5]].concat()),
            with_checksum(&long[..long.len() - 5]),
        ] {
            let error = Invite::parse(&text).unwrap_err();

            assert!(matches!(error, Error::InvalidInvite), "{text}: {error}");
        }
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
}
