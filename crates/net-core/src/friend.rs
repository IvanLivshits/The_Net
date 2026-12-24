use std::{fmt, str::FromStr, time::Duration};

use iroh::{PublicKey, SecretKey, Signature};

use crate::{
    access::FriendLevel,
    device_cert::{DeviceCert, DeviceRole, check_name},
    domain,
    error::{Error, Result},
    id::NodeId,
    person::PersonId,
    rotation::KeyLog,
};

pub(crate) mod book;
pub(crate) mod record;
pub(crate) mod signers;

pub use book::{Friend, FriendTrust};

const CONTEXT: &str = "thenet/friend-entry/v1";
const VERSION: u8 = 0x01;
const REMOVED: u8 = 0x00;
const ADDED: u8 = 0x01;
const GUEST: u8 = 0x01;
const MAX_NAME: usize = 64;
const SIGNATURE_LENGTH: usize = 64;

pub(crate) const MAX_ENTRY: usize = 1 + 32 + 32 + 4 + 1 + 1 + 1 + MAX_NAME + 8 + 32 + 64;

const EMPTY: &str = "the bytes end too early";
const UNKNOWN_VERSION: &str = "the version is not known";
const UNKNOWN_STATE: &str = "the state is not known";
const UNKNOWN_LEVEL: &str = "the level is not known";
const BAD_NAME: &str = "the name is not valid";
const NAME_ON_REMOVAL: &str = "a removal has a name";
const BAD_SIGNER: &str = "the key of the signer is not a key";
const TRAILING: &str = "bytes follow the signature";
const OWN_PERSON: &str = "the friend is the person itself";
pub(crate) const VERSIONS_SPENT: &str = "the entry has the highest version that exists";
pub(crate) const BAD_SIGNATURE: &str = "the signature is not valid";
pub(crate) const ANOTHER_OWNER: &str = "the entry belongs to another person";
pub(crate) const SIGNER_FOREIGN: &str = "the certificate is not the certificate of the signer";
pub(crate) const SIGNER_NOT_OWN: &str = "the signer is not a device of the person";
pub(crate) const SIGNER_LIMITED: &str = "the signer does not have the full role";

impl FriendLevel {
    pub(crate) fn byte(self) -> u8 {
        match self {
            Self::Guest => GUEST,
        }
    }

    pub(crate) fn of(byte: u8) -> Option<Self> {
        (byte == GUEST).then_some(Self::Guest)
    }
}

/// The name that a person gives to a friend, for people to read. It is never used for a
/// decision.
///
/// A name is 1 to 64 bytes of UTF-8 and has no control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendName(String);

impl FriendName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FriendName {
    type Error = Error;

    fn try_from(text: String) -> Result<Self> {
        if text.is_empty() {
            return Err(Error::InvalidFriendName("the name is empty"));
        }
        check_name(&text).map_err(Error::InvalidFriendName)?;
        Ok(Self(text))
    }
}

impl FromStr for FriendName {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::try_from(text.to_string())
    }
}

impl fmt::Display for FriendName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The result of one ping of a friend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FriendPing {
    /// A device of the friend admitted this node in the hello and answered a ping.
    Answered {
        /// The device that answered first.
        device: NodeId,
        /// The time that the answer to the ping took.
        rtt: Duration,
    },
    /// No device of the friend answered. This node is removed from the friends of that
    /// person, or no device of the person is online, or the two nodes do not reach each
    /// other.
    NoAnswer,
    /// No device answered, and this node was paused during the ping: see
    /// [`Node::is_paused`](crate::Node::is_paused). So the ping says nothing.
    Paused,
}

impl FriendPing {
    /// A few plain words for the person, with no full stop, so that a time can follow
    /// them. The text names no command and no button.
    pub fn explain(&self) -> String {
        match self {
            Self::Answered { rtt, .. } => match rtt.as_millis() {
                0 => "Answered in under 1 ms".to_string(),
                millis => format!("Answered in {millis} ms"),
            },
            Self::NoAnswer => "No answer".to_string(),
            Self::Paused => "Not pinged: another command of The Net is using this device".into(),
        }
    }
}

/// The statement of a device that a person is a friend of its person, or is a friend no
/// more.
///
/// The device signs the entry with the key of its node. Another device of the same person
/// takes the entry when the signer is a device of the person with the full role. For one
/// friend the entry with the highest version wins, and at the same version a removal wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendEntry {
    owner: PersonId,
    friend: PersonId,
    version: u32,
    level: FriendLevel,
    name: Option<FriendName>,
    signed_at: u64,
    signer: NodeId,
    signature: [u8; SIGNATURE_LENGTH],
}

struct Body<'a> {
    owner: PersonId,
    friend: PersonId,
    version: u32,
    level: FriendLevel,
    name: Option<&'a FriendName>,
    signed_at: u64,
    signer: NodeId,
}

impl Body<'_> {
    fn to_bytes(&self) -> Vec<u8> {
        let name = self.name.map_or("", FriendName::as_str).as_bytes();
        let mut bytes = Vec::with_capacity(MAX_ENTRY);
        bytes.push(VERSION);
        bytes.extend_from_slice(self.owner.as_bytes());
        bytes.extend_from_slice(self.friend.as_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.push(if self.name.is_some() { ADDED } else { REMOVED });
        bytes.push(self.level.byte());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a friend name has at most MAX_NAME bytes, which is 64"
        )]
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&self.signed_at.to_be_bytes());
        bytes.extend_from_slice(self.signer.as_bytes());
        bytes
    }
}

fn message(body: &[u8]) -> Result<Vec<u8>> {
    domain::frame(CONTEXT, body)
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidFriendEntry(reason)
}

impl FriendEntry {
    pub(crate) fn sign(
        secret: &SecretKey,
        owner: PersonId,
        friend: PersonId,
        version: u32,
        name: Option<FriendName>,
        signed_at: u64,
    ) -> Result<Self> {
        if owner == friend {
            return Err(invalid(OWN_PERSON));
        }
        let signer = NodeId::new(secret.public());
        let level = FriendLevel::Guest;
        let body = Body {
            owner,
            friend,
            version,
            level,
            name: name.as_ref(),
            signed_at,
            signer,
        };
        let signature = secret.sign(&message(&body.to_bytes())?).to_bytes();
        Ok(Self {
            owner,
            friend,
            version,
            level,
            name,
            signed_at,
            signer,
            signature,
        })
    }

    fn body(&self) -> Body<'_> {
        Body {
            owner: self.owner,
            friend: self.friend,
            version: self.version,
            level: self.level,
            name: self.name.as_ref(),
            signed_at: self.signed_at,
            signer: self.signer,
        }
    }

    /// Checks that a device of the person of `log` with the full role signed this entry.
    ///
    /// `cert` is the certificate of the signer. It can be a certificate of an older root
    /// key of the log: an entry stays valid after a rotation. The check does not ask if
    /// the signer is revoked.
    pub fn verify(&self, cert: &DeviceCert, log: &KeyLog) -> Result<()> {
        if cert.node() != self.signer {
            return Err(invalid(SIGNER_FOREIGN));
        }
        let issued_under = log.prefix(cert.root_seq()).ok_or(invalid(SIGNER_NOT_OWN))?;
        cert.verify(&issued_under)
            .map_err(|_| invalid(SIGNER_NOT_OWN))?;
        if *cert.role() != DeviceRole::Full {
            return Err(invalid(SIGNER_LIMITED));
        }
        self.signed_for(log.person_id())
    }

    pub(crate) fn signed_for(&self, owner: PersonId) -> Result<()> {
        if self.owner != owner {
            return Err(invalid(ANOTHER_OWNER));
        }
        let key: PublicKey = self.signer.endpoint_id();
        key.verify(
            &message(&self.body().to_bytes())?,
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| invalid(BAD_SIGNATURE))
    }

    /// The person that has the friend.
    pub fn owner(&self) -> PersonId {
        self.owner
    }

    /// The person that is the friend.
    pub fn friend(&self) -> PersonId {
        self.friend
    }

    /// The version of the entry. It starts at 1 and grows with each change.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Whether the entry removes the friend.
    pub fn is_removal(&self) -> bool {
        self.name.is_none()
    }

    /// What the friend may use.
    pub fn level(&self) -> FriendLevel {
        self.level
    }

    /// The name that the person gave to the friend. A removal has no name.
    pub fn name(&self) -> Option<&FriendName> {
        self.name.as_ref()
    }

    /// When the device signed the entry, in seconds since the Unix epoch, by its own clock.
    pub fn signed_at(&self) -> u64 {
        self.signed_at
    }

    /// The device that signed the entry.
    pub fn signer(&self) -> NodeId {
        self.signer
    }

    pub(crate) fn replaces(&self, held: &FriendEntry) -> bool {
        let rank = |entry: &FriendEntry| (entry.version, entry.is_removal());
        match rank(self).cmp(&rank(held)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self.to_canonical_bytes() < held.to_canonical_bytes(),
        }
    }

    /// The entry in its fixed layout: the version of the layout, the two persons, the
    /// version of the entry, the state, the level, the name behind its length, the time,
    /// the key of the signer and the signature. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.body().to_bytes();
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Reads an entry from the bytes that `to_canonical_bytes` returns. The signature is
    /// not checked here: see [`FriendEntry::verify`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let (version, rest) = bytes.split_first().ok_or(invalid(EMPTY))?;
        if *version != VERSION {
            return Err(invalid(UNKNOWN_VERSION));
        }
        let (owner, rest) = rest.split_first_chunk::<32>().ok_or(invalid(EMPTY))?;
        let (friend, rest) = rest.split_first_chunk::<32>().ok_or(invalid(EMPTY))?;
        let (entry_version, rest) = rest.split_first_chunk::<4>().ok_or(invalid(EMPTY))?;
        let ([state, level, length], rest) = rest.split_first_chunk::<3>().ok_or(invalid(EMPTY))?;
        let level = FriendLevel::of(*level).ok_or(invalid(UNKNOWN_LEVEL))?;
        let (name, rest) = rest
            .split_at_checked(usize::from(*length))
            .ok_or(invalid(EMPTY))?;
        let name = match (*state, name) {
            (REMOVED, []) => None,
            (REMOVED, _) => return Err(invalid(NAME_ON_REMOVAL)),
            (ADDED, name) => Some(
                String::from_utf8(name.to_vec())
                    .ok()
                    .and_then(|name| FriendName::try_from(name).ok())
                    .ok_or(invalid(BAD_NAME))?,
            ),
            _ => return Err(invalid(UNKNOWN_STATE)),
        };
        let (signed_at, rest) = rest.split_first_chunk::<8>().ok_or(invalid(EMPTY))?;
        let (signer, rest) = rest.split_first_chunk::<32>().ok_or(invalid(EMPTY))?;
        let (signature, rest) = rest
            .split_first_chunk::<SIGNATURE_LENGTH>()
            .ok_or(invalid(EMPTY))?;
        if !rest.is_empty() {
            return Err(invalid(TRAILING));
        }
        let (owner, friend) = (PersonId::from_bytes(*owner), PersonId::from_bytes(*friend));
        if owner == friend {
            return Err(invalid(OWN_PERSON));
        }
        Ok(Self {
            owner,
            friend,
            version: u32::from_be_bytes(*entry_version),
            level,
            name,
            signed_at: u64::from_be_bytes(*signed_at),
            signer: NodeId::from_bytes(signer).ok_or(invalid(BAD_SIGNER))?,
            signature: *signature,
        })
    }
}

#[cfg(test)]
mod tests;
