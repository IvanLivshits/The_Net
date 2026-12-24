use std::{fmt, str::FromStr};

use crate::{
    error::{Error, Result},
    id::NodeId,
    person::PersonId,
    root::{RootKey, RootPublicKey, RootSignature},
    rotation::KeyLog,
};

const VERSION: u8 = 0x01;
const CONTEXT: &str = "thenet/device-cert/v1";
const FULL_ID: u8 = 0x01;
const LIMITED_ID: u8 = 0x02;
const MAX_NAME: usize = 64;

/// What a device can do for its person.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceRole {
    /// The device acts for the person without a limit.
    Full,
    /// The device can do only the actions in the list.
    Limited(DeviceActions),
}

impl DeviceRole {
    fn write(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Full => bytes.push(FULL_ID),
            Self::Limited(actions) => {
                bytes.push(LIMITED_ID);
                bytes.extend_from_slice(&actions.count().to_be_bytes());
            }
        }
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let [id] = reader.array()?;
        match id {
            FULL_ID => Ok(Self::Full),
            LIMITED_ID => {
                if u16::from_be_bytes(reader.array()?) != 0 {
                    return Err(invalid("the list of actions is not empty"));
                }
                Ok(Self::Limited(DeviceActions::none()))
            }
            _ => Err(invalid("the role is not known")),
        }
    }
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "full",
            Self::Limited(_) => "limited",
        })
    }
}

/// The actions that a limited device can do. This version defines no actions, so the list
/// is always empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceActions(());

impl DeviceActions {
    /// The empty list: the device can do no action.
    pub fn none() -> Self {
        Self(())
    }

    fn count(&self) -> u16 {
        0
    }
}

/// The name of a device, for people to read. It is never used for a decision.
///
/// A name is at most 64 bytes of UTF-8 and has no control character. It can be empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceName(String);

impl DeviceName {
    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn length(&self) -> u8 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a device name has at most MAX_NAME bytes, which is 64"
        )]
        let length = self.0.len() as u8;
        length
    }
}

impl TryFrom<String> for DeviceName {
    type Error = Error;

    fn try_from(text: String) -> Result<Self> {
        check_name(&text).map_err(Error::InvalidDeviceName)?;
        Ok(Self(text))
    }
}

impl FromStr for DeviceName {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::try_from(text.to_string())
    }
}

impl fmt::Display for DeviceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn check_name(text: &str) -> std::result::Result<(), &'static str> {
    if text.len() > MAX_NAME {
        return Err("the name is longer than 64 bytes");
    }
    if text.chars().any(char::is_control) {
        return Err("the name has a control character");
    }
    Ok(())
}

/// The statement of a root key that a node is a device of a person.
///
/// A device shows the certificate together with the key log of the person. The check
/// that the node of the certificate is the node on the other end of a connection is not here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    body: Body,
    signature: RootSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Body {
    person_id: PersonId,
    root_seq: u32,
    node: NodeId,
    role: DeviceRole,
    name: DeviceName,
    issued_at: u64,
}

impl Body {
    fn to_bytes(&self) -> Vec<u8> {
        let name = self.name.as_str().as_bytes();

        let mut bytes = Vec::with_capacity(1 + 32 + 4 + 32 + 3 + 2 + name.len() + 8);
        bytes.push(VERSION);
        bytes.extend_from_slice(self.person_id.as_bytes());
        bytes.extend_from_slice(&self.root_seq.to_be_bytes());
        bytes.extend_from_slice(self.node.as_bytes());
        self.role.write(&mut bytes);
        bytes.extend_from_slice(&u16::from(self.name.length()).to_be_bytes());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes
    }
}

impl DeviceCert {
    /// Signs a certificate for `node` with the current root key of the person.
    ///
    /// `root` must be the current key of `log`. The certificate names the number of that key. `issued_at` is the time in
    /// seconds since the Unix epoch. The caller gives it: the core never reads the clock.
    pub fn issue(
        root: &RootKey,
        log: &KeyLog,
        node: NodeId,
        role: DeviceRole,
        name: DeviceName,
        issued_at: u64,
    ) -> Result<Self> {
        if root.public() != *log.current() {
            return Err(Error::NotCurrentRoot);
        }

        let body = Body {
            person_id: log.person_id(),
            root_seq: log.root_seq(),
            node,
            role,
            name,
            issued_at,
        };
        let signature = root.sign(CONTEXT, &body.to_bytes())?;
        Ok(Self { body, signature })
    }

    /// Checks that the person of `log` issued this certificate with the current root key.
    ///
    /// The certificate must name the person of the log and the number of its current root
    /// key. A higher number is [`Error::UnknownRootSeq`], and a lower one is
    /// [`Error::OutdatedRootSeq`]: the person rotated away from that key. The current root
    /// key of the log must have signed the certificate.
    pub fn verify(&self, log: &KeyLog) -> Result<()> {
        let expected = log.person_id();
        if self.body.person_id != expected {
            return Err(Error::CertPersonMismatch {
                expected,
                found: self.body.person_id,
            });
        }
        self.verify_at(log.root_seq(), log.current())
    }

    /// The same check with the number and the key of the current root key and no log. The
    /// caller checked the person.
    pub(crate) fn verify_at(&self, current: u32, key: &RootPublicKey) -> Result<()> {
        let found = self.body.root_seq;
        if found > current {
            return Err(Error::UnknownRootSeq(found));
        }
        if found < current {
            return Err(Error::OutdatedRootSeq { found, current });
        }
        key.verify(CONTEXT, &self.body.to_bytes(), &self.signature)
    }

    /// The version of the certificate layout.
    pub fn version(&self) -> u8 {
        VERSION
    }

    /// The person that the device belongs to.
    pub fn person_id(&self) -> PersonId {
        self.body.person_id
    }

    /// The number of the root key that signed the certificate. 0 is the key in the
    /// inception record.
    pub fn root_seq(&self) -> u32 {
        self.body.root_seq
    }

    /// The key of the device.
    pub fn node(&self) -> NodeId {
        self.body.node
    }

    /// What the device can do for the person.
    pub fn role(&self) -> &DeviceRole {
        &self.body.role
    }

    /// The name of the device, for people to read.
    pub fn name(&self) -> &DeviceName {
        &self.body.name
    }

    /// The time of issue, in seconds since the Unix epoch.
    pub fn issued_at(&self) -> u64 {
        self.body.issued_at
    }

    /// The signature of the root key.
    pub fn signature(&self) -> &RootSignature {
        &self.signature
    }

    /// The certificate in its fixed layout: the signed fields, then the signature behind
    /// its length. The bytes are the same on every machine.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = self.body.to_bytes();
        self.signature.write_framed(&mut bytes);
        bytes
    }

    pub(crate) fn write_framed(&self, bytes: &mut Vec<u8>) {
        let cert = self.to_canonical_bytes();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a certificate has fixed fields, a name of at most 64 bytes and a signature of at most 3374 bytes"
        )]
        let length = cert.len() as u16;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&cert);
    }

    /// Reads a certificate from the bytes that `to_canonical_bytes` returns.
    ///
    /// This checks the layout only. Call [`DeviceCert::verify`] before the certificate is
    /// trusted.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader(bytes);

        let [version] = reader.array()?;
        if version != VERSION {
            return Err(invalid("the version is not known"));
        }
        let person_id = PersonId::from_bytes(reader.array()?);
        let root_seq = u32::from_be_bytes(reader.array()?);
        let node = NodeId::from_bytes(&reader.array()?)
            .ok_or_else(|| invalid("the node id is not a key"))?;
        let role = DeviceRole::read(&mut reader)?;

        let length = usize::from(u16::from_be_bytes(reader.array()?));
        let name = std::str::from_utf8(reader.bytes(length)?)
            .map_err(|_| invalid("the name is not UTF-8"))?;
        check_name(name).map_err(Error::InvalidDeviceCert)?;
        let issued_at = u64::from_be_bytes(reader.array()?);

        let length = usize::from(u16::from_be_bytes(reader.array()?));
        let signature = RootSignature::from_canonical_bytes(reader.bytes(length)?)
            .map_err(|_| invalid("the signature is not a root signature"))?;
        if !reader.0.is_empty() {
            return Err(invalid("bytes follow the signature"));
        }

        Ok(Self {
            body: Body {
                person_id,
                root_seq,
                node,
                role,
                name: DeviceName(name.to_string()),
                issued_at,
            },
            signature,
        })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or_else(cut_short)?;
        self.0 = rest;
        Ok(*head)
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(length).ok_or_else(cut_short)?;
        self.0 = rest;
        Ok(head)
    }
}

fn cut_short() -> Error {
    invalid("the bytes end too early")
}

fn invalid(reason: &'static str) -> Error {
    Error::InvalidDeviceCert(reason)
}

#[cfg(test)]
mod tests;
