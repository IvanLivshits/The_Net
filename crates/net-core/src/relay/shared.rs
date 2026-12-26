use std::net::SocketAddr;

use data_encoding::HEXLOWER_PERMISSIVE;

use super::{AddressRecord, OwnRelays, RelayKey};
use crate::{
    error::{Error, Result},
    invite::{Invite, pin_of},
};

/// The shared relay that a build of the program names: its key and its address record.
///
/// The project runs this relay for each person. The three values of a build are public,
/// and no one of them is a secret. A value of this type holds only a record that the key
/// of the relay signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRelay {
    record: AddressRecord,
}

impl SharedRelay {
    /// What a person is told about the shared relay, in one sentence. It names no command
    /// and no button.
    pub const NOTICE: &str = "This device connects through the relay of The Net project. That server sees the address of this device and which devices it talks to, and it cannot read or hear anything.";

    /// One sentence for a person whose device does not use the shared relay. It names no
    /// command and no button.
    pub const NOT_USED: &str =
        "This device is not on the relay of The Net project, so it does not reach friends who are.";

    /// What a person is told about the public relays on a device that uses the shared
    /// relay. It names no command and no button.
    pub const NO_PUBLIC_RELAY: &str = "This device uses the relay of The Net project. It does not use the public relays, whatever the choice is.";

    /// Reads the three values of a build: the key of the relay in its text form, one
    /// address of the relay as `IP:PORT`, and the canonical bytes of the address record of
    /// the relay in hexadecimal.
    ///
    /// The record must be a valid record of that key, and it must name that address.
    /// Otherwise the error is [`Error::InvalidSharedRelay`].
    pub fn from_build(key: &str, address: &str, record: &str) -> Result<Self> {
        let key: RelayKey = key
            .trim()
            .parse()
            .map_err(|_| Error::InvalidSharedRelay("the key is not a relay key"))?;
        let address: SocketAddr = address
            .trim()
            .parse()
            .map_err(|_| Error::InvalidSharedRelay("the address is not an address with a port"))?;
        let bytes = HEXLOWER_PERMISSIVE
            .decode(record.trim().as_bytes())
            .map_err(|_| Error::InvalidSharedRelay("the record is not hexadecimal"))?;
        let record = AddressRecord::from_canonical_bytes(&bytes)
            .map_err(|_| Error::InvalidSharedRelay("the record is not a valid address record"))?;
        if record.relay() != key {
            return Err(Error::InvalidSharedRelay(
                "the record is of another relay key",
            ));
        }
        if !record.addresses().contains(&address) {
            return Err(Error::InvalidSharedRelay(
                "the record does not name the address",
            ));
        }
        Ok(Self { record })
    }

    /// The key of the relay.
    pub fn key(&self) -> RelayKey {
        self.record.relay()
    }

    /// The address record of the relay.
    pub fn record(&self) -> &AddressRecord {
        &self.record
    }

    /// The sentence about this relay for a device: [`SharedRelay::NOTICE`] for a device
    /// that uses the relay and for a machine that is no device of a person yet, which
    /// gives `None`, and [`SharedRelay::NOT_USED`] for a device whose relay list does not
    /// name the relay.
    pub fn line_for(&self, relays: Option<&OwnRelays>) -> &'static str {
        match relays {
            Some(relays) if !self.is_used_by(relays) => Self::NOT_USED,
            _ => Self::NOTICE,
        }
    }

    /// Tells if `invite` names this relay as the place of its node. A new device with such
    /// an invite joins through this relay and needs no public service.
    pub fn is_named_by(&self, invite: &Invite) -> bool {
        invite
            .relay()
            .is_some_and(|(pin, _)| pin == pin_of(&self.key()))
    }

    /// Tells if the relay list in `relays` names this relay.
    pub fn is_used_by(&self, relays: &OwnRelays) -> bool {
        relays.list().is_some_and(|list| list.contains(&self.key()))
    }
}
