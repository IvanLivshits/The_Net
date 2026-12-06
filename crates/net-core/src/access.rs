use std::fmt;

use crate::person::PersonId;

pub(crate) const NO_PROOF: &str = "the peer has no device proof";
pub(crate) const ANOTHER_PERSON: &str = "the peer is a device of another person";

/// Which peers a node talks to.
///
/// The policy follows the device proof of the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// The node has no device proof and talks to every peer.
    Open,
    /// The node has a device proof and talks only to the devices of its person.
    OwnDevices,
}

impl Access {
    pub(crate) fn of(own: Option<PersonId>) -> Self {
        match own {
            Some(_) => Self::OwnDevices,
            None => Self::Open,
        }
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::OwnDevices => "own devices only",
        })
    }
}

pub(crate) fn admit(own: Option<PersonId>, peer: Option<PersonId>) -> Result<(), &'static str> {
    match (own, peer) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(NO_PROOF),
        (Some(own), Some(peer)) if own == peer => Ok(()),
        (Some(_), Some(_)) => Err(ANOTHER_PERSON),
    }
}

#[cfg(test)]
mod tests {
    use super::{ANOTHER_PERSON, Access, NO_PROOF, admit};
    use crate::{device_proof::testing::proof_of, identity::Identity, person::PersonId};

    fn person(seed: u8) -> PersonId {
        proof_of(seed, Identity::generate().id())
            .record()
            .person_id()
    }

    #[test]
    fn the_access_follows_the_proof() {
        assert_eq!(Access::of(None), Access::Open);
        assert_eq!(Access::of(Some(person(1))), Access::OwnDevices);
    }

    #[test]
    fn the_access_is_shown_in_plain_words() {
        assert_eq!(Access::Open.to_string(), "open");
        assert_eq!(Access::OwnDevices.to_string(), "own devices only");
    }

    #[test]
    fn a_node_without_a_proof_admits_every_peer() {
        assert_eq!(admit(None, None), Ok(()));
        assert_eq!(admit(None, Some(person(1))), Ok(()));
    }

    #[test]
    fn a_node_with_a_proof_admits_only_the_devices_of_its_person() {
        assert_eq!(admit(Some(person(1)), Some(person(1))), Ok(()));
        assert_eq!(admit(Some(person(1)), Some(person(5))), Err(ANOTHER_PERSON));
        assert_eq!(admit(Some(person(1)), None), Err(NO_PROOF));
    }

    #[test]
    fn the_reasons_are_the_fixed_texts() {
        assert_eq!(NO_PROOF, "the peer has no device proof");
        assert_eq!(ANOTHER_PERSON, "the peer is a device of another person");
    }
}
