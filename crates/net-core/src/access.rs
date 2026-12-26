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

/// What a friend may use on the devices of the person.
///
/// This version has one level. The byte of a level is part of a signed format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FriendLevel {
    /// The friend gets an answer to a ping and can call, and nothing more.
    Guest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kin {
    Open,
    Own,
    Friend(FriendLevel),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Audience {
    Everyone,
    OwnDevices,
    Friends,
}

impl Audience {
    pub(crate) fn admits(self, node_has_proof: bool, kin: Kin) -> bool {
        match self {
            Self::Everyone => true,
            Self::OwnDevices => node_has_proof && kin == Kin::Own,
            Self::Friends => node_has_proof && matches!(kin, Kin::Friend(_)),
        }
    }
}

pub(crate) fn admit(
    own: Option<PersonId>,
    peer: Option<PersonId>,
    friend: impl FnOnce(PersonId) -> Option<FriendLevel>,
) -> Result<Kin, &'static str> {
    match (own, peer) {
        (None, _) => Ok(Kin::Open),
        (Some(_), None) => Err(NO_PROOF),
        (Some(own), Some(peer)) if own == peer => Ok(Kin::Own),
        (Some(_), Some(peer)) => friend(peer).map(Kin::Friend).ok_or(ANOTHER_PERSON),
    }
}

#[cfg(test)]
mod tests {
    use super::{ANOTHER_PERSON, Access, Audience, FriendLevel, Kin, NO_PROOF, admit};
    use crate::{device_proof::testing::proof_of, identity::Identity, person::PersonId};

    fn person(seed: u8) -> PersonId {
        proof_of(seed, Identity::generate().id()).log().person_id()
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
        assert_eq!(admit(None, None, |_| None), Ok(Kin::Open));
        assert_eq!(admit(None, Some(person(1)), |_| None), Ok(Kin::Open));
    }

    #[test]
    fn a_node_with_a_proof_admits_the_devices_of_its_person_as_its_own() {
        let guest = |_| Some(FriendLevel::Guest);

        assert_eq!(admit(Some(person(1)), Some(person(1)), guest), Ok(Kin::Own));
        assert_eq!(admit(Some(person(1)), None, guest), Err(NO_PROOF));
    }

    #[test]
    fn a_device_of_another_person_is_a_friend_or_it_is_refused() {
        let (own, other) = (person(1), person(5));

        assert_eq!(admit(Some(own), Some(other), |_| None), Err(ANOTHER_PERSON));
        assert_eq!(
            admit(Some(own), Some(other), |asked| (asked == other)
                .then_some(FriendLevel::Guest)),
            Ok(Kin::Friend(FriendLevel::Guest))
        );
    }

    #[test]
    fn a_service_for_friends_is_open_to_a_friend_only() {
        let friend = Kin::Friend(FriendLevel::Guest);

        assert!(Audience::Friends.admits(true, friend));
        assert!(!Audience::Friends.admits(true, Kin::Own));
        assert!(!Audience::Friends.admits(true, Kin::Open));
        assert!(!Audience::Friends.admits(false, Kin::Open));
        assert!(!Audience::Friends.admits(false, friend));
    }

    #[test]
    fn a_service_for_own_devices_is_closed_to_a_friend_and_to_a_node_without_a_proof() {
        let friend = Kin::Friend(FriendLevel::Guest);

        assert!(Audience::OwnDevices.admits(true, Kin::Own));
        assert!(!Audience::OwnDevices.admits(true, friend));
        assert!(!Audience::OwnDevices.admits(true, Kin::Open));
        assert!(!Audience::OwnDevices.admits(false, Kin::Open));
        for kin in [Kin::Own, friend, Kin::Open] {
            assert!(Audience::Everyone.admits(true, kin));
            assert!(Audience::Everyone.admits(false, kin));
        }
    }

    #[test]
    fn the_reasons_are_the_fixed_texts() {
        assert_eq!(NO_PROOF, "the peer has no device proof");
        assert_eq!(ANOTHER_PERSON, "the peer is a device of another person");
    }
}
