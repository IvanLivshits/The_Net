use crate::{
    access::{FriendLevel, Kin},
    device_proof::DeviceProof,
    id::NodeId,
    person::PersonId,
};

/// The node on the other end of a connection, as the hello showed it.
///
/// The key of the node comes from the TLS handshake. A proof is present only if the node
/// sent one, the proof is valid and it was issued for that key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    node: NodeId,
    proof: Option<DeviceProof>,
    friend: Option<(PersonId, FriendLevel)>,
}

impl Peer {
    pub(crate) fn new(node: NodeId, proof: Option<DeviceProof>) -> Self {
        Self {
            node,
            proof,
            friend: None,
        }
    }

    pub(crate) fn friend(node: NodeId, person: PersonId, level: FriendLevel) -> Self {
        Self {
            node,
            proof: None,
            friend: Some((person, level)),
        }
    }

    pub(crate) fn kin(&self) -> Kin {
        match (self.friend, &self.proof) {
            (Some((_, level)), _) => Kin::Friend(level),
            (None, Some(_)) => Kin::Own,
            (None, None) => Kin::Open,
        }
    }

    /// The level of the friend, if the node is a device of a friend of the person and not
    /// a device of the person.
    pub fn friend_level(&self) -> Option<FriendLevel> {
        self.friend.map(|(_, level)| level)
    }

    /// The key of the node.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The device proof of the node, if it sent one. A device of a friend has none: the
    /// node checks its certificate against the key log of the friend and keeps neither.
    pub fn proof(&self) -> Option<&DeviceProof> {
        self.proof.as_ref()
    }

    /// The person that the node belongs to, if it sent a proof or is a device of a friend.
    pub fn person(&self) -> Option<PersonId> {
        let own = self.proof.as_ref().map(|proof| proof.cert().person_id());
        own.or(self.friend.map(|(person, _)| person))
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::Peer;
    use crate::{
        access::{FriendLevel, Kin},
        device_proof::testing::proof_for,
        id::NodeId,
    };

    fn node() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[4; 32]).public())
    }

    #[test]
    fn a_peer_without_a_proof_is_known_only_by_its_key() {
        let peer = Peer::new(node(), None);

        assert_eq!(peer.node(), node());
        assert_eq!(peer.proof(), None);
        assert_eq!(peer.person(), None);
        assert_eq!(peer.kin(), Kin::Open);
    }

    #[test]
    fn a_peer_of_a_friend_has_the_proof_of_another_person_and_a_level() {
        let proof = proof_for(node());

        let own = Peer::new(node(), Some(proof.clone()));
        let friend = Peer::friend(node(), proof.log().person_id(), FriendLevel::Guest);

        assert_eq!((own.kin(), own.friend_level()), (Kin::Own, None));
        assert_eq!(friend.kin(), Kin::Friend(FriendLevel::Guest));
        assert_eq!(friend.friend_level(), Some(FriendLevel::Guest));
        assert_eq!(friend.person(), Some(proof.log().person_id()));
    }

    #[test]
    fn a_peer_with_a_proof_belongs_to_the_person_of_the_proof() {
        let proof = proof_for(node());

        let peer = Peer::new(node(), Some(proof.clone()));

        assert_eq!(peer.node(), node());
        assert_eq!(peer.proof(), Some(&proof));
        assert_eq!(peer.person(), Some(proof.log().person_id()));
    }
}
