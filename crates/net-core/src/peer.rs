use crate::{device_proof::DeviceProof, id::NodeId, person::PersonId};

/// The node on the other end of a connection, as the hello showed it.
///
/// The key of the node comes from the TLS handshake. A proof is present only if the node
/// sent one, the proof is valid and it was issued for that key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    node: NodeId,
    proof: Option<DeviceProof>,
}

impl Peer {
    pub(crate) fn new(node: NodeId, proof: Option<DeviceProof>) -> Self {
        Self { node, proof }
    }

    /// The key of the node.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The device proof of the node, if it sent one.
    pub fn proof(&self) -> Option<&DeviceProof> {
        self.proof.as_ref()
    }

    /// The person that the node belongs to, if it sent a proof.
    pub fn person(&self) -> Option<PersonId> {
        self.proof.as_ref().map(|proof| proof.cert().person_id())
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::Peer;
    use crate::{device_proof::testing::proof_for, id::NodeId};

    fn node() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[4; 32]).public())
    }

    #[test]
    fn a_peer_without_a_proof_is_known_only_by_its_key() {
        let peer = Peer::new(node(), None);

        assert_eq!(peer.node(), node());
        assert_eq!(peer.proof(), None);
        assert_eq!(peer.person(), None);
    }

    #[test]
    fn a_peer_with_a_proof_belongs_to_the_person_of_the_proof() {
        let proof = proof_for(node());

        let peer = Peer::new(node(), Some(proof.clone()));

        assert_eq!(peer.node(), node());
        assert_eq!(peer.proof(), Some(&proof));
        assert_eq!(peer.person(), Some(proof.record().person_id()));
    }
}
