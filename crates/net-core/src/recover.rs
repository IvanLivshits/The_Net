use std::fmt;

use ed25519_dalek::SigningKey;

use crate::{
    bundle::{self, RotationBundle},
    device_proof::{self, DeviceProof},
    error::{Error, Result},
    id::NodeId,
    own::Own,
    registry::Registry,
    relay::RelayList,
    revocation::{self, RevocationList},
    shamir::{Share, os_random},
    share::{SEALED, ShareMessage, seal, unseal},
};

const SHARE: usize = 4 + 1 + 1 + SEALED;
const HEADER: u8 = 0x03;

pub(crate) const MAX_KIT: usize = 3 * 4
    + device_proof::MAX_BYTES
    + revocation::MAX_BYTES as usize
    + bundle::MAX_BYTES as usize
    + 1
    + SHARE;

pub(crate) const NO_PROOF: &str = "the helper has no device proof";
pub(crate) const CUT_SHORT: &str = "the bytes of the helper end too early";
pub(crate) const TRAILING: &str = "bytes follow the end";
pub(crate) const NOT_A_PROOF: &str = "the proof of the helper is not valid";
pub(crate) const FOREIGN_PROOF: &str = "the proof of the helper is for another node";
pub(crate) const BAD_LIST: &str = "the revocation list of the helper is not valid";
pub(crate) const BAD_BUNDLE: &str = "the rotation bundle of the helper is not valid";
pub(crate) const BAD_SHARE: &str = "the share of the helper does not open";
pub(crate) const NO_KITS: &str = "no device helped";
pub(crate) const TWO_PERSONS: &str = "the helpers are devices of different persons";
pub(crate) const LOGS_CONFLICT: &str = "two helpers hold key logs that conflict";
pub(crate) const OWN_REVOKED: &str = "this machine is on the revocation list";
pub(crate) const NOT_A_CANDIDATE: &str = "a device to keep is not a device of the plan";

fn invalid(reason: &'static str) -> Error {
    Error::InvalidRecovery(reason)
}

/// What one device gave to a machine that recovers the identity of its person: the key
/// log, the revocation list and the rotation bundle of the device, and its share of the
/// quorum if it holds one.
///
/// [`Node::recover`](crate::Node::recover) returns it, checked, and
/// [`RootStore::recovery_plan`](crate::RootStore::recovery_plan) takes it. The share is
/// wiped when the value is dropped.
pub struct RecoveryKit {
    pub(crate) helper: NodeId,
    pub(crate) proof: DeviceProof,
    pub(crate) list: Option<RevocationList>,
    pub(crate) bundle: Option<RotationBundle>,
    pub(crate) relays: Option<RelayList>,
    pub(crate) share: Option<Share>,
}

impl RecoveryKit {
    /// The device that gave the kit.
    pub fn helper(&self) -> NodeId {
        self.helper
    }

    /// The number of the root key that the device knows.
    pub fn root_seq(&self) -> u32 {
        self.proof.log().root_seq()
    }

    /// Tells if the device gave a share of the quorum.
    pub fn has_share(&self) -> bool {
        self.share.is_some()
    }
}

impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKit")
            .field("helper", &self.helper)
            .field("root_seq", &self.root_seq())
            .field("has_share", &self.has_share())
            .finish_non_exhaustive()
    }
}

fn header(numbers: (u32, u32, u8, u8), helper: NodeId, session: &[u8; 32]) -> Vec<u8> {
    let (root_seq, set, threshold, x) = numbers;
    let mut bytes = vec![HEADER];
    bytes.extend_from_slice(&root_seq.to_be_bytes());
    bytes.extend_from_slice(&set.to_be_bytes());
    bytes.extend_from_slice(&[threshold, x]);
    bytes.extend_from_slice(helper.as_bytes());
    bytes.extend_from_slice(session);
    bytes
}

fn own_share(own: &Own, proof: &DeviceProof, key: &SigningKey) -> Option<Share> {
    let message = ShareMessage::load(own.files().share.as_ref()?).ok()??;
    message.verify(proof.log()).ok()?;
    message.open(key).ok()
}

pub(crate) fn make(
    own: &Own,
    registry: &Registry,
    key: &SigningKey,
    peer: NodeId,
    session: &[u8; 32],
) -> Result<Vec<u8>> {
    let proof = own.proof().ok_or(invalid(NO_PROOF))?;
    let list = registry.list().map(|list| list.to_canonical_bytes());
    let bundle = own.bundle().map(|bundle| bundle.encode());
    let share = own_share(own, &proof, key);
    encode(
        &proof,
        list.as_deref().unwrap_or_default(),
        bundle.as_deref().unwrap_or_default(),
        share.as_ref(),
        peer,
        session,
    )
}

fn encode(
    proof: &DeviceProof,
    list: &[u8],
    bundle: &[u8],
    share: Option<&Share>,
    peer: NodeId,
    session: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for part in [&proof.to_canonical_bytes()[..], list, bundle] {
        bytes.extend_from_slice(&(part.len() as u32).to_be_bytes());
        bytes.extend_from_slice(part);
    }
    match share {
        None => bytes.push(0),
        Some(share) => {
            let numbers = (
                proof.log().root_seq(),
                share.set(),
                share.threshold(),
                share.x(),
            );
            let header = header(numbers, proof.cert().node(), session);
            let sealed = seal(share.y(), peer, &header, os_random)?;
            bytes.push(1);
            bytes.extend_from_slice(&numbers.1.to_be_bytes());
            bytes.extend_from_slice(&[numbers.2, numbers.3]);
            bytes.extend_from_slice(&sealed);
        }
    }
    Ok(bytes)
}

fn part(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<4>().ok_or(invalid(CUT_SHORT))?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(invalid(CUT_SHORT))
}

pub(crate) fn open(
    bytes: &[u8],
    helper: NodeId,
    key: &SigningKey,
    session: &[u8; 32],
) -> Result<RecoveryKit> {
    let (proof, rest) = part(bytes)?;
    let (list, rest) = part(rest)?;
    let (bundle, rest) = part(rest)?;

    let proof = DeviceProof::from_canonical_bytes(proof).map_err(|_| invalid(NOT_A_PROOF))?;
    proof.verify().map_err(|_| invalid(NOT_A_PROOF))?;
    if proof.cert().node() != helper {
        return Err(invalid(FOREIGN_PROOF));
    }
    let log = proof.log();

    let list = match list {
        [] => None,
        list => {
            let list = RevocationList::from_canonical_bytes(list).map_err(|_| invalid(BAD_LIST))?;
            list.verify(log).map_err(|_| invalid(BAD_LIST))?;
            Some(list)
        }
    };
    let bundle = match bundle {
        [] => None,
        bundle => {
            let bundle = RotationBundle::decode(bundle).map_err(|_| invalid(BAD_BUNDLE))?;
            if log.prefix(bundle.root_seq()).as_ref() != Some(bundle.log()) {
                return Err(invalid(BAD_BUNDLE));
            }
            Some(bundle)
        }
    };
    let share = match rest {
        [0] => None,
        [1, share @ ..] => {
            let refused = || invalid(BAD_SHARE);
            let (set, share) = share.split_first_chunk::<4>().ok_or_else(refused)?;
            let ([threshold, x], sealed) = share.split_first_chunk::<2>().ok_or_else(refused)?;
            let sealed: &[u8; SEALED] = sealed.try_into().map_err(|_| refused())?;
            let set = u32::from_be_bytes(*set);
            let numbers = (log.root_seq(), set, *threshold, *x);
            let y =
                unseal(sealed, key, &header(numbers, helper, session)).map_err(|_| refused())?;
            Some(Share::new(set, *threshold, *x, y).map_err(|_| refused())?)
        }
        [] => return Err(invalid(CUT_SHORT)),
        _ => return Err(invalid(TRAILING)),
    };
    Ok(RecoveryKit {
        helper,
        proof,
        list,
        bundle,
        relays: None,
        share,
    })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use zeroize::Zeroizing;

    use super::{
        BAD_BUNDLE, BAD_LIST, BAD_SHARE, CUT_SHORT, FOREIGN_PROOF, MAX_KIT, NOT_A_PROOF, TRAILING,
        encode, open,
    };
    use crate::{device_proof::testing::proof_for, error::Error, id::NodeId, shamir::Share};

    const SESSION: [u8; 32] = [5; 32];

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn id(seed: u8) -> NodeId {
        NodeId::from_bytes(key(seed).verifying_key().as_bytes()).unwrap()
    }

    fn share() -> Share {
        Share::new(4, 3, 2, Zeroizing::new([9; 32])).unwrap()
    }

    fn kit(share: Option<&Share>) -> Vec<u8> {
        encode(&proof_for(id(1)), &[], &[], share, id(2), &SESSION).unwrap()
    }

    fn refused(bytes: &[u8], reason: &str) {
        match open(bytes, id(1), &key(2), &SESSION) {
            Err(Error::InvalidRecovery(found)) => assert_eq!(found, reason),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_kit_survives_its_bytes_and_its_debug_form_hides_the_share() {
        let plain = open(&kit(None), id(1), &key(2), &SESSION).unwrap();
        assert_eq!((plain.helper(), plain.root_seq()), (id(1), 0));
        assert!(!plain.has_share() && plain.list.is_none() && plain.bundle.is_none());

        let bytes = kit(Some(&share()));
        assert!(bytes.len() <= MAX_KIT);
        assert!(!bytes.windows(8).any(|window| window == [9; 8]));
        let opened = open(&bytes, id(1), &key(2), &SESSION).unwrap();
        let found = opened.share.as_ref().unwrap();
        assert_eq!(
            (found.set(), found.threshold(), found.x(), found.y()),
            (4, 3, 2, &[9; 32])
        );
        let shown = format!("{opened:?}");
        assert!(shown.contains("has_share: true"));
        assert!(!shown.contains("9, 9"));
    }

    #[test]
    fn a_share_opens_only_for_its_node_its_session_and_its_numbers() {
        let bytes = kit(Some(&share()));
        let end = bytes.len();

        assert!(matches!(
            open(&bytes, id(1), &key(3), &SESSION),
            Err(Error::InvalidRecovery(BAD_SHARE))
        ));
        assert!(matches!(
            open(&bytes, id(1), &key(2), &[6; 32]),
            Err(Error::InvalidRecovery(BAD_SHARE))
        ));
        for place in [end - 86, end - 82, end - 81, end - 80, end - 1] {
            let mut changed = bytes.clone();
            changed[place] ^= 1;
            refused(&changed, BAD_SHARE);
        }
        refused(&bytes[..end - 1], BAD_SHARE);
        refused(&[&bytes[..], &[0]].concat(), BAD_SHARE);
    }

    #[test]
    fn a_kit_that_is_not_well_formed_is_refused() {
        let bytes = kit(None);
        let end = bytes.len();

        refused(&[], CUT_SHORT);
        refused(&bytes[..3], CUT_SHORT);
        refused(&bytes[..end - 1], CUT_SHORT);
        refused(&[&bytes[..], &[0]].concat(), TRAILING);
        refused(&[&bytes[..end - 1], &[2]].concat(), TRAILING);
        let mut broken = bytes.clone();
        broken[10] ^= 1;
        refused(&broken, NOT_A_PROOF);
        assert!(matches!(
            open(&bytes, id(4), &key(2), &SESSION),
            Err(Error::InvalidRecovery(FOREIGN_PROOF))
        ));

        let proof = proof_for(id(1));
        let with_list = encode(&proof, &[1, 2, 3], &[], None, id(2), &SESSION).unwrap();
        refused(&with_list, BAD_LIST);
        let with_bundle = encode(&proof, &[], &[1, 2, 3], None, id(2), &SESSION).unwrap();
        refused(&with_bundle, BAD_BUNDLE);
    }
}
