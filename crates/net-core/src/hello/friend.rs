use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use iroh::endpoint::RecvStream;

use super::{
    Admitted, Head, Hello, MALFORMED, MAX_CERT, MAX_RECORD, NOT_CHECKED, NOT_RECORDS, Outcome,
    RECORD_TOO_LARGE, Refusal, Streams, TOO_LARGE, array, cert_frame, cut_short, end, finish, part,
    records, records_frame, write,
};
use crate::{
    access::FriendLevel,
    device_proof::DeviceProof,
    event::Direction,
    friend::book::{NOT_A_FRIEND, Shown},
    peer::Peer,
    person::InceptionRecord,
    revocation,
    rotation::{RotationRecord, TipRecord},
};

const NO_TIP_RECORD: u8 = 0x00;
const INCEPTION: u8 = 0x01;
const ROTATION: u8 = 0x02;

pub(crate) const FRIEND_BEHIND: &str =
    "the device of the friend has an older key log than this node holds";

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub(crate) fn known_frame(root_seq: u32, list: u64) -> Vec<u8> {
    [&root_seq.to_be_bytes()[..], &list.to_be_bytes()].concat()
}

pub(crate) fn list_frame(list: &[u8]) -> Outcome<Vec<u8>> {
    let length = u32::try_from(list.len()).map_err(|_| MALFORMED)?;
    Ok([&length.to_be_bytes()[..], list].concat())
}

async fn list(recv: &mut RecvStream) -> Outcome<Vec<u8>> {
    let length = u32::from_be_bytes(array(recv).await?);
    if u64::from(length) > revocation::MAX_BYTES {
        return Err(MALFORMED);
    }
    let mut bytes = vec![0u8; usize::try_from(length).map_err(|_| MALFORMED)?];
    recv.read_exact(&mut bytes).await.map_err(cut_short)?;
    Ok(bytes)
}

pub(crate) fn tip_frame(record: Option<&TipRecord>) -> Outcome<Vec<u8>> {
    let (kind, record) = match record {
        None => return Ok(vec![NO_TIP_RECORD]),
        Some(TipRecord::Inception(record)) => (INCEPTION, record.to_canonical_bytes()),
        Some(TipRecord::Rotation(record)) => (ROTATION, record.to_canonical_bytes()),
    };
    let length = u16::try_from(record.len()).map_err(|_| MALFORMED)?;
    Ok([&[kind][..], &length.to_be_bytes(), &record].concat())
}

async fn tip(recv: &mut RecvStream) -> Outcome<Option<TipRecord>> {
    let [kind] = array(recv).await?;
    if kind == NO_TIP_RECORD {
        return Ok(None);
    }
    let bytes = part(recv, MAX_RECORD, RECORD_TOO_LARGE).await?;
    let record = match kind {
        INCEPTION => InceptionRecord::from_canonical_bytes(&bytes).map(TipRecord::Inception),
        ROTATION => RotationRecord::from_canonical_bytes(&bytes).map(TipRecord::Rotation),
        _ => return Err(MALFORMED),
    };
    record.map(Some).map_err(|_| NOT_RECORDS)
}

impl Hello {
    pub(super) async fn meet(
        &self,
        mut streams: Streams<'_>,
        proof: &Arc<DeviceProof>,
        theirs: Head,
        level: FriendLevel,
    ) -> Result<Admitted, Refusal> {
        let rejected = |reason| Refusal::Rejected {
            person: Some(theirs.person),
            reason,
        };
        let held = self
            .friends
            .state_of(theirs.person)
            .ok_or(rejected(NOT_A_FRIEND))?;
        let (held_seq, held_list) = held.known(theirs.root_seq);
        write(&mut streams.send, &known_frame(held_seq, held_list)).await?;
        let their_seq = u32::from_be_bytes(array(&mut streams.recv).await?);
        let their_list = u64::from_be_bytes(array(&mut streams.recv).await?);

        let newer = self
            .registry
            .list()
            .filter(|list| list.version() > their_list)
            .map(|list| list.to_canonical_bytes())
            .unwrap_or_default();
        let given = [
            tip_frame(proof.log().tip_record(their_seq).as_ref())?,
            records_frame(proof.log().after(their_seq))?,
            cert_frame(proof.cert()),
            list_frame(&newer)?,
        ]
        .concat();
        if streams.direction == Direction::Outgoing {
            write(&mut streams.send, &given).await?;
            finish(&mut streams.send)?;
        }

        let missing = theirs
            .root_seq
            .checked_sub(held_seq)
            .ok_or(rejected(FRIEND_BEHIND))?;
        let shown = Shown {
            tip: tip(&mut streams.recv).await?,
            records: records(&mut streams.recv, missing).await?,
            cert: part(&mut streams.recv, MAX_CERT, TOO_LARGE).await?,
            list: list(&mut streams.recv).await?,
            head: theirs.tip,
        };
        end(&mut streams.recv).await?;

        let (friends, remote) = (self.friends.clone(), streams.remote);
        tokio::task::spawn_blocking(move || friends.meet(theirs.person, shown, remote, now()))
            .await
            .map_err(|_| NOT_CHECKED)?
            .map_err(rejected)?;
        if streams.direction == Direction::Incoming {
            write(&mut streams.send, &given).await?;
            finish(&mut streams.send)?;
        }
        let peer = Peer::friend(remote, theirs.person, level);
        let entry = self.admitted(&streams, &peer)?;
        Ok((peer, entry))
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::{INCEPTION, ROTATION, known_frame, list_frame, tip_frame};
    use crate::{
        device_cert::{DeviceCert, DeviceRole},
        device_proof::{
            DeviceProof,
            testing::{ROTATED, proof_with},
        },
        hello::{cert_frame, records_frame},
        id::NodeId,
        person::InceptionRecord,
        root::RootKey,
        rotation::{KeyLog, TipRecord},
    };

    fn node() -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[11; 32]).public())
    }

    #[test]
    fn the_frames_of_the_hello_of_a_friend_are_pinned() {
        let log = proof_with(5, &[ROTATED], node()).log().clone();
        let inception = log.tip_record(0).unwrap();
        let rotation = log.tip_record(1).unwrap();
        let bytes = |record: &TipRecord| match record {
            TipRecord::Inception(record) => record.to_canonical_bytes(),
            TipRecord::Rotation(record) => record.to_canonical_bytes(),
        };
        let framed = |kind: u8, record: &TipRecord| {
            let length = u16::try_from(bytes(record).len()).unwrap().to_be_bytes();
            [&[kind][..], &length, &bytes(record)].concat()
        };

        assert_eq!(
            known_frame(0x0102_0304, 0x1112_1314_1516_1718),
            [1, 2, 3, 4, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
        );
        assert_eq!(list_frame(&[]).unwrap(), [0, 0, 0, 0]);
        assert_eq!(list_frame(&[9, 8, 7]).unwrap(), [0, 0, 0, 3, 9, 8, 7]);
        assert_eq!(tip_frame(None).unwrap(), [0]);
        assert_eq!(
            tip_frame(Some(&inception)).unwrap(),
            framed(INCEPTION, &inception)
        );
        assert_eq!(
            tip_frame(Some(&rotation)).unwrap(),
            framed(ROTATION, &rotation)
        );
        assert_eq!(log.tip_record(2), None);
    }

    fn hybrid(seed: u8) -> RootKey {
        RootKey::from_seeds([seed; 32], [seed.wrapping_add(1); 32])
    }

    fn hybrid_proof(rotations: u8) -> DeviceProof {
        let (mut signer, mut next) = (hybrid(1), hybrid(3));
        let mut log = KeyLog::from(InceptionRecord::new(&signer.public(), &next.public()));
        for seed in 0..rotations {
            let following = hybrid(50 + 2 * seed);
            log = log.rotate_to(&next, &following.public()).unwrap();
            (signer, next) = (next, following);
        }
        let name = "laptop".parse().unwrap();
        let cert = DeviceCert::issue(&signer, &log, node(), DeviceRole::Full, name, 7).unwrap();
        DeviceProof::new(log, cert)
    }

    fn shown(proof: &DeviceProof, held: u32) -> usize {
        [
            tip_frame(proof.log().tip_record(held).as_ref()).unwrap(),
            records_frame(proof.log().after(held)).unwrap(),
            cert_frame(proof.cert()),
            list_frame(&[]).unwrap(),
        ]
        .concat()
        .len()
    }

    #[test]
    fn a_device_shows_a_friend_5493_bytes_in_a_hello_and_8937_after_a_rotation() {
        let (never_rotated, rotated) = (hybrid_proof(0), hybrid_proof(1));
        let sizes = [
            never_rotated.cert().to_canonical_bytes().len(),
            shown(&never_rotated, 0),
            shown(&rotated, 1),
            shown(&rotated, 0),
        ];

        assert_eq!(sizes, [3462, 5493, 8937, 10_960]);
    }

    #[test]
    fn the_first_hello_with_a_friend_on_trust_shows_the_key_log_from_its_first_record() {
        let sizes = [0, 1, 16].map(|rotations| shown(&hybrid_proof(rotations), 0));

        assert_eq!(sizes, [5493, 10_960, 92_965]);
    }
}
