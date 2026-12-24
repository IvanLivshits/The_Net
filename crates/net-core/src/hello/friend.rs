use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use iroh::endpoint::RecvStream;

use super::{
    Admitted, Head, Hello, MALFORMED, MAX_CERT, NOT_CHECKED, Outcome, Refusal, Streams, TOO_LARGE,
    array, cert_frame, cut_short, end, finish, part, records, records_frame, write,
};
use crate::{
    access::FriendLevel, device_proof::DeviceProof, event::Direction, friend::book::NOT_A_FRIEND,
    peer::Peer, revocation,
};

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
        let held_seq = held.log.root_seq();
        write(
            &mut streams.send,
            &known_frame(held_seq, held.list_version()),
        )
        .await?;
        let their_seq = u32::from_be_bytes(array(&mut streams.recv).await?);
        let their_list = u64::from_be_bytes(array(&mut streams.recv).await?);

        let newer = self
            .registry
            .list()
            .filter(|list| list.version() > their_list)
            .map(|list| list.to_canonical_bytes())
            .unwrap_or_default();
        let given = [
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
        let records = records(&mut streams.recv, missing).await?;
        let cert = part(&mut streams.recv, MAX_CERT, TOO_LARGE).await?;
        let list = list(&mut streams.recv).await?;
        end(&mut streams.recv).await?;

        let (friends, remote) = (self.friends.clone(), streams.remote);
        let shown = tokio::task::spawn_blocking(move || {
            friends.meet(
                theirs.person,
                records,
                &cert,
                &list,
                remote,
                theirs.tip,
                now(),
            )
        })
        .await
        .map_err(|_| NOT_CHECKED)?
        .map_err(rejected)?;
        if streams.direction == Direction::Incoming {
            write(&mut streams.send, &given).await?;
            finish(&mut streams.send)?;
        }
        let peer = Peer::friend(remote, shown, level);
        let entry = self.admitted(&streams, &peer)?;
        Ok((peer, entry))
    }
}

#[cfg(test)]
mod tests {
    use super::{known_frame, list_frame};

    #[test]
    fn the_frames_of_the_hello_of_a_friend_are_pinned() {
        assert_eq!(
            known_frame(0x0102_0304, 0x1112_1314_1516_1718),
            [1, 2, 3, 4, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
        );
        assert_eq!(list_frame(&[]).unwrap(), [0, 0, 0, 0]);
        assert_eq!(list_frame(&[9, 8, 7]).unwrap(), [0, 0, 0, 3, 9, 8, 7]);
    }
}
