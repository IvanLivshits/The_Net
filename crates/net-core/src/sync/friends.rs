use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc, time::Duration};

use iroh::{
    SecretKey,
    endpoint::{Connection, ReadExactError, RecvStream, SendStream},
};

use super::{CLOSED, Outcome, Syncer, TIMED_OUT};
use crate::{
    device_proof::DeviceProof,
    error::{Error, Result},
    event::NetEvent,
    friend::{
        Friend, FriendName,
        book::{Change, MAX_FRIENDS},
        record::{DIGEST_LENGTH, Digest, FriendRecord, MAX_RECORD},
    },
    hello::friend::now,
    id::NodeId,
    person::PersonId,
    ping::PEER_TIMEOUT,
    service::{CLOSED_STREAM, FRIENDS},
};

pub(crate) const MALFORMED: &str = "the list of friends of the peer is not well formed";
pub(crate) const TOO_MANY: &str = "the peer sent more friends than a person can have";
pub(crate) const NOT_CHECKED: &str = "the friends of the peer could not be checked";

const VERSION: u8 = 0x01;
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) fn root_frame(root: &[u8; 32]) -> Vec<u8> {
    [&[VERSION][..], root].concat()
}

pub(crate) fn digests_frame(digests: &[Digest]) -> Outcome<Vec<u8>> {
    let count = u16::try_from(digests.len()).map_err(|_| TOO_MANY)?;
    let mut bytes = count.to_be_bytes().to_vec();
    for digest in digests {
        bytes.extend_from_slice(&digest.to_bytes());
    }
    Ok(bytes)
}

pub(crate) fn records_frame(records: &[FriendRecord]) -> Outcome<Vec<u8>> {
    let count = u16::try_from(records.len()).map_err(|_| TOO_MANY)?;
    let mut bytes = count.to_be_bytes().to_vec();
    for record in records {
        let record = record.to_bytes()?;
        let length = u32::try_from(record.len()).map_err(|_| MALFORMED)?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&record);
    }
    Ok(bytes)
}

pub(crate) fn news(mine: &[Digest], theirs: &[Digest]) -> Vec<[u8; 32]> {
    let theirs: HashMap<[u8; 32], &Digest> = theirs
        .iter()
        .map(|digest| (digest.friend, digest))
        .collect();
    mine.iter()
        .filter(|digest| {
            theirs
                .get(&digest.friend)
                .is_none_or(|other| digest.has_news_for(other))
        })
        .map(|digest| digest.friend)
        .collect()
}

async fn array<const N: usize>(recv: &mut RecvStream) -> Outcome<[u8; N]> {
    let mut bytes = [0u8; N];
    recv.read_exact(&mut bytes)
        .await
        .map_err(|error| match error {
            ReadExactError::FinishedEarly(_) => MALFORMED,
            ReadExactError::ReadError(_) => CLOSED,
        })?;
    Ok(bytes)
}

async fn count(recv: &mut RecvStream) -> Outcome<usize> {
    let count = usize::from(u16::from_be_bytes(array(recv).await?));
    match count > MAX_FRIENDS {
        true => Err(TOO_MANY),
        false => Ok(count),
    }
}

async fn root(recv: &mut RecvStream) -> Outcome<[u8; 32]> {
    let [version] = array(recv).await?;
    if version != VERSION {
        return Err(MALFORMED);
    }
    array(recv).await
}

async fn digests(recv: &mut RecvStream) -> Outcome<Vec<Digest>> {
    let count = count(recv).await?;
    let mut digests = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes: [u8; DIGEST_LENGTH] = array(recv).await?;
        digests.push(Digest::from_bytes(&bytes).ok_or(MALFORMED)?);
    }
    Ok(digests)
}

async fn record(recv: &mut RecvStream) -> Outcome<Vec<u8>> {
    let length = usize::try_from(u32::from_be_bytes(array(recv).await?));
    let length = length.ok().filter(|length| *length <= MAX_RECORD);
    let mut bytes = vec![0u8; length.ok_or(MALFORMED)?];
    recv.read_exact(&mut bytes).await.map_err(|_| CLOSED)?;
    Ok(bytes)
}

#[derive(Default)]
struct Taken {
    changed: Vec<(PersonId, Change)>,
    refused: Option<&'static str>,
}

async fn write(send: &mut SendStream, bytes: &[u8]) -> Outcome<()> {
    send.write_all(bytes).await.map_err(|_| CLOSED)
}

impl Syncer {
    pub(crate) fn offer_friends(
        self: Arc<Self>,
        conn: Connection,
        peer: NodeId,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            if self.own.person().is_none() {
                return;
            }
            let opened = tokio::time::timeout(PEER_TIMEOUT, conn.open_bi()).await;
            let outcome = match opened {
                Ok(Ok((send, recv))) => self.exchange_friends(send, recv, peer, true).await,
                Ok(Err(_)) => Err(CLOSED),
                Err(_) => Err(TIMED_OUT),
            };
            self.report_friends(peer, outcome);
        })
    }

    pub(crate) async fn answer_friends(
        self: &Arc<Self>,
        send: SendStream,
        recv: RecvStream,
        peer: NodeId,
    ) {
        let outcome = self.exchange_friends(send, recv, peer, false).await;
        self.report_friends(peer, outcome);
    }

    fn report_friends(&self, peer: NodeId, outcome: Outcome<()>) {
        if let Err(reason) = outcome {
            let _ = self
                .events
                .send(NetEvent::FriendSyncFailed { peer, reason });
        }
    }

    async fn exchange_friends(
        self: &Arc<Self>,
        mut send: SendStream,
        mut recv: RecvStream,
        peer: NodeId,
        opener: bool,
    ) -> Outcome<()> {
        let mut taken = Taken::default();
        let talking = self.talk_friends(&mut send, &mut recv, opener, &mut taken);
        let talked = tokio::time::timeout(EXCHANGE_TIMEOUT, talking).await;
        if !matches!(talked, Ok(Ok(()))) {
            let _ = send.reset(CLOSED_STREAM.into());
            let _ = recv.stop(CLOSED_STREAM.into());
        }
        if !taken.changed.is_empty() {
            self.friends_changed(&taken.changed, Some(peer));
        }
        match (talked, taken.refused) {
            (Err(_), _) => Err(TIMED_OUT),
            (Ok(Err(reason)), _) | (Ok(Ok(())), Some(reason)) => Err(reason),
            (Ok(Ok(())), None) => Ok(()),
        }
    }

    async fn talk_friends(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        opener: bool,
        taken: &mut Taken,
    ) -> Outcome<()> {
        let mine = self.friends.root();
        let theirs = if opener {
            write(send, &[&[FRIENDS][..], &root_frame(&mine)].concat()).await?;
            root(recv).await?
        } else {
            let theirs = root(recv).await?;
            write(send, &root_frame(&mine)).await?;
            theirs
        };
        if theirs == mine {
            return send.finish().map_err(|_| CLOSED);
        }

        let held = self.friends.digests();
        if opener {
            write(send, &digests_frame(&held)?).await?;
            let theirs = digests(recv).await?;
            write(send, &self.records_for(&held, &theirs)?).await?;
            send.finish().map_err(|_| CLOSED)?;
            self.take_friends(recv, taken).await
        } else {
            let theirs = digests(recv).await?;
            write(send, &digests_frame(&held)?).await?;
            self.take_friends(recv, taken).await?;
            write(send, &self.records_for(&held, &theirs)?).await?;
            send.finish().map_err(|_| CLOSED)
        }
    }

    fn records_for(&self, mine: &[Digest], theirs: &[Digest]) -> Outcome<Vec<u8>> {
        let records: Vec<FriendRecord> = news(mine, theirs)
            .iter()
            .filter_map(|friend| self.friends.record(friend))
            .collect();
        records_frame(&records)
    }

    async fn take_friends(&self, recv: &mut RecvStream, taken: &mut Taken) -> Outcome<()> {
        let count = count(recv).await?;
        if count == 0 {
            return Ok(());
        }
        let proof = self.own.proof().ok_or(NOT_CHECKED)?;
        for _ in 0..count {
            let bytes = record(recv).await?;
            let (friends, proof) = (self.friends.clone(), proof.clone());
            let taking = tokio::task::spawn_blocking(move || {
                let record = FriendRecord::from_bytes(&bytes)?;
                let friend = record.entry.friend();
                let change = friends.take(record, proof.log())?;
                Ok::<_, &'static str>((friend, change))
            });
            match taking.await.map_err(|_| NOT_CHECKED)? {
                Ok((friend, change)) if change.is_change() => taken.changed.push((friend, change)),
                Ok(_) => {}
                Err(reason) => taken.refused = Some(reason),
            }
        }
        Ok(())
    }

    pub(crate) fn friends_changed(
        self: &Arc<Self>,
        changed: &[(PersonId, Change)],
        from: Option<NodeId>,
    ) {
        for (friend, _) in changed {
            let state = self.friends.state_of(*friend);
            self.registry.close_friend(*friend, |node| {
                state.as_ref().is_some_and(|state| !state.revokes(node))
            });
        }
        if changed.iter().any(|(_, change)| *change == Change::Entry) {
            let _ = self.events.send(NetEvent::FriendsChanged { from });
        }
        for (peer, conn) in self.registry.connections() {
            if Some(peer) != from {
                tokio::spawn(self.clone().offer_friends(conn, peer));
            }
        }
    }

    pub(crate) async fn watch_friends(self: Arc<Self>) {
        loop {
            self.friends.news().await;
            self.friends_changed(&[], None);
        }
    }

    pub(crate) fn befriend(
        self: &Arc<Self>,
        secret: &SecretKey,
        theirs: &DeviceProof,
        name: FriendName,
    ) -> Result<Friend> {
        let own = self.own.proof().ok_or(Error::FriendsNeedProof)?;
        let friend = self.friends.add(secret, &own, theirs, name, now())?;
        self.friends_changed(&[(friend.person(), Change::Entry)], None);
        Ok(friend)
    }

    pub(crate) fn unfriend(self: &Arc<Self>, secret: &SecretKey, friend: PersonId) -> Result<()> {
        let own = self.own.proof().ok_or(Error::FriendsNeedProof)?;
        self.friends.remove(secret, &own, friend, now())?;
        self.friends_changed(&[(friend, Change::Entry)], None);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::{digests_frame, news, records_frame, root_frame};
    use crate::{
        device_proof::testing::proof_of,
        friend::{
            FriendEntry,
            book::FriendBook,
            record::{DIGEST_LENGTH, FriendRecord, State},
        },
        id::NodeId,
        person::PersonId,
    };

    const GOLDEN_ROOT_OF_NO_FRIENDS: &str =
        "017ad6418c5e5731e8dcd5f1123aeb399ebdf28b4cf0cc891322ab95fcd214a5f7";
    const GOLDEN_DIGESTS_START: &str = concat!(
        "00022222222222222222222222222222222222222222222222222222222222222222",
        "43e45261f6ffb2360000000101ffffffff00000000000000000000000000000000",
    );

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn secret() -> SecretKey {
        SecretKey::from_bytes(&[10; 32])
    }

    fn own() -> crate::device_proof::DeviceProof {
        proof_of(1, NodeId::new(secret().public()))
    }

    fn removed(friend: u8, version: u32) -> FriendRecord {
        let own = own();
        let friend = PersonId::from_bytes([friend; 32]);
        FriendRecord {
            entry: FriendEntry::sign(&secret(), own.log().person_id(), friend, version, None, 7)
                .unwrap(),
            signer: own.cert().clone(),
            state: None,
        }
    }

    fn added(version: u32) -> FriendRecord {
        let own = own();
        let theirs = proof_of(5, NodeId::new(SecretKey::from_bytes(&[11; 32]).public()));
        let mut state = State::new(theirs.log().clone());
        state.see(theirs.cert().clone(), 7);
        FriendRecord {
            entry: FriendEntry::sign(
                &secret(),
                own.log().person_id(),
                theirs.log().person_id(),
                version,
                Some("Bob".parse().unwrap()),
                7,
            )
            .unwrap(),
            signer: own.cert().clone(),
            state: Some(state),
        }
    }

    #[test]
    fn the_frames_of_the_exchange_are_pinned() {
        let book = FriendBook::default();
        let digests = [removed(0x22, 1).digest(), removed(0x33, 2).digest()];
        let records = [removed(0x22, 1), removed(0x33, 2)];

        let root = root_frame(&book.root());
        let listed = digests_frame(&digests).unwrap();
        let sent = records_frame(&records).unwrap();

        assert_eq!(hex(&root), GOLDEN_ROOT_OF_NO_FRIENDS);
        assert_eq!(root.len(), 33);
        assert_eq!(listed.len(), 2 + 2 * DIGEST_LENGTH);
        assert_eq!(hex(&listed[..67]), GOLDEN_DIGESTS_START);
        let first = records[0].to_bytes().unwrap();
        let second = records[1].to_bytes().unwrap();
        let length = |bytes: &[u8]| u32::try_from(bytes.len()).unwrap().to_be_bytes();
        assert_eq!(
            sent,
            [
                &[0, 2][..],
                &length(&first),
                &first,
                &length(&second),
                &second
            ]
            .concat()
        );
        assert_eq!(digests_frame(&[]).unwrap(), [0, 0]);
        assert_eq!(records_frame(&[]).unwrap(), [0, 0]);
    }

    #[test]
    fn two_devices_in_step_exchange_34_and_33_bytes_with_1024_friends() {
        let (one, other) = (FriendBook::default(), FriendBook::default());
        let own = own();
        for index in 0..1024u32 {
            let mut friend = [0xEE; 32];
            friend[..4].copy_from_slice(&index.to_be_bytes());
            let record = FriendRecord {
                entry: FriendEntry::sign(
                    &secret(),
                    own.log().person_id(),
                    PersonId::from_bytes(friend),
                    1,
                    None,
                    7,
                )
                .unwrap(),
                signer: own.cert().clone(),
                state: None,
            };
            one.take(record.clone(), own.log()).unwrap();
            other.take(record, own.log()).unwrap();
        }

        assert_eq!(one.root(), other.root());
        assert_eq!(1 + root_frame(&one.root()).len(), 34);
        assert_eq!(root_frame(&other.root()).len(), 33);
        assert_eq!(digests_frame(&one.digests()).unwrap().len(), 66_562);
        assert!(news(&one.digests(), &other.digests()).is_empty());
    }

    #[test]
    fn a_device_sends_only_the_friends_that_the_other_lacks_or_holds_older() {
        let (ahead, behind) = (FriendBook::default(), FriendBook::default());
        let own = own();
        for record in [removed(0x22, 1), removed(0x33, 2), added(1)] {
            ahead.take(record, own.log()).unwrap();
        }
        for record in [removed(0x22, 1), removed(0x33, 1), removed(0x44, 1)] {
            behind.take(record, own.log()).unwrap();
        }
        let bob = *added(1).entry.friend().as_bytes();

        let mut to_behind = news(&ahead.digests(), &behind.digests());
        to_behind.sort();
        let to_ahead = news(&behind.digests(), &ahead.digests());

        let mut wanted = vec![[0x33; 32], bob];
        wanted.sort();
        assert_eq!(to_behind, wanted);
        assert_eq!(to_ahead, [[0x44; 32]]);
        assert_ne!(ahead.root(), behind.root());
    }
}
