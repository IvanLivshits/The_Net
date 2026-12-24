use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc, time::Duration};

use iroh::{
    SecretKey,
    endpoint::{Connection, ReadExactError, RecvStream, SendStream},
};

use super::{CLOSED, Outcome, Syncer, TIMED_OUT};
use crate::{
    device_cert::DeviceCert,
    device_proof::DeviceProof,
    error::{Error, Result},
    event::NetEvent,
    friend::{
        Friend, FriendName,
        book::{Change, MAX_RECORDS},
        record::{DIGEST_LENGTH, Digest, FriendRecord, MAX_RECORD},
        signers::MAX_CERT,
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

pub(crate) fn certs_frame(certs: &[DeviceCert]) -> Outcome<Vec<u8>> {
    let count = u16::try_from(certs.len()).map_err(|_| TOO_MANY)?;
    let mut bytes = count.to_be_bytes().to_vec();
    for cert in certs {
        cert.write_framed(&mut bytes);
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
    match count > MAX_RECORDS {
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

async fn cert(recv: &mut RecvStream) -> Outcome<Vec<u8>> {
    let length = usize::from(u16::from_be_bytes(array(recv).await?));
    if length > MAX_CERT {
        return Err(MALFORMED);
    }
    let mut bytes = vec![0u8; length];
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
        let trusted = self.registry.has_full_role(&peer);
        let talking = self.talk_friends(&mut send, &mut recv, opener, (trusted, &mut taken));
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
        (trusted, taken): (bool, &mut Taken),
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
            self.take_friends(recv, trusted, taken).await
        } else {
            let theirs = digests(recv).await?;
            write(send, &digests_frame(&held)?).await?;
            self.take_friends(recv, trusted, taken).await?;
            write(send, &self.records_for(&held, &theirs)?).await?;
            send.finish().map_err(|_| CLOSED)
        }
    }

    fn records_for(&self, mine: &[Digest], theirs: &[Digest]) -> Outcome<Vec<u8>> {
        let friends = news(mine, theirs);
        let records: Vec<FriendRecord> = friends
            .iter()
            .filter_map(|friend| self.friends.record(friend))
            .collect();
        let certs = certs_frame(&self.friends.signers_of(&friends))?;
        Ok([certs, records_frame(&records)?].concat())
    }

    async fn take_signers(&self, recv: &mut RecvStream, own: &Arc<DeviceProof>) -> Outcome<()> {
        for _ in 0..count(recv).await? {
            let bytes = cert(recv).await?;
            let (friends, own) = (self.friends.clone(), own.clone());
            let learning = tokio::task::spawn_blocking(move || {
                let cert = DeviceCert::from_canonical_bytes(&bytes).map_err(|_| MALFORMED)?;
                friends.learn(cert, own.log())
            });
            learning.await.map_err(|_| NOT_CHECKED)??;
        }
        Ok(())
    }

    async fn take_friends(
        &self,
        recv: &mut RecvStream,
        trusted: bool,
        taken: &mut Taken,
    ) -> Outcome<()> {
        let proof = self.own.proof().ok_or(NOT_CHECKED)?;
        self.take_signers(recv, &proof).await?;
        for _ in 0..count(recv).await? {
            let bytes = record(recv).await?;
            let (friends, proof) = (self.friends.clone(), proof.clone());
            let taking = tokio::task::spawn_blocking(move || {
                let record = FriendRecord::from_bytes(&bytes)?;
                let friend = record.entry.friend();
                let change = friends.take(record, proof.log(), trusted)?;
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

    use super::{certs_frame, digests_frame, news, records_frame, root_frame};
    use crate::{
        device_proof::testing::proof_of,
        friend::{
            FriendEntry,
            book::{FriendBook, MAX_RECORDS},
            record::{DIGEST_LENGTH, FriendRecord, State},
        },
        id::NodeId,
        person::PersonId,
        rotation::Tip,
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

    fn book() -> FriendBook {
        let book = FriendBook::default();
        book.learn(own().cert().clone(), own().log()).unwrap();
        book
    }

    fn removed_of(friend: [u8; 32], version: u32) -> FriendRecord {
        let (own, friend) = (own(), PersonId::from_bytes(friend));
        FriendRecord {
            entry: FriendEntry::sign(&secret(), own.log().person_id(), friend, version, None, 7)
                .unwrap(),
            state: None,
        }
    }

    fn removed(friend: u8, version: u32) -> FriendRecord {
        removed_of([friend; 32], version)
    }

    fn added(version: u32) -> FriendRecord {
        let own = own();
        let theirs = proof_of(5, NodeId::new(SecretKey::from_bytes(&[11; 32]).public()));
        let mut state = State::new(&Tip::of(theirs.log()));
        state.see(theirs.cert().node(), 7);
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
            state: Some(state),
        }
    }

    #[test]
    fn the_frames_of_the_exchange_are_pinned() {
        let book = FriendBook::default();
        let digests = [removed(0x22, 1).digest(), removed(0x33, 2).digest()];
        let records = [removed(0x22, 1), removed(0x33, 2)];
        let cert = own().cert().clone();

        let root = root_frame(&book.root());
        let listed = digests_frame(&digests).unwrap();
        let sent = records_frame(&records).unwrap();
        let signers = certs_frame(std::slice::from_ref(&cert)).unwrap();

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
        let cert = cert.to_canonical_bytes();
        let framed = u16::try_from(cert.len()).unwrap().to_be_bytes();
        assert_eq!(signers, [&[0, 1][..], &framed, &cert].concat());
        assert_eq!(digests_frame(&[]).unwrap(), [0, 0]);
        assert_eq!(records_frame(&[]).unwrap(), [0, 0]);
        assert_eq!(certs_frame(&[]).unwrap(), [0, 0]);
    }

    #[test]
    fn two_devices_in_step_exchange_34_and_33_bytes() {
        let (one, other) = (book(), book());
        for record in [removed(0x22, 1), removed(0x33, 2), added(1)] {
            one.take(record.clone(), own().log(), true).unwrap();
            other.take(record, own().log(), true).unwrap();
        }

        assert_eq!(one.root(), other.root());
        assert_ne!(one.root(), book().root());
        assert_eq!(1 + root_frame(&one.root()).len(), 34);
        assert_eq!(root_frame(&other.root()).len(), 33);
        assert!(news(&one.digests(), &other.digests()).is_empty());
    }

    #[test]
    fn the_digests_of_8192_records_take_532_482_bytes_and_one_more_is_too_many() {
        let one = added(1).digest();

        assert_eq!(MAX_RECORDS, 8192);
        assert_eq!(
            digests_frame(&vec![one; MAX_RECORDS]).unwrap().len(),
            532_482
        );
        assert!(digests_frame(&vec![one; 65_536]).is_err());
    }

    #[test]
    fn a_device_that_starts_with_no_friends_gets_one_certificate_and_small_records() {
        let (full, empty) = (book(), book());
        full.take(added(1), own().log(), true).unwrap();
        full.take(removed(0x33, 2), own().log(), true).unwrap();

        let friends = news(&full.digests(), &empty.digests());
        let records: Vec<FriendRecord> = friends
            .iter()
            .filter_map(|friend| full.record(friend))
            .collect();
        let certs = certs_frame(&full.signers_of(&friends)).unwrap();
        let sent = records_frame(&records).unwrap();

        assert_eq!(certs.len(), 2 + 2 + own().cert().to_canonical_bytes().len());
        assert_eq!(sent.len(), 2 + (4 + 270) + (4 + 180));
    }

    #[test]
    fn a_device_sends_only_the_friends_that_the_other_lacks_or_holds_older() {
        let (ahead, behind) = (book(), book());
        let own = own();
        for record in [removed(0x22, 1), removed(0x33, 2), added(1)] {
            ahead.take(record, own.log(), true).unwrap();
        }
        for record in [removed(0x22, 1), removed(0x33, 1), removed(0x44, 1)] {
            behind.take(record, own.log(), true).unwrap();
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
