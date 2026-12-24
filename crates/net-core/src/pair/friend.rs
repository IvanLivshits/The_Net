use std::{sync::Arc, time::Duration};

use iroh::{
    Endpoint,
    endpoint::{Connection, SendStream},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};

use super::{
    Asked, Asking, BAD_REQUEST, Done, Held, LIFETIME, MAX_DEVICE_PROOF, PROOF_LENGTH, PairCode,
    PairFailure, Pairing, REFUSED, Role, Task, VERSION, connect, pair_proof, refusal, write,
};
use crate::{
    device_cert::DeviceRole,
    device_proof::DeviceProof,
    domain::{FRIEND_CODE, hash},
    error::{Error, Result},
    friend::{Friend, FriendName},
    hello,
    id::NodeId,
    invite::{Invite, SECRET_LENGTH},
    person::PersonId,
    ping::PEER_TIMEOUT,
    relay::net::Relays,
};

pub(super) const FRIEND: u8 = 0x08;
const SHOWN: u8 = 0x09;
const AGREED: u8 = 0x0A;
const DECLINED: u8 = 0x0B;

pub(super) const SAME_PERSON: u8 = 0x08;
pub(super) const LIMITED_ROLE: u8 = 0x09;

pub(super) const MAX_FRIEND_REQUEST: usize = 2 + PROOF_LENGTH + MAX_DEVICE_PROOF;
const MAX_SHOWN: usize = 2 + MAX_DEVICE_PROOF;

pub(crate) type Befriend = dyn Fn(DeviceProof, FriendName) -> Result<Friend> + Send + Sync;

type Answer = (
    FriendName,
    oneshot::Sender<std::result::Result<Friend, PairFailure>>,
);

pub(super) struct FriendTask {
    own: Arc<DeviceProof>,
    befriend: Arc<Befriend>,
    requests: Asking<FriendRequest>,
}

impl FriendTask {
    pub(super) fn fail(&self, reason: PairFailure) {
        drop(self.requests.try_send(Err(reason)));
    }
}

/// An invite for a friend that a node hosts, and the request of the person that uses it.
///
/// The invite ends after the first request with a proof of its secret, good or bad, or
/// after 10 minutes. Dropping this value also ends it.
#[derive(Debug)]
pub struct FriendHosting {
    held: Held,
    requests: Asked<FriendRequest>,
}

impl FriendHosting {
    /// The invite to give to the other person. Its text is a plain secret.
    pub fn invite(&self) -> &Invite {
        &self.held.invite
    }

    /// Waits for the device that uses the invite. At most one request comes.
    ///
    /// When the invite ended and no request can come, the error says why: a device showed
    /// a wrong secret, the invite was not used in time, or the node hosts it no more.
    pub async fn request(&mut self) -> std::result::Result<FriendRequest, PairFailure> {
        self.held.next(&mut self.requests).await
    }
}

/// A device of another person that this node met through an invite for a friend. The two
/// persons compare the 6 digits, and each of them answers on its own device.
///
/// Dropping the request says that the digits do not match.
#[derive(Debug)]
pub struct FriendRequest {
    peer: NodeId,
    person: PersonId,
    code: PairCode,
    answer: oneshot::Sender<Answer>,
}

impl FriendRequest {
    /// The key of the device of the other person.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The other person.
    pub fn person(&self) -> PersonId {
        self.person
    }

    /// The 6 digits that the device of the other person also shows.
    pub fn code(&self) -> PairCode {
        self.code
    }

    /// Says that the digits match, and gives the name for the friend. The call waits for
    /// the answer of the other person, at most for the lifetime of the invite.
    ///
    /// The node adds the friend only when both persons said that the digits match. With
    /// any other outcome nobody is added, and the error says why.
    pub async fn approve(self, name: FriendName) -> std::result::Result<Friend, PairFailure> {
        let (reply, outcome) = oneshot::channel();
        if self.answer.send((name, reply)).is_err() {
            return Err(PairFailure::Ended);
        }
        outcome.await.unwrap_or(Err(PairFailure::Closed))
    }

    /// Says that the digits do not match. Nobody is added on either side.
    pub fn reject(self) {}
}

pub(super) struct FriendWanted {
    pub(super) proof: [u8; PROOF_LENGTH],
    theirs: Vec<u8>,
}

pub(super) struct Meeting {
    task: FriendTask,
    theirs: DeviceProof,
    code: PairCode,
    expires: Instant,
}

pub(super) fn parse_wanted(rest: &[u8]) -> Option<FriendWanted> {
    let (proof, theirs) = rest.split_first_chunk::<PROOF_LENGTH>()?;
    Some(FriendWanted {
        proof: *proof,
        theirs: theirs.to_vec(),
    })
}

pub(crate) fn request_frame(proof: &[u8; PROOF_LENGTH], own: &DeviceProof) -> Vec<u8> {
    [&[VERSION, FRIEND][..], proof, &own.to_canonical_bytes()].concat()
}

pub(crate) fn shown_frame(own: &DeviceProof) -> Vec<u8> {
    [&[VERSION, SHOWN][..], &own.to_canonical_bytes()].concat()
}

pub(crate) fn friend_code(
    secret: &[u8; SECRET_LENGTH],
    guest: (NodeId, PersonId),
    host: (NodeId, PersonId),
) -> PairCode {
    let mut input = zeroize::Zeroizing::new(Vec::with_capacity(SECRET_LENGTH + 4 * 32));
    input.extend_from_slice(secret);
    input.extend_from_slice(guest.0.as_bytes());
    input.extend_from_slice(host.0.as_bytes());
    input.extend_from_slice(guest.1.as_bytes());
    input.extend_from_slice(host.1.as_bytes());
    PairCode::of(&hash(FRIEND_CODE, &input))
}

fn of_other_person(
    bytes: &[u8],
    node: NodeId,
    own: PersonId,
) -> std::result::Result<DeviceProof, PairFailure> {
    let proof = DeviceProof::from_canonical_bytes(bytes).map_err(|_| PairFailure::NotAProof)?;
    if proof.verify().is_err() {
        return Err(PairFailure::NotValid);
    }
    if proof.cert().node() != node {
        return Err(PairFailure::RootForeign);
    }
    if proof.cert().person_id() == own {
        return Err(PairFailure::SamePerson);
    }
    if *proof.cert().role() != DeviceRole::Full {
        return Err(PairFailure::LimitedRole);
    }
    Ok(proof)
}

impl Pairing {
    pub(crate) fn host_friend(
        self: &Arc<Self>,
        lifetime: Duration,
        own: Arc<DeviceProof>,
        befriend: Arc<Befriend>,
    ) -> Result<FriendHosting> {
        let (requests, receiver) = mpsc::channel(1);
        let task = Task::Friend(FriendTask {
            own,
            befriend,
            requests,
        });
        Ok(FriendHosting {
            held: self.hold(lifetime, task)?,
            requests: receiver,
        })
    }
}

pub(super) async fn met(
    peer: NodeId,
    own: NodeId,
    wanted: FriendWanted,
    secret: &[u8; SECRET_LENGTH],
    expires: Instant,
    task: FriendTask,
) -> std::result::Result<Meeting, u8> {
    let person = task.own.cert().person_id();
    let checked =
        tokio::task::spawn_blocking(move || of_other_person(&wanted.theirs, peer, person)).await;
    let theirs = match checked.unwrap_or(Err(PairFailure::NotChecked)) {
        Ok(theirs) => theirs,
        Err(reason) => {
            let (reason, code) = match reason {
                PairFailure::SamePerson => (reason, SAME_PERSON),
                PairFailure::LimitedRole => (reason, LIMITED_ROLE),
                _ => (PairFailure::BadRequest, BAD_REQUEST),
            };
            task.fail(reason);
            return Err(code);
        }
    };
    let code = friend_code(secret, (peer, theirs.cert().person_id()), (own, person));
    Ok(Meeting {
        task,
        theirs,
        code,
        expires,
    })
}

pub(super) async fn host(
    conn: &Connection,
    peer: NodeId,
    mut send: SendStream,
    meeting: Meeting,
) -> std::result::Result<Done, PairFailure> {
    write(&mut send, &shown_frame(&meeting.task.own)).await?;
    let (answer, decision) = oneshot::channel();
    let request = FriendRequest {
        peer,
        person: meeting.theirs.cert().person_id(),
        code: meeting.code,
        answer,
    };
    if meeting.task.requests.try_send(Ok(request)).is_err() {
        tell(conn, DECLINED).await;
        return Err(PairFailure::Rejected);
    }
    let befriend = meeting.task.befriend.clone();
    conclude(conn, decision, meeting.expires, meeting.theirs, befriend).await?;
    Ok(Done::Befriended)
}

async fn tell(conn: &Connection, verdict: u8) {
    let sending = async {
        let mut send = conn.open_uni().await.ok()?;
        send.write_all(&[VERSION, verdict]).await.ok()?;
        send.finish().ok()?;
        send.stopped().await.ok()
    };
    let _ = tokio::time::timeout(PEER_TIMEOUT, sending).await;
}

async fn verdict(conn: Connection) -> Option<bool> {
    let mut recv = conn.accept_uni().await.ok()?;
    match recv.read_to_end(2).await.ok()?.as_slice() {
        [VERSION, AGREED] => Some(true),
        [VERSION, DECLINED] => Some(false),
        _ => None,
    }
}

async fn conclude(
    conn: &Connection,
    decision: oneshot::Receiver<Answer>,
    expires: Instant,
    theirs: DeviceProof,
    befriend: Arc<Befriend>,
) -> std::result::Result<Friend, PairFailure> {
    let reading = tokio::spawn(verdict(conn.clone()));
    let (name, reply) = match tokio::time::timeout_at(expires, decision).await {
        Ok(Ok(answer)) => answer,
        unanswered => {
            reading.abort();
            tell(conn, DECLINED).await;
            return Err(match unanswered {
                Err(_) => PairFailure::Ended,
                _ => PairFailure::Rejected,
            });
        }
    };
    let outcome = agree(conn, reading, expires, theirs, name, befriend).await;
    let _ = reply.send(outcome.clone());
    outcome
}

async fn agree(
    conn: &Connection,
    mut reading: JoinHandle<Option<bool>>,
    expires: Instant,
    theirs: DeviceProof,
    name: FriendName,
    befriend: Arc<Befriend>,
) -> std::result::Result<Friend, PairFailure> {
    tell(conn, AGREED).await;
    match tokio::time::timeout_at(expires + PEER_TIMEOUT, &mut reading).await {
        Ok(Ok(Some(true))) => {}
        Ok(Ok(Some(false))) => return Err(PairFailure::Rejected),
        Ok(_) => return Err(PairFailure::Closed),
        Err(_) => {
            reading.abort();
            return Err(PairFailure::Ended);
        }
    }
    tokio::task::spawn_blocking(move || befriend(theirs, name))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(PairFailure::NotStored)
}

async fn shown(conn: &Connection, request: &[u8]) -> std::result::Result<Vec<u8>, Error> {
    let asking = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|_| PairFailure::Closed)?;
        write(&mut send, request).await?;
        recv.read_to_end(MAX_SHOWN)
            .await
            .map_err(|_| PairFailure::BadAnswer)
    };
    let bytes = tokio::time::timeout(2 * PEER_TIMEOUT, asking)
        .await
        .unwrap_or(Err(PairFailure::NoAnswer))
        .map_err(Error::PairFailed)?;
    match bytes.as_slice() {
        [VERSION, REFUSED, code] => Err(Error::PairRefused(refusal(*code))),
        [VERSION, SHOWN, proof @ ..] => Ok(proof.to_vec()),
        _ => Err(Error::PairFailed(PairFailure::BadAnswer)),
    }
}

async fn ask(
    conn: &Connection,
    invite: &Invite,
    own: &Arc<DeviceProof>,
) -> Result<(DeviceProof, PairCode)> {
    let (node, host) = (own.cert().node(), invite.root());
    let proof = pair_proof(Role::Friend, invite.secret(), node, host);
    let bytes = shown(conn, &request_frame(&proof, own)).await?;
    let person = own.cert().person_id();
    let theirs = tokio::task::spawn_blocking(move || of_other_person(&bytes, host, person))
        .await
        .unwrap_or(Err(PairFailure::NotChecked))
        .map_err(Error::PairFailed)?;
    let code = friend_code(
        invite.secret(),
        (node, person),
        (host, theirs.cert().person_id()),
    );
    Ok((theirs, code))
}

pub(crate) async fn join_friend(
    endpoint: &Endpoint,
    relays: &Relays,
    invite: &Invite,
    own: Arc<DeviceProof>,
    befriend: Arc<Befriend>,
) -> Result<FriendRequest> {
    let expires = Instant::now() + LIFETIME;
    let conn = connect(endpoint, relays, invite.root()).await?;
    let (theirs, code) = match ask(&conn, invite, &own).await {
        Ok(asked) => asked,
        Err(error) => {
            conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
            return Err(error);
        }
    };
    let (answer, decision) = oneshot::channel();
    let request = FriendRequest {
        peer: invite.root(),
        person: theirs.cert().person_id(),
        code,
        answer,
    };
    tokio::spawn(async move {
        let _ = conclude(&conn, decision, expires, theirs, befriend).await;
        conn.close(hello::CLOSED_NORMALLY.into(), b"pair");
    });
    Ok(request)
}

pub(super) fn refused(code: u8) -> Option<PairFailure> {
    match code {
        SAME_PERSON => Some(PairFailure::SamePerson),
        LIMITED_ROLE => Some(PairFailure::LimitedRole),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::{
        AGREED, DECLINED, FRIEND, LIMITED_ROLE, MAX_FRIEND_REQUEST, SAME_PERSON, SHOWN,
        friend_code, of_other_person, parse_wanted, refused, request_frame, shown_frame,
    };
    use crate::{
        device_proof::testing::proof_of,
        id::NodeId,
        pair::{PairFailure, Role, VERSION, pair_proof, parse_wanted as parse_any, refusal},
        short_input::each_proper_prefix_is_refused,
    };

    const SECRET: [u8; 18] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11,
    ];
    const GOLDEN_PROOF: &str = "c3909b4fd3c4f0515623e2e3f30af8bd4bd02fc62be4fdf2609ca5cc36237ae2";
    const GOLDEN_CODE: &str = "488477";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn key(seed: u8) -> NodeId {
        NodeId::new(SecretKey::from_bytes(&[seed; 32]).public())
    }

    #[test]
    fn the_bytes_of_the_ceremony_for_a_friend_are_pinned() {
        let (guest, host) = (proof_of(5, key(11)), proof_of(1, key(10)));
        let proof = pair_proof(Role::Friend, &SECRET, key(11), key(10));

        let request = request_frame(&proof, &guest);
        let shown = shown_frame(&host);
        let code = friend_code(
            &SECRET,
            (key(11), guest.cert().person_id()),
            (key(10), host.cert().person_id()),
        );

        assert_eq!(hex(&proof), GOLDEN_PROOF);
        assert_eq!(code.to_string(), GOLDEN_CODE);
        assert_eq!(
            request,
            [&[0x01, 0x08][..], &proof, &guest.to_canonical_bytes()].concat()
        );
        assert_eq!(
            shown,
            [&[0x01, 0x09][..], &host.to_canonical_bytes()].concat()
        );
        assert_eq!(
            (VERSION, FRIEND, SHOWN, AGREED, DECLINED),
            (0x01, 0x08, 0x09, 0x0A, 0x0B)
        );
        assert_eq!((SAME_PERSON, LIMITED_ROLE), (0x08, 0x09));
        assert!(request.len() <= MAX_FRIEND_REQUEST);
    }

    #[test]
    fn the_proof_and_the_digits_for_a_friend_are_not_the_ones_for_a_device() {
        let (guest, host) = (proof_of(5, key(11)), proof_of(1, key(10)));

        let for_friend = pair_proof(Role::Friend, &SECRET, key(11), key(10));
        let for_device = pair_proof(Role::Device, &SECRET, key(11), key(10));
        let code = friend_code(
            &SECRET,
            (key(11), guest.cert().person_id()),
            (key(10), host.cert().person_id()),
        );
        let swapped = friend_code(
            &SECRET,
            (key(11), host.cert().person_id()),
            (key(10), guest.cert().person_id()),
        );

        assert_ne!(for_friend, for_device);
        assert_ne!(code, crate::pair::pair_code(&SECRET, key(11), key(10)));
        assert_ne!(code, swapped);
    }

    #[test]
    fn a_request_for_a_friend_is_read_back_and_a_cut_one_is_refused() {
        let guest = proof_of(5, key(11));
        let proof = pair_proof(Role::Friend, &SECRET, key(11), key(10));
        let request = request_frame(&proof, &guest);

        let wanted = parse_wanted(&request[2..]).unwrap();

        assert_eq!(wanted.proof, proof);
        assert_eq!(wanted.theirs, guest.to_canonical_bytes());
        each_proper_prefix_is_refused(&request, |prefix| {
            let Some(crate::pair::Wanted::Friend(wanted)) = parse_any(prefix) else {
                return true;
            };
            of_other_person(
                &wanted.theirs,
                key(11),
                proof_of(1, key(10)).cert().person_id(),
            )
            .is_err()
        });
    }

    #[test]
    fn the_proof_that_a_device_shows_for_a_friend_is_checked() {
        let guest = proof_of(5, key(11)).to_canonical_bytes();
        let own = proof_of(1, key(10)).cert().person_id();
        let same = proof_of(5, key(10)).cert().person_id();

        assert!(of_other_person(&guest, key(11), own).is_ok());
        assert_eq!(
            of_other_person(&guest, key(12), own).unwrap_err(),
            PairFailure::RootForeign
        );
        assert_eq!(
            of_other_person(&guest, key(11), same).unwrap_err(),
            PairFailure::SamePerson
        );
        assert_eq!(
            of_other_person(&guest[..guest.len() - 1], key(11), own).unwrap_err(),
            PairFailure::NotAProof
        );
    }

    #[test]
    fn each_failure_has_a_sentence_for_a_person_that_adds_a_friend() {
        use crate::pair::PairSide;

        let rejected = PairFailure::Rejected.explain(PairSide::Friend);
        let expired = PairFailure::Expired.explain(PairSide::Friend);
        let other = PairFailure::NotChecked.explain(PairSide::Friend);

        assert_eq!(
            rejected,
            "Your friend did not confirm the 6 digits. Nobody was added."
        );
        assert_eq!(
            expired,
            "Nobody used the invite in 10 minutes. Nobody was added."
        );
        assert_eq!(
            other,
            "Nobody was added: the device proofs could not be checked."
        );
        assert_ne!(rejected, PairFailure::Rejected.explain(PairSide::Root));
    }

    #[test]
    fn the_refusals_of_the_ceremony_for_a_friend_have_their_own_codes() {
        assert_eq!(refused(SAME_PERSON), Some(PairFailure::SamePerson));
        assert_eq!(refused(LIMITED_ROLE), Some(PairFailure::LimitedRole));
        assert_eq!(refused(0x0A), None);
        assert_eq!(refusal(SAME_PERSON), PairFailure::SamePerson);
        assert_eq!(refusal(0x0A), PairFailure::UnknownRefusal);
    }
}
