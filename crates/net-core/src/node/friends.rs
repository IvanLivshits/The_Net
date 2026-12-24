use std::{sync::Arc, time::Duration};

use super::Node;
use crate::{
    device_cert::DeviceRole,
    device_proof::DeviceProof,
    error::{Error, Result},
    friend::{Friend, FriendPing, book::NOT_STORED},
    invite::Invite,
    pair::{
        LIFETIME,
        friend::{Befriend, FriendHosting, FriendRequest, join_friend},
    },
    person::PersonId,
    probe::ProbeStatus,
};

impl Node {
    /// The friends of the person of this node, sorted by name. A node without a device
    /// proof has none.
    ///
    /// The list is the same on each device of the person: a device takes each change from
    /// the other devices of the person when it connects to them.
    pub fn friends(&self) -> Vec<Friend> {
        self.syncer.friends.friends()
    }

    fn adds_friends(&self) -> Result<(Arc<DeviceProof>, Arc<Befriend>)> {
        self.reachable()?;
        let own = self.own.proof().ok_or(Error::FriendsNeedProof)?;
        if *own.cert().role() != DeviceRole::Full {
            return Err(Error::FriendsNeedFullRole);
        }
        let (syncer, secret) = (self.syncer.clone(), self.endpoint.secret_key().clone());
        let befriend: Arc<Befriend> =
            Arc::new(move |theirs, name| syncer.befriend(&secret, &theirs, name));
        Ok((own, befriend))
    }

    /// Makes an invite for one device of another person, to make the two persons friends.
    ///
    /// The node must have its own device proof with the full role. The device that proves
    /// the secret of the invite shows its device proof, and this node shows its own. Both
    /// devices then show the same 6 digits, and each person answers on its own device: see
    /// [`FriendRequest`]. The friend is added only when both persons said that the digits
    /// match. The invite ends after one request with a proof of its secret, after 10
    /// minutes, or when the returned value is dropped.
    ///
    /// An invite for a friend does not pair a device: the device that asks for a
    /// certificate with it is refused, and the invite is cancelled. An invite for a device
    /// makes nobody a friend: the device that uses it for a friend is refused.
    pub fn host_friend_invite(&self) -> Result<FriendHosting> {
        self.host_friend_invite_for(LIFETIME)
    }

    pub(crate) fn host_friend_invite_for(&self, lifetime: Duration) -> Result<FriendHosting> {
        let (own, befriend) = self.adds_friends()?;
        self.pairing.host_friend(lifetime, own, befriend)
    }

    /// Uses the invite for a friend that a device of another person made, and returns the
    /// request with the 6 digits for the person of this node to compare.
    ///
    /// The node must have its own device proof with the full role. It shows its device
    /// proof to the device of the invite and checks the proof that it gets back. Nobody is
    /// added before both persons said that the digits match.
    pub async fn join_friend(&self, invite: &Invite) -> Result<FriendRequest> {
        let (own, befriend) = self.adds_friends()?;
        join_friend(&self.endpoint, &self.relays, invite, own, befriend).await
    }

    /// Removes a friend. The devices of this person then refuse each device of that
    /// person, and the open connections to them are closed. The other person is not told.
    ///
    /// The node must have its own device proof with the full role.
    pub async fn remove_friend(&self, friend: PersonId) -> Result<()> {
        let (syncer, secret) = (self.syncer.clone(), self.endpoint.secret_key().clone());
        tokio::task::spawn_blocking(move || syncer.unfriend(&secret, friend))
            .await
            .map_err(|_| Error::FriendNotTaken(NOT_STORED))?
    }

    /// Pings a friend one time: the node dials the devices of the friend that it knows,
    /// and reports the fastest answer. Each device gets `limit` at most.
    ///
    /// Nothing in the node pings a friend by itself.
    pub async fn ping_friend(&self, friend: PersonId, limit: Duration) -> Result<FriendPing> {
        let friend = self
            .syncer
            .friends
            .friend(friend)
            .ok_or(Error::NotAFriend { person: friend })?;
        let probes = self.probe(friend.devices(), limit).await;
        let fastest = probes
            .iter()
            .filter_map(|probe| match probe.status() {
                ProbeStatus::Online { rtt, .. } => Some((*rtt, probe.node())),
                _ => None,
            })
            .min_by_key(|(rtt, _)| *rtt);
        let paused = probes
            .iter()
            .any(|probe| *probe.status() == ProbeStatus::Paused);
        Ok(match fastest {
            Some((rtt, device)) => FriendPing::Answered { device, rtt },
            None if paused => FriendPing::Paused,
            None => FriendPing::NoAnswer,
        })
    }
}
