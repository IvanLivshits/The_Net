use super::Node;
use crate::{
    call::{CONNECT, Call, CallEnd, Calls, place},
    error::{Error, Result},
    person::PersonId,
    probe::greeted,
    service::standing,
};

impl Node {
    /// Lets the person on this node answer the calls of friends.
    ///
    /// Without a call of this method the node takes no call: the friend learns that no
    /// device answered. A later call takes the calls over from an earlier one. A device
    /// takes one call at a time: while it rings, calls or is in a call, another friend
    /// learns that it is busy. After a call that this device did not take, the same friend
    /// can make it ring again only 10 seconds later.
    pub fn calls(&self) -> Calls {
        self.calls.listen()
    }

    /// Calls a friend, and returns the call when a device of the friend accepted it.
    ///
    /// The node dials each device of the friend that it knows, and each one that answers
    /// rings. The first device that accepts takes the call, and the others stop ringing. A
    /// decline on one device ends the call on all of them. The inner error says why no call
    /// started: see [`CallEnd`]. A call rings for 45 seconds at most.
    ///
    /// Drop the returned future to stop calling: the devices of the friend stop ringing.
    /// While this device rings, calls or is in a call, the error is [`Error::InACall`].
    pub async fn call(&self, friend: PersonId) -> Result<std::result::Result<Call, CallEnd>> {
        self.reachable()?;
        let known = self
            .syncer
            .friends
            .friend(friend)
            .ok_or(Error::NotAFriend { person: friend })?;
        let still = |device| standing(self.syncer.friends.clone(), friend, device);
        place(&self.calls, friend, known.devices(), still, |id| {
            let (endpoint, relays) = (self.endpoint.clone(), self.relays.clone());
            let hello = self.hello.clone();
            async move {
                let dialing = async {
                    let first = greeted(&endpoint, &relays, &hello, id).await.ok()?;
                    let outcome = match first {
                        Err(refusal) if refusal.is_catch_up() => {
                            greeted(&endpoint, &relays, &hello, id).await.ok()?
                        }
                        outcome => outcome,
                    };
                    outcome.ok().map(|(conn, entry, _)| (conn, entry))
                };
                tokio::time::timeout(CONNECT, dialing).await.ok().flatten()
            }
        })
        .await
    }
}
