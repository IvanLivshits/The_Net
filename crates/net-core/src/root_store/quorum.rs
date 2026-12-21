use std::path::PathBuf;

use super::{
    PENDING, QUORUM, RootStore, exists, phrase::NOT_TEST, rotate::Plan, rotate::enough,
    rotate::members,
};
use crate::{
    backup::RootSlot,
    error::{Error, Result},
    id::NodeId,
    passphrase::Passphrase,
    phrase::RecoveryPhrase,
    quorum::{CollectedShares, QuorumState, Request, ShareCall},
    root_store::RotationReport,
    shamir::os_random,
    share::pending_path,
};

/// What a person does after a revocation, when the revocation alone is not enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AfterRevocation {
    /// The identity is in quorum mode. A revoked device can still hold a share of the next
    /// root key, and only a rotation of the root key makes that share useless.
    Rotate,
}

impl std::fmt::Display for AfterRevocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rotate => {
                "This identity is in quorum mode, and a revoked device can still hold a share \
                 of the next root key. A rotation of the root key makes that share useless."
            }
        })
    }
}

impl RootStore {
    /// What the person does after a revocation, or `None` if the revocation is enough.
    ///
    /// The text of the result is one neutral sentence pair that names no command.
    pub fn after_revocation(&self) -> Result<Option<AfterRevocation>> {
        Ok(self.quorum()?.map(|_| AfterRevocation::Rotate))
    }

    /// The quorum of the stored identity, or `None` if the identity is not in quorum mode.
    ///
    /// The store is checked first, as in [`RootStore::status`].
    pub fn quorum(&self) -> Result<Option<QuorumState>> {
        self.status()?;
        self.read_quorum()
    }

    /// The directory of the shares that wait for their devices. A node on this machine
    /// gets it as [`NodeConfig::pending_shares`](crate::NodeConfig::pending_shares).
    pub fn pending_shares(&self) -> PathBuf {
        self.dir.join(PENDING)
    }

    pub(super) fn read_quorum(&self) -> Result<Option<QuorumState>> {
        let Some((state, test)) = QuorumState::load(&self.dir.join(QUORUM))? else {
            return Ok(None);
        };
        if !self.same_recipe(test)? {
            return Err(Error::InvalidQuorumFile(NOT_TEST));
        }
        Ok(Some(state))
    }

    fn quorum_state(&self) -> Result<QuorumState> {
        self.read_quorum()?.ok_or_else(|| Error::NotQuorumMode {
            dir: self.dir.clone(),
        })
    }

    /// Makes a request for the shares of the current set, signed by the current root key.
    ///
    /// `requester` is the node on this machine that sends the request and gets the shares.
    /// Each request is new: a device answers it only after its person approved it.
    pub fn share_call(
        &self,
        requester: NodeId,
        passphrase: Option<&Passphrase>,
    ) -> Result<ShareCall> {
        self.status()?;
        let state = self.quorum_state()?;
        let log = self.load_log()?;
        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let mut nonce = [0u8; 32];
        os_random(&mut nonce)?;
        let request = Request::sign(&log, &root, state.set(), requester, nonce)?;
        Ok(ShareCall::new(request, &state))
    }

    /// Makes a request for the shares of the current set that restores the next key without
    /// the phrase, for [`RootStore::quorum_rotate_lost_phrase`]. It asks for as many shares
    /// as the threshold.
    ///
    /// Only a device that is not revoked and confirmed its share can answer. With fewer
    /// such devices than the threshold the error is [`Error::TooFewShares`], and no device
    /// is asked.
    pub fn share_call_without_phrase(
        &self,
        requester: NodeId,
        passphrase: Option<&Passphrase>,
    ) -> Result<ShareCall> {
        self.status()?;
        let state = self.quorum_state()?;
        let log = self.load_log()?;
        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let revoked = self.read_list(&log)?;
        let pending = self.pending_shares();
        let mut have = 0;
        for device in state.devices() {
            let out = revoked.as_ref().is_some_and(|list| list.contains(&device));
            if !out && !exists(&pending_path(&pending, device))? {
                have += 1;
            }
        }
        let need = usize::from(state.threshold());
        if have < need {
            return Err(Error::TooFewShares { have, need });
        }
        let mut nonce = [0u8; 32];
        os_random(&mut nonce)?;
        let request = Request::sign(&log, &root, state.set(), requester, nonce)?;
        Ok(ShareCall::without_phrase(request, &state))
    }

    /// Rotates the root key of an identity in quorum mode whose phrase is lost, and gives
    /// the identity the new phrase `phrase`.
    ///
    /// `collected` must hold as many shares as the threshold
    /// ([`Error::TooFewShares`] with fewer). They restore the next key without the phrase,
    /// and the key log confirms it before a file is written. The rotation reveals that key.
    /// The key after it comes from a new random seed with a new set of shares, number 1,
    /// for the devices that are not revoked now. `phrase` gives one share of the new set.
    /// The old phrase restores nothing after this call.
    ///
    /// The call derives a share from the phrase and is slow, as
    /// [`RecoveryPhrase::next_key`].
    pub fn quorum_rotate_lost_phrase(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
        collected: CollectedShares,
    ) -> Result<RotationReport> {
        self.rotate_with(
            own,
            issued_at,
            passphrase,
            Plan::LostPhrase { phrase, collected },
        )
    }

    /// Moves the identity to quorum mode with one rotation of the root key.
    ///
    /// The rotation reveals the stored next key, as [`RootStore::rotate`] does. For an
    /// identity in phrase mode, `phrase` must be the phrase of the identity: it gives the
    /// key that the rotation reveals, and the identity keeps it in quorum mode. The key
    /// after it comes from a new random seed. The seed is split into shares: `phrase` gives
    /// one, and each device of the registry that is not revoked and is not `own` gets one.
    /// `threshold` shares restore the seed. At least two such devices are needed. The
    /// shares of the devices are encrypted to their node keys and wait in
    /// [`RootStore::pending_shares`]. The next key is stored on this machine no more.
    ///
    /// The call derives a share from the phrase and is slow, as
    /// [`RecoveryPhrase::next_key`].
    pub fn quorum_start(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
        threshold: u8,
    ) -> Result<RotationReport> {
        self.rotate_with(
            own,
            issued_at,
            passphrase,
            Plan::Start { phrase, threshold },
        )
    }

    /// Rotates the root key of an identity in quorum mode.
    ///
    /// `phrase` and `collected` restore the next key, and the key log confirms it. The
    /// rotation reveals that key. The key after it comes from a new random seed with a new
    /// set of shares, number 1, for the devices that are not revoked now. So the shares of
    /// the old sets restore only a key that is revealed. A wrong phrase gives
    /// [`Error::RecoveryMismatch`] or [`Error::SharesDoNotCombine`], and nothing changes.
    pub fn quorum_rotate(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
        collected: CollectedShares,
    ) -> Result<RotationReport> {
        self.rotate_with(
            own,
            issued_at,
            passphrase,
            Plan::Quorum { phrase, collected },
        )
    }

    /// Makes a new set of shares of the same next key, for the devices that are not revoked
    /// now. Use it after a new device joined. No rotation happens.
    ///
    /// `phrase` and `collected` restore the seed, and the key log confirms it. The new set
    /// has the next number. Its shares replace the shares that wait in
    /// [`RootStore::pending_shares`], in one step. Returns the new quorum.
    ///
    /// If the phrase is [`typed_by_person`](RecoveryPhrase::typed_by_person), `now` is
    /// stored as the time of the last phrase check, in seconds since the Unix epoch.
    pub fn quorum_renew(
        &self,
        own: NodeId,
        now: u64,
        passphrase: Option<&Passphrase>,
        phrase: &RecoveryPhrase,
        collected: CollectedShares,
    ) -> Result<QuorumState> {
        self.status()?;
        let _lock = self.locked()?;
        let state = self.quorum_state()?;
        let log = self.load_log()?;
        collected.fits(&state, &log)?;

        let members = members(&self.read_devices()?, self.read_list(&log)?.as_ref(), own);
        enough(state.threshold(), &members)?;
        let set = state.set().checked_add(1).ok_or(Error::KeyLogFull)?;
        let new = QuorumState::new(log.root_seq(), set, state.threshold(), &members)?;
        let root = self.load_checked(RootSlot::Current, passphrase, &log)?;
        let shares = self.recipe.renew(
            phrase,
            &collected.shares,
            &log,
            new.threshold(),
            &new.xs(),
            set,
            os_random,
        )?;
        drop(collected);

        let encoded = new.encode_for(self.recipe.test());
        self.commit(&[(QUORUM, encoded)], (shares, &new, &log, &root))?;
        self.phrase_was_used(phrase.typed(), now);
        Ok(new)
    }
}

#[cfg(test)]
mod tests;
