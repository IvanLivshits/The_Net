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
mod tests {
    use std::path::Path;

    use ed25519_dalek::SigningKey;

    use super::super::{PENDING, RootMode, RootStore, phrase::NOT_TEST};
    use crate::{
        device_cert::DeviceRole,
        error::Error,
        fs::testing::TempDir,
        id::NodeId,
        passphrase::Passphrase,
        phrase::RecoveryPhrase,
        quorum::{CollectedShares, OTHER_SET},
        revocation::testing::node,
        root::RootKey,
        shamir::{MIXED_SETS, Share},
        share::{load_pending, testing::PHRASE},
    };

    const OWN: u8 = 7;
    const TIME: u64 = 1_770_000_000;
    const OTHER_PHRASE: &str = "abacus drop-down zoom yo-yo felt-tip t-shirt zoom";

    fn pass() -> Passphrase {
        Passphrase::new("correct horse battery".to_string())
    }

    fn phrase() -> RecoveryPhrase {
        RecoveryPhrase::parse(PHRASE).unwrap()
    }

    fn issue(store: &RootStore, seed: u8) {
        let name = format!("device{seed}").parse().unwrap();
        store
            .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap();
    }

    fn store_with(dir: &TempDir, devices: &[u8]) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
        store.create(&current, &next, &pass()).unwrap();
        issue(&store, OWN);
        for seed in devices {
            issue(&store, *seed);
        }
        store
    }

    #[test]
    fn only_an_identity_in_quorum_mode_needs_a_rotation_after_a_revocation() {
        let dir = TempDir::new("quorum-after-revocation");
        let store = store_with(&dir, &[4, 5]);

        assert_eq!(store.after_revocation().unwrap(), None);
        start(&store, 2).unwrap();

        let advice = store.after_revocation().unwrap().unwrap();
        assert_eq!(advice, super::AfterRevocation::Rotate);
        assert_eq!(
            advice.to_string(),
            "This identity is in quorum mode, and a revoked device can still hold a share of \
             the next root key. A rotation of the root key makes that share useless."
        );
    }

    fn start(store: &RootStore, threshold: u8) -> crate::error::Result<super::RotationReport> {
        store.quorum_start(node(OWN), TIME, &pass(), &phrase(), threshold)
    }

    fn held(store: &RootStore, seed: u8) -> Share {
        let log = store.key_log().unwrap();
        let message = load_pending(&store.pending_shares(), node(seed))
            .unwrap()
            .unwrap();
        message.verify(&log).unwrap();
        message.open(&SigningKey::from_bytes(&[seed; 32])).unwrap()
    }

    fn collected(store: &RootStore, seeds: &[u8]) -> CollectedShares {
        let state = store.quorum().unwrap().unwrap();
        CollectedShares {
            root_seq: state.root_seq(),
            set: state.set(),
            shares: seeds.iter().map(|seed| held(store, *seed)).collect(),
            from: seeds.iter().map(|seed| node(*seed)).collect(),
        }
    }

    fn files(dir: &Path, found: &mut Vec<(String, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                files(&path, found);
            } else if !path.ends_with("rotation.lock") {
                found.push((path.display().to_string(), std::fs::read(&path).unwrap()));
            }
        }
    }

    fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
        let mut found = Vec::new();
        files(&store.dir, &mut found);
        found
    }

    fn no_plain_share(store: &RootStore, shares: &[&Share]) {
        for (name, bytes) in contents(store) {
            for share in shares {
                let leaked = bytes
                    .windows(8)
                    .any(|window| share.y().windows(8).any(|part| part == window));
                assert!(!leaked, "{name} holds a part of a share");
            }
        }
    }

    fn pending(store: &RootStore) -> Vec<NodeId> {
        let dir = store.dir.join(PENDING);
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
            .iter()
            .map(|name| name.trim_end_matches(".share").parse().unwrap())
            .collect()
    }

    fn sorted(seeds: &[u8]) -> Vec<NodeId> {
        let mut nodes: Vec<(String, NodeId)> = seeds
            .iter()
            .map(|seed| (node(*seed).to_string(), node(*seed)))
            .collect();
        nodes.sort_by(|left, right| left.0.cmp(&right.0));
        nodes.into_iter().map(|(_, node)| node).collect()
    }

    #[test]
    fn a_start_rotates_and_leaves_only_sealed_shares_and_no_next_key() {
        let dir = TempDir::new("quorum-start");
        let store = store_with(&dir, &[3, 4, 5]);
        store.revoke(node(5), node(OWN), Some(&pass())).unwrap();
        assert!(store.quorum().unwrap().is_none());

        let report = start(&store, 2).unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (1, 3));
        let state = store.quorum().unwrap().unwrap();
        assert_eq!(
            (state.root_seq(), state.set(), state.threshold()),
            (1, 1, 2)
        );
        assert_eq!(state.devices(), [node(3), node(4)]);
        assert_eq!(pending(&store), sorted(&[3, 4]));
        let status = store.status().unwrap();
        assert!(!status.next_on_device());
        assert!(!store.dir.join("next.key").exists());
        let log = store.key_log().unwrap();
        assert_eq!(*log.current(), RootKey::from_seed([2; 32]).public());

        let (first, second) = (held(&store, 3), held(&store, 4));
        assert_eq!((first.x(), second.x(), first.set()), (1, 2, 1));
        no_plain_share(&store, &[&first, &second]);
        let recipe = &store.recipe;
        let with_phrase = recipe
            .recover(Some(&phrase()), std::slice::from_ref(&first), &log)
            .unwrap();
        assert!(log.commits_to(&with_phrase.public()));
        let devices = recipe.recover(None, &[first, second], &log).unwrap();
        assert_eq!(devices.public(), with_phrase.public());

        assert!(matches!(
            store.rotate(node(OWN), TIME, &pass()),
            Err(Error::NextNotOnDevice { .. })
        ));
        assert!(matches!(
            start(&store, 2),
            Err(Error::AlreadyQuorumMode { .. })
        ));
    }

    #[test]
    fn a_start_with_too_few_devices_changes_nothing() {
        let dir = TempDir::new("quorum-start-few");
        let store = store_with(&dir, &[3, 4]);
        let before = contents(&store);
        assert!(matches!(
            start(&store, 4),
            Err(Error::TooFewDevices {
                threshold: 4,
                have: 2,
                need: 3
            })
        ));
        assert!(matches!(start(&store, 1), Err(Error::TooFewDevices { .. })));
        store.revoke(node(4), node(OWN), Some(&pass())).unwrap();
        let before_one = contents(&store);
        assert!(matches!(
            start(&store, 2),
            Err(Error::TooFewDevices {
                threshold: 2,
                have: 1,
                need: 2
            })
        ));
        assert_eq!(contents(&store), before_one);
        assert_ne!(before, before_one);
        assert!(matches!(
            store.share_call(node(OWN), Some(&pass())),
            Err(Error::NotQuorumMode { .. })
        ));
    }

    #[test]
    fn a_new_set_holds_the_same_key_for_the_new_devices_and_does_not_mix_with_the_old_set() {
        let dir = TempDir::new("quorum-renew");
        let store = store_with(&dir, &[3, 4]);
        start(&store, 2).unwrap();
        let log = store.key_log().unwrap();
        let (old_first, old_second) = (held(&store, 3), held(&store, 4));
        let recipe = store.recipe;
        let key = recipe
            .recover(Some(&phrase()), std::slice::from_ref(&old_first), &log)
            .unwrap()
            .public();
        issue(&store, 5);

        let before = contents(&store);
        let wrong = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let refused = store.quorum_renew(
            node(OWN),
            TIME,
            Some(&pass()),
            &wrong,
            collected(&store, &[3]),
        );
        assert!(matches!(refused, Err(Error::RecoveryMismatch)));
        let mut other = collected(&store, &[3]);
        other.set = 2;
        assert!(matches!(
            store.quorum_renew(node(OWN), TIME, Some(&pass()), &phrase(), other),
            Err(Error::InvalidShareRequest(OTHER_SET))
        ));
        assert_eq!(contents(&store), before);

        let state = store
            .quorum_renew(
                node(OWN),
                TIME,
                Some(&pass()),
                &phrase(),
                collected(&store, &[3]),
            )
            .unwrap();

        assert_eq!(
            (state.root_seq(), state.set(), state.threshold()),
            (1, 2, 2)
        );
        assert_eq!(state.devices(), [node(3), node(4), node(5)]);
        assert_eq!(store.quorum().unwrap(), Some(state));
        assert_eq!(store.key_log().unwrap(), log);
        assert_eq!(pending(&store), sorted(&[3, 4, 5]));
        let new: Vec<Share> = [3, 4, 5].iter().map(|seed| held(&store, *seed)).collect();
        assert!(new.iter().all(|share| share.set() == 2));
        no_plain_share(
            &store,
            &[&old_first, &old_second, &new[0], &new[1], &new[2]],
        );
        for share in &new {
            let restored = recipe
                .recover(Some(&phrase()), std::slice::from_ref(share), &log)
                .unwrap();
            assert_eq!(restored.public(), key);
        }
        let mixed = [old_first, held(&store, 4)];
        assert!(matches!(
            recipe.recover(None, &mixed, &log),
            Err(Error::SharesDoNotCombine(MIXED_SETS))
        ));
        assert!(recipe.recover(Some(&phrase()), &mixed, &log).is_err());
    }

    #[test]
    fn a_rotation_after_a_revocation_leaves_the_old_set_with_a_revealed_key() {
        let dir = TempDir::new("quorum-rotate");
        let store = store_with(&dir, &[3, 4, 5]);
        start(&store, 2).unwrap();
        let old_log = store.key_log().unwrap();
        let old = [held(&store, 3), held(&store, 5)];
        store.revoke(node(5), node(OWN), Some(&pass())).unwrap();
        assert_eq!(pending(&store), sorted(&[3, 4]));

        let before = contents(&store);
        let wrong = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let rotate = |phrase: &RecoveryPhrase| {
            let collected = collected(&store, &[3]);
            store.quorum_rotate(node(OWN), TIME + 1, &pass(), phrase, collected)
        };
        assert!(matches!(rotate(&wrong), Err(Error::RecoveryMismatch)));
        let other = Passphrase::new("another horse battery".to_string());
        assert!(matches!(
            store.quorum_rotate(node(OWN), TIME, &other, &phrase(), collected(&store, &[3])),
            Err(Error::WrongPassphrase)
        ));
        assert_eq!(contents(&store), before);

        let report = rotate(&phrase()).unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (2, 3));
        assert!(report.own_reissued());
        let log = store.key_log().unwrap();
        let state = store.quorum().unwrap().unwrap();
        assert_eq!(
            (state.root_seq(), state.set(), state.threshold()),
            (2, 1, 2)
        );
        assert_eq!(state.devices(), [node(3), node(4)]);
        assert_eq!(pending(&store), sorted(&[3, 4]));
        assert!(!store.dir.join("next.key").exists());
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            *log.current()
        );
        let bundle = store.rotation_bundle().unwrap().unwrap();
        assert_eq!(*bundle.log(), log);

        let recipe = store.recipe;
        let revealed = recipe.recover(None, &old, &old_log).unwrap();
        assert_eq!(revealed.public(), *log.current());
        assert!(!log.commits_to(&revealed.public()));
        assert!(matches!(
            recipe.recover(None, &old, &log),
            Err(Error::RecoveryMismatch)
        ));
        assert!(recipe.recover(Some(&phrase()), &old[..1], &log).is_err());

        let new = [held(&store, 3), held(&store, 4)];
        no_plain_share(&store, &[&old[0], &old[1], &new[0], &new[1]]);
        let next = recipe.recover(Some(&phrase()), &new[..1], &log).unwrap();
        assert!(log.commits_to(&next.public()));
        assert_ne!(next.public(), revealed.public());

        let mut stale = collected(&store, &[3]);
        stale.root_seq = 1;
        assert!(matches!(
            store.quorum_rotate(node(OWN), TIME + 2, &pass(), &phrase(), stale),
            Err(Error::InvalidShareRequest(OTHER_SET))
        ));
    }

    #[test]
    fn a_crash_at_any_step_leaves_the_old_store_or_the_whole_quorum() {
        let mut after = 1;
        loop {
            let dir = TempDir::new(&format!("quorum-crash-{after}"));
            let store = store_with(&dir, &[3, 4]);
            let stopping = RootStore {
                stop_after: Some(after),
                ..store.clone()
            };
            let done = start(&stopping, 2).is_ok();

            let status = store.status().unwrap();
            let state = store.quorum().unwrap();
            let log = store.key_log().unwrap();
            match &state {
                None => {
                    assert!(status.next_on_device(), "step {after}");
                    assert_eq!(log.root_seq(), 0, "step {after}");
                    assert!(pending(&store).is_empty(), "step {after}");
                    start(&store, 2).unwrap();
                }
                Some(state) => {
                    assert!(!status.next_on_device(), "step {after}");
                    assert_eq!((log.root_seq(), state.root_seq()), (1, 1), "step {after}");
                }
            }
            assert_eq!(pending(&store), sorted(&[3, 4]), "step {after}");
            let shares = [held(&store, 3), held(&store, 4)];
            no_plain_share(&store, &[&shares[0], &shares[1]]);
            let log = store.key_log().unwrap();
            assert!(store.recipe.recover(None, &shares, &log).is_ok());
            assert!(
                !store.dir.join("rotation.ready").exists()
                    && !store.dir.join("rotation.new").exists()
            );
            if done {
                break;
            }
            after += 1;
            assert!(after < 40);
        }
        assert!(after > 8);
    }

    fn lost(
        store: &RootStore,
        new: &RecoveryPhrase,
        seeds: &[u8],
    ) -> crate::error::Result<super::RotationReport> {
        let collected = collected(store, seeds);
        store.quorum_rotate_lost_phrase(node(OWN), TIME + 1, &pass(), new, collected)
    }

    fn restores(store: &RootStore, phrase: &RecoveryPhrase, seed: u8) -> bool {
        let log = store.key_log().unwrap();
        let share = held(store, seed);
        store
            .recipe
            .recover(Some(phrase), std::slice::from_ref(&share), &log)
            .is_ok()
    }

    #[test]
    fn a_rotation_without_the_phrase_needs_the_threshold_of_shares_and_gives_a_new_phrase() {
        let dir = TempDir::new("quorum-lost");
        let store = store_with(&dir, &[3, 4, 5]);
        start(&store, 2).unwrap();
        let new = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let old_log = store.key_log().unwrap();
        let old = [held(&store, 3), held(&store, 4)];

        let before = contents(&store);
        assert!(matches!(
            lost(&store, &new, &[3]),
            Err(Error::TooFewShares { have: 1, need: 2 })
        ));
        let other = Passphrase::new("another horse battery".to_string());
        assert!(matches!(
            store.quorum_rotate_lost_phrase(
                node(OWN),
                TIME,
                &other,
                &new,
                collected(&store, &[3, 4])
            ),
            Err(Error::WrongPassphrase)
        ));
        let mut stale = collected(&store, &[3, 4]);
        stale.set = 2;
        assert!(matches!(
            store.quorum_rotate_lost_phrase(node(OWN), TIME, &pass(), &new, stale),
            Err(Error::InvalidShareRequest(OTHER_SET))
        ));
        let mut twice = collected(&store, &[3]);
        twice.shares.push(held(&store, 3));
        assert!(
            store
                .quorum_rotate_lost_phrase(node(OWN), TIME, &pass(), &new, twice)
                .is_err()
        );
        assert_eq!(contents(&store), before);

        let report = lost(&store, &new, &[3, 4]).unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (2, 4));
        let log = store.key_log().unwrap();
        let state = store.quorum().unwrap().unwrap();
        assert_eq!(
            (state.root_seq(), state.set(), state.threshold()),
            (2, 1, 2)
        );
        assert_eq!(state.devices(), [node(3), node(4), node(5)]);
        assert_eq!(pending(&store), sorted(&[3, 4, 5]));
        assert!(!store.dir.join("next.key").exists());
        let revealed = store.recipe.recover(None, &old, &old_log).unwrap();
        assert_eq!(revealed.public(), *log.current());

        for seed in [3, 4, 5] {
            assert!(restores(&store, &new, seed));
            assert!(!restores(&store, &phrase(), seed));
        }
        assert!(
            store
                .recipe
                .recover(Some(&phrase()), &old[..1], &log)
                .is_err()
        );
        let after = contents(&store);
        let with_old = store.quorum_rotate(
            node(OWN),
            TIME + 2,
            &pass(),
            &phrase(),
            collected(&store, &[3]),
        );
        assert!(matches!(
            with_old,
            Err(Error::RecoveryMismatch | Error::SharesDoNotCombine(_))
        ));
        assert_eq!(contents(&store), after);
        let next = store
            .quorum_rotate(node(OWN), TIME + 2, &pass(), &new, collected(&store, &[4]))
            .unwrap();
        assert_eq!(next.root_seq(), 3);
    }

    #[test]
    fn a_rotation_without_the_phrase_at_the_threshold_3_needs_three_shares() {
        let dir = TempDir::new("quorum-lost-3");
        let store = store_with(&dir, &[3, 4, 5]);
        start(&store, 3).unwrap();
        let new = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();

        let before = contents(&store);
        assert!(matches!(
            lost(&store, &new, &[3, 4]),
            Err(Error::TooFewShares { have: 2, need: 3 })
        ));
        assert_eq!(contents(&store), before);

        assert_eq!(lost(&store, &new, &[3, 4, 5]).unwrap().root_seq(), 2);
        assert_eq!(store.quorum().unwrap().unwrap().threshold(), 3);
    }

    #[test]
    fn a_rotation_without_the_phrase_exists_only_in_quorum_mode() {
        let dir = TempDir::new("quorum-lost-modes");
        let new = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let empty = || CollectedShares {
            root_seq: 0,
            set: 1,
            shares: Vec::new(),
            from: Vec::new(),
        };
        let stored = store_with(&dir, &[3, 4]);
        let in_phrase = RootStore::cheap(&dir.file("phrase"));
        in_phrase
            .init_with_phrase(&pass(), &phrase(), TIME)
            .unwrap();

        for store in [&stored, &in_phrase] {
            let before = contents(store);
            assert!(matches!(
                store.quorum_rotate_lost_phrase(node(OWN), TIME, &pass(), &new, empty()),
                Err(Error::NotQuorumMode { .. })
            ));
            assert!(matches!(
                store.share_call_without_phrase(node(OWN), Some(&pass())),
                Err(Error::NotQuorumMode { .. })
            ));
            assert_eq!(contents(store), before);
        }
    }

    #[test]
    fn a_call_without_the_phrase_needs_the_threshold_of_delivered_shares() {
        let dir = TempDir::new("quorum-lost-call");
        let store = store_with(&dir, &[3, 4, 5]);
        start(&store, 2).unwrap();
        let call = || store.share_call_without_phrase(node(OWN), Some(&pass()));
        let deliver = |seed: u8| {
            let path = crate::share::pending_path(&store.pending_shares(), node(seed));
            std::fs::remove_file(path).unwrap();
        };

        assert!(matches!(
            call(),
            Err(Error::TooFewShares { have: 0, need: 2 })
        ));
        deliver(3);
        assert!(matches!(
            call(),
            Err(Error::TooFewShares { have: 1, need: 2 })
        ));
        deliver(4);
        let made = call().unwrap();
        assert_eq!(made.need(), 2);
        assert_eq!(made.devices(), [node(3), node(4), node(5)]);
        assert_eq!(
            store.share_call(node(OWN), Some(&pass())).unwrap().need(),
            1
        );
        let other = Passphrase::new("another horse battery".to_string());
        assert!(matches!(
            store.share_call_without_phrase(node(OWN), Some(&other)),
            Err(Error::WrongPassphrase)
        ));

        store.revoke(node(4), node(OWN), Some(&pass())).unwrap();
        assert!(matches!(
            call(),
            Err(Error::TooFewShares { have: 1, need: 2 })
        ));
    }

    #[test]
    fn a_crash_at_any_step_of_a_rotation_without_the_phrase_leaves_one_phrase_in_force() {
        let new = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        let mut after = 1;
        loop {
            let dir = TempDir::new(&format!("quorum-lost-crash-{after}"));
            let store = store_with(&dir, &[3, 4]);
            start(&store, 2).unwrap();
            let done = lost(&store.stopping_after(after), &new, &[3, 4]).is_ok();

            store.status().unwrap();
            let log = store.key_log().unwrap();
            let state = store.quorum().unwrap().unwrap();
            assert_eq!(state.root_seq(), log.root_seq(), "step {after}");
            assert_eq!(pending(&store), sorted(&[3, 4]), "step {after}");
            let (old_works, new_works) =
                (restores(&store, &phrase(), 3), restores(&store, &new, 3));
            match log.root_seq() {
                1 => assert!(old_works && !new_works, "step {after}"),
                2 => assert!(new_works && !old_works, "step {after}"),
                other => panic!("step {after}: root key number {other}"),
            }
            assert!(done || log.root_seq() == 1 || after > 8, "step {after}");
            assert!(
                !store.dir.join("rotation.ready").exists()
                    && !store.dir.join("rotation.new").exists()
            );
            if log.root_seq() == 1 {
                assert_eq!(lost(&store, &new, &[3, 4]).unwrap().root_seq(), 2);
            }
            if done {
                break;
            }
            after += 1;
            assert!(after < 40);
        }
        assert!(after > 8);
    }

    fn in_phrase_mode(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();
        for seed in [OWN, 3, 4] {
            issue(&store, seed);
        }
        store
    }

    #[test]
    fn a_start_from_phrase_mode_reveals_the_key_of_the_phrase_and_keeps_the_phrase() {
        let dir = TempDir::new("quorum-from-phrase");
        let store = in_phrase_mode(&dir);
        let old = store.key_log().unwrap();
        let committed = store.recipe.next_key(&phrase(), old.current(), 1).unwrap();

        let before = contents(&store);
        let wrong = RecoveryPhrase::parse(OTHER_PHRASE).unwrap();
        assert!(matches!(
            store.quorum_start(node(OWN), TIME, &pass(), &wrong, 2),
            Err(Error::RecoveryMismatch)
        ));
        assert_eq!(contents(&store), before);

        let report = start(&store, 2).unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (1, 3));
        assert_eq!(store.mode().unwrap(), RootMode::Quorum);
        assert!(!store.dir.join("phrase.state").exists());
        assert!(!store.dir.join("next.key").exists());
        let log = store.key_log().unwrap();
        assert_eq!(*log.current(), committed.public());
        assert_eq!(pending(&store), sorted(&[3, 4]));
        let share = held(&store, 3);
        no_plain_share(&store, &[&share]);
        let next = store
            .recipe
            .recover(Some(&phrase()), std::slice::from_ref(&share), &log)
            .unwrap();
        assert!(log.commits_to(&next.public()));
        assert!(matches!(
            store.phrase_rotate(node(OWN), TIME, &pass(), &phrase()),
            Err(Error::NotPhraseMode { .. })
        ));
        assert!(matches!(
            store.phrase_start(node(OWN), TIME, &pass(), &phrase()),
            Err(Error::AlreadyQuorumMode { .. })
        ));

        let rotated = store
            .quorum_rotate(node(OWN), TIME, &pass(), &phrase(), collected(&store, &[3]))
            .unwrap();
        assert_eq!(rotated.root_seq(), 2);
    }

    #[test]
    fn a_crash_at_any_step_of_a_start_from_phrase_mode_leaves_one_mode() {
        let mut after = 1;
        loop {
            let dir = TempDir::new(&format!("quorum-from-phrase-crash-{after}"));
            let store = in_phrase_mode(&dir);
            let stopping = RootStore {
                stop_after: Some(after),
                ..store.clone()
            };
            let done = start(&stopping, 2).is_ok();

            let seq = store.key_log().unwrap().root_seq();
            match store.mode().unwrap() {
                RootMode::Phrase => {
                    assert_eq!(seq, 0, "step {after}");
                    assert!(store.quorum().unwrap().is_none(), "step {after}");
                    start(&store, 2).unwrap();
                }
                mode => {
                    assert_eq!((mode, seq), (RootMode::Quorum, 1), "step {after}");
                    assert!(!store.dir.join("phrase.state").exists(), "step {after}");
                }
            }
            assert_eq!(pending(&store), sorted(&[3, 4]), "step {after}");
            if done {
                break;
            }
            after += 1;
            assert!(after < 40);
        }
        assert!(after > 8);
    }

    #[test]
    fn a_quorum_of_a_test_build_is_refused_by_a_store_of_the_real_derivation() {
        let dir = TempDir::new("quorum-test-mark");
        let store = store_with(&dir, &[3, 4]);
        let real = RootStore::new(&store.dir);
        assert_eq!(real.mode().unwrap(), RootMode::Stored);
        start(&store, 2).unwrap();
        assert_eq!(
            std::fs::read(store.dir.join("quorum.state")).unwrap()[0],
            0xF1
        );

        assert!(matches!(real.status(), Err(Error::TestIdentity { .. })));
        assert!(matches!(real.quorum(), Err(Error::TestIdentity { .. })));
        assert!(matches!(
            real.share_call(node(OWN), Some(&pass())),
            Err(Error::TestIdentity { .. })
        ));

        let state = store.quorum().unwrap().unwrap();
        std::fs::write(store.dir.join("quorum.state"), state.encode()).unwrap();
        assert_eq!(real.quorum().unwrap(), Some(state));
        assert!(matches!(
            store.quorum(),
            Err(Error::InvalidQuorumFile(NOT_TEST))
        ));
    }

    #[test]
    fn a_request_is_made_only_in_quorum_mode_and_is_new_each_time() {
        let dir = TempDir::new("quorum-call");
        let store = store_with(&dir, &[3, 4]);
        start(&store, 2).unwrap();

        let first = store.share_call(node(OWN), Some(&pass())).unwrap();
        let second = store.share_call(node(OWN), Some(&pass())).unwrap();
        assert_ne!(first.request, second.request);
        assert_eq!((first.need(), first.devices()), (1, vec![node(3), node(4)]));
        first
            .request
            .verify(&store.key_log().unwrap(), node(OWN))
            .unwrap();
        assert!(matches!(
            store.share_call(node(OWN), None),
            Err(Error::PassphraseRequired)
        ));
    }
}
