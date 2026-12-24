use std::{
    fmt,
    fs::{remove_dir_all, rename},
    io,
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use super::{
    BUNDLE, CURRENT, DEVICES, KEY_LOG, PENDING, PHRASE, QUORUM, RECORD, RELAYS, REVOKED, RootMode,
    RootStore, exists, rotate::enough,
};
use crate::{
    bundle::RotationBundle,
    device_cert::{DeviceCert, DeviceName, DeviceRole},
    error::{Error, Result},
    fs::{create_private_dir, sync_parent, write_synced},
    id::NodeId,
    issued::IssuedDevice,
    passphrase::Passphrase,
    person::PersonId,
    phrase::RecoveryPhrase,
    quorum::QuorumState,
    recover::{LOGS_CONFLICT, NO_KITS, NOT_A_CANDIDATE, OWN_REVOKED, RecoveryKit, TWO_PERSONS},
    relay::{AddressRecord, RelayList},
    revocation::RevocationList,
    root::RootKey,
    root_store::RotationReport,
    rotation::{KeyLog, MAX_ROTATIONS},
    sealed,
    shamir::{SEED, Share, os_random},
    share::seal_pending,
};

const SUFFIX: &str = ".recovering";

fn invalid(reason: &'static str) -> Error {
    Error::InvalidRecovery(reason)
}

/// A recovery that was checked and is not written yet: the next root key is restored and
/// the key log confirms it.
///
/// [`RootStore::recovery_plan`] makes it. The person looks at
/// [`candidates`](Self::candidates) and decides which devices stay. Then
/// [`RootStore::recover`] writes the identity. The keys in the plan are wiped when it is
/// dropped.
pub struct RecoveryPlan {
    log: KeyLog,
    revealed: RootKey,
    after: Zeroizing<[u8; SEED]>,
    threshold: Option<u8>,
    candidates: Vec<IssuedDevice>,
    revoked: Vec<NodeId>,
    version: u64,
    relays: Option<RelayList>,
    records: Vec<AddressRecord>,
    own: NodeId,
    typed: bool,
}

impl RecoveryPlan {
    /// The person that is recovered.
    pub fn person_id(&self) -> PersonId {
        self.log.person_id()
    }

    /// The number of the root key before the recovery: the longest key log of the helpers.
    pub fn root_seq(&self) -> u32 {
        self.log.root_seq()
    }

    /// The newest address record of each relay of the person that the helpers gave. The
    /// recovery signs the relay list again and stores it in the root directory. It does
    /// not store the records: [`Locations::keep_records`](crate::Locations::keep_records)
    /// stores them next to the key of the node.
    pub fn address_records(&self) -> &[AddressRecord] {
        &self.records
    }

    /// The mode of the identity that was lost: [`RootMode::Quorum`] if a helper gave a
    /// share, and [`RootMode::Phrase`] otherwise.
    pub fn mode(&self) -> RootMode {
        match self.threshold {
            Some(_) => RootMode::Quorum,
            None => RootMode::Phrase,
        }
    }

    /// The devices that can get a new certificate: the devices of the rotation bundles of
    /// the helpers and the helpers themselves, without the devices that a revocation list
    /// of a helper names. A helper that missed a revocation still lists the revoked
    /// device here, so the person must look at the list.
    pub fn candidates(&self) -> &[IssuedDevice] {
        &self.candidates
    }
}

impl fmt::Debug for RecoveryPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryPlan")
            .field("person_id", &self.person_id())
            .field("root_seq", &self.root_seq())
            .field("mode", &self.mode())
            .field("candidates", &self.candidates.len())
            .finish_non_exhaustive()
    }
}

fn longest(kits: &[RecoveryKit]) -> Result<KeyLog> {
    let first = kits.first().ok_or(invalid(NO_KITS))?.proof.log();
    let mut longest = first;
    for (place, kit) in kits.iter().enumerate() {
        let log = kit.proof.log();
        if log.person_id() != first.person_id() {
            return Err(invalid(TWO_PERSONS));
        }
        if kits
            .iter()
            .take(place)
            .any(|other| log.conflicts_with(other.proof.log()))
        {
            return Err(invalid(LOGS_CONFLICT));
        }
        if log.is_longer_than(longest) {
            longest = log;
        }
    }
    Ok(longest.clone())
}

fn shares(kits: Vec<RecoveryKit>, log: &KeyLog) -> Vec<Share> {
    let mut shares: Vec<Share> = kits
        .into_iter()
        .filter(|kit| kit.proof.log().root_seq() == log.root_seq())
        .filter_map(|kit| kit.share)
        .collect();
    let newest = shares.iter().map(Share::set).max();
    shares.retain(|share| Some(share.set()) == newest);
    let mut seen = Vec::new();
    shares.retain(|share| {
        let new = !seen.contains(&share.x());
        seen.push(share.x());
        new
    });
    shares
}

fn revoked(kits: &[RecoveryKit]) -> (Vec<NodeId>, u64) {
    let mut nodes: Vec<NodeId> = Vec::new();
    let mut version = 0;
    for list in kits.iter().filter_map(|kit| kit.list.as_ref()) {
        version = version.max(list.version());
        for node in list.nodes() {
            if !nodes.contains(node) {
                nodes.push(*node);
            }
        }
    }
    (nodes, version)
}

fn relays(kits: &[RecoveryKit], log: &KeyLog) -> Option<RelayList> {
    let mut newest: Option<&RelayList> = None;
    for list in kits.iter().filter_map(|kit| kit.relays.as_ref()) {
        if list.verify_stored(log).is_ok() && newest.is_none_or(|held| list.is_newer_than(held)) {
            newest = Some(list);
        }
    }
    newest.cloned()
}

fn records(kits: &[RecoveryKit], list: Option<&RelayList>) -> Vec<AddressRecord> {
    let mut newest: Vec<AddressRecord> = Vec::new();
    let Some(list) = list else {
        return newest;
    };
    for record in kits.iter().flat_map(|kit| &kit.records) {
        if !list.contains(&record.relay()) {
            continue;
        }
        match newest
            .iter_mut()
            .find(|held| held.relay() == record.relay())
        {
            Some(held) if held.seq() < record.seq() => *held = record.clone(),
            Some(_) => {}
            None => newest.push(record.clone()),
        }
    }
    newest
}

fn candidates(kits: &[RecoveryKit], revoked: &[NodeId], own: NodeId) -> Vec<IssuedDevice> {
    let bundles = kits
        .iter()
        .filter_map(|kit| kit.bundle.as_ref())
        .flat_map(|bundle| bundle.certs());
    let helpers = kits.iter().map(|kit| kit.proof.cert());
    let mut certs: Vec<&DeviceCert> = Vec::new();
    for cert in bundles.chain(helpers) {
        match certs.iter_mut().find(|known| known.node() == cert.node()) {
            Some(known) if cert.root_seq() > known.root_seq() => *known = cert,
            Some(_) => {}
            None => certs.push(cert),
        }
    }
    certs
        .into_iter()
        .filter(|cert| cert.node() != own && !revoked.contains(&cert.node()))
        .map(|cert| {
            IssuedDevice::new(
                cert.node(),
                cert.role().clone(),
                cert.issued_at(),
                cert.name().clone(),
            )
        })
        .collect()
}

impl RootStore {
    fn recovering(&self) -> PathBuf {
        match self.dir.file_name() {
            Some(name) => {
                let mut name = name.to_os_string();
                name.push(SUFFIX);
                self.dir.with_file_name(name)
            }
            None => self.dir.join(SUFFIX),
        }
    }

    pub(super) fn drop_unfinished_recovery(&self) -> Result<()> {
        let temp = self.recovering();
        if exists(&temp)? {
            remove_dir_all(&temp)
                .and_then(|()| sync_parent(&temp))
                .map_err(|source| not_written(&temp, source))?;
        }
        Ok(())
    }

    /// Checks a recovery of the identity on this machine and writes nothing.
    ///
    /// `kits` come from [`Node::recover`](crate::Node::recover), one from each device that
    /// helps. `own` is the node of this machine. The directory of the store must hold no
    /// identity. The plan uses the longest key log of the kits, and it stops with
    /// [`Error::InvalidRecovery`] if two logs conflict or the kits are of two persons.
    ///
    /// If a kit holds a share of the current root key, the identity was in quorum mode:
    /// the phrase and the shares must restore the next root key, and as many devices as
    /// the threshold less one must have given a share ([`Error::TooFewShares`]). Without a
    /// share the phrase alone must give the key. The key log must commit to the key. A
    /// wrong phrase is [`Error::RecoveryMismatch`] in quorum mode. Without a share the error
    /// is [`Error::RecoveryWithoutShare`]: the phrase is wrong, or the identity is in
    /// quorum mode and no helper gave a share.
    ///
    /// The call derives two keys from the phrase and is two times as slow as
    /// [`RecoveryPhrase::next_key`].
    pub fn recovery_plan(
        &self,
        kits: Vec<RecoveryKit>,
        own: NodeId,
        phrase: &RecoveryPhrase,
    ) -> Result<RecoveryPlan> {
        self.vacant()?;
        let log = longest(&kits)?;
        if log.rotations().len() >= MAX_ROTATIONS {
            return Err(Error::KeyLogFull);
        }
        let (revoked, version) = revoked(&kits);
        if revoked.contains(&own) {
            return Err(invalid(OWN_REVOKED));
        }
        let candidates = candidates(&kits, &revoked, own);
        let relays = relays(&kits, &log);
        let records = records(&kits, relays.as_ref());

        let shares = shares(kits, &log);
        let (revealed, threshold) = match shares.first().map(Share::threshold) {
            Some(threshold) => {
                let need = usize::from(threshold).saturating_sub(1);
                if shares.len() < need {
                    return Err(Error::TooFewShares {
                        have: shares.len(),
                        need,
                    });
                }
                let key = self.recipe.recover(Some(phrase), &shares, &log)?;
                (key, Some(threshold))
            }
            None => match self.committed(phrase, &log) {
                Ok(key) => (key, None),
                Err(Error::RecoveryMismatch) => return Err(Error::RecoveryWithoutShare),
                Err(error) => return Err(error),
            },
        };
        drop(shares);

        let seq = log.root_seq().saturating_add(2);
        let after = self.recipe.seed_for(phrase, &revealed.public(), seq)?;
        Ok(RecoveryPlan {
            version: version.checked_add(1).ok_or(Error::RevocationListFull)?,
            log,
            revealed,
            after,
            threshold,
            candidates,
            revoked,
            relays,
            records,
            own,
            typed: phrase.typed(),
        })
    }

    /// Writes the recovered identity and rotates its root key, in one step.
    ///
    /// `keep` names the candidates of the plan that stay devices of the person. Each
    /// other candidate goes on the new revocation list, next to the devices that the
    /// lists of the helpers name. The restored key becomes the current root key. The next
    /// key comes from the same phrase. If the identity was in quorum mode and at least two
    /// devices stay, the next key is split again: a new seed and set 1 for the devices that
    /// stay. With fewer devices the identity is in phrase mode. This machine becomes a
    /// device with the full role and the name `name`. Each device that stays gets a new
    /// certificate, and the bundle of [`RootStore::rotation_bundle`] holds them.
    ///
    /// `passphrase` encrypts the root key and must have at least 10 characters. All files
    /// are written to a directory next to the directory of the store, and one rename
    /// commits them. A crash before it leaves no identity, and the next use of the store
    /// removes what is left.
    #[expect(
        clippy::too_many_lines,
        reason = "one recovery: every file of the new store is built first and then written in one step, so that a failure leaves no half of a store"
    )]
    pub fn recover(
        &self,
        plan: RecoveryPlan,
        keep: &[NodeId],
        name: DeviceName,
        issued_at: u64,
        passphrase: &Passphrase,
    ) -> Result<RotationReport> {
        passphrase.check_new()?;
        self.drop_unfinished_recovery()?;
        self.vacant()?;
        let known = |node: &NodeId| plan.candidates.iter().any(|device| device.node() == *node);
        if !keep.iter().all(known) {
            return Err(invalid(NOT_A_CANDIDATE));
        }

        let own = plan.own;
        let mut revoked = plan.revoked;
        let mut devices = vec![IssuedDevice::new(own, DeviceRole::Full, issued_at, name)];
        for device in plan.candidates {
            if keep.contains(&device.node()) {
                let (role, name) = (device.role().clone(), device.name().clone());
                devices.push(IssuedDevice::new(device.node(), role, issued_at, name));
            } else {
                revoked.push(device.node());
            }
        }
        let members: Vec<NodeId> = devices.iter().skip(1).map(IssuedDevice::node).collect();

        let seq = plan.log.root_seq().saturating_add(1);
        let quorum = plan
            .threshold
            .filter(|threshold| enough(*threshold, &members).is_ok());
        let (next, sets) = match quorum {
            Some(threshold) => {
                let state = QuorumState::new(seq, 1, threshold, &members)?;
                let (next, shares) =
                    self.recipe
                        .create_from(&plan.after, threshold, &state.xs(), 1, os_random)?;
                (next.public(), Some((state, shares)))
            }
            None => (self.recipe.key(&plan.after)?.public(), None),
        };
        let revealed = plan.revealed;
        let log = plan.log.rotate_to(&revealed, &next)?;

        let mut certs = Vec::with_capacity(devices.len());
        for device in &devices {
            let (role, name) = (device.role().clone(), device.name().clone());
            certs.push(DeviceCert::issue(
                &revealed,
                &log,
                device.node(),
                role,
                name,
                issued_at,
            )?);
        }
        let report = RotationReport::new(log.root_seq(), certs.len(), true);

        let mut files = vec![
            (CURRENT, sealed::seal(&revealed, passphrase, &self.policy)?),
            (KEY_LOG, log.to_canonical_bytes()),
            (DEVICES, self.devices_bytes(&devices)?),
            (
                BUNDLE,
                self.bundle_bytes(&RotationBundle::new(log.clone(), certs))?,
            ),
        ];
        if !revoked.is_empty() {
            let list = RevocationList::sign(&revealed, &log, plan.version, revoked)?;
            files.push((REVOKED, list.to_canonical_bytes()));
        }
        if let Some(held) = &plan.relays {
            let relays = RelayList::sign(&revealed, &log, held.version(), held.keys().to_vec())?;
            files.push((RELAYS, relays.to_canonical_bytes()));
        }
        match &sets {
            Some((state, _)) => files.push((QUORUM, state.encode_for(self.recipe.test()))),
            None => files.push((PHRASE, self.phrase_state(log.root_seq()))),
        }
        files.push((RECORD, log.inception().to_canonical_bytes()));

        let temp = self.recovering();
        create_private_dir(&temp).map_err(|source| not_written(&temp, source))?;
        let written = (|| {
            if let Some((state, shares)) = sets {
                seal_pending(
                    shares,
                    &state.devices(),
                    &log,
                    &revealed,
                    &temp.join(PENDING),
                )?;
            }
            for (name, bytes) in &files {
                let path = temp.join(name);
                write_synced(&path, bytes).map_err(|source| not_written(&path, source))?;
            }
            sync_parent(&temp.join(RECORD)).map_err(|source| not_written(&temp, source))?;
            #[cfg(test)]
            if self.stop_after == Some(1) {
                return Ok(false);
            }
            rename(&temp, &self.dir)
                .and_then(|()| sync_parent(&self.dir))
                .map_err(|source| not_written(&self.dir, source))?;
            Ok(true)
        })();
        match written {
            Ok(true) => {
                self.phrase_was_used(plan.typed, issued_at);
                Ok(report)
            }
            Ok(false) => Err(not_written(
                &temp,
                io::Error::other("the test stopped here"),
            )),
            Err(error) => {
                let _ = remove_dir_all(&temp);
                Err(error)
            }
        }
    }
}

fn not_written(path: &Path, source: io::Error) -> Error {
    Error::WriteFile {
        path: path.to_path_buf(),
        source,
    }
}
