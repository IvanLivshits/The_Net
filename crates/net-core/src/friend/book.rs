use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use iroh::SecretKey;
use tokio::sync::Notify;

use super::{
    FriendEntry, FriendName,
    record::{Digest, FriendRecord, MAX_RECORD, Mark, Met, State},
    signers::{Signers, Skipped, files_with},
};
use crate::{
    access::FriendLevel,
    device_cert::{DeviceCert, DeviceRole},
    device_proof::DeviceProof,
    domain::{FRIEND_DIGEST, hash},
    error::{Error, Result},
    fs,
    hello::{FOREIGN, NOT_A_CERT, NOT_VALID},
    id::NodeId,
    person::PersonId,
    revocation::RevocationList,
    rotation::{KeyLog, RotationRecord, Tip, TipRecord},
};

/// How many friends a person can have.
pub(crate) const MAX_FRIENDS: usize = 4096;
/// How many removals of friends a device takes from another device.
pub(crate) const MAX_REMOVALS: usize = 4096;
/// How many records a book holds: the friends and the removals.
pub(crate) const MAX_RECORDS: usize = MAX_FRIENDS + MAX_REMOVALS;

const EXTENSION: &str = "friend";

pub(crate) const FULL: &str = "the list of friends is full";
pub(crate) const NOT_STORED: &str = "the friend is in use, but the file could not be written";
pub(crate) const NOT_A_FRIEND: &str = "the person is not a friend";
pub(crate) const NOT_CONTINUED: &str =
    "the rotation records do not continue the key log of the friend";
pub(crate) const NOT_A_LIST: &str = "the revocation list of the friend is not well formed";
pub(crate) const REVOKED: &str = "the person of the device revoked it";
pub(crate) const NO_TIP: &str =
    "the device of the friend did not show the record that this node holds the hash of";
pub(crate) const SIGNER_UNKNOWN: &str =
    "the certificate of the device that signed the entry of a friend is not known";
pub(crate) const REMOVALS_FULL: &str = "the list of removed friends is full";
pub(crate) const OLDER_KEY: &str =
    "the device of the friend showed an older key than another device of this person named";

pub(crate) const NOT_IN_PLACE: &str = "the file is not in its place";

/// Where a record of a friend comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// This device made it, after the ceremony or for a removal.
    Own,
    /// Another device of the person with the full role sent it.
    FullRole,
    /// Another device of the person with the limited role sent it.
    LimitedRole,
}

/// What the device of a friend shows in its hello.
pub(crate) struct Shown {
    pub(crate) tip: Option<TipRecord>,
    pub(crate) records: Vec<RotationRecord>,
    pub(crate) cert: Vec<u8>,
    pub(crate) list: Vec<u8>,
    pub(crate) head: [u8; 32],
}

type Outcome<T> = std::result::Result<T, &'static str>;

/// A friend of the person: another person whose devices the devices of this person accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friend {
    person: PersonId,
    name: FriendName,
    level: FriendLevel,
    devices: Vec<NodeId>,
    trust: FriendTrust,
}

/// What this device knows about the keys of a friend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendTrust {
    /// This device checked the keys of the friend itself.
    Checked,
    /// Another device of the person added the friend, and this device did not meet a
    /// device of the friend yet. The first hello with one checks the keys.
    OnTrust,
    /// This device checked the keys of the friend, and they were not the keys that another
    /// device of the person named.
    Corrected,
    /// A device of the friend showed an older key than another device of the person
    /// named. This device refused it and did not check the keys.
    OlderKeyShown,
}

impl FriendTrust {
    /// One sentence for the person, or nothing when this device checked the keys and
    /// found them as named. It names no command and no button.
    pub fn explain(&self) -> Option<&'static str> {
        match self {
            Self::Checked => None,
            Self::OnTrust => Some("This device has not checked this friend yet. A ping checks it."),
            Self::Corrected => Some(
                "Another device of yours gave a wrong key for this friend. This device corrected it. Check your devices.",
            ),
            Self::OlderKeyShown => Some(
                "A device of this friend showed an older key than another device of yours named. Remove the friend and add them again to settle it.",
            ),
        }
    }
}

impl Friend {
    /// What this device knows about the keys of the friend.
    pub fn trust(&self) -> FriendTrust {
        self.trust
    }

    /// The person that is the friend.
    pub fn person(&self) -> PersonId {
        self.person
    }

    /// The name that the person gave to the friend.
    pub fn name(&self) -> &FriendName {
        &self.name
    }

    /// What the friend may use.
    pub fn level(&self) -> FriendLevel {
        self.level
    }

    /// The devices of the friend that this person knows, at most 8. The device that
    /// connected last is first.
    pub fn devices(&self) -> &[NodeId] {
        &self.devices
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Nothing,
    State,
    Entry,
}

impl Change {
    pub(crate) fn is_change(self) -> bool {
        self != Self::Nothing
    }
}

#[derive(Debug, Default)]
struct Held {
    records: HashMap<PersonId, FriendRecord>,
    removals: usize,
}

impl std::ops::Deref for Held {
    type Target = HashMap<PersonId, FriendRecord>;

    fn deref(&self) -> &Self::Target {
        &self.records
    }
}

impl Held {
    fn put(&mut self, record: FriendRecord) {
        let removal = record.state.is_none();
        let was = self.records.insert(record.entry.friend(), record);
        let was_removal = was.is_some_and(|was| was.state.is_none());
        self.removals = self.removals + usize::from(removal) - usize::from(was_removal);
    }

    fn room(&self, new: &FriendRecord) -> Outcome<()> {
        let added = self.records.len() - self.removals;
        let held = self.records.contains_key(&new.entry.friend());
        match new.state.is_some() {
            true if added >= MAX_FRIENDS => Err(FULL),
            true if !held && self.records.len() >= MAX_RECORDS => Err(FULL),
            false if !held && self.removals >= MAX_REMOVALS => Err(REMOVALS_FULL),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct FriendBook {
    dir: Option<PathBuf>,
    records: Mutex<Held>,
    signers: Signers,
    writing: Mutex<()>,
    news: Notify,
}

fn file_of(dir: &Path, friend: PersonId) -> PathBuf {
    dir.join(format!("{friend}.{EXTENSION}"))
}

fn friend_of(record: &FriendRecord) -> Option<Friend> {
    let state = record.state.as_ref()?;
    Some(Friend {
        person: record.entry.friend(),
        name: record.entry.name()?.clone(),
        level: record.entry.level(),
        devices: state.nodes(),
        trust: match state.mark {
            Mark::Checked => FriendTrust::Checked,
            Mark::OnTrust => FriendTrust::OnTrust,
            Mark::Corrected => FriendTrust::Corrected,
            Mark::OlderShown => FriendTrust::OlderKeyShown,
        },
    })
}

impl FriendBook {
    /// Reads the directory of the friends. A file that cannot be read, that has another
    /// version or that does not verify is skipped: the node starts without it, and the
    /// second value names each such file.
    pub(crate) fn load(dir: Option<PathBuf>, own: Option<&KeyLog>) -> Result<(Self, Vec<Skipped>)> {
        let (Some(dir), Some(own)) = (dir, own) else {
            return Ok((Self::default(), Vec::new()));
        };
        let mut skipped = Vec::new();
        let signers = Signers::load(&dir, own, &mut skipped)?;
        let mut records = Held::default();
        for path in files_with(&dir, EXTENSION).map_err(|reason| broken(&dir, reason))? {
            let read = read(&path, &signers, own).and_then(|record| {
                let placed = file_of(&dir, record.entry.friend()) == path;
                match placed && records.room(&record).is_ok() {
                    true => Ok(record),
                    false => Err(NOT_IN_PLACE.to_string()),
                }
            });
            match read {
                Ok(record) => records.put(record),
                Err(reason) => skipped.push((path, reason)),
            }
        }
        let book = Self {
            dir: Some(dir),
            records: Mutex::new(records),
            signers,
            ..Self::default()
        };
        Ok((book, skipped))
    }

    fn records(&self) -> MutexGuard<'_, Held> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn level_of(&self, person: PersonId) -> Option<FriendLevel> {
        let records = self.records();
        let record = records.get(&person)?;
        record.state.as_ref().map(|_| record.entry.level())
    }

    pub(crate) fn state_of(&self, person: PersonId) -> Option<State> {
        self.records().get(&person)?.state.clone()
    }

    pub(crate) fn friend(&self, person: PersonId) -> Option<Friend> {
        self.records().get(&person).and_then(friend_of)
    }

    pub(crate) fn revoked(&self, person: PersonId, device: &NodeId) -> bool {
        let records = self.records();
        let state = records
            .get(&person)
            .and_then(|record| record.state.as_ref());
        state.is_some_and(|state| state.revokes(device))
    }

    pub(crate) fn friends(&self) -> Vec<Friend> {
        let mut friends: Vec<Friend> = self.records().values().filter_map(friend_of).collect();
        friends.sort_by(|a, b| {
            (a.name.as_str(), a.person.as_bytes()).cmp(&(b.name.as_str(), b.person.as_bytes()))
        });
        friends
    }

    pub(crate) fn digests(&self) -> Vec<Digest> {
        let mut digests: Vec<Digest> = self.records().values().map(FriendRecord::digest).collect();
        digests.sort_by_key(|digest| digest.friend);
        digests
    }

    pub(crate) fn root(&self) -> [u8; 32] {
        let bytes: Vec<u8> = self
            .digests()
            .into_iter()
            .flat_map(Digest::to_bytes)
            .collect();
        hash(FRIEND_DIGEST, &bytes)
    }

    pub(crate) fn record(&self, friend: &[u8; 32]) -> Option<FriendRecord> {
        self.records().get(&PersonId::from_bytes(*friend)).cloned()
    }

    pub(crate) async fn news(&self) {
        self.news.notified().await;
    }

    #[cfg(test)]
    pub(crate) fn hold(&self, record: FriendRecord) {
        self.records().put(record);
    }

    pub(crate) fn learn(&self, cert: DeviceCert, own: &KeyLog) -> Outcome<()> {
        self.signers.learn(cert, own, self.dir.as_deref())
    }

    pub(crate) fn signers_of(&self, friends: &[[u8; 32]]) -> Vec<DeviceCert> {
        let nodes: Vec<NodeId> = {
            let records = self.records();
            friends
                .iter()
                .filter_map(|friend| records.get(&PersonId::from_bytes(*friend)))
                .map(|record| record.entry.signer())
                .collect()
        };
        self.signers.of(&nodes)
    }

    /// Takes a record. Nothing in a record proves what it says about the friend, so the
    /// book takes that only from this device and, on trust, from a device with the full
    /// role.
    pub(crate) fn take(
        &self,
        record: FriendRecord,
        own: &KeyLog,
        source: Source,
    ) -> Outcome<Change> {
        if !self.signers.holds(&record.entry.signer()) {
            return Err(SIGNER_UNKNOWN);
        }
        record.check(own.person_id())?;
        let friend = record.entry.friend();
        let change = {
            let mut records = self.records();
            let (merged, change) = match records.get(&friend) {
                None => match fresh(record, source) {
                    Some(record) => {
                        records.room(&record)?;
                        (record, Change::Entry)
                    }
                    None => return Ok(Change::Nothing),
                },
                Some(held) => {
                    let (merged, change) = merge(held, record, source);
                    if change == Change::Entry && held.state.is_none() && merged.state.is_some() {
                        records.room(&merged)?;
                    }
                    (merged, change)
                }
            };
            if change.is_change() {
                records.put(merged);
            }
            change
        };
        if change.is_change() {
            self.store(friend)?;
        }
        Ok(change)
    }

    fn store(&self, friend: PersonId) -> Outcome<()> {
        let Some(dir) = &self.dir else {
            return Ok(());
        };
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(bytes) = self.records().get(&friend).map(FriendRecord::to_bytes) else {
            return Ok(());
        };
        let (path, bytes) = (file_of(dir, friend), bytes?);
        fs::create_private_dir(dir)
            .and_then(|()| fs::stage(&path, &bytes))
            .and_then(|tmp| fs::promote(&tmp, &path))
            .map_err(|_| NOT_STORED)
    }

    pub(crate) fn meet(
        &self,
        friend: PersonId,
        given: Shown,
        remote: NodeId,
        now: u64,
    ) -> Outcome<()> {
        let (outcome, stored, spread) = {
            let mut held = self.records();
            let record = held.records.get_mut(&friend).ok_or(NOT_A_FRIEND)?;
            let before = record.digest();
            let state = record.state.as_mut().ok_or(NOT_A_FRIEND)?;
            let was = state.clone();
            let outcome = shown(state, friend, given, remote, now);
            let stored = *state != was;
            (outcome, stored, record.digest() != before)
        };
        if stored {
            self.store(friend)?;
        }
        if spread {
            self.news.notify_one();
        }
        outcome
    }

    pub(crate) fn add(
        &self,
        secret: &SecretKey,
        own: &DeviceProof,
        theirs: &DeviceProof,
        name: FriendName,
        now: u64,
    ) -> Result<Friend> {
        let friend = theirs.cert().person_id();
        let entry = self.signed(secret, own, friend, Some(name), now)?;
        let mut state = State::new(&Tip::of(theirs.log()));
        state.see(theirs.cert().node(), now);
        let record = FriendRecord {
            entry,
            state: Some(state),
        };
        self.learn(own.cert().clone(), own.log())
            .and_then(|()| self.take(record, own.log(), Source::Own))
            .map_err(Error::FriendNotTaken)?;
        self.friend(friend)
            .ok_or(Error::NotAFriend { person: friend })
    }

    pub(crate) fn remove(
        &self,
        secret: &SecretKey,
        own: &DeviceProof,
        friend: PersonId,
        now: u64,
    ) -> Result<()> {
        if self.level_of(friend).is_none() {
            return Err(Error::NotAFriend { person: friend });
        }
        let record = FriendRecord {
            entry: self.signed(secret, own, friend, None, now)?,
            state: None,
        };
        self.learn(own.cert().clone(), own.log())
            .and_then(|()| self.take(record, own.log(), Source::Own))
            .map(|_| ())
            .map_err(Error::FriendNotTaken)
    }

    fn signed(
        &self,
        secret: &SecretKey,
        own: &DeviceProof,
        friend: PersonId,
        name: Option<FriendName>,
        now: u64,
    ) -> Result<FriendEntry> {
        if *own.cert().role() != DeviceRole::Full {
            return Err(Error::FriendsNeedFullRole);
        }
        let held = self.records().get(&friend).map(|held| held.entry.version());
        let held = held.unwrap_or(0);
        let version = match (held.checked_add(1), &name) {
            (Some(next), _) => next,
            (None, None) => held,
            (None, Some(_)) => return Err(Error::FriendNotTaken(super::VERSIONS_SPENT)),
        };
        FriendEntry::sign(secret, own.cert().person_id(), friend, version, name, now)
    }
}

fn fresh(record: FriendRecord, source: Source) -> Option<FriendRecord> {
    let state = match (record.state, source) {
        (Some(_), Source::LimitedRole) => return None,
        (Some(state), Source::FullRole) => Some(state.on_trust()),
        (state, _) => state,
    };
    Some(FriendRecord {
        entry: record.entry,
        state,
    })
}

fn shown(
    state: &mut State,
    friend: PersonId,
    given: Shown,
    remote: NodeId,
    now: u64,
) -> Outcome<()> {
    let record = given.tip.ok_or(NO_TIP)?;
    let mut tip = state.tip_of(friend, &record).ok_or(NOT_CONTINUED)?;
    let mut at_held = (tip.seq() == state.root_seq).then(|| tip.link());
    for record in &given.records {
        tip = tip.extended(record).map_err(|_| NOT_CONTINUED)?;
        if tip.seq() == state.root_seq {
            at_held = Some(tip.link());
        }
    }
    if tip.link() != given.head {
        return Err(NOT_CONTINUED);
    }
    let cert = DeviceCert::from_canonical_bytes(&given.cert).map_err(|_| NOT_A_CERT)?;
    if cert.node() != remote {
        return Err(FOREIGN);
    }
    if cert.person_id() != friend {
        return Err(NOT_VALID);
    }
    cert.verify_at(tip.seq(), tip.key())
        .map_err(|_| NOT_VALID)?;
    if state.meet(&tip, at_held) == Met::Older {
        return Err(OLDER_KEY);
    }
    if !given.list.is_empty() {
        let list = RevocationList::from_canonical_bytes(&given.list).map_err(|_| NOT_A_LIST)?;
        state.take_list(&list, &tip);
    }
    if !state.confirm(&remote) || state.revokes(&remote) {
        return Err(REVOKED);
    }
    state.see(remote, now);
    Ok(())
}

fn merge(held: &FriendRecord, new: FriendRecord, source: Source) -> (FriendRecord, Change) {
    let replaces = new.entry.replaces(&held.entry);
    if !replaces && new.entry != held.entry {
        return (held.clone(), Change::Nothing);
    }
    let entry_change = match replaces {
        true => Change::Entry,
        false => Change::Nothing,
    };
    let Some(theirs) = new.state else {
        let record = FriendRecord {
            entry: new.entry,
            state: None,
        };
        return (record, entry_change);
    };
    let state = match (held.state.clone(), source) {
        (_, Source::Own) => theirs,
        (Some(mut state), Source::FullRole) => {
            state.merge(theirs);
            state
        }
        (Some(state), Source::LimitedRole) => state,
        (None, Source::FullRole) => theirs.on_trust(),
        (None, Source::LimitedRole) => return (held.clone(), Change::Nothing),
    };
    let change = match (replaces, Some(&state) != held.state.as_ref()) {
        (true, _) => Change::Entry,
        (false, true) => Change::State,
        (false, false) => Change::Nothing,
    };
    let record = FriendRecord {
        entry: new.entry,
        state: Some(state),
    };
    (record, change)
}

fn read(path: &Path, signers: &Signers, own: &KeyLog) -> std::result::Result<FriendRecord, String> {
    let limit = u64::try_from(MAX_RECORD).unwrap_or(u64::MAX);
    let bytes = fs::read_limited(path, limit).map_err(|source| source.to_string())?;
    let record = FriendRecord::from_bytes(&bytes).map_err(str::to_string)?;
    if !signers.holds(&record.entry.signer()) {
        return Err(SIGNER_UNKNOWN.to_string());
    }
    record.check(own.person_id()).map_err(str::to_string)?;
    Ok(record)
}

pub(super) fn broken(path: &Path, reason: String) -> Error {
    Error::InvalidFriendFile {
        path: path.to_path_buf(),
        reason,
    }
}
