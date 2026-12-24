use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use iroh::SecretKey;
use tokio::sync::Notify;

use super::{
    FriendEntry, FriendName,
    record::{Digest, FriendRecord, MAX_RECORD, State},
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
    rotation::{KeyLog, RotationRecord},
};

/// How many friends and removed friends a person can have.
pub(crate) const MAX_FRIENDS: usize = 1024;

const EXTENSION: &str = "friend";

pub(crate) const FULL: &str = "the list of friends is full";
pub(crate) const NOT_STORED: &str = "the friend is in use, but the file could not be written";
pub(crate) const NOT_A_FRIEND: &str = "the person is not a friend";
pub(crate) const NOT_CONTINUED: &str =
    "the rotation records do not continue the key log of the friend";
pub(crate) const NOT_A_LIST: &str = "the revocation list of the friend is not well formed";
pub(crate) const REVOKED: &str = "the person of the device revoked it";

type Outcome<T> = std::result::Result<T, &'static str>;

/// A friend of the person: another person whose devices the devices of this person accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friend {
    person: PersonId,
    name: FriendName,
    level: FriendLevel,
    devices: Vec<NodeId>,
}

impl Friend {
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
pub(crate) struct FriendBook {
    dir: Option<PathBuf>,
    records: Mutex<HashMap<PersonId, FriendRecord>>,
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
    })
}

impl FriendBook {
    pub(crate) fn load(dir: Option<PathBuf>, own: Option<&KeyLog>) -> Result<Self> {
        let (Some(dir), Some(own)) = (dir, own) else {
            return Ok(Self::default());
        };
        let mut records = HashMap::new();
        let listed = match std::fs::read_dir(&dir) {
            Ok(listed) => Some(listed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(source) => return Err(broken(&dir, source.to_string())),
        };
        for file in listed.into_iter().flatten() {
            let path = file
                .map_err(|source| broken(&dir, source.to_string()))?
                .path();
            if path
                .extension()
                .is_none_or(|extension| extension != EXTENSION)
            {
                continue;
            }
            let record = read(&path, own)?;
            if file_of(&dir, record.entry.friend()) != path || records.len() >= MAX_FRIENDS {
                return Err(broken(&path, "the file is not in its place".to_string()));
            }
            records.insert(record.entry.friend(), record);
        }
        Ok(Self {
            dir: Some(dir),
            records: Mutex::new(records),
            ..Self::default()
        })
    }

    fn records(&self) -> MutexGuard<'_, HashMap<PersonId, FriendRecord>> {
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

    pub(crate) fn take(&self, record: FriendRecord, own: &KeyLog) -> Outcome<Change> {
        record.check(own)?;
        let friend = record.entry.friend();
        let change = {
            let mut records = self.records();
            let (merged, change) = match records.get(&friend) {
                None if records.len() >= MAX_FRIENDS => return Err(FULL),
                None => (record, Change::Entry),
                Some(held) => merge(held, record),
            };
            if change.is_change() {
                records.insert(friend, merged);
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

    #[expect(
        clippy::too_many_arguments,
        reason = "one hello of a device of a friend: what the device showed, its key, the tip that it named and the time are each an input of the check"
    )]
    pub(crate) fn meet(
        &self,
        friend: PersonId,
        records: Vec<RotationRecord>,
        cert: &[u8],
        list: &[u8],
        remote: NodeId,
        tip: [u8; 32],
        now: u64,
    ) -> Outcome<DeviceProof> {
        let (outcome, stored, spread) = {
            let mut held = self.records();
            let record = held.get_mut(&friend).ok_or(NOT_A_FRIEND)?;
            let before = record.digest();
            let state = record.state.as_mut().ok_or(NOT_A_FRIEND)?;
            let was = state.clone();
            let outcome = shown(state, records, cert, list, remote, tip, now);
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
        let mut state = State::new(theirs.log().clone());
        state.see(theirs.cert().clone(), now);
        let record = FriendRecord {
            entry,
            signer: own.cert().clone(),
            state: Some(state),
        };
        self.take(record, own.log())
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
            signer: own.cert().clone(),
            state: None,
        };
        self.take(record, own.log())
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

fn shown(
    state: &mut State,
    records: Vec<RotationRecord>,
    cert: &[u8],
    list: &[u8],
    remote: NodeId,
    tip: [u8; 32],
    now: u64,
) -> Outcome<DeviceProof> {
    if !records.is_empty() {
        let log = state.log.extended(records).map_err(|_| NOT_CONTINUED)?;
        if log.tip() != tip {
            return Err(NOT_CONTINUED);
        }
        state.grow(log);
    }
    if state.log.tip() != tip {
        return Err(NOT_CONTINUED);
    }
    let cert = DeviceCert::from_canonical_bytes(cert).map_err(|_| NOT_A_CERT)?;
    if cert.node() != remote {
        return Err(FOREIGN);
    }
    cert.verify(&state.log).map_err(|_| NOT_VALID)?;
    if !list.is_empty() {
        let list = RevocationList::from_canonical_bytes(list).map_err(|_| NOT_A_LIST)?;
        state.take_list(list);
    }
    if state.revokes(&remote) {
        return Err(REVOKED);
    }
    state.see(cert.clone(), now);
    Ok(DeviceProof::new(state.log.clone(), cert))
}

fn merge(held: &FriendRecord, new: FriendRecord) -> (FriendRecord, Change) {
    let replaces = new.entry.replaces(&held.entry);
    if !replaces && new.entry != held.entry {
        return (held.clone(), Change::Nothing);
    }
    let Some(theirs) = new.state else {
        let change = match replaces {
            true => Change::Entry,
            false => Change::Nothing,
        };
        return (
            FriendRecord {
                entry: new.entry,
                signer: new.signer,
                state: None,
            },
            change,
        );
    };
    let mut state = held
        .state
        .clone()
        .unwrap_or_else(|| State::new(theirs.log.clone()));
    let before = state.clone();
    state.grow(theirs.log);
    if let Some(list) = theirs.revoked {
        state.take_list(list);
    }
    for known in theirs.devices {
        state.see(known.cert, known.seen);
    }
    let change = match (replaces, state != before) {
        (true, _) => Change::Entry,
        (false, true) => Change::State,
        (false, false) => Change::Nothing,
    };
    let record = FriendRecord {
        entry: new.entry,
        signer: new.signer,
        state: Some(state),
    };
    (record, change)
}

fn broken(path: &Path, reason: String) -> Error {
    Error::InvalidFriendFile {
        path: path.to_path_buf(),
        reason,
    }
}

fn read(path: &Path, own: &KeyLog) -> Result<FriendRecord> {
    let limit = u64::try_from(MAX_RECORD).unwrap_or(u64::MAX);
    let bytes = fs::read_limited(path, limit).map_err(|source| broken(path, source.to_string()))?;
    let record =
        FriendRecord::from_bytes(&bytes).map_err(|reason| broken(path, reason.to_string()))?;
    record
        .check(own)
        .map_err(|reason| broken(path, reason.to_string()))?;
    Ok(record)
}
