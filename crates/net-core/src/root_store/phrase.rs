use super::{PHRASE, RootStore, rotate::Plan};
use crate::{
    error::{Error, Result},
    fs::read_limited,
    id::NodeId,
    passphrase::Passphrase,
    person::PersonId,
    phrase::RecoveryPhrase,
    root::RootKey,
    root_store::RotationReport,
    rotation::KeyLog,
};

const VERSION: u8 = 0x01;
const REAL: u8 = 0x01;
const TEST: u8 = 0xF1;
const LENGTH: usize = 6;

pub(crate) const NOT_A_STATE: &str = "the file does not hold a state of phrase mode";
pub(crate) const OTHER_ROOT_KEY: &str = "the state is of another root key than the key log";
pub(crate) const QUORUM_TOO: &str = "the directory holds a quorum too";
pub(crate) const NOT_TEST: &str = "a test store cannot use an identity of the real derivation";

/// Where the next root key of a stored identity comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMode {
    /// The next key is a random key in a file of the store, or in a backup of that file.
    Stored,
    /// The next key is derived from the recovery phrase and is stored nowhere.
    Phrase,
    /// The next key is split into shares: the recovery phrase gives one, and each device of
    /// the quorum holds one.
    Quorum,
}

impl RootStore {
    /// The mode of the stored identity. The store is checked first, as in
    /// [`RootStore::status`].
    ///
    /// The mode is read from files of the store and never guessed: a store without the
    /// next key is in [`RootMode::Stored`] if no file says otherwise.
    pub fn mode(&self) -> Result<RootMode> {
        Ok(self.status()?.mode)
    }

    /// Creates a new person in phrase mode. Returns the id of the person.
    ///
    /// The current root key is new and random. The next root key is derived from `phrase`,
    /// the current key and the number 1. The inception record commits to it, and it is not
    /// stored. The rest is as in [`RootStore::init`].
    ///
    /// If the phrase is [`typed_by_person`](RecoveryPhrase::typed_by_person), `now` is
    /// stored as the time of the last phrase check, in seconds since the Unix epoch.
    ///
    /// The call is slow, as [`RecoveryPhrase::next_key`].
    pub fn init_with_phrase(
        &self,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
        now: u64,
    ) -> Result<PersonId> {
        passphrase.check_strength()?;
        self.vacant()?;

        let current = RootKey::generate()?;
        let next = self.recipe.next_key(phrase, &current.public(), 1)?;
        self.save(PHRASE, &self.phrase_state(0), |present| {
            self.incomplete(present)
        })?;
        let person = self.finish(&current, &next.public(), passphrase)?;
        self.phrase_was_used(phrase.typed(), now);
        Ok(person)
    }

    /// Moves an identity with a stored next key to phrase mode, with one rotation of the
    /// root key.
    ///
    /// The rotation reveals the stored next key, as [`RootStore::rotate`] does. The key
    /// after it is derived from `phrase`. The step that commits the rotation removes the
    /// file of the next key.
    ///
    /// The call is slow, as [`RecoveryPhrase::next_key`].
    pub fn phrase_start(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
    ) -> Result<RotationReport> {
        self.rotate_with(own, issued_at, passphrase, Plan::PhraseStart { phrase })
    }

    /// Rotates the root key of an identity in phrase mode.
    ///
    /// The next key is derived from `phrase` and checked against the key log. A phrase
    /// that does not give that key is [`Error::RecoveryMismatch`], and nothing changes.
    /// The rotation reveals the key. The key after it is derived from the same phrase.
    ///
    /// `passphrase` must open the current key: it encrypts the new one.
    ///
    /// The call derives two keys and is two times as slow as
    /// [`RecoveryPhrase::next_key`].
    pub fn phrase_rotate(
        &self,
        own: NodeId,
        issued_at: u64,
        passphrase: &Passphrase,
        phrase: &RecoveryPhrase,
    ) -> Result<RotationReport> {
        self.rotate_with(own, issued_at, passphrase, Plan::Phrase { phrase })
    }

    pub(super) fn phrase_state(&self, root_seq: u32) -> Vec<u8> {
        let recipe = if self.recipe.test() { TEST } else { REAL };
        let mut bytes = vec![VERSION, recipe];
        bytes.extend_from_slice(&root_seq.to_be_bytes());
        bytes
    }

    pub(super) fn committed(&self, phrase: &RecoveryPhrase, log: &KeyLog) -> Result<RootKey> {
        let seq = log.root_seq().saturating_add(1);
        let key = self.recipe.next_key(phrase, log.current(), seq)?;
        if !log.commits_to(&key.public()) {
            return Err(Error::RecoveryMismatch);
        }
        Ok(key)
    }

    pub(super) fn same_recipe(&self, test: bool) -> Result<bool> {
        if test && !self.recipe.test() {
            return Err(Error::TestIdentity {
                dir: self.dir.clone(),
            });
        }
        Ok(test == self.recipe.test())
    }

    fn in_phrase_mode(&self, log: &KeyLog) -> Result<bool> {
        let path = self.dir.join(PHRASE);
        let bytes = match read_limited(&path, LENGTH as u64) {
            Ok(bytes) => bytes,
            Err(source) => {
                return match source.kind() {
                    std::io::ErrorKind::NotFound => Ok(false),
                    std::io::ErrorKind::InvalidData => Err(Error::InvalidPhraseFile(NOT_A_STATE)),
                    _ => Err(Error::ReadFile { path, source }),
                };
            }
        };
        let [VERSION, recipe @ (REAL | TEST), seq @ ..] = bytes.as_slice() else {
            return Err(Error::InvalidPhraseFile(NOT_A_STATE));
        };
        let seq: [u8; 4] = seq
            .try_into()
            .map_err(|_| Error::InvalidPhraseFile(NOT_A_STATE))?;
        if !self.same_recipe(*recipe == TEST)? {
            return Err(Error::InvalidPhraseFile(NOT_TEST));
        }
        if u32::from_be_bytes(seq) != log.root_seq() {
            return Err(Error::InvalidPhraseFile(OTHER_ROOT_KEY));
        }
        Ok(true)
    }

    pub(super) fn read_mode(&self, log: &KeyLog) -> Result<RootMode> {
        let quorum = self.read_quorum()?.is_some();
        match (self.in_phrase_mode(log)?, quorum) {
            (true, true) => Err(Error::InvalidPhraseFile(QUORUM_TOO)),
            (true, false) => Ok(RootMode::Phrase),
            (false, true) => Ok(RootMode::Quorum),
            (false, false) => Ok(RootMode::Stored),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{NOT_A_STATE, NOT_TEST, OTHER_ROOT_KEY, QUORUM_TOO, RootMode};
    use crate::{
        backup::RootSlot,
        device_cert::DeviceRole,
        error::Error,
        fs::testing::TempDir,
        passphrase::Passphrase,
        phrase::RecoveryPhrase,
        revocation::testing::node,
        root::RootKey,
        root_store::{RootStore, RotationReport},
        share::testing::PHRASE,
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

    fn other() -> RecoveryPhrase {
        RecoveryPhrase::parse(OTHER_PHRASE).unwrap()
    }

    fn issue(store: &RootStore, seed: u8) {
        let name = format!("device{seed}").parse().unwrap();
        store
            .issue_device(node(seed), DeviceRole::Full, name, TIME, Some(&pass()))
            .unwrap();
    }

    fn in_phrase_mode(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();
        issue(&store, OWN);
        issue(&store, 3);
        store
    }

    fn with_next_key(dir: &TempDir) -> RootStore {
        let store = RootStore::cheap(&dir.file("root"));
        let (current, next) = (RootKey::from_seed([1; 32]), RootKey::from_seed([2; 32]));
        store.create(&current, &next, &pass()).unwrap();
        issue(&store, OWN);
        issue(&store, 3);
        store
    }

    fn rotate(store: &RootStore, phrase: &RecoveryPhrase) -> crate::error::Result<RotationReport> {
        store.phrase_rotate(node(OWN), TIME, &pass(), phrase)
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

    fn no_phrase(store: &RootStore) {
        let canonical = phrase().canonical();
        let mut secrets: Vec<&str> = canonical.split(' ').filter(|word| word.len() > 4).collect();
        secrets.push(canonical.as_str());
        for (name, bytes) in contents(store) {
            for secret in &secrets {
                let found = bytes
                    .windows(secret.len())
                    .any(|window| window.eq_ignore_ascii_case(secret.as_bytes()));
                assert!(!found, "{name} holds a part of the phrase");
            }
        }
    }

    fn commits_to_the_phrase(store: &RootStore, phrase: &RecoveryPhrase) -> bool {
        let log = store.key_log().unwrap();
        let seq = log.root_seq() + 1;
        let key = store.recipe.next_key(phrase, log.current(), seq).unwrap();
        log.commits_to(&key.public())
    }

    #[test]
    fn a_new_identity_commits_to_the_key_of_the_phrase_and_stores_no_next_key() {
        let dir = TempDir::new("phrase-init");
        let store = RootStore::cheap(&dir.file("root"));
        let weak = Passphrase::new("short".to_string());
        assert!(store.init_with_phrase(&weak, &phrase(), TIME).is_err());
        assert!(!store.dir.exists());

        let person = store.init_with_phrase(&pass(), &phrase(), TIME).unwrap();

        let status = store.status().unwrap();
        assert_eq!(*status.person_id(), person);
        assert!(!status.next_on_device() && status.encrypted());
        assert!(!store.dir.join("next.key").exists());
        assert_eq!(store.mode().unwrap(), RootMode::Phrase);
        assert_eq!(store.key_log().unwrap().root_seq(), 0);
        assert!(commits_to_the_phrase(&store, &phrase()));
        assert!(!commits_to_the_phrase(&store, &other()));
        no_phrase(&store);

        assert!(matches!(
            store.rotate(node(OWN), TIME, &pass()),
            Err(Error::NextNotOnDevice { .. })
        ));
        assert!(matches!(
            store.export(RootSlot::Next, Some(&pass())),
            Err(Error::NextNotOnDevice { .. })
        ));
        assert!(matches!(
            store.phrase_start(node(OWN), TIME, &pass(), &phrase()),
            Err(Error::AlreadyPhraseMode { .. })
        ));
        assert!(matches!(
            store.init_with_phrase(&pass(), &phrase(), TIME),
            Err(Error::RecordExists { .. })
        ));
    }

    #[test]
    fn a_rotation_needs_the_phrase_and_a_wrong_phrase_changes_nothing() {
        let dir = TempDir::new("phrase-rotate");
        let store = in_phrase_mode(&dir);
        let first = store.key_log().unwrap();
        let committed = store
            .recipe
            .next_key(&phrase(), first.current(), 1)
            .unwrap();

        let before = contents(&store);
        assert!(matches!(
            rotate(&store, &other()),
            Err(Error::RecoveryMismatch)
        ));
        let wrong = Passphrase::new("another horse battery".to_string());
        assert!(matches!(
            store.phrase_rotate(node(OWN), TIME, &wrong, &phrase()),
            Err(Error::WrongPassphrase)
        ));
        assert_eq!(contents(&store), before);

        let report = rotate(&store, &phrase()).unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (1, 2));
        assert!(report.own_reissued());
        let log = store.key_log().unwrap();
        assert_eq!(*log.current(), committed.public());
        assert_eq!(
            store.load_current(Some(&pass())).unwrap().public(),
            committed.public()
        );
        assert_eq!(store.mode().unwrap(), RootMode::Phrase);
        assert!(!store.dir.join("next.key").exists());
        assert!(commits_to_the_phrase(&store, &phrase()));
        assert_eq!(*store.rotation_bundle().unwrap().unwrap().log(), log);

        let second = rotate(&store, &phrase()).unwrap();

        assert_eq!(second.root_seq(), 2);
        assert_eq!(store.mode().unwrap(), RootMode::Phrase);
        assert!(commits_to_the_phrase(&store, &phrase()));
        assert!(matches!(
            rotate(&store, &other()),
            Err(Error::RecoveryMismatch)
        ));
        no_phrase(&store);
    }

    #[test]
    fn a_start_reveals_the_stored_key_and_then_only_the_phrase_rotates() {
        let dir = TempDir::new("phrase-start");
        let store = with_next_key(&dir);
        assert_eq!(store.mode().unwrap(), RootMode::Stored);
        assert!(matches!(
            rotate(&store, &phrase()),
            Err(Error::NotPhraseMode { .. })
        ));

        let report = store
            .phrase_start(node(OWN), TIME, &pass(), &phrase())
            .unwrap();

        assert_eq!((report.root_seq(), report.reissued()), (1, 2));
        let log = store.key_log().unwrap();
        assert_eq!(*log.current(), RootKey::from_seed([2; 32]).public());
        assert!(!store.dir.join("next.key").exists());
        assert!(!store.status().unwrap().next_on_device());
        assert_eq!(store.mode().unwrap(), RootMode::Phrase);
        assert!(commits_to_the_phrase(&store, &phrase()));
        no_phrase(&store);

        assert!(matches!(
            store.rotate(node(OWN), TIME, &pass()),
            Err(Error::NextNotOnDevice { .. })
        ));
        assert!(matches!(
            rotate(&store, &other()),
            Err(Error::RecoveryMismatch)
        ));
        assert_eq!(rotate(&store, &phrase()).unwrap().root_seq(), 2);
    }

    #[test]
    fn a_crash_at_any_step_of_a_start_leaves_the_old_store_or_phrase_mode() {
        let mut after = 1;
        loop {
            let dir = TempDir::new(&format!("phrase-crash-{after}"));
            let store = with_next_key(&dir);
            let stopping = RootStore {
                stop_after: Some(after),
                ..store.clone()
            };
            let done = stopping
                .phrase_start(node(OWN), TIME, &pass(), &phrase())
                .is_ok();

            let status = store.status().unwrap();
            let seq = store.key_log().unwrap().root_seq();
            match store.mode().unwrap() {
                RootMode::Stored => {
                    assert!(status.next_on_device(), "step {after}");
                    assert_eq!(seq, 0, "step {after}");
                    store
                        .phrase_start(node(OWN), TIME, &pass(), &phrase())
                        .unwrap();
                }
                mode => {
                    assert_eq!(mode, RootMode::Phrase, "step {after}");
                    assert!(!status.next_on_device(), "step {after}");
                    assert_eq!(seq, 1, "step {after}");
                }
            }
            assert!(
                !store.dir.join("rotation.ready").exists()
                    && !store.dir.join("rotation.new").exists()
            );
            assert_eq!(rotate(&store, &phrase()).unwrap().root_seq(), 2);
            if done {
                break;
            }
            after += 1;
            assert!(after < 40);
        }
        assert!(after > 8);
    }

    #[test]
    fn an_identity_of_a_test_build_is_refused_by_a_store_of_the_real_derivation() {
        let dir = TempDir::new("phrase-test-mark");
        let store = in_phrase_mode(&dir);
        assert_eq!(
            std::fs::read(store.dir.join("phrase.state")).unwrap()[1],
            0xF1
        );
        let real = RootStore::new(&store.dir);
        assert_eq!(real.phrase_state(0), [0x01, 0x01, 0, 0, 0, 0]);

        assert!(matches!(real.status(), Err(Error::TestIdentity { .. })));
        assert!(matches!(real.mode(), Err(Error::TestIdentity { .. })));
        assert!(matches!(real.key_log(), Err(Error::TestIdentity { .. })));
        assert!(matches!(
            real.phrase_rotate(node(OWN), TIME, &pass(), &phrase()),
            Err(Error::TestIdentity { .. })
        ));
        assert!(matches!(
            real.issue_device(
                node(4),
                DeviceRole::Full,
                "tablet".parse().unwrap(),
                TIME,
                Some(&pass())
            ),
            Err(Error::TestIdentity { .. })
        ));
        let text = real.status().unwrap_err().to_string();
        assert!(text.starts_with("this identity was made by a test build and cannot be used"));

        let state = store.dir.join("phrase.state");
        std::fs::write(&state, real.phrase_state(0)).unwrap();
        assert_eq!(real.mode().unwrap(), RootMode::Phrase);
        assert!(matches!(
            store.mode(),
            Err(Error::InvalidPhraseFile(NOT_TEST))
        ));
    }

    #[test]
    fn a_state_that_is_damaged_or_of_another_root_key_is_refused() {
        let dir = TempDir::new("phrase-state");
        let store = in_phrase_mode(&dir);
        let state = store.dir.join("phrase.state");
        let good = std::fs::read(&state).unwrap();
        assert_eq!(good, store.phrase_state(0));

        for bad in [
            &[][..],
            &good[..5],
            &[0x02, 0xF1, 0, 0, 0, 0],
            &[0x01, 0x02, 0, 0, 0, 0],
            &[0x01, 0xF1, 0, 0, 0, 0, 0],
        ] {
            std::fs::write(&state, bad).unwrap();
            assert!(
                matches!(store.mode(), Err(Error::InvalidPhraseFile(NOT_A_STATE))),
                "{bad:?}"
            );
        }
        std::fs::write(&state, store.phrase_state(1)).unwrap();
        assert!(matches!(
            store.status(),
            Err(Error::InvalidPhraseFile(OTHER_ROOT_KEY))
        ));

        std::fs::write(&state, &good).unwrap();
        let quorum = crate::quorum::QuorumState::new(0, 1, 2, &[node(3), node(4)]).unwrap();
        std::fs::write(store.dir.join("quorum.state"), quorum.encode_for(true)).unwrap();
        assert!(matches!(
            store.mode(),
            Err(Error::InvalidPhraseFile(QUORUM_TOO))
        ));
        std::fs::remove_file(&state).unwrap();
        assert_eq!(store.mode().unwrap(), RootMode::Quorum);
    }
}
