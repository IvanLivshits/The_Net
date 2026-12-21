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
        passphrase.check_new()?;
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
mod tests;
