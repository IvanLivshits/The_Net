use std::{
    io,
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{
    backup::RootSlot,
    error::{Error, Result},
    fs::{create_private_dir, read_secret, write_new},
    person::{InceptionRecord, PersonId},
    root::{RootKey, RootPublicKey},
};

const CURRENT: &str = "current.key";
const NEXT: &str = "next.key";
const RECORD: &str = "inception.record";

/// The directory that holds the identity of a person: the current root key, the next root key
/// and the inception record.
#[derive(Debug, Clone)]
pub struct RootStore {
    dir: PathBuf,
}

impl RootStore {
    /// Names the directory of the store. Nothing is read or written yet.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    /// Creates a new person: two new root keys and the inception record. Returns the id of the person.
    ///
    /// The record is written last, so a directory with a record is complete. If the directory
    /// already holds a record or a key, nothing is written. After a crash in the middle the
    /// directory is unfinished: `init` refuses it, and the person removes it by hand.
    pub fn init(&self) -> Result<PersonId> {
        let current = RootKey::generate()?;
        let next = RootKey::generate()?;
        self.create(&current, &next)
    }

    /// Restores a person from the backup strings of the current key and the next key. Returns
    /// the id of the person.
    ///
    /// With `expect`, the keys must belong to that person. The directory must be empty, as
    /// for [`RootStore::init`]. Nothing is written if a string, the person or the directory
    /// is refused.
    pub fn import(&self, current: &str, next: &str, expect: Option<&PersonId>) -> Result<PersonId> {
        let current = RootKey::from_backup(current, RootSlot::Current)?;
        let next = RootKey::from_backup(next, RootSlot::Next)?;

        let found = InceptionRecord::new(&current.public(), &next.public()).person_id();
        if let Some(expected) = expect
            && *expected != found
        {
            return Err(Error::PersonMismatch {
                expected: *expected,
                found,
            });
        }

        self.create(&current, &next)
    }

    /// Reads the stored identity and checks that the keys on disk belong to its inception record.
    ///
    /// The next key may be absent: it can be kept off the device.
    pub fn status(&self) -> Result<RootStatus> {
        match self.stage()? {
            Stage::Empty => {
                return Err(Error::NoRoot {
                    dir: self.dir.clone(),
                });
            }
            Stage::Unfinished(present) => return Err(self.incomplete(present)),
            Stage::Complete => {}
        }

        let record = self.load_record()?;
        let current = self.load_current()?.public();
        if current != *record.current() {
            return Err(Error::RootMismatch {
                path: self.dir.join(CURRENT),
            });
        }

        let next = self.dir.join(NEXT);
        let next_on_device = exists(&next)?;
        if next_on_device && !record.commits_to(&self.load_next()?.public()) {
            return Err(Error::RootMismatch { path: next });
        }

        Ok(RootStatus {
            person_id: record.person_id(),
            current,
            next_on_device,
        })
    }

    /// Writes one root key of the stored identity as a backup string. The string is a plain secret.
    ///
    /// The store is checked first, as in [`RootStore::status`], so a key that does not belong
    /// to the identity is never exported.
    pub fn export(&self, slot: RootSlot) -> Result<Zeroizing<String>> {
        let status = self.status()?;
        let key = match slot {
            RootSlot::Current => self.load_current()?,
            RootSlot::Next if status.next_on_device() => self.load_next()?,
            RootSlot::Next => {
                return Err(Error::NextNotOnDevice {
                    dir: self.dir.clone(),
                });
            }
        };
        Ok(key.to_backup(slot))
    }

    /// Stores the current root key. It never replaces a key that is already stored.
    pub fn save_current(&self, key: &RootKey) -> Result<()> {
        self.save(CURRENT, &key.to_secret_bytes(), |path| {
            Error::RootKeyExists { path }
        })
    }

    /// Reads the current root key.
    pub fn load_current(&self) -> Result<RootKey> {
        self.load_key(CURRENT)
    }

    /// Stores the next root key. It never replaces a key that is already stored.
    pub fn save_next(&self, key: &RootKey) -> Result<()> {
        self.save(NEXT, &key.to_secret_bytes(), |path| Error::RootKeyExists {
            path,
        })
    }

    /// Reads the next root key.
    pub fn load_next(&self) -> Result<RootKey> {
        self.load_key(NEXT)
    }

    /// Stores the inception record. It never replaces a record that is already stored.
    pub fn save_record(&self, record: &InceptionRecord) -> Result<()> {
        self.save(RECORD, &record.to_canonical_bytes(), |path| {
            Error::RecordExists { path }
        })
    }

    /// Reads the inception record.
    pub fn load_record(&self) -> Result<InceptionRecord> {
        self.load(
            RECORD,
            InceptionRecord::from_canonical_bytes,
            |path| Error::RecordMissing { path },
            |path, source| Error::InvalidRecord { path, source },
        )
    }

    fn create(&self, current: &RootKey, next: &RootKey) -> Result<PersonId> {
        match self.stage()? {
            Stage::Empty => {}
            Stage::Unfinished(present) => return Err(self.incomplete(present)),
            Stage::Complete => {
                return Err(Error::RecordExists {
                    path: self.dir.join(RECORD),
                });
            }
        }

        let record = InceptionRecord::new(&current.public(), &next.public());

        self.save_next(next)?;
        self.save_current(current)?;
        self.save_record(&record)?;
        Ok(record.person_id())
    }

    fn stage(&self) -> Result<Stage> {
        if exists(&self.dir.join(RECORD))? {
            return Ok(Stage::Complete);
        }
        for name in [CURRENT, NEXT] {
            let present = self.dir.join(name);
            if exists(&present)? {
                return Ok(Stage::Unfinished(present));
            }
        }
        Ok(Stage::Empty)
    }

    fn incomplete(&self, present: PathBuf) -> Error {
        Error::IncompleteRoot {
            dir: self.dir.clone(),
            present,
        }
    }

    fn load_key(&self, name: &str) -> Result<RootKey> {
        self.load(
            name,
            RootKey::from_secret_bytes,
            |path| Error::RootKeyMissing { path },
            |path, source| Error::InvalidRootSecret { path, source },
        )
    }

    fn save(&self, name: &str, bytes: &[u8], exists: impl FnOnce(PathBuf) -> Error) -> Result<()> {
        create_private_dir(&self.dir).map_err(|source| Error::WriteFile {
            path: self.dir.clone(),
            source,
        })?;

        let path = self.dir.join(name);
        write_new(&path, bytes).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => exists(path),
            _ => Error::WriteFile { path, source },
        })
    }

    fn load<T>(
        &self,
        name: &str,
        parse: impl FnOnce(&[u8]) -> Result<T>,
        missing: impl FnOnce(PathBuf) -> Error,
        invalid: impl FnOnce(PathBuf, Source) -> Error,
    ) -> Result<T> {
        let path = self.dir.join(name);
        let bytes = match read_secret(&path) {
            Ok(bytes) => bytes,
            Err(source) => {
                return Err(match source.kind() {
                    io::ErrorKind::NotFound => missing(path),
                    io::ErrorKind::InvalidData => invalid(path, Box::new(source)),
                    _ => Error::ReadFile { path, source },
                });
            }
        };

        parse(&bytes).map_err(|source| invalid(path, Box::new(source)))
    }
}

enum Stage {
    Empty,
    Unfinished(PathBuf),
    Complete,
}

/// The identity that a store holds, after its files were checked against each other.
#[derive(Debug, Clone)]
pub struct RootStatus {
    person_id: PersonId,
    current: RootPublicKey,
    next_on_device: bool,
}

impl RootStatus {
    /// The id of the person.
    pub fn person_id(&self) -> &PersonId {
        &self.person_id
    }

    /// The root public key that signs for the person now.
    pub fn current(&self) -> &RootPublicKey {
        &self.current
    }

    /// Tells if the next root key is stored in the same directory.
    pub fn next_on_device(&self) -> bool {
        self.next_on_device
    }
}

type Source = Box<dyn std::error::Error + Send + Sync>;

fn exists(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|source| Error::ReadFile {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{read, read_dir, write};

    use super::RootStore;
    use crate::{
        backup::RootSlot,
        error::{Error, report},
        fs::testing::TempDir,
        person::{InceptionRecord, PersonId},
        root::RootKey,
    };

    fn record() -> InceptionRecord {
        InceptionRecord::new(
            &RootKey::from_seed([1; 32]).public(),
            &RootKey::from_seed([2; 32]).public(),
        )
    }

    fn contents(store: &RootStore) -> Vec<(String, Vec<u8>)> {
        names(store)
            .into_iter()
            .map(|name| {
                let bytes = read(store.dir.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    #[test]
    fn init_creates_the_two_keys_and_the_record() {
        let dir = TempDir::new("init");
        let store = store(&dir);

        let id = store.init().unwrap();

        assert_eq!(
            names(&store),
            ["current.key", "inception.record", "next.key"]
        );
        let record = store.load_record().unwrap();
        assert_eq!(record.person_id(), id);
        assert!(record.commits_to(&store.load_next().unwrap().public()));
        assert_eq!(*record.current(), store.load_current().unwrap().public());
    }

    #[test]
    fn init_makes_a_new_person_each_time() {
        let dir = TempDir::new("init-twice");
        let first = RootStore::new(&dir.file("a"));
        let second = RootStore::new(&dir.file("b"));

        assert_ne!(first.init().unwrap(), second.init().unwrap());
        assert_ne!(
            first.load_current().unwrap().public(),
            first.load_next().unwrap().public()
        );
    }

    #[test]
    fn init_refuses_a_complete_identity_and_writes_nothing() {
        let dir = TempDir::new("init-complete");
        let store = store(&dir);
        store.init().unwrap();
        let before = contents(&store);

        let error = store.init().unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_record_and_writes_nothing() {
        let dir = TempDir::new("init-record");
        let store = store(&dir);
        store.save_record(&record()).unwrap();
        let before = contents(&store);

        let error = store.init().unwrap_err();

        assert!(matches!(error, Error::RecordExists { .. }), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_current_key_as_unfinished_and_writes_nothing() {
        let dir = TempDir::new("init-current");
        let store = store(&dir);
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        let before = contents(&store);

        let error = store.init().unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_refuses_a_lone_next_key_as_unfinished_and_writes_nothing() {
        let dir = TempDir::new("init-next");
        let store = store(&dir);
        store.save_next(&RootKey::from_seed([2; 32])).unwrap();
        let before = contents(&store);

        let error = store.init().unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_reports_both_keys_without_a_record_as_unfinished() {
        let dir = TempDir::new("init-keys");
        let store = store(&dir);
        store.save_next(&RootKey::from_seed([2; 32])).unwrap();
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        let before = contents(&store);

        let error = store.init().unwrap_err();

        assert!(matches!(error, Error::IncompleteRoot { .. }), "{error}");
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn init_reports_a_directory_that_cannot_be_looked_into() {
        let dir = TempDir::new("init-blocked");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::new(&blocker.join("root"));

        let error = store.init().unwrap_err();

        assert!(
            matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. }),
            "{error}"
        );
        assert_eq!(read(&blocker).unwrap(), b"file");
    }

    fn replace(store: &RootStore, name: &str, bytes: &[u8]) {
        let path = store.dir.join(name);
        std::fs::remove_file(&path).unwrap();
        write(&path, bytes).unwrap();
    }

    #[test]
    fn status_of_a_new_identity_names_the_person_and_both_keys() {
        let dir = TempDir::new("status");
        let store = store(&dir);
        let id = store.init().unwrap();

        let status = store.status().unwrap();

        assert_eq!(*status.person_id(), id);
        assert_eq!(*status.current(), store.load_current().unwrap().public());
        assert!(status.next_on_device());
    }

    #[test]
    fn status_accepts_an_identity_without_the_next_key() {
        let dir = TempDir::new("status-no-next");
        let store = store(&dir);
        let id = store.init().unwrap();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let status = store.status().unwrap();

        assert_eq!(*status.person_id(), id);
        assert!(!status.next_on_device());
    }

    #[test]
    fn status_changes_nothing_on_disk() {
        let dir = TempDir::new("status-quiet");
        let store = store(&dir);
        store.init().unwrap();
        let before = contents(&store);

        store.status().unwrap();

        assert_eq!(contents(&store), before);
    }

    #[test]
    fn status_of_a_missing_directory_is_no_root() {
        let dir = TempDir::new("status-missing");
        let store = store(&dir);

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::NoRoot { dir } if *dir == store.dir),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn status_of_an_empty_directory_is_no_root() {
        let dir = TempDir::new("status-empty");
        let store = store(&dir);
        std::fs::create_dir_all(&store.dir).unwrap();

        let error = store.status().unwrap_err();

        assert!(matches!(error, Error::NoRoot { .. }), "{error}");
    }

    #[test]
    fn status_of_keys_without_a_record_is_an_unfinished_identity() {
        let dir = TempDir::new("status-unfinished");
        let store = store(&dir);
        store.save_next(&RootKey::from_seed([2; 32])).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn status_of_a_record_without_the_current_key_names_the_missing_file() {
        let dir = TempDir::new("status-no-current");
        let store = store(&dir);
        store.init().unwrap();
        std::fs::remove_file(store.dir.join("current.key")).unwrap();

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_a_current_key_of_another_person() {
        let dir = TempDir::new("status-other-current");
        let store = store(&dir);
        store.init().unwrap();
        replace(
            &store,
            "current.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_a_next_key_of_another_person() {
        let dir = TempDir::new("status-other-next");
        let store = store(&dir);
        store.init().unwrap();
        replace(
            &store,
            "next.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn status_rejects_keys_that_changed_places() {
        let dir = TempDir::new("status-swapped");
        let store = store(&dir);
        store.init().unwrap();
        let current = read(store.dir.join("current.key")).unwrap();
        let next = read(store.dir.join("next.key")).unwrap();
        replace(&store, "current.key", &next);
        replace(&store, "next.key", &current);

        let error = store.status().unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn status_reports_a_broken_record_and_a_broken_key_as_such() {
        let dir = TempDir::new("status-broken");
        let store = store(&dir);
        store.init().unwrap();
        replace(&store, "next.key", b"broken");

        let error = store.status().unwrap_err();
        assert!(matches!(error, Error::InvalidRootSecret { .. }), "{error}");

        replace(&store, "inception.record", b"broken");

        let error = store.status().unwrap_err();
        assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
    }

    #[test]
    fn debug_output_of_a_status_shows_no_secret() {
        let dir = TempDir::new("status-debug");
        let store = store(&dir);
        store.init().unwrap();
        let secret = hex(&read(store.dir.join("current.key")).unwrap()[2..]);

        let text = format!("{:?}", store.status().unwrap());

        assert!(text.contains("tnp_"), "{text}");
        assert!(!text.contains(&secret), "{text}");
    }

    #[test]
    fn export_of_the_current_key_gives_the_key_of_the_identity() {
        let dir = TempDir::new("export-current");
        let store = store(&dir);
        store.init().unwrap();

        let text = store.export(RootSlot::Current).unwrap();

        let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
        assert_eq!(imported.public(), *store.status().unwrap().current());
    }

    #[test]
    fn export_of_the_next_key_gives_the_key_that_the_record_commits_to() {
        let dir = TempDir::new("export-next");
        let store = store(&dir);
        store.init().unwrap();

        let text = store.export(RootSlot::Next).unwrap();

        let imported = RootKey::from_backup(&text, RootSlot::Next).unwrap();
        assert!(store.load_record().unwrap().commits_to(&imported.public()));
        assert_ne!(*text, *store.export(RootSlot::Current).unwrap());
    }

    #[test]
    fn export_changes_nothing_on_disk() {
        let dir = TempDir::new("export-quiet");
        let store = store(&dir);
        store.init().unwrap();
        let before = contents(&store);

        store.export(RootSlot::Current).unwrap();
        store.export(RootSlot::Next).unwrap();

        assert_eq!(contents(&store), before);
    }

    #[test]
    fn export_of_a_next_key_that_is_not_on_the_device_fails() {
        let dir = TempDir::new("export-no-next");
        let store = store(&dir);
        store.init().unwrap();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let error = store.export(RootSlot::Next).unwrap_err();

        assert!(
            matches!(&error, Error::NextNotOnDevice { dir } if *dir == store.dir),
            "{error}"
        );
        let text = store.export(RootSlot::Current).unwrap();
        let imported = RootKey::from_backup(&text, RootSlot::Current).unwrap();
        assert_eq!(imported.public(), store.load_current().unwrap().public());
    }

    #[test]
    fn export_without_an_identity_is_no_root() {
        let dir = TempDir::new("export-missing");
        let store = store(&dir);

        for slot in [RootSlot::Current, RootSlot::Next] {
            let error = store.export(slot).unwrap_err();

            assert!(matches!(error, Error::NoRoot { .. }), "{error}");
        }
        assert!(!store.dir.exists());
    }

    #[test]
    fn export_refuses_a_store_with_a_key_of_another_person() {
        let dir = TempDir::new("export-other");
        let store = store(&dir);
        store.init().unwrap();
        replace(
            &store,
            "current.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );
        let before = contents(&store);

        for slot in [RootSlot::Current, RootSlot::Next] {
            let error = store.export(slot).unwrap_err();

            assert!(
                matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("current.key")),
                "{error}"
            );
        }
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn export_does_not_give_a_next_key_of_another_person() {
        let dir = TempDir::new("export-other-next");
        let store = store(&dir);
        store.init().unwrap();
        replace(
            &store,
            "next.key",
            &RootKey::from_seed([9; 32]).to_secret_bytes(),
        );

        let error = store.export(RootSlot::Next).unwrap_err();

        assert!(
            matches!(&error, Error::RootMismatch { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
    }

    #[test]
    fn errors_of_export_show_no_secret() {
        let dir = TempDir::new("export-errors");
        let store = store(&dir);
        store.init().unwrap();
        let secret = hex(&read(store.dir.join("current.key")).unwrap()[2..]);
        let backup = store.export(RootSlot::Current).unwrap().to_string();
        std::fs::remove_file(store.dir.join("next.key")).unwrap();

        let error = store.export(RootSlot::Next).unwrap_err();

        for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
            assert!(!text.contains(&secret), "{text}");
            assert!(!text.contains(&backup), "{text}");
        }
    }

    fn exported(dir: &TempDir) -> (RootStore, PersonId, String, String) {
        let source = RootStore::new(&dir.file("source"));
        let id = source.init().unwrap();
        let current = source.export(RootSlot::Current).unwrap().to_string();
        let next = source.export(RootSlot::Next).unwrap().to_string();
        (source, id, current, next)
    }

    fn typo(text: &str) -> String {
        let last = if text.ends_with('a') { 'b' } else { 'a' };
        format!("{}{last}", &text[..text.len() - 1])
    }

    #[test]
    fn import_restores_the_exported_identity_in_an_empty_store() {
        let dir = TempDir::new("import");
        let (source, id, current, next) = exported(&dir);
        let store = store(&dir);

        let imported = store.import(&current, &next, None).unwrap();

        assert_eq!(imported, id);
        let status = store.status().unwrap();
        assert_eq!(*status.person_id(), id);
        assert!(status.next_on_device());
        assert_eq!(contents(&store), contents(&source));
    }

    #[test]
    fn import_refuses_strings_that_changed_places_and_writes_nothing() {
        let dir = TempDir::new("import-swapped");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);

        let error = store.import(&next, &current, None).unwrap_err();

        assert!(
            matches!(
                error,
                Error::WrongRootSlot {
                    expected: RootSlot::Current,
                    found: RootSlot::Next
                }
            ),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn import_refuses_a_mistyped_string_and_writes_nothing() {
        let dir = TempDir::new("import-typo");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);

        for (current, next) in [(typo(&current), next.clone()), (current, typo(&next))] {
            let error = store.import(&current, &next, None).unwrap_err();

            assert!(matches!(error, Error::BackupChecksum), "{error}");
            assert!(!store.dir.exists());
        }
    }

    #[test]
    fn import_accepts_the_expected_person() {
        let dir = TempDir::new("import-expect");
        let (_, id, current, next) = exported(&dir);
        let store = store(&dir);

        assert_eq!(store.import(&current, &next, Some(&id)).unwrap(), id);
    }

    #[test]
    fn import_refuses_keys_of_another_person_and_writes_nothing() {
        let dir = TempDir::new("import-other");
        let (_, id, current, next) = exported(&dir);
        let other = record().person_id();
        let store = store(&dir);

        let error = store.import(&current, &next, Some(&other)).unwrap_err();

        assert!(
            matches!(&error, Error::PersonMismatch { expected, found }
                if *expected == other && *found == id),
            "{error}"
        );
        assert!(!store.dir.exists());
    }

    #[test]
    fn import_refuses_a_complete_identity_and_changes_nothing() {
        let dir = TempDir::new("import-complete");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);
        store.init().unwrap();
        let before = contents(&store);

        let error = store.import(&current, &next, None).unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn import_refuses_an_unfinished_identity_and_changes_nothing() {
        let dir = TempDir::new("import-unfinished");
        let (_, _, current, next) = exported(&dir);
        let store = store(&dir);
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        let before = contents(&store);

        let error = store.import(&current, &next, None).unwrap_err();

        assert!(
            matches!(&error, Error::IncompleteRoot { dir, present }
                if *dir == store.dir && *present == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(contents(&store), before);
    }

    #[test]
    fn errors_of_import_show_no_backup_string() {
        let dir = TempDir::new("import-errors");
        let (_, _, current, next) = exported(&dir);
        let other = record().person_id();
        let store = store(&dir);
        let mistyped = typo(&current);

        for error in [
            store.import(&next, &current, None).unwrap_err(),
            store.import(&mistyped, &next, None).unwrap_err(),
            store.import("tnk_short", &next, None).unwrap_err(),
            store.import(&current, &next, Some(&other)).unwrap_err(),
        ] {
            for text in [format!("{error}"), format!("{error:?}"), report(&error)] {
                for secret in [&current, &next, &mistyped] {
                    assert!(!text.contains(secret.as_str()), "{text}");
                }
                assert!(!text.contains("tnk_"), "{text}");
            }
        }
    }

    #[test]
    fn file_errors_do_not_speak_of_a_key() {
        let dir = TempDir::new("file-errors");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::new(&blocker.join("root"));

        for error in [
            store.status().unwrap_err(),
            store.save_record(&record()).unwrap_err(),
        ] {
            assert!(
                matches!(error, Error::ReadFile { .. } | Error::WriteFile { .. }),
                "{error}"
            );
            assert!(!error.to_string().contains("key"), "{error}");
        }
    }

    #[test]
    fn the_record_round_trips() {
        let dir = TempDir::new("record");
        let store = store(&dir);
        let record = record();

        store.save_record(&record).unwrap();

        assert_eq!(store.load_record().unwrap(), record);
        assert_eq!(
            read(store.dir.join("inception.record")).unwrap(),
            record.to_canonical_bytes()
        );
        assert_eq!(names(&store), ["inception.record"]);
    }

    #[test]
    fn a_missing_record_is_reported_with_its_path() {
        let dir = TempDir::new("record-missing");
        let store = store(&dir);

        let error = store.load_record().unwrap_err();

        assert!(
            matches!(&error, Error::RecordMissing { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
    }

    #[test]
    fn a_second_save_of_the_record_is_refused_and_changes_nothing() {
        let dir = TempDir::new("record-twice");
        let store = store(&dir);
        let first = record();
        store.save_record(&first).unwrap();
        let other = InceptionRecord::new(
            &RootKey::from_seed([3; 32]).public(),
            &RootKey::from_seed([4; 32]).public(),
        );

        let error = store.save_record(&other).unwrap_err();

        assert!(
            matches!(&error, Error::RecordExists { path } if *path == store.dir.join("inception.record")),
            "{error}"
        );
        assert_eq!(store.load_record().unwrap(), first);
        assert_eq!(names(&store), ["inception.record"]);
    }

    #[test]
    fn a_broken_record_is_rejected() {
        let dir = TempDir::new("record-broken");
        let store = store(&dir);
        store.save_record(&record()).unwrap();
        let path = store.dir.join("inception.record");
        let mut bytes = read(&path).unwrap();
        bytes[0] = 0x02;
        std::fs::remove_file(&path).unwrap();
        write(&path, &bytes).unwrap();

        let error = store.load_record().unwrap_err();

        assert!(
            matches!(&error, Error::InvalidRecord { path: reported, .. } if *reported == path),
            "{error}"
        );
        assert!(
            report(&error).contains("unknown record version 0x02"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_record_that_is_too_large_is_rejected() {
        let dir = TempDir::new("record-large");
        let store = store(&dir);
        std::fs::create_dir_all(&store.dir).unwrap();
        write(store.dir.join("inception.record"), vec![1u8; 5000]).unwrap();

        let error = store.load_record().unwrap_err();

        assert!(matches!(error, Error::InvalidRecord { .. }), "{error}");
    }

    fn store(dir: &TempDir) -> RootStore {
        RootStore::new(&dir.file("root"))
    }

    fn names(store: &RootStore) -> Vec<String> {
        let mut names: Vec<String> = read_dir(&store.dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn new_touches_nothing_on_disk() {
        let dir = TempDir::new("store-new");

        let store = store(&dir);

        assert!(!store.dir.exists());
    }

    #[test]
    fn the_current_key_round_trips() {
        let dir = TempDir::new("store-current");
        let store = store(&dir);
        let key = RootKey::from_seed([1; 32]);

        store.save_current(&key).unwrap();

        assert_eq!(store.load_current().unwrap().public(), key.public());
    }

    #[test]
    fn the_next_key_round_trips() {
        let dir = TempDir::new("store-next");
        let store = store(&dir);
        let key = RootKey::from_seed([2; 32]);

        store.save_next(&key).unwrap();

        assert_eq!(store.load_next().unwrap().public(), key.public());
    }

    #[test]
    fn a_generated_key_round_trips() {
        let dir = TempDir::new("store-generated");
        let store = store(&dir);
        let key = RootKey::generate().unwrap();

        store.save_current(&key).unwrap();

        assert_eq!(store.load_current().unwrap().public(), key.public());
    }

    #[test]
    fn saving_the_current_key_does_not_create_the_next_key() {
        let dir = TempDir::new("store-only-current");
        let store = store(&dir);

        store.save_current(&RootKey::from_seed([1; 32])).unwrap();

        assert_eq!(names(&store), ["current.key"]);
        let error = store.load_next().unwrap_err();
        assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
    }

    #[test]
    fn saving_the_next_key_does_not_create_the_current_key() {
        let dir = TempDir::new("store-only-next");
        let store = store(&dir);

        store.save_next(&RootKey::from_seed([2; 32])).unwrap();

        assert_eq!(names(&store), ["next.key"]);
        let error = store.load_current().unwrap_err();
        assert!(matches!(error, Error::RootKeyMissing { .. }), "{error}");
    }

    #[test]
    fn current_and_next_are_separate_files() {
        let dir = TempDir::new("store-both");
        let store = store(&dir);
        let current = RootKey::from_seed([1; 32]);
        let next = RootKey::from_seed([2; 32]);

        store.save_current(&current).unwrap();
        store.save_next(&next).unwrap();

        assert_eq!(names(&store), ["current.key", "next.key"]);
        assert_eq!(store.load_current().unwrap().public(), current.public());
        assert_eq!(store.load_next().unwrap().public(), next.public());
    }

    #[test]
    fn a_second_save_of_the_current_key_is_refused_and_changes_nothing() {
        let dir = TempDir::new("store-twice-current");
        let store = store(&dir);
        let first = RootKey::from_seed([1; 32]);
        store.save_current(&first).unwrap();
        let before = read(store.dir.join("current.key")).unwrap();

        let error = store
            .save_current(&RootKey::from_seed([3; 32]))
            .unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
        assert_eq!(read(store.dir.join("current.key")).unwrap(), before);
        assert_eq!(store.load_current().unwrap().public(), first.public());
        assert_eq!(names(&store), ["current.key"]);
    }

    #[test]
    fn a_second_save_of_the_next_key_is_refused_and_changes_nothing() {
        let dir = TempDir::new("store-twice-next");
        let store = store(&dir);
        let first = RootKey::from_seed([2; 32]);
        store.save_next(&first).unwrap();

        let error = store.save_next(&RootKey::from_seed([3; 32])).unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyExists { path } if *path == store.dir.join("next.key")),
            "{error}"
        );
        assert_eq!(store.load_next().unwrap().public(), first.public());
        assert_eq!(names(&store), ["next.key"]);
    }

    #[test]
    fn no_temporary_file_is_left_after_a_save() {
        let dir = TempDir::new("store-tmp");
        let store = store(&dir);

        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        store.save_next(&RootKey::from_seed([2; 32])).unwrap();

        assert_eq!(names(&store), ["current.key", "next.key"]);
    }

    #[test]
    fn a_missing_key_file_is_reported_with_its_path() {
        let dir = TempDir::new("store-missing");
        let store = store(&dir);

        let error = store.load_current().unwrap_err();

        assert!(
            matches!(&error, Error::RootKeyMissing { path } if *path == store.dir.join("current.key")),
            "{error}"
        );
    }

    #[test]
    fn the_key_file_is_the_34_secret_bytes_of_the_key() {
        let dir = TempDir::new("store-layout");
        let store = store(&dir);

        store.save_current(&RootKey::from_seed([1; 32])).unwrap();

        let mut expected = vec![0x01, 0x01];
        expected.extend_from_slice(&[1; 32]);
        assert_eq!(read(store.dir.join("current.key")).unwrap(), expected);
    }

    fn broken(name: &str, change: impl FnOnce(&mut Vec<u8>)) -> Error {
        let dir = TempDir::new(name);
        let store = store(&dir);
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        let path = store.dir.join("current.key");
        let mut bytes = read(&path).unwrap();
        change(&mut bytes);
        std::fs::remove_file(&path).unwrap();
        write(&path, &bytes).unwrap();

        let error = store.load_current().unwrap_err();

        assert!(
            matches!(&error, Error::InvalidRootSecret { path: reported, .. } if *reported == path),
            "{error}"
        );
        error
    }

    #[test]
    fn a_truncated_key_file_is_rejected() {
        let error = broken("store-truncated", |bytes| bytes.truncate(33));

        assert!(report(&error).contains("34 bytes"), "{}", report(&error));
    }

    #[test]
    fn an_empty_key_file_is_rejected() {
        broken("store-empty", |bytes| bytes.clear());
    }

    #[test]
    fn a_key_file_with_an_extra_byte_is_rejected() {
        broken("store-extra", |bytes| bytes.push(0));
    }

    #[test]
    fn a_key_file_with_an_unknown_format_is_rejected() {
        let error = broken("store-format", |bytes| bytes[0] = 0x02);

        assert!(
            report(&error).contains("unknown root secret format 0x02"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_key_file_with_an_unknown_algorithm_is_rejected() {
        let error = broken("store-algorithm", |bytes| bytes[1] = 0x02);

        assert!(
            report(&error).contains("unknown root key algorithm 0x02"),
            "{}",
            report(&error)
        );
    }

    #[test]
    fn a_key_file_that_is_too_large_is_rejected() {
        broken("store-large", |bytes| bytes.resize(5000, 0));
    }

    #[test]
    fn a_broken_key_file_is_reported_without_its_bytes() {
        let error = broken("store-quiet", |bytes| bytes.push(0));
        let secret = hex(&[1; 32]);

        let text = format!("{} {error:?}", report(&error));

        assert!(!text.contains(&secret), "{text}");
    }

    #[test]
    fn a_directory_in_place_of_the_key_file_is_a_read_error() {
        let dir = TempDir::new("store-dir");
        let store = store(&dir);
        std::fs::create_dir_all(store.dir.join("current.key")).unwrap();

        let error = store.load_current().unwrap_err();

        assert!(matches!(error, Error::ReadFile { .. }), "{error}");
    }

    #[test]
    fn a_store_that_cannot_be_created_is_a_write_error() {
        let dir = TempDir::new("store-blocked");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();
        let store = RootStore::new(&blocker.join("root"));

        let error = store
            .save_current(&RootKey::from_seed([1; 32]))
            .unwrap_err();

        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
    }

    #[test]
    fn a_file_in_place_of_the_store_directory_is_a_write_error_and_not_an_existing_key() {
        let dir = TempDir::new("store-file");
        let store = store(&dir);
        write(&store.dir, b"file").unwrap();

        let error = store
            .save_current(&RootKey::from_seed([1; 32]))
            .unwrap_err();

        assert!(
            matches!(&error, Error::WriteFile { path, .. } if *path == store.dir),
            "{error}"
        );
        assert_eq!(read(&store.dir).unwrap(), b"file");
    }

    #[cfg(unix)]
    #[test]
    fn key_files_are_for_the_owner_only_and_so_is_the_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("store-modes");
        let store = store(&dir);
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();
        store.save_next(&RootKey::from_seed([2; 32])).unwrap();

        let mode = |name: &str| {
            std::fs::metadata(store.dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };

        assert_eq!(mode(""), 0o700);
        assert_eq!(mode("current.key"), 0o600);
        assert_eq!(mode("next.key"), 0o600);
    }

    #[test]
    fn debug_output_shows_the_directory_and_no_secret() {
        let dir = TempDir::new("store-debug");
        let store = store(&dir);
        store.save_current(&RootKey::from_seed([1; 32])).unwrap();

        let text = format!("{store:?}");

        assert!(text.contains("root"), "{text}");
        assert!(!text.contains(&hex(&[1; 32])), "{text}");
        assert!(!text.contains("[1, 1, 1"), "{text}");
    }
}
