use std::{
    io,
    path::{Path, PathBuf},
};

use crate::{
    error::{Error, Result},
    fs::{create_private_dir, read_secret, write_new},
    person::{InceptionRecord, PersonId},
    root::RootKey,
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
        let record = self.dir.join(RECORD);
        if exists(&record)? {
            return Err(Error::RecordExists { path: record });
        }
        for name in [CURRENT, NEXT] {
            let present = self.dir.join(name);
            if exists(&present)? {
                return Err(Error::IncompleteRoot {
                    dir: self.dir.clone(),
                    present,
                });
            }
        }

        let current = RootKey::generate()?;
        let next = RootKey::generate()?;
        let record = InceptionRecord::new(&current.public(), &next.public());

        self.save_next(&next)?;
        self.save_current(&current)?;
        self.save_record(&record)?;
        Ok(record.person_id())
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

    fn load_key(&self, name: &str) -> Result<RootKey> {
        self.load(
            name,
            RootKey::from_secret_bytes,
            |path| Error::RootKeyMissing { path },
            |path, source| Error::InvalidRootSecret { path, source },
        )
    }

    fn save(&self, name: &str, bytes: &[u8], exists: impl FnOnce(PathBuf) -> Error) -> Result<()> {
        create_private_dir(&self.dir).map_err(|source| Error::WriteKey {
            path: self.dir.clone(),
            source,
        })?;

        let path = self.dir.join(name);
        write_new(&path, bytes).map_err(|source| match source.kind() {
            io::ErrorKind::AlreadyExists => exists(path),
            _ => Error::WriteKey { path, source },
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
                    _ => Error::ReadKey { path, source },
                });
            }
        };

        parse(&bytes).map_err(|source| invalid(path, Box::new(source)))
    }
}

type Source = Box<dyn std::error::Error + Send + Sync>;

fn exists(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|source| Error::ReadKey {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::fs::{read, read_dir, write};

    use super::RootStore;
    use crate::{
        error::{Error, report},
        fs::testing::TempDir,
        person::InceptionRecord,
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
            matches!(error, Error::ReadKey { .. } | Error::WriteKey { .. }),
            "{error}"
        );
        assert_eq!(read(&blocker).unwrap(), b"file");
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

        assert!(matches!(error, Error::ReadKey { .. }), "{error}");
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

        assert!(matches!(error, Error::WriteKey { .. }), "{error}");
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
            matches!(&error, Error::WriteKey { path, .. } if *path == store.dir),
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
