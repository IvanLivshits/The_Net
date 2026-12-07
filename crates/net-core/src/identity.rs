use std::{fmt, fs::read, io, path::Path as FsPath};

use iroh::SecretKey;

use crate::{
    error::{Error, Result},
    fs::{create, promote, remove_if_present, stage, sync_parent},
    id::NodeId,
};

/// The secret key of a node. It never leaves the core and is never printed.
pub struct Identity(SecretKey);

impl Identity {
    /// Creates a new identity that is not stored anywhere.
    pub fn generate() -> Self {
        Self(SecretKey::generate())
    }

    /// Reads the identity from the key file, creating the file on first use.
    pub fn load_or_create(path: &FsPath) -> Result<Self> {
        if path.exists() {
            let bytes = read(path).map_err(|source| Error::ReadFile {
                path: path.to_path_buf(),
                source,
            })?;
            let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::KeyLength {
                path: path.to_path_buf(),
            })?;
            return Ok(Self(SecretKey::from_bytes(&bytes)));
        }

        let secret = SecretKey::generate();

        create(path, &secret.to_bytes()).map_err(|source| Error::WriteFile {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self(secret))
    }

    /// Resets a device: it forgets its proof and its revocation list, and gets a new key.
    ///
    /// `key` is the key file, `proof` the file of the device proof and `list` the file of
    /// the revocation list. A file of the proof or the list that does not exist is not an
    /// error. Nothing else is touched.
    ///
    /// The new key is written to a temporary file first. Then the list is removed, then the
    /// proof, and then the new key replaces the old one. So a crash leaves the old key with
    /// its files, the old key with its proof and no list, the old key alone, or the new key
    /// alone. A removed file can stay readable on the disk until it is overwritten.
    ///
    /// A key file that does not exist is an error, and nothing is created. A key file that
    /// holds no key is replaced, and the old key is not known then.
    pub fn reset(key: &FsPath, proof: &FsPath, list: &FsPath) -> Result<DeviceReset> {
        let done = reset_until(key, proof, list, None)?;
        done.ok_or_else(|| Error::KeyMissing {
            path: key.to_path_buf(),
        })
    }

    /// The public key that other nodes use to reach this one.
    pub fn id(&self) -> NodeId {
        NodeId::new(self.0.public())
    }

    pub(crate) fn into_secret(self) -> SecretKey {
        self.0
    }
}

/// What a reset changed: the key that the device had and the key that it has now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceReset {
    old: Option<NodeId>,
    new: NodeId,
}

impl DeviceReset {
    /// The public key that the device had. `None`: the key file held no key.
    pub fn old_node(&self) -> Option<NodeId> {
        self.old
    }

    /// The public key that the device has now.
    pub fn new_node(&self) -> NodeId {
        self.new
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    NewKeyWritten,
    FilesRemoved,
}

pub(crate) fn reset_until(
    key: &FsPath,
    proof: &FsPath,
    list: &FsPath,
    stop_after: Option<Step>,
) -> Result<Option<DeviceReset>> {
    let old = match read(key) {
        Ok(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
            .ok()
            .map(|bytes| NodeId::new(SecretKey::from_bytes(&bytes).public())),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(Error::KeyMissing {
                path: key.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(Error::ReadFile {
                path: key.to_path_buf(),
                source,
            });
        }
    };
    let failed = |path: &FsPath| {
        let path = path.to_path_buf();
        move |source| Error::WriteFile { path, source }
    };

    let secret = SecretKey::generate();
    let tmp = stage(key, &secret.to_bytes()).map_err(failed(key))?;
    if stop_after == Some(Step::NewKeyWritten) {
        return Ok(None);
    }

    let removed = remove_if_present(list)
        .map_err(failed(list))
        .and_then(|()| remove_if_present(proof).map_err(failed(proof)))
        .and_then(|()| sync_parent(key).map_err(failed(key)));
    if let Err(error) = removed {
        let _ = remove_if_present(&tmp);
        return Err(error);
    }
    if stop_after == Some(Step::FilesRemoved) {
        return Ok(None);
    }

    promote(&tmp, key).map_err(failed(key))?;
    Ok(Some(DeviceReset {
        old,
        new: NodeId::new(secret.public()),
    }))
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id().to_string())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{create_dir_all, read, remove_dir_all, write},
        path::PathBuf,
    };

    use super::{DeviceReset, Identity, Step, reset_until};
    use crate::{error::Error, id::NodeId};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("net-core-{}-{name}", std::process::id()));
            let _ = remove_dir_all(&dir);
            create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = remove_dir_all(&self.0);
        }
    }

    #[test]
    fn creates_a_32_byte_key_file_when_missing() {
        let dir = TempDir::new("creates");
        let path = dir.file("node.key");

        let identity = Identity::load_or_create(&path).unwrap();

        assert_eq!(read(&path).unwrap(), identity.0.to_bytes());
    }

    #[test]
    fn creates_missing_parent_directories() {
        let dir = TempDir::new("parents");
        let path = dir.file("a").join("b").join("node.key");

        Identity::load_or_create(&path).unwrap();

        assert!(path.is_file());
    }

    #[test]
    fn loads_the_same_key_on_the_second_call() {
        let dir = TempDir::new("reload");
        let path = dir.file("node.key");

        let first = Identity::load_or_create(&path).unwrap();
        let second = Identity::load_or_create(&path).unwrap();

        assert_eq!(first.id(), second.id());
    }

    #[test]
    fn loading_leaves_the_key_file_unchanged() {
        let dir = TempDir::new("unchanged");
        let path = dir.file("node.key");
        let bytes = [7u8; 32];
        write(&path, bytes).unwrap();

        let identity = Identity::load_or_create(&path).unwrap();

        assert_eq!(identity.0.to_bytes(), bytes);
        assert_eq!(read(&path).unwrap(), bytes);
    }

    #[test]
    fn rejects_a_key_file_of_the_wrong_length() {
        let dir = TempDir::new("length");
        let path = dir.file("node.key");
        write(&path, [1u8; 5]).unwrap();

        let error = Identity::load_or_create(&path).unwrap_err();

        assert!(matches!(error, Error::KeyLength { .. }), "{error}");
        assert!(error.to_string().contains("is not a 32-byte key"));
    }

    struct Device {
        dir: TempDir,
    }

    impl Device {
        fn new(name: &str) -> (Self, NodeId) {
            let dir = TempDir::new(name);
            let old = Identity::load_or_create(&dir.file("node.key"))
                .unwrap()
                .id();
            (Self { dir }, old)
        }

        fn paired(name: &str) -> (Self, NodeId) {
            let (device, old) = Self::new(name);
            write(device.dir.file("node.proof"), b"a proof").unwrap();
            write(device.dir.file("node.revoked"), b"a list").unwrap();
            create_dir_all(device.dir.file("root")).unwrap();
            write(device.dir.file("root").join("current.key"), b"a root key").unwrap();
            write(device.dir.file("other.key"), [9u8; 32]).unwrap();
            (device, old)
        }

        fn reset(&self, stop_after: Option<Step>) -> crate::error::Result<Option<DeviceReset>> {
            reset_until(
                &self.dir.file("node.key"),
                &self.dir.file("node.proof"),
                &self.dir.file("node.revoked"),
                stop_after,
            )
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.dir.file(""))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        fn id(&self) -> NodeId {
            Identity::load_or_create(&self.dir.file("node.key"))
                .unwrap()
                .id()
        }
    }

    #[test]
    fn a_reset_removes_the_proof_and_the_list_and_gives_a_new_key() {
        let (device, old) = Device::paired("reset");
        let old_bytes = read(device.dir.file("node.key")).unwrap();

        let reset = Identity::reset(
            &device.dir.file("node.key"),
            &device.dir.file("node.proof"),
            &device.dir.file("node.revoked"),
        )
        .unwrap();

        assert_eq!(reset.old_node(), Some(old));
        assert_ne!(reset.new_node(), old);
        assert_eq!(device.id(), reset.new_node());
        assert_eq!(device.names(), ["node.key", "other.key", "root"]);
        let new_bytes = read(device.dir.file("node.key")).unwrap();
        assert_eq!(new_bytes.len(), 32);
        assert_ne!(new_bytes, old_bytes);
        assert_eq!(
            read(device.dir.file("root").join("current.key")).unwrap(),
            b"a root key"
        );
        assert_eq!(read(device.dir.file("other.key")).unwrap(), [9u8; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(device.dir.file("node.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_reset_of_a_device_without_a_proof_gives_only_a_new_key() {
        let (device, old) = Device::new("reset-plain");

        let reset = device.reset(None).unwrap().unwrap();

        assert_eq!(reset.old_node(), Some(old));
        assert_ne!(reset.new_node(), old);
        assert_eq!(device.id(), reset.new_node());
        assert_eq!(device.names(), ["node.key"]);
    }

    #[test]
    fn two_resets_give_two_new_keys() {
        let (device, _) = Device::paired("reset-twice");

        let first = device.reset(None).unwrap().unwrap();
        let second = device.reset(None).unwrap().unwrap();

        assert_eq!(second.old_node(), Some(first.new_node()));
        assert_ne!(second.new_node(), first.new_node());
    }

    #[test]
    fn a_reset_without_a_key_file_creates_nothing() {
        let dir = TempDir::new("reset-missing");
        write(dir.file("node.proof"), b"a proof").unwrap();
        let key = dir.file("node.key");

        let error =
            Identity::reset(&key, &dir.file("node.proof"), &dir.file("node.revoked")).unwrap_err();

        assert!(
            matches!(&error, Error::KeyMissing { path } if *path == key),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            format!("{} does not exist", key.display())
        );
        assert!(!key.exists());
        assert!(dir.file("node.proof").exists());
        assert!(!dir.file("node.key.tmp").exists());
    }

    #[test]
    fn a_reset_replaces_a_key_file_that_holds_no_key() {
        let (device, _) = Device::paired("reset-broken");
        write(device.dir.file("node.key"), b"broken").unwrap();

        let reset = device.reset(None).unwrap().unwrap();

        assert_eq!(reset.old_node(), None);
        assert_eq!(device.id(), reset.new_node());
        assert_eq!(device.names(), ["node.key", "other.key", "root"]);
    }

    #[test]
    fn a_reset_that_cannot_read_the_key_or_remove_a_file_changes_no_key() {
        let (device, old) = Device::paired("reset-errors");
        std::fs::remove_file(device.dir.file("node.revoked")).unwrap();
        create_dir_all(device.dir.file("node.revoked").join("inside")).unwrap();

        let error = device.reset(None).unwrap_err();

        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
        assert_eq!(device.id(), old);
        assert!(device.dir.file("node.proof").exists());
        assert!(!device.dir.file("node.key.tmp").exists());

        let unreadable = Identity::reset(
            &device.dir.file("root"),
            &device.dir.file("node.proof"),
            &device.dir.file("absent"),
        )
        .unwrap_err();
        assert!(matches!(unreadable, Error::ReadFile { .. }), "{unreadable}");
    }

    #[test]
    fn a_crash_after_the_new_key_is_written_leaves_the_device_as_it_was() {
        let (device, old) = Device::paired("reset-crash-early");
        let before = device.names();

        assert_eq!(device.reset(Some(Step::NewKeyWritten)).unwrap(), None);

        assert_eq!(device.id(), old);
        assert_eq!(read(device.dir.file("node.proof")).unwrap(), b"a proof");
        assert_eq!(read(device.dir.file("node.revoked")).unwrap(), b"a list");
        let mut expected = before;
        expected.push("node.key.tmp".to_string());
        expected.sort();
        assert_eq!(device.names(), expected);
        assert_eq!(read(device.dir.file("node.key.tmp")).unwrap().len(), 32);
    }

    #[test]
    fn a_crash_after_the_removals_leaves_the_old_key_without_a_proof() {
        let (device, old) = Device::paired("reset-crash-late");

        assert_eq!(device.reset(Some(Step::FilesRemoved)).unwrap(), None);

        assert_eq!(device.id(), old);
        assert_eq!(
            device.names(),
            ["node.key", "node.key.tmp", "other.key", "root"]
        );
    }

    #[test]
    fn a_reset_after_a_crash_finishes_and_leaves_no_temporary_file() {
        for stop in [Step::NewKeyWritten, Step::FilesRemoved] {
            let (device, old) = Device::paired("reset-after-crash");
            device.reset(Some(stop)).unwrap();
            let left = read(device.dir.file("node.key.tmp")).unwrap();

            let reset = device.reset(None).unwrap().unwrap();

            assert_eq!(reset.old_node(), Some(old));
            assert_eq!(device.id(), reset.new_node());
            assert_eq!(device.names(), ["node.key", "other.key", "root"]);
            assert_ne!(read(device.dir.file("node.key")).unwrap(), left);
        }
    }

    #[test]
    fn the_result_of_a_reset_shows_no_secret() {
        let (device, _) = Device::new("reset-debug");
        let reset = device.reset(None).unwrap().unwrap();
        let secret = read(device.dir.file("node.key")).unwrap();
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();

        let debug = format!("{reset:?}");

        assert!(!debug.contains(&hex), "{debug}");
        assert!(debug.contains(&reset.new_node().to_string()), "{debug}");
    }

    #[test]
    fn generated_identities_differ() {
        assert_ne!(Identity::generate().id(), Identity::generate().id());
    }

    #[test]
    fn id_is_the_public_half_of_the_key() {
        let identity = Identity::generate();
        let public = identity.0.public();

        assert_eq!(identity.id().to_string(), public.to_string());
        assert_eq!(identity.into_secret().public(), public);
    }

    #[test]
    fn debug_output_shows_the_id_and_not_the_secret() {
        let identity = Identity::generate();
        let secret: String = identity
            .0
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        let text = format!("{identity:?}");

        assert!(text.contains(&identity.id().to_string()), "{text}");
        assert!(!text.contains(&secret));
    }

    #[test]
    fn reports_a_key_file_that_cannot_be_written() {
        let dir = TempDir::new("blocked");
        let blocker = dir.file("blocker");
        write(&blocker, b"file").unwrap();

        let error = Identity::load_or_create(&blocker.join("node.key")).unwrap_err();

        assert!(matches!(error, Error::WriteFile { .. }), "{error}");
    }
}
