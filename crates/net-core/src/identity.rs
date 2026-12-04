use std::{
    fmt,
    fs::{create_dir_all, read},
    io,
    path::Path as FsPath,
};

use iroh::SecretKey;

use crate::{
    error::{Error, Result},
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
            let bytes = read(path).map_err(|source| Error::ReadKey {
                path: path.to_path_buf(),
                source,
            })?;
            let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::KeyLength {
                path: path.to_path_buf(),
            })?;
            return Ok(Self(SecretKey::from_bytes(&bytes)));
        }

        let secret = SecretKey::generate();

        create(path, &secret.to_bytes()).map_err(|source| Error::WriteKey {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self(secret))
    }

    /// The public key that other nodes use to reach this one.
    pub fn id(&self) -> NodeId {
        NodeId::new(self.0.public())
    }

    pub(crate) fn into_secret(self) -> SecretKey {
        self.0
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("id", &self.id().to_string())
            .finish_non_exhaustive()
    }
}

fn create(path: &FsPath, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        create_dir_all(dir)?;
    }
    write_private(path, bytes)
}

#[cfg(unix)]
fn write_private(path: &FsPath, bytes: &[u8]) -> io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;

    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &FsPath, bytes: &[u8]) -> io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{create_dir_all, read, remove_dir_all, write},
        path::PathBuf,
    };

    use super::{Identity, write_private};
    use crate::error::Error;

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

    #[test]
    fn write_private_stores_the_given_bytes() {
        let dir = TempDir::new("write");
        let path = dir.file("node.key");

        write_private(&path, &[9u8; 32]).unwrap();

        assert_eq!(read(&path).unwrap(), [9u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_limits_access_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("mode");
        let path = dir.file("node.key");

        write_private(&path, &[9u8; 32]).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_private_refuses_to_overwrite_an_existing_file() {
        let dir = TempDir::new("overwrite");
        let path = dir.file("node.key");
        write(&path, [1u8; 32]).unwrap();

        assert!(write_private(&path, &[2u8; 32]).is_err());
        assert_eq!(read(&path).unwrap(), [1u8; 32]);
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

        assert!(matches!(error, Error::WriteKey { .. }), "{error}");
    }
}
