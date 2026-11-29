use std::{
    fs::{create_dir_all, read},
    path::Path as FsPath,
};

use anyhow::{Context, Result};
use iroh::SecretKey;

pub fn load_or_create_key(path: &FsPath) -> Result<SecretKey> {
    if path.exists() {
        let bytes = read(path).with_context(|| format!("reading {}", path.display()))?;
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .with_context(|| format!("{} is not 32-byte key", path.display()))?;
        return Ok(SecretKey::from_bytes(&bytes));
    }

    let secret = SecretKey::generate();

    if let Some(dir) = path.parent() {
        create_dir_all(dir)?;
    }

    write_private(path, &secret.to_bytes())?;
    eprintln!("New node key created at {}", path.display());
    Ok(secret)
}

#[cfg(unix)]
fn write_private(path: &FsPath, bytes: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;

    f.write_all(bytes)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &FsPath, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{create_dir_all, read, remove_dir_all, write},
        path::PathBuf,
    };

    use super::{load_or_create_key, write_private};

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

        let secret = load_or_create_key(&path).unwrap();

        assert_eq!(read(&path).unwrap(), secret.to_bytes());
    }

    #[test]
    fn creates_missing_parent_directories() {
        let dir = TempDir::new("parents");
        let path = dir.file("a").join("b").join("node.key");

        load_or_create_key(&path).unwrap();

        assert!(path.is_file());
    }

    #[test]
    fn loads_the_same_key_on_the_second_call() {
        let dir = TempDir::new("reload");
        let path = dir.file("node.key");

        let first = load_or_create_key(&path).unwrap();
        let second = load_or_create_key(&path).unwrap();

        assert_eq!(first.public(), second.public());
    }

    #[test]
    fn loading_leaves_the_key_file_unchanged() {
        let dir = TempDir::new("unchanged");
        let path = dir.file("node.key");
        let bytes = [7u8; 32];
        write(&path, bytes).unwrap();

        let secret = load_or_create_key(&path).unwrap();

        assert_eq!(secret.to_bytes(), bytes);
        assert_eq!(read(&path).unwrap(), bytes);
    }

    #[test]
    fn rejects_a_key_file_of_the_wrong_length() {
        let dir = TempDir::new("length");
        let path = dir.file("node.key");
        write(&path, [1u8; 5]).unwrap();

        let error = load_or_create_key(&path).unwrap_err();

        assert!(format!("{error:#}").contains("is not 32-byte key"));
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
}
