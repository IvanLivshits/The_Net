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
