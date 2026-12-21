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
mod tests;
