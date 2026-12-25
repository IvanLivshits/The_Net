#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{DirBuilder, File, OpenOptions, TryLockError, hard_link, remove_file, rename},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

const MAX_SECRET: u64 = 4096;
const STAGED: &str = ".tmp";

pub(crate) fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    write_private(path, bytes)
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    private_file(path)?.write_all(bytes)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = tmp_path(path);
    let result = write_synced(&tmp, bytes)
        .map_err(not_the_target)
        .and_then(|()| hard_link(&tmp, path));
    let _ = remove_file(&tmp);
    result.and_then(|()| sync_dir(path))
}

pub(crate) fn stage(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let tmp = tmp_path(path);
    remove_if_present(&tmp)?;
    match write_synced(&tmp, bytes) {
        Ok(()) => Ok(tmp),
        Err(error) => {
            let _ = remove_file(&tmp);
            Err(error)
        }
    }
}

pub(crate) fn promote(tmp: &Path, path: &Path) -> io::Result<()> {
    rename(tmp, path)?;
    sync_dir(path)
}

pub(crate) fn remove_if_present(path: &Path) -> io::Result<()> {
    match remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    sync_dir(path)
}

pub(crate) struct Locked {
    _file: File,
}

pub(crate) enum Claim {
    Taken(Locked),
    Busy,
    Missing,
}

pub(crate) fn claim(path: &Path, create: bool) -> io::Result<Claim> {
    let mut options = OpenOptions::new();
    options.read(true);
    if create {
        options.write(true).create(true);
        #[cfg(unix)]
        options.mode(0o600);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => {
            return Ok(Claim::Missing);
        }
        Err(error) => return Err(error),
    };
    match file.try_lock() {
        Ok(()) => Ok(Claim::Taken(Locked { _file: file })),
        Err(TryLockError::WouldBlock) => Ok(Claim::Busy),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

pub(crate) struct Replacing {
    path: PathBuf,
    tmp: PathBuf,
    file: File,
    done: bool,
}

pub(crate) fn begin_replace(path: &Path) -> io::Result<Replacing> {
    let tmp = tmp_path(path);
    let file = private_file(&tmp)?;
    Ok(Replacing {
        path: path.to_path_buf(),
        tmp,
        file,
        done: false,
    })
}

impl Replacing {
    pub(crate) fn tmp(path: &Path) -> PathBuf {
        tmp_path(path)
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)?;
        self.file.flush()?;
        self.file.sync_all()
    }

    pub(crate) fn commit(mut self) -> io::Result<()> {
        rename(&self.tmp, &self.path)?;
        self.done = true;
        sync_dir(&self.path)
    }
}

impl Drop for Replacing {
    fn drop(&mut self) {
        if !self.done {
            let _ = remove_file(&self.tmp);
        }
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)
}

pub(crate) const fn in_memory(limit: u64) -> usize {
    assert!(limit <= u32::MAX as u64);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the line before refuses a limit over u32::MAX, and the function runs only in the initializer of a constant, at compile time"
    )]
    let limit = limit as usize;
    limit
}

pub(crate) fn read_secret(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    if length > MAX_SECRET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large for a key",
        ));
    }

    let length = usize::try_from(length).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large for a key",
        )
    })?;
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn read_limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    if length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large",
        ));
    }

    let length = usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the file is too large"))?;
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = private_file(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(parent_dir(path))?.sync_all()
}

#[cfg(unix)]
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

fn not_the_target(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::AlreadyExists {
        io::Error::other("a temporary file was in the way")
    } else {
        error
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(STAGED);
    PathBuf::from(name)
}

#[cfg(any(feature = "relay", test))]
pub(crate) fn is_staged(path: &Path) -> bool {
    path.as_os_str().to_string_lossy().ends_with(STAGED)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::{
        fs::{create_dir_all, remove_dir_all},
        path::PathBuf,
    };

    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("net-core-fs-{}-{name}", std::process::id()));
            let _ = remove_dir_all(&dir);
            create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub(crate) fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests;
