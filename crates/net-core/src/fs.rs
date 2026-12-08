#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{DirBuilder, File, OpenOptions, TryLockError, hard_link, remove_file, rename},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

const MAX_SECRET: u64 = 4096;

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

pub(crate) fn read_secret(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    if length > MAX_SECRET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is too large for a key",
        ));
    }

    let mut bytes = Zeroizing::new(vec![0u8; length as usize]);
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

    let mut bytes = vec![0u8; length as usize];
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
    name.push(".tmp");
    PathBuf::from(name)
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
mod tests {
    use std::{
        fs::{read, read_dir, write},
        io,
        path::Path,
    };

    use super::{
        Claim, Replacing, begin_replace, claim, create, create_private_dir, read_limited,
        read_secret, testing::TempDir, tmp_path, write_new, write_private,
    };

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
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

    #[test]
    fn write_private_refuses_to_overwrite_an_existing_file() {
        let dir = TempDir::new("overwrite");
        let path = dir.file("node.key");
        write(&path, [1u8; 32]).unwrap();

        let error = write_private(&path, &[2u8; 32]).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read(&path).unwrap(), [1u8; 32]);
    }

    #[test]
    fn create_makes_the_missing_parent_directories() {
        let dir = TempDir::new("create");
        let path = dir.file("a").join("b").join("node.key");

        create(&path, &[3u8; 32]).unwrap();

        assert_eq!(read(&path).unwrap(), [3u8; 32]);
    }

    #[cfg(unix)]
    #[test]
    fn create_limits_the_directories_that_it_makes_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("create-mode");
        let path = dir.file("a").join("b").join("node.key");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        create(&path, &[3u8; 32]).unwrap();

        assert_eq!(mode(&dir.file("a")), 0o700);
        assert_eq!(mode(&dir.file("a").join("b")), 0o700);
        assert_eq!(mode(&path), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn create_leaves_the_mode_of_a_directory_that_exists() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("create-existing");
        let shared = dir.file("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();

        create(&shared.join("node.key"), &[3u8; 32]).unwrap();

        let mode = std::fs::metadata(&shared).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    #[test]
    fn write_new_stores_the_bytes_and_leaves_no_temporary_file() {
        let dir = TempDir::new("new");
        let path = dir.file("current.key");

        write_new(&path, &[4u8; 34]).unwrap();

        assert_eq!(read(&path).unwrap(), [4u8; 34]);
        assert_eq!(names(&dir.file("")), ["current.key"]);
    }

    #[cfg(unix)]
    #[test]
    fn write_new_limits_access_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("new-mode");
        let path = dir.file("current.key");

        write_new(&path, &[4u8; 34]).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn write_new_refuses_to_overwrite_and_leaves_no_temporary_file() {
        let dir = TempDir::new("new-overwrite");
        let path = dir.file("current.key");
        write(&path, [1u8; 34]).unwrap();

        let error = write_new(&path, &[2u8; 34]).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read(&path).unwrap(), [1u8; 34]);
        assert_eq!(names(&dir.file("")), ["current.key"]);
    }

    #[test]
    fn write_new_removes_a_temporary_file_that_was_in_the_way() {
        let dir = TempDir::new("new-stale");
        let path = dir.file("current.key");
        write(tmp_path(&path), b"half").unwrap();

        let error = write_new(&path, &[5u8; 34]).unwrap_err();

        assert_ne!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(names(&dir.file("")).is_empty());

        write_new(&path, &[5u8; 34]).unwrap();
        assert_eq!(read(&path).unwrap(), [5u8; 34]);
    }

    #[test]
    fn write_new_reports_a_missing_directory_as_it_is() {
        let dir = TempDir::new("new-missing");
        let path = dir.file("absent").join("current.key");

        let error = write_new(&path, &[5u8; 34]).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn the_temporary_file_is_the_name_with_a_tmp_suffix() {
        assert_eq!(
            tmp_path(Path::new("/a/current.key")),
            Path::new("/a/current.key.tmp")
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_of_a_bare_file_name_is_the_current_directory() {
        use super::parent_dir;

        assert_eq!(parent_dir(Path::new("current.key")), Path::new("."));
        assert_eq!(parent_dir(Path::new("/a/current.key")), Path::new("/a"));
        assert_eq!(parent_dir(Path::new("a/current.key")), Path::new("a"));
    }

    #[test]
    fn create_private_dir_makes_nested_directories_and_accepts_an_existing_one() {
        let dir = TempDir::new("dir");
        let nested = dir.file("a").join("b");

        create_private_dir(&nested).unwrap();
        create_private_dir(&nested).unwrap();

        assert!(nested.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn create_private_dir_limits_access_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("dir-mode");
        let nested = dir.file("root");

        create_private_dir(&nested).unwrap();

        let mode = std::fs::metadata(&nested).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn read_secret_returns_the_bytes_of_the_file() {
        let dir = TempDir::new("read");
        let path = dir.file("current.key");
        write(&path, [6u8; 34]).unwrap();

        assert_eq!(*read_secret(&path).unwrap(), [6u8; 34]);
    }

    #[test]
    fn read_limited_returns_the_bytes_of_a_file_up_to_the_limit() {
        let dir = TempDir::new("read-limited");
        let fits = dir.file("fits");
        let large = dir.file("large");
        write(&fits, vec![7u8; 100]).unwrap();
        write(&large, vec![7u8; 101]).unwrap();

        assert_eq!(read_limited(&fits, 100).unwrap(), vec![7u8; 100]);
        assert_eq!(
            read_limited(&large, 100).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_limited(&dir.file("absent"), 100).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn read_secret_reports_a_missing_file() {
        let dir = TempDir::new("read-missing");

        let error = read_secret(&dir.file("current.key")).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn read_secret_accepts_4096_bytes_and_refuses_more() {
        let dir = TempDir::new("read-large");
        let fits = dir.file("fits");
        let large = dir.file("large");
        write(&fits, vec![7u8; 4096]).unwrap();
        write(&large, vec![7u8; 4097]).unwrap();

        assert_eq!(read_secret(&fits).unwrap().len(), 4096);
        let error = read_secret(&large).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_replaced_file_holds_the_new_bytes_and_no_temporary_file_is_left() {
        let dir = TempDir::new("replace");
        let path = dir.file("revoked.list");
        write_private(&path, b"old").unwrap();

        let mut replacing = begin_replace(&path).unwrap();
        replacing.write(b"the new list").unwrap();
        assert_eq!(read(&path).unwrap(), b"old");
        replacing.commit().unwrap();

        assert_eq!(read(&path).unwrap(), b"the new list");
        assert_eq!(names(&dir.file("")), ["revoked.list"]);
    }

    #[test]
    fn a_file_that_does_not_exist_yet_is_created_by_the_replacement() {
        let dir = TempDir::new("replace-new");
        let path = dir.file("revoked.list");

        let mut replacing = begin_replace(&path).unwrap();
        replacing.write(b"first").unwrap();
        replacing.commit().unwrap();

        assert_eq!(read(&path).unwrap(), b"first");
        assert_eq!(names(&dir.file("")), ["revoked.list"]);
    }

    #[test]
    fn a_crash_before_the_rename_leaves_the_old_file_and_blocks_the_next_replacement() {
        let dir = TempDir::new("replace-crash");
        let path = dir.file("revoked.list");
        write_private(&path, b"old").unwrap();

        let mut replacing = begin_replace(&path).unwrap();
        replacing.write(b"half of the new list").unwrap();
        std::mem::forget(replacing);

        assert_eq!(read(&path).unwrap(), b"old");
        assert_eq!(names(&dir.file("")), ["revoked.list", "revoked.list.tmp"]);
        assert_eq!(Replacing::tmp(&path), dir.file("revoked.list.tmp"));
        let error = begin_replace(&path).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read(&path).unwrap(), b"old");
    }

    #[test]
    fn a_replacement_that_is_given_up_removes_its_temporary_file() {
        let dir = TempDir::new("replace-drop");
        let path = dir.file("revoked.list");
        write_private(&path, b"old").unwrap();

        let mut replacing = begin_replace(&path).unwrap();
        replacing.write(b"not wanted").unwrap();
        drop(replacing);

        assert_eq!(read(&path).unwrap(), b"old");
        assert_eq!(names(&dir.file("")), ["revoked.list"]);
        begin_replace(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_replaced_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("replace-mode");
        let path = dir.file("revoked.list");

        let mut replacing = begin_replace(&path).unwrap();
        replacing.write(b"list").unwrap();
        replacing.commit().unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_lock_file_that_is_absent_is_claimed_only_when_it_may_be_created() {
        let dir = TempDir::new("claim-missing");
        let path = dir.file("rotation.lock");

        assert!(matches!(claim(&path, false), Ok(Claim::Missing)));
        assert!(!path.exists());

        assert!(matches!(claim(&path, true), Ok(Claim::Taken(_))));
        assert!(path.exists());
        assert!(matches!(claim(&path, false), Ok(Claim::Taken(_))));
    }

    #[test]
    fn a_claimed_lock_is_busy_until_its_holder_drops_it() {
        let dir = TempDir::new("claim-busy");
        let path = dir.file("rotation.lock");
        write(&path, b"kept").unwrap();

        let Ok(Claim::Taken(held)) = claim(&path, true) else {
            panic!("the lock was not free");
        };
        assert!(matches!(claim(&path, false), Ok(Claim::Busy)));
        assert!(matches!(claim(&path, true), Ok(Claim::Busy)));

        drop(held);
        assert!(matches!(claim(&path, false), Ok(Claim::Taken(_))));
        assert_eq!(read(&path).unwrap(), b"kept");
    }

    #[test]
    fn a_lock_in_a_directory_that_is_absent_is_an_error_when_it_must_be_created() {
        let dir = TempDir::new("claim-no-dir");
        let path = dir.file("absent").join("rotation.lock");

        assert!(matches!(claim(&path, false), Ok(Claim::Missing)));
        let error = claim(&path, true).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_lock_file_is_for_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new("claim-mode");
        let path = dir.file("rotation.lock");

        let _held = claim(&path, true).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
