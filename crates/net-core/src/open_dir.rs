use std::path::{Path, PathBuf};

/// A directory of secrets that the group or other users of the machine can write.
///
/// Someone who can write the directory can replace a key file in it. This is a warning for
/// the person and not an error: the files still load. On a system that is not Unix no
/// directory is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenDirectory {
    path: PathBuf,
    mode: u32,
}

impl OpenDirectory {
    /// Looks at the permissions of `dir`. Returns `None` if only the owner can write it, if
    /// it does not exist or cannot be read, and on a system that is not Unix.
    pub fn check(dir: &Path) -> Option<Self> {
        let mode = mode_of(dir)?;
        (mode & 0o022 != 0).then(|| Self {
            path: dir.to_path_buf(),
            mode,
        })
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The permission bits of the directory, for example `0o775`.
    pub fn mode(&self) -> u32 {
        self.mode
    }
}

#[cfg(unix)]
fn mode_of(dir: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = std::fs::metadata(dir).ok()?;
    metadata
        .is_dir()
        .then(|| metadata.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_dir: &Path) -> Option<u32> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs::{Permissions, create_dir, set_permissions, write},
        os::unix::fs::PermissionsExt,
    };

    use super::OpenDirectory;
    use crate::fs::testing::TempDir;

    #[test]
    fn a_directory_that_the_group_or_others_can_write_is_reported_with_its_mode() {
        let temp = TempDir::new("open-dir");
        let dir = temp.file("keys");
        create_dir(&dir).unwrap();

        for (mode, open) in [
            (0o700, false),
            (0o750, false),
            (0o755, false),
            (0o775, true),
            (0o770, true),
            (0o757, true),
            (0o777, true),
        ] {
            set_permissions(&dir, Permissions::from_mode(mode)).unwrap();

            let found = OpenDirectory::check(&dir);

            assert_eq!(found.is_some(), open, "{mode:o}");
            if let Some(found) = found {
                assert_eq!((found.path(), found.mode()), (dir.as_path(), mode));
            }
        }
    }

    #[test]
    fn a_missing_directory_and_a_file_are_not_reported() {
        let temp = TempDir::new("open-dir-missing");
        let file = temp.file("file");
        write(&file, b"x").unwrap();
        set_permissions(&file, Permissions::from_mode(0o666)).unwrap();

        assert_eq!(OpenDirectory::check(&temp.file("missing")), None);
        assert_eq!(OpenDirectory::check(&file), None);
    }
}
