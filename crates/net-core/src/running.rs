use std::{
    fs::{File, OpenOptions, TryLockError, read_dir, remove_file},
    io,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::fs::create_private_dir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Stamp {
    started: u128,
    process: u32,
}

#[derive(Debug)]
pub(crate) struct Marker {
    path: PathBuf,
    base: PathBuf,
    stamp: Stamp,
    held: Mutex<Option<File>>,
}

impl Marker {
    pub(crate) fn place(base: &Path) -> io::Result<Self> {
        Self::place_as(base, std::process::id(), now())
    }

    pub(crate) fn place_as(base: &Path, process: u32, started: u128) -> io::Result<Self> {
        if let Some(dir) = base.parent() {
            create_private_dir(dir)?;
        }
        let stamp = Stamp { started, process };
        let path = named(base, stamp);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        file.try_lock().map_err(|error| match error {
            TryLockError::Error(error) => error,
            TryLockError::WouldBlock => io::Error::from(io::ErrorKind::WouldBlock),
        })?;
        Ok(Self {
            path,
            base: base.to_path_buf(),
            stamp,
            held: Mutex::new(Some(file)),
        })
    }

    pub(crate) fn is_behind_another(&self) -> bool {
        live(&self.base).into_iter().any(|other| other > self.stamp)
    }

    pub(crate) fn release(&self) {
        let held = self.held.lock().ok().and_then(|mut held| held.take());
        if held.is_some() {
            drop(held);
            let _ = remove_file(&self.path);
        }
    }
}

impl Drop for Marker {
    fn drop(&mut self) {
        self.release();
    }
}

const BEING_MADE: u128 = 5_000_000_000;

fn now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_nanos())
        .unwrap_or(0)
}

fn named(base: &Path, stamp: Stamp) -> PathBuf {
    let mut name = base.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{}", stamp.process, stamp.started));
    base.with_file_name(name)
}

fn stamp_of(base: &Path, path: &Path) -> Option<Stamp> {
    let prefix = base.file_name()?.to_str()?;
    let rest = path.file_name()?.to_str()?.strip_prefix(prefix)?;
    let (process, started) = rest.strip_prefix('.')?.split_once('.')?;
    Some(Stamp {
        started: started.parse().ok()?,
        process: process.parse().ok()?,
    })
}

pub(crate) fn live(base: &Path) -> Vec<Stamp> {
    let Some(entries) = base.parent().and_then(|dir| read_dir(dir).ok()) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(stamp) = stamp_of(base, &path) else {
            continue;
        };
        let Ok(file) = File::open(&path) else {
            continue;
        };
        match file.try_lock() {
            Ok(()) => {
                drop(file);
                if now().saturating_sub(stamp.started) > BEING_MADE {
                    let _ = remove_file(&path);
                }
            }
            Err(TryLockError::WouldBlock) => found.push(stamp),
            Err(TryLockError::Error(_)) => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Marker, live, named, stamp_of};
    use crate::fs::testing::TempDir;

    #[test]
    fn the_marker_holds_the_process_and_the_start_time_in_its_name() {
        let dir = TempDir::new("marker-name");
        let base = dir.file("node.running");

        let marker = Marker::place_as(&base, 41, 1_000).unwrap();

        assert_eq!(marker.path, dir.file("node.running.41.1000"));
        assert_eq!(stamp_of(&base, &marker.path), Some(marker.stamp));
        assert_eq!(named(&base, marker.stamp), marker.path);
        assert_eq!(live(&base), [marker.stamp]);
        for other in [
            "node.running",
            "node.running.41",
            "node.running.x.1",
            "node.key.4.5",
        ] {
            assert_eq!(stamp_of(&base, &dir.file(other)), None, "{other}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(&marker.path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let real = Marker::place(&dir.file("other.running")).unwrap();
        assert_eq!(real.stamp.process, std::process::id());
        assert!(real.stamp.started > 1_700_000_000_000_000_000);
    }

    #[test]
    fn a_node_is_behind_each_live_marker_that_started_later() {
        let dir = TempDir::new("marker-order");
        let base = dir.file("node.running");
        let first = Marker::place_as(&base, 10, 1_000).unwrap();
        assert!(!first.is_behind_another());

        let second = Marker::place_as(&base, 11, 2_000).unwrap();
        assert!(first.is_behind_another());
        assert!(!second.is_behind_another());
        let third = Marker::place_as(&base, 9, 3_000).unwrap();
        assert!(first.is_behind_another() && second.is_behind_another());
        assert!(!third.is_behind_another());

        drop(third);
        assert!(first.is_behind_another() && !second.is_behind_another());
        let path = second.path.clone();
        drop(second);
        assert!(!path.exists());
        assert!(!first.is_behind_another());

        let same_time = Marker::place_as(&base, 12, 1_000).unwrap();
        assert!(first.is_behind_another() && !same_time.is_behind_another());
    }

    #[test]
    fn a_released_marker_is_gone_while_another_holder_of_it_still_lives() {
        let dir = TempDir::new("marker-released");
        let base = dir.file("node.running");
        let marker = std::sync::Arc::new(Marker::place_as(&base, 10, 1_000).unwrap());
        let watcher = marker.clone();
        let later = Marker::place_as(&base, 11, 2_000).unwrap();
        assert!(marker.path.exists());

        marker.release();

        assert!(!watcher.path.exists());
        assert_eq!(live(&base), [later.stamp]);
        assert!(watcher.is_behind_another());
        drop(marker);
        watcher.release();
        drop(watcher);
        assert_eq!(live(&base), [later.stamp]);
    }

    #[test]
    fn a_marker_that_no_process_holds_is_ignored_and_removed() {
        let dir = TempDir::new("marker-stale");
        let base = dir.file("node.running");
        let first = Marker::place_as(&base, 10, 1_000).unwrap();
        let left_behind = dir.file("node.running.77.5000");
        std::fs::write(&left_behind, b"").unwrap();
        std::fs::write(dir.file("node.running.note"), b"").unwrap();

        assert!(!first.is_behind_another());

        assert!(!left_behind.exists());
        assert!(dir.file("node.running.note").exists());

        let being_made = dir.file(format!("node.running.78.{}", super::now()).as_str());
        std::fs::write(&being_made, b"").unwrap();
        assert!(!first.is_behind_another());
        assert!(being_made.exists());
        std::fs::remove_file(&being_made).unwrap();
        assert!(first.path.exists());
        assert_eq!(live(&base), [first.stamp]);
    }

    #[test]
    fn a_marker_in_a_directory_that_does_not_exist_makes_the_directory() {
        let dir = TempDir::new("marker-dir");
        let base = dir.file("keys").join("node.running");

        let marker = Marker::place_as(&base, 5, 5).unwrap();

        assert!(marker.path.exists());
        assert!(live(&dir.file("none").join("node.running")).is_empty());
    }
}
