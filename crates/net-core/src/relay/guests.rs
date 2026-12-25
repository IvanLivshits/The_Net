use std::{
    fs::remove_file,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    domain::{RELAY_GUEST, hash},
    error::{Error, Result},
    fs::{create_private_dir, promote, stage},
};

const VERSION: u8 = 0x01;
const LENGTH: usize = 1 + 32 + 8;
const TAKEN: &str = "taken";
const LOOK: Duration = Duration::from_millis(20);

#[cfg(not(test))]
pub(crate) const ANSWER: Duration = Duration::from_secs(5);
#[cfg(test)]
pub(crate) const ANSWER: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Guest {
    pub(crate) digest: [u8; 32],
    pub(crate) until: u64,
}

impl Guest {
    pub(crate) fn of(token: &str, until: u64) -> Self {
        Self {
            digest: hash(RELAY_GUEST, token.as_bytes()),
            until,
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; LENGTH] {
        let mut bytes = [0u8; LENGTH];
        bytes[0] = VERSION;
        bytes[1..33].copy_from_slice(&self.digest);
        bytes[33..].copy_from_slice(&self.until.to_be_bytes());
        bytes
    }

    #[cfg(any(feature = "relay", test))]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; LENGTH] = bytes.try_into().ok()?;
        let (version, rest) = bytes.split_first()?;
        let (digest, until) = rest.split_at_checked(32)?;
        (*version == VERSION).then_some(Self {
            digest: digest.try_into().ok()?,
            until: u64::from_be_bytes(until.try_into().ok()?),
        })
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn named(base: &Path, tail: &str) -> PathBuf {
    let mut name = base.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(tail);
    base.with_file_name(name)
}

#[cfg(any(feature = "relay", test))]
fn tail_of(base: &Path, path: &Path) -> Option<String> {
    let prefix = base.file_name()?.to_str()?;
    let rest = path.file_name()?.to_str()?.strip_prefix(prefix)?;
    rest.strip_prefix('.').map(str::to_string)
}

pub(crate) fn announce(base: &Path, guest: Guest, limit: Duration) -> Result<()> {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).map_err(|source| Error::Random(Box::new(source)))?;
    let id = data_encoding::HEXLOWER.encode(&id);
    let asked = named(base, &id);
    let taken = named(base, &format!("{id}.{TAKEN}"));
    let written = || {
        if let Some(dir) = asked.parent() {
            create_private_dir(dir)?;
        }
        let staged = stage(&asked, &guest.to_bytes())?;
        promote(&staged, &asked).inspect_err(|_| {
            let _ = remove_file(&staged);
        })
    };
    written().map_err(|source| Error::WriteFile {
        path: asked.clone(),
        source,
    })?;

    let deadline = Instant::now() + limit;
    loop {
        if taken.exists() {
            let _ = remove_file(&taken);
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = remove_file(&asked);
            let _ = remove_file(&taken);
            return Err(Error::RelayNotRunning);
        }
        std::thread::sleep(LOOK);
    }
}

#[cfg(test)]
pub(crate) fn take(base: &Path, now: u64) -> Vec<Guest> {
    let mut taken = Vec::new();
    take_with(base, now, |guest| {
        taken.push(guest);
        true
    });
    taken
}

#[cfg(any(feature = "relay", test))]
pub(crate) fn take_with(base: &Path, now: u64, mut keep: impl FnMut(Guest) -> bool) {
    let Some(entries) = base.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(tail) = tail_of(base, &path) else {
            continue;
        };
        if tail.ends_with(TAKEN) {
            continue;
        }
        if crate::fs::is_staged(&path) {
            if abandoned(&path, now) {
                let _ = remove_file(&path);
            }
            continue;
        }
        let guest = crate::fs::read_limited(&path, LENGTH as u64)
            .ok()
            .and_then(|bytes| Guest::from_bytes(&bytes));
        match guest {
            Some(guest) if guest.until > now => {
                if keep(guest) {
                    let _ = acknowledge(&path, &named(base, &format!("{tail}.{TAKEN}")));
                }
            }
            _ => {
                let _ = remove_file(&path);
            }
        }
    }
}

#[cfg(any(feature = "relay", test))]
fn abandoned(staged: &Path, now: u64) -> bool {
    let written = std::fs::metadata(staged)
        .and_then(|data| data.modified())
        .ok()
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok());
    written.is_some_and(|at| now.saturating_sub(at.as_secs()) >= crate::pair::LIFETIME.as_secs())
}

#[cfg(any(feature = "relay", test))]
fn acknowledge(asked: &Path, taken: &Path) -> std::io::Result<()> {
    std::fs::rename(asked, taken)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Guest, announce, now, take};
    use crate::{error::Error, fs::testing::TempDir};

    fn files(dir: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir.file("x").parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_guest_holds_a_tagged_hash_of_the_token_and_never_the_token() {
        let guest = Guest::of("abc", 77);

        assert_eq!(
            guest.digest,
            crate::domain::hash(crate::domain::RELAY_GUEST, b"abc")
        );
        assert_ne!(guest.digest, Guest::of("abd", 77).digest);
        let bytes = guest.to_bytes();
        assert_eq!(bytes.len(), 41);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[33..], 77u64.to_be_bytes());
        assert_eq!(Guest::from_bytes(&bytes), Some(guest));
        assert_eq!(Guest::from_bytes(&bytes[..40]), None);
        let mut other = bytes;
        other[0] = 0x02;
        assert_eq!(Guest::from_bytes(&other), None);
    }

    #[test]
    fn each_proper_prefix_of_a_guest_is_refused() {
        let bytes = Guest::of("abc", 77).to_bytes();

        crate::short_input::each_proper_prefix_is_refused(&bytes, |prefix| {
            Guest::from_bytes(prefix).is_none()
        });
    }

    #[test]
    fn an_announcement_returns_only_after_a_relay_took_it() {
        let dir = TempDir::new("guests-order");
        let base = dir.file("node.guest");
        let guest = Guest::of("token", now() + 600);
        let serving = base.clone();
        let relay = std::thread::spawn(move || {
            loop {
                let taken = take(&serving, now());
                if !taken.is_empty() {
                    return (taken, std::time::Instant::now());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        announce(&base, guest, Duration::from_secs(5)).unwrap();
        let returned = std::time::Instant::now();

        let (taken, at) = relay.join().unwrap();
        assert_eq!(taken, [guest]);
        assert!(at <= returned);
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    }

    #[test]
    fn a_relay_that_looks_all_the_time_loses_no_announcement() {
        let dir = TempDir::new("guests-busy");
        let base = dir.file("node.guest");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (serving, stopping) = (base.clone(), stop.clone());
        let relay = std::thread::spawn(move || {
            let mut taken = 0;
            while !stopping.load(std::sync::atomic::Ordering::SeqCst) {
                taken += take(&serving, now()).len();
            }
            taken
        });

        let lost = (0..300)
            .filter(|_| {
                let guest = Guest::of("token", now() + 600);
                announce(&base, guest, Duration::from_secs(5)).is_err()
            })
            .count();

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!((relay.join().unwrap(), lost), (300, 0));
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    }

    #[test]
    fn a_file_that_is_still_written_is_not_taken_and_not_removed_and_a_finished_one_is_taken() {
        let dir = TempDir::new("guests-staged");
        let base = dir.file("node.guest");
        let guest = Guest::of("token", now() + 600);
        let asked = dir.file("node.guest.aa");
        let empty = crate::fs::stage(&asked, &[]).unwrap();
        assert_eq!(files(&dir), ["node.guest.aa.tmp"]);

        assert_eq!(take(&base, now()), []);
        assert_eq!(files(&dir), ["node.guest.aa.tmp"]);

        let staged = crate::fs::stage(&asked, &guest.to_bytes()).unwrap();
        assert_eq!(staged, empty);
        assert_eq!(take(&base, now()), []);
        assert_eq!(files(&dir), ["node.guest.aa.tmp"]);

        crate::fs::promote(&staged, &asked).unwrap();
        assert_eq!(take(&base, now()), [guest]);
        assert_eq!(files(&dir), ["node.guest.aa.taken"]);
    }

    #[test]
    fn a_relay_removes_a_file_that_was_left_half_written_after_the_life_of_an_invite() {
        let dir = TempDir::new("guests-abandoned");
        let base = dir.file("node.guest");
        crate::fs::stage(&dir.file("node.guest.aa"), &[1, 2]).unwrap();
        let life = crate::pair::LIFETIME.as_secs();

        assert_eq!(take(&base, now() + life - 5), []);
        assert_eq!(files(&dir), ["node.guest.aa.tmp"]);
        assert_eq!(take(&base, now() + life + 5), []);
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    }

    #[test]
    fn an_announcement_that_no_relay_takes_is_refused_and_leaves_no_file() {
        let dir = TempDir::new("guests-nobody");
        let base = dir.file("node.guest");
        let started = std::time::Instant::now();

        let refused = announce(
            &base,
            Guest::of("token", now() + 600),
            Duration::from_millis(200),
        );

        assert!(matches!(refused, Err(Error::RelayNotRunning)));
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    }

    #[test]
    fn a_relay_takes_each_live_guest_once_and_removes_what_it_cannot_use() {
        let dir = TempDir::new("guests-take");
        let base = dir.file("node.guest");
        let live = Guest::of("live", 1_000);
        std::fs::write(dir.file("node.guest.aa"), live.to_bytes()).unwrap();
        std::fs::write(dir.file("node.guest.bb"), Guest::of("old", 500).to_bytes()).unwrap();
        std::fs::write(dir.file("node.guest.cc"), b"damaged").unwrap();
        std::fs::write(dir.file("node.guests"), b"other").unwrap();
        std::fs::write(dir.file("node.key"), b"key").unwrap();

        assert_eq!(take(&base, 500), [live]);
        assert_eq!(take(&base, 500), []);

        assert_eq!(
            files(&dir),
            ["node.guest.aa.taken", "node.guests", "node.key"]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let asked = dir.file("probe.guest");
            let writer = asked.clone();
            let waiting =
                std::thread::spawn(move || announce(&writer, live, Duration::from_secs(3)));
            let found = loop {
                let found = std::fs::read_dir(asked.parent().unwrap())
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .find(|path| {
                        let name = path.file_name().unwrap().to_string_lossy();
                        name.starts_with("probe.guest.") && !crate::fs::is_staged(path)
                    });
                if let Some(found) = found {
                    break found;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            let mode = std::fs::metadata(&found).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(take(&asked, 500), [live]);
            waiting.join().unwrap().unwrap();
        }
    }
}
