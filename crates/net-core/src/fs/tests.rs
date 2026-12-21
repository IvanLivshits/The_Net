use std::{
    fs::{read, read_dir, write},
    io,
    path::Path,
};

use super::{
    Claim, Replacing, begin_replace, claim, create, create_private_dir, read_limited, read_secret,
    testing::TempDir, tmp_path, write_new, write_private,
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
