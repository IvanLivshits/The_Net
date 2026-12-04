use std::{
    fs::{create_dir_all, remove_dir_all},
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("net-cli-{}-{name}", std::process::id()));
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

fn net(key_file: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_net"));
    command
        .env_remove("NET_KEY_FILE")
        .env_remove("NET_RELAY")
        .arg("--key-file")
        .arg(key_file);
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn node_id(key_file: &Path) -> String {
    let output = net(key_file).arg("id").output().unwrap();
    assert!(output.status.success());
    stdout(&output).trim().to_string()
}

#[test]
fn id_prints_a_64_character_hex_key() {
    let dir = TempDir::new("id");

    let id = node_id(&dir.file("node.key"));

    assert_eq!(id.len(), 64, "{id}");
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()), "{id}");
}

#[test]
fn id_is_stable_for_the_same_key_file() {
    let dir = TempDir::new("stable");
    let key_file = dir.file("node.key");

    assert_eq!(node_id(&key_file), node_id(&key_file));
}

#[test]
fn id_differs_between_key_files() {
    let dir = TempDir::new("differs");

    assert_ne!(node_id(&dir.file("a.key")), node_id(&dir.file("b.key")));
}

#[test]
fn the_first_run_reports_the_new_key_file_and_later_runs_do_not() {
    let dir = TempDir::new("notice");
    let key_file = dir.file("node.key");

    let first = net(&key_file).arg("id").output().unwrap();
    let second = net(&key_file).arg("id").output().unwrap();

    let notice = format!("New node key created at {}", key_file.display());
    assert!(String::from_utf8_lossy(&first.stderr).contains(&notice));
    assert!(!String::from_utf8_lossy(&second.stderr).contains("New node key"));
}
