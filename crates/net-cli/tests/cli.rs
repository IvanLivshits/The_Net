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
        .env_remove("NET_ROOT_DIR")
        .env_remove("NET_RELAY")
        .arg("--key-file")
        .arg(key_file);
    command
}

fn net_env(key_file: &Path, root_dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_net"));
    command
        .env_remove("NET_RELAY")
        .env("NET_KEY_FILE", key_file)
        .env("NET_ROOT_DIR", root_dir);
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().into_string().unwrap(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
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

#[test]
fn help_describes_every_command_and_flag() {
    let dir = TempDir::new("help");
    let key_file = dir.file("node.key");

    let top = stdout(&net(&key_file).arg("--help").output().unwrap());
    let dial = stdout(&net(&key_file).args(["dial", "--help"]).output().unwrap());
    let root = stdout(&net(&key_file).args(["root", "--help"]).output().unwrap());

    for text in [
        "Connect devices by public key instead of IP address",
        "Print the public key of this node",
        "Wait for connections and answer pings until Ctrl-C",
        "Connect to a node by its key and send it pings",
        "File with the secret key of this node",
        "URL of a relay to use instead of the default ones",
        "UDP port to bind",
        "Manage the identity of a person",
        "Directory with the root keys of the person",
    ] {
        assert!(top.contains(text), "missing `{text}` in:\n{top}");
    }
    for text in [
        "Public key of the node to connect to",
        "Number of pings to send, one per second",
    ] {
        assert!(dial.contains(text), "missing `{text}` in:\n{dial}");
    }
    let about = "Create a new identity: two root keys and the id of the person";
    assert!(root.contains(about), "missing `{about}` in:\n{root}");
    assert!(!key_file.exists());
}

#[test]
fn root_init_prints_the_person_id_alone_on_stdout() {
    let dir = TempDir::new("root-init");
    let root_dir = dir.file("root");

    let output = net_env(&dir.file("node.key"), &root_dir)
        .args(["root", "init"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.starts_with("tnp_"), "{out}");
    assert_eq!(out.trim_end().len(), 56, "{out}");
    let names: Vec<String> = files(&root_dir).into_iter().map(|(name, _)| name).collect();
    assert_eq!(names, ["current.key", "inception.record", "next.key"]);
}

#[test]
fn root_init_explains_the_recovery_key_on_stderr() {
    let dir = TempDir::new("root-notice");
    let root_dir = dir.file("root");

    let output = net_env(&dir.file("node.key"), &root_dir)
        .args(["root", "init"])
        .output()
        .unwrap();

    let err = stderr(&output);
    assert!(
        err.contains(&format!("Root keys stored in {}", root_dir.display())),
        "{err}"
    );
    assert!(
        err.contains("The next key (next.key) is your recovery key."),
        "{err}"
    );
    assert!(!err.contains("tnp_"), "{err}");
}

#[test]
fn a_second_root_init_fails_and_changes_nothing() {
    let dir = TempDir::new("root-twice");
    let root_dir = dir.file("root");
    let run = || {
        net_env(&dir.file("node.key"), &root_dir)
            .args(["root", "init"])
            .output()
            .unwrap()
    };
    assert!(run().status.success());
    let before = files(&root_dir);

    let second = run();

    assert!(!second.status.success());
    let (out, err) = (stdout(&second), stderr(&second));
    assert!(out.is_empty(), "{out}");
    assert!(!err.contains("tnp_"), "{err}");
    assert!(
        err.contains(&format!(
            "an identity already exists in {}. Nothing was changed.",
            root_dir.display()
        )),
        "{err}"
    );
    assert!(!err.contains("remove"), "{err}");
    assert_eq!(files(&root_dir), before);
}

#[test]
fn root_init_names_an_unfinished_identity_and_changes_nothing() {
    let dir = TempDir::new("root-unfinished");
    let root_dir = dir.file("root");
    create_dir_all(&root_dir).unwrap();
    std::fs::write(root_dir.join("next.key"), b"left by an interrupted run").unwrap();
    let before = files(&root_dir);

    let output = net_env(&dir.file("node.key"), &root_dir)
        .args(["root", "init"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let (out, err) = (stdout(&output), stderr(&output));
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains(
            "holds an unfinished identity: next.key is present, inception.record is missing."
        ),
        "{err}"
    );
    assert!(
        err.contains(&format!("remove {} and run it again", root_dir.display())),
        "{err}"
    );
    assert_eq!(files(&root_dir), before);
}

#[test]
fn root_init_does_not_create_the_node_key() {
    let dir = TempDir::new("root-no-node-key");
    let key_file = dir.file("node.key");

    let output = net_env(&key_file, &dir.file("root"))
        .args(["root", "init"])
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(!key_file.exists());
    assert!(!stderr(&output).contains("New node key"));
}

#[test]
fn root_init_prints_a_relative_directory_as_an_absolute_path() {
    let dir = TempDir::new("root-relative");

    let output = net(&dir.file("node.key"))
        .current_dir(&dir.0)
        .args(["--root-dir", "people/me", "root", "init"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let expected = dir.file("people").join("me");
    assert!(
        stderr(&output).contains(&format!("Root keys stored in {}", expected.display())),
        "{}",
        stderr(&output)
    );
    assert!(expected.join("inception.record").is_file());
}

#[test]
fn id_works_with_the_environment_and_does_not_create_the_root_directory() {
    let dir = TempDir::new("id-env");
    let root_dir = dir.file("root");

    let output = net_env(&dir.file("node.key"), &root_dir)
        .arg("id")
        .output()
        .unwrap();

    assert!(output.status.success());
    let id = stdout(&output);
    assert_eq!(id.trim().len(), 64, "{id}");
    assert!(id.trim().chars().all(|c| c.is_ascii_hexdigit()), "{id}");
    assert!(!root_dir.exists());
}
