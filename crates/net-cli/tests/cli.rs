use std::{
    fs::{create_dir_all, remove_dir_all},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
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

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
fn listen_and_dial_report_the_exchange() {
    let dir = TempDir::new("exchange");
    let listener_key = dir.file("listener.key");
    let dialer_key = dir.file("dialer.key");
    let listener_id = node_id(&listener_key);
    let dialer_id = node_id(&dialer_key);
    let port = free_port();

    let mut listener = net(&listener_key)
        .args(["--offline", "--port", &port.to_string(), "listen"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let dial = net(&dialer_key)
        .args(["--offline", "dial", &listener_id, "--count", "2", "--addr"])
        .arg(format!("127.0.0.1:{port}"))
        .output()
        .unwrap();

    listener.kill().unwrap();
    let listened = stdout(&listener.wait_with_output().unwrap());
    let dialed = stdout(&dial);

    assert!(dial.status.success(), "{dialed}");
    assert!(dialed.contains("2/2 pings answered"), "{dialed}");
    assert!(
        dialed.contains(&format!("via DIRECT 127.0.0.1:{port}")),
        "{dialed}"
    );
    assert!(
        listened.contains(&format!("node key : {listener_id}")),
        "{listened}"
    );
    assert!(
        listened.contains(&format!("[+] {} connected", &dialer_id[..10])),
        "{listened}"
    );
}

#[test]
fn dial_fails_when_nothing_listens_and_no_address_is_known() {
    let dir = TempDir::new("nobody");
    let stranger = node_id(&dir.file("stranger.key"));

    let dial = net(&dir.file("dialer.key"))
        .args(["--offline", "dial", &stranger, "--count", "1"])
        .output()
        .unwrap();

    assert!(!dial.status.success());
}
