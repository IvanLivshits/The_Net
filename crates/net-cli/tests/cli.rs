#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a file of tests and their helpers: a failed step must stop the test at once, and the setting that allows this in tests does not cover a helper outside a test function"
)]

use std::{
    fs::{create_dir_all, remove_dir_all},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("net-cli-{}-{name}", std::process::id()));
        let _ = remove_dir_all(&dir);
        create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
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

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_net"));
    command
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .env("NET_TEST_SMALL_RECOVERY", "1")
        .env("NET_TEST_NO_PORT_MAPPING", "1")
        .env("NET_RECOVERY_PHRASE", PHRASE);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(DETACHED_PROCESS);
    }
    command
}

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;

const PHRASE: &str = "abacus abdomen abide ablaze able abnormal abrasive";

fn net(key_file: &Path) -> Command {
    let mut command = binary();
    command
        .env_remove("NET_KEY_FILE")
        .env_remove("NET_ROOT_DIR")
        .env_remove("NET_ROOT_PASSPHRASE")
        .env_remove("NET_BACKUP_PASSPHRASE")
        .env_remove("NET_RELAY")
        .arg("--key-file")
        .arg(key_file);
    command
}

fn net_env(key_file: &Path, root_dir: &Path) -> Command {
    let mut command = binary();
    command
        .env_remove("NET_RELAY")
        .env("NET_KEY_FILE", key_file)
        .env("NET_ROOT_DIR", root_dir)
        .env("NET_ROOT_PASSPHRASE", PASSPHRASE);
    command
}

fn services_on(key_file: &Path) {
    std::fs::write(
        key_file.with_extension("services"),
        "thenet-services v1\npublic: on\n",
    )
    .unwrap();
}

const SERVICES_OFF: &str = "Error: the public relays are off for this device, so this command cannot reach another device. \
     Turn them on with `net services on`.\n";

const PASSPHRASE: &str = "correct horse battery";
const STORED_PERSON: &str = "tnp_zzemkof36pn2a6mktrnrfi4x5exkeygjug22wkhcuzzfrpajddyq";
const STORED_CURRENT: &str = "tnk_aeaq-cax4-x3y3-v7xp-w3rw-6zmi-cpcu-tbdu-ywmk-rgm4-exy7-d2jk-7bwv-uyh7-w4o6-k2wr-c5hp-5ofb-b4xs-7eql-r6jx-ehnt-kwng-mebr-44wm-cuwi-rjlv-neln-a4pa";
const STORED_NEXT: &str = "tnk_aeba-cat7-mxva-5lc2-5a6k-i3qk-jv5i-yqme-77ik-cz5f-byqz-jbkm-huly-u465-uzeh-gphm-j3y4-rerk-3hmk-t5jc-htrl-zcos-oshh-gh4t-ajzz-ftxa-src3-d3z6-4k6a";

fn old_store(root_dir: &Path) {
    let hex = |text: &str| -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    };
    create_dir_all(root_dir).unwrap();
    std::fs::write(
        root_dir.join("current.key"),
        hex(&format!("0101{}", "01".repeat(32))),
    )
    .unwrap();
    std::fs::write(
        root_dir.join("next.key"),
        hex(&format!("0101{}", "02".repeat(32))),
    )
    .unwrap();
    std::fs::write(
        root_dir.join("inception.record"),
        hex(
            "010021018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\
             01fc42064cb84c9d0e7cd27498ce700ab521c1e4156d5ab8381cfa60169e04e59f",
        ),
    )
    .unwrap();
}

const OLD_PERSON: &str = "tnp_iwsoe3nyr37ijlzp24m6ctayr4w76vnuvm47g7jxkeimpec6sagq";

#[cfg(debug_assertions)]
fn test_store(dir: &Path) -> net_core::RootStore {
    net_core::RootStore::with_small_recovery(dir)
}

#[cfg(not(debug_assertions))]
fn test_store(dir: &Path) -> net_core::RootStore {
    net_core::RootStore::new(dir)
}

const OTHER_PHRASE: &str = "abacus abdomen abide ablaze able abnormal zoom";
const WRONG_PHRASE: &str = "Error: this phrase does not match. Nothing was changed.\n";

fn assert_no_phrase(dir: &Path, outputs: &[&Output]) {
    let secrets = [PHRASE, "abdomen", "abnormal", "abrasive"];
    let holds = |bytes: &[u8]| {
        secrets.iter().any(|secret| {
            bytes
                .windows(secret.len())
                .any(|window| window.eq_ignore_ascii_case(secret.as_bytes()))
        })
    };
    let mut left = vec![dir.to_path_buf()];
    while let Some(next) = left.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
            } else {
                assert!(!holds(&std::fs::read(&path).unwrap()), "{}", path.display());
            }
        }
    }
    for output in outputs {
        assert!(!holds(&output.stdout), "{}", stdout(output));
        assert!(!holds(&output.stderr), "{}", stderr(output));
    }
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
fn without_flags_and_variables_the_files_are_in_the_thenet_directory_of_home() {
    let dir = TempDir::new("default-paths");
    let home = dir.0.join("home");
    std::fs::create_dir_all(home.join(".thenet")).unwrap();
    let at_home = || {
        let mut command = binary();
        command
            .env_remove("NET_KEY_FILE")
            .env_remove("NET_ROOT_DIR")
            .env_remove("NET_ROOT_PASSPHRASE")
            .env_remove("USERPROFILE")
            .env("HOME", &home);
        command
    };

    let id = at_home().arg("id").output().unwrap();
    let show = at_home().args(["root", "show"]).output().unwrap();

    assert!(
        id.status.success(),
        "{}",
        String::from_utf8_lossy(&id.stderr)
    );
    assert!(home.join(".thenet").join("node.key").is_file());
    assert!(!show.status.success());
    let root = home.join(".thenet").join("root");
    assert!(
        String::from_utf8_lossy(&show.stderr).contains(&root.display().to_string()),
        "{}",
        String::from_utf8_lossy(&show.stderr)
    );
}

#[test]
fn id_is_stable_for_the_same_key_file() {
    let dir = TempDir::new("stable");
    let key_file = dir.file("node.key");

    assert_eq!(node_id(&key_file), node_id(&key_file));
}

#[cfg(unix)]
#[test]
fn a_directory_that_others_can_write_gets_a_warning_and_the_command_still_works() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("open-dirs");
    let (keys, root_dir) = (dir.file("keys"), dir.file("root"));
    for made in [&keys, &root_dir] {
        create_dir_all(made).unwrap();
    }
    let set = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let id = || {
        net_env(&keys.join("node.key"), &root_dir)
            .arg("id")
            .output()
            .unwrap()
    };
    let warning = |path: &Path| {
        format!(
            "warning: {dir} can be written by other users of this machine (mode 775). \
             Someone who writes it can replace your keys. Fix it: chmod go-w {dir}\n",
            dir = path.display()
        )
    };
    set(&keys, 0o700);
    set(&root_dir, 0o700);
    let first = id();
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(!stderr(&first).contains("warning"), "{}", stderr(&first));

    set(&keys, 0o775);
    let open_keys = id();
    assert!(open_keys.status.success());
    assert_eq!(stdout(&open_keys), stdout(&first));
    assert_eq!(stderr(&open_keys), warning(&keys));

    set(&root_dir, 0o775);
    let both = id();
    assert!(both.status.success());
    assert_eq!(
        stderr(&both),
        format!("{}{}", warning(&keys), warning(&root_dir))
    );

    set(&keys, 0o700);
    set(&root_dir, 0o700);
    assert_eq!(stderr(&id()), "");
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

#[cfg(unix)]
#[test]
fn the_command_runs_with_the_small_main_stack_of_windows() {
    let dir = TempDir::new("small-stack");
    let key_file = dir.file("node.key");
    let binary = env!("CARGO_BIN_EXE_net");

    let output = Command::new("sh")
        .args(["-c", "ulimit -s 1024 && exec \"$0\" \"$@\""])
        .arg(binary)
        .arg("--key-file")
        .arg(&key_file)
        .arg("id")
        .env_remove("NET_KEY_FILE")
        .env_remove("NET_ROOT_DIR")
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stdout(&output).is_empty());
}

#[cfg(unix)]
#[test]
fn id_creates_the_directory_of_the_key_for_the_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("id-mode");
    let home = dir.file("home").join(".thenet");
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    node_id(&home.join("node.key"));

    assert_eq!(mode(&home), 0o700);
    assert_eq!(mode(&dir.file("home")), 0o700);
    assert_eq!(mode(&home.join("node.key")), 0o600);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one assertion for each command and each flag of the help text"
)]
fn help_describes_every_command_and_flag() {
    let dir = TempDir::new("help");
    let key_file = dir.file("node.key");

    let top = stdout(&net(&key_file).arg("--help").output().unwrap());
    let dial = stdout(&net(&key_file).args(["dial", "--help"]).output().unwrap());
    let root = stdout(&net(&key_file).args(["root", "--help"]).output().unwrap());
    let device = stdout(&net(&key_file).args(["device", "--help"]).output().unwrap());
    let issue = stdout(
        &net(&key_file)
            .args(["device", "issue", "--help"])
            .output()
            .unwrap(),
    );

    for text in [
        "Connect devices by public key instead of IP address",
        "Print the public key of this node",
        "Wait for connections and answer pings until Ctrl-C",
        "Connect to a node by its key and send it pings",
        "File with the secret key of this node",
        "URL of a relay to use instead of the public ones",
        "Show or change the choice for the public relays and the public lookup service",
        "UDP port to bind",
        "Manage the identity of a person",
        "Directory with the root keys of the person",
        "Manage the devices of a person",
        "Work with the own relays of the person on this device",
    ] {
        assert!(top.contains(text), "missing `{text}` in:\n{top}");
    }
    let relay = stdout(
        &net(&key_file)
            .args(["relay", "import", "--help"])
            .output()
            .unwrap(),
    );
    for text in [
        "Take files from another machine and store their content next to the node key",
        "a relay list and address records of its relays",
        "the pack of `net relay export`",
        "A relay list, an address record of one relay, or a pack for a relay machine",
    ] {
        assert!(relay.contains(text), "missing `{text}` in:\n{relay}");
    }
    let help = |command: &str| {
        let output = net(&key_file)
            .args(["relay", command, "--help"])
            .output()
            .unwrap();
        stdout(&output)
    };
    let export = help("export");
    for text in [
        "Write the pack for a relay on a machine without the root keys",
        "again after each device that you add or revoke",
        "The file to write the pack to",
    ] {
        assert!(export.contains(text), "missing `{text}` in:\n{export}");
    }
    let record = help("record");
    for text in [
        "Write the address record of the relay of this machine to a file",
        "The file to write the address record to",
    ] {
        assert!(record.contains(text), "missing `{text}` in:\n{record}");
    }
    for text in [
        "Public key of the node to connect to",
        "Number of pings to send, one per second",
    ] {
        assert!(dial.contains(text), "missing `{text}` in:\n{dial}");
    }
    for about in [
        "Create a new identity: a root key, a recovery phrase and the id of the person",
        "Derive the next root key from a recovery phrase and store it nowhere",
        "Show the stored identity and check that its keys belong to it",
        "Make a backup of the identity, to keep a copy off this device",
        "Restore an identity from a backup file, or from its two backup strings on standard input",
        "Move to the next root key and make a new certificate for each device",
        "Print the new proof of a device, as the last rotation made it",
    ] {
        assert!(root.contains(about), "missing `{about}` in:\n{root}");
    }
    for about in [
        "Issue the proof that a device belongs to the person, signed by the root key",
        "Store the proof on the device that it was issued for, next to the node key",
        "Show the proof that is stored on this device",
    ] {
        assert!(device.contains(about), "missing `{about}` in:\n{device}");
    }
    let install = stdout(
        &net(&key_file)
            .args(["device", "install", "--help"])
            .output()
            .unwrap(),
    );
    for text in [
        "The proof as text, or `-` to read it from standard input",
        "Read the proof from a file that `net device issue --out` wrote",
    ] {
        assert!(install.contains(text), "missing `{text}` in:\n{install}");
    }
    for text in [
        "Public key of the device, as printed by `net id` on that device",
        "Name of the device, for people to read: at most 64 bytes",
        "Give the device the limited role instead of the full role",
        "Write the proof to a new file instead of printing it",
    ] {
        assert!(issue.contains(text), "missing `{text}` in:\n{issue}");
    }
    let rotate = stdout(
        &net(&key_file)
            .args(["root", "rotate", "--help"])
            .output()
            .unwrap(),
    );
    for text in [
        "Use this when the current root key is lost or stolen.",
        "Devices that miss this rotation are not accepted by this machine",
        "Do not ask for the confirmation",
    ] {
        assert!(rotate.contains(text), "missing `{text}` in:\n{rotate}");
    }
    let bundle = stdout(
        &net(&key_file)
            .args(["root", "bundle", "--help"])
            .output()
            .unwrap(),
    );
    for text in [
        "Name of the device as `net devices` shows it, or its full public key",
        "Write the proof to a new file instead of printing it",
    ] {
        assert!(bundle.contains(text), "missing `{text}` in:\n{bundle}");
    }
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
    assert_eq!(
        names,
        ["current.key", "inception.record", "key.log", "phrase.state"]
    );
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
        err.contains("The next root key is not stored: your recovery phrase gives it."),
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
        .env("NET_ROOT_PASSPHRASE", PASSPHRASE)
        .current_dir(&dir.0)
        .args(["--root-dir", "people/me", "root", "init"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let expected = dir.file("people").join("me");
    let resolved = dir.0.canonicalize().unwrap().join("people").join("me");
    let printed =
        |dir: &Path| stderr(&output).contains(&format!("Root keys stored in {}", dir.display()));
    assert!(
        printed(&expected) || printed(&resolved),
        "{}",
        stderr(&output)
    );
    assert!(expected.join("inception.record").is_file());
}

fn person_line(output: &Output) -> String {
    stdout(output)
        .lines()
        .find_map(|line| line.strip_prefix("person   : "))
        .unwrap()
        .to_string()
}

#[test]
fn root_show_prints_the_person_that_root_init_created() {
    let dir = TempDir::new("show");
    let root_dir = dir.file("root");
    let run = |command: &str| {
        net_env(&dir.file("node.key"), &root_dir)
            .args(["root", command])
            .output()
            .unwrap()
    };
    let init = stored(&dir);

    let show = run("show");

    assert!(show.status.success(), "{}", stderr(&show));
    assert_eq!(person_line(&show), stdout(&init).trim_end());
    let out = stdout(&show);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    let fingerprint = lines[1]
        .strip_prefix("root key : ed25519+ml-dsa-65 ")
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(fingerprint.len(), 32, "{out}");
    assert!(
        fingerprint
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "{out}"
    );
    assert_eq!(lines[2], "next key : on this device");
    assert_eq!(lines[3], "encrypted: yes");
    assert_eq!(lines[4], format!("stored in: {}", root_dir.display()));
}

#[test]
fn root_show_accepts_an_identity_without_the_next_key() {
    let dir = TempDir::new("show-no-next");
    let root_dir = dir.file("root");
    let run = |command: &str| {
        net_env(&dir.file("node.key"), &root_dir)
            .args(["root", command])
            .output()
            .unwrap()
    };
    let init = stored(&dir);
    std::fs::remove_file(root_dir.join("next.key")).unwrap();

    let show = run("show");

    assert!(show.status.success(), "{}", stderr(&show));
    assert_eq!(person_line(&show), stdout(&init).trim_end());
    assert!(stdout(&show).contains("next key : not on this device"));
}

#[test]
fn root_show_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("show-empty");
    let root_dir = dir.file("root");

    let show = net_env(&dir.file("node.key"), &root_dir)
        .args(["root", "show"])
        .output()
        .unwrap();

    assert_eq!(show.status.code(), Some(1));
    assert!(stdout(&show).is_empty());
    assert!(
        stderr(&show).contains(&format!(
            "no identity in {}. Create one with `net root init`.",
            root_dir.display()
        )),
        "{}",
        stderr(&show)
    );
    assert!(!root_dir.exists());
}

#[test]
fn root_show_rejects_a_key_of_another_identity_and_changes_nothing() {
    let dir = TempDir::new("show-mismatch");
    let (mine, other) = (dir.file("mine"), dir.file("other"));
    for root_dir in [&mine, &other] {
        let init = net_env(&dir.file("node.key"), root_dir)
            .args(["root", "init"])
            .output()
            .unwrap();
        assert!(init.status.success());
    }
    std::fs::copy(other.join("current.key"), mine.join("current.key")).unwrap();
    let before = files(&mine);

    let show = net_env(&dir.file("node.key"), &mine)
        .args(["root", "show"])
        .output()
        .unwrap();

    assert_eq!(show.status.code(), Some(1));
    let err = stderr(&show);
    assert!(stdout(&show).is_empty());
    assert!(
        err.contains(&format!(
            "current.key does not belong to the identity in {}.",
            mine.display()
        )),
        "{err}"
    );
    assert!(!err.contains("remove") && !err.contains("delete"), "{err}");
    assert_eq!(files(&mine), before);
}

#[test]
fn root_show_prints_no_secret_and_does_not_create_the_node_key() {
    let dir = TempDir::new("show-secret");
    let (key_file, root_dir) = (dir.file("node.key"), dir.file("root"));
    old_store(&root_dir);

    let show = net_env(&key_file, &root_dir)
        .args(["root", "show"])
        .output()
        .unwrap();

    assert!(show.status.success(), "{}", stderr(&show));
    let mut shown = show.stdout.clone();
    shown.extend_from_slice(&show.stderr);
    let text = String::from_utf8_lossy(&shown).to_lowercase();
    for name in ["current.key", "next.key"] {
        let secret = std::fs::read(root_dir.join(name)).unwrap();
        let seed = &secret[2..];
        let hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!text.contains(&hex), "{name} is shown as hex");
        assert!(
            !shown.windows(seed.len()).any(|window| window == seed),
            "{name} is shown raw"
        );
    }
    assert!(!key_file.exists());
}

#[test]
fn root_show_needs_no_passphrase() {
    let dir = TempDir::new("show-locked");
    let init = root(&dir, &["init"]);

    let show = net_env(&dir.file("node.key"), &dir.file("root"))
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null())
        .args(["root", "show"])
        .output()
        .unwrap();

    assert!(show.status.success(), "{}", stderr(&show));
    assert_eq!(person_line(&show), stdout(&init).trim_end());
    assert!(stdout(&show).contains("\nencrypted: yes\n"));
    assert!(!stdout(&show).contains(PASSPHRASE));
}

#[test]
fn root_init_stores_encrypted_keys() {
    let dir = TempDir::new("init-encrypted");

    let init = root(&dir, &["init"]);

    assert!(init.status.success(), "{}", stderr(&init));
    let bytes = std::fs::read(dir.file("root").join("current.key")).unwrap();
    assert_eq!((bytes.len(), bytes[0]), (2118, 0x02));
    assert!(!dir.file("root").join("next.key").exists());
    let shown = format!("{}{}", stdout(&init), stderr(&init));
    assert!(!shown.contains(PASSPHRASE), "{shown}");
}

#[test]
fn root_init_refuses_a_weak_passphrase_and_writes_nothing() {
    let dir = TempDir::new("init-weak");

    let init = net_env(&dir.file("node.key"), &dir.file("root"))
        .env("NET_ROOT_PASSPHRASE", "too short")
        .args(["root", "init"])
        .output()
        .unwrap();

    assert_eq!(init.status.code(), Some(1));
    assert!(stdout(&init).is_empty());
    assert!(
        stderr(&init)
            .contains("the passphrase must have at least 10 characters. Nothing was written."),
        "{}",
        stderr(&init)
    );
    assert!(!stderr(&init).contains("too short"));
    assert!(!dir.file("root").exists());
}

#[test]
fn root_export_with_a_wrong_passphrase_prints_nothing_on_stdout() {
    let dir = TempDir::new("export-wrong");
    stored(&dir);
    let before = files(&dir.file("root"));

    for flag in ["--current", "--next"] {
        let export = net_env(&dir.file("node.key"), &dir.file("root"))
            .env("NET_ROOT_PASSPHRASE", "another horse battery")
            .args(["root", "export", flag])
            .output()
            .unwrap();

        assert_eq!(export.status.code(), Some(1), "{flag}");
        assert!(stdout(&export).is_empty(), "{flag}");
        let err = stderr(&export);
        assert!(err.contains("wrong passphrase."), "{err}");
        assert!(!err.contains(WARNING) && !err.contains("tnk_"), "{err}");
        assert!(!err.contains("another horse"), "{err}");
    }
    assert_eq!(files(&dir.file("root")), before);
}

#[test]
fn the_whole_backup_cycle_works_with_passphrases() {
    let dir = TempDir::new("cycle");
    let exported = exported(&dir);
    let copy = |passphrase: &str, args: &[&str]| {
        net_env(&dir.file("node.key"), &dir.file("copy"))
            .env("NET_ROOT_PASSPHRASE", passphrase)
            .arg("root")
            .args(args)
            .output()
            .unwrap()
    };
    let new_passphrase = "a new passphrase for the copy";
    let input = format!("{}\n{}\n", exported.current, exported.next);

    let import = {
        use std::io::Write;

        let mut child = net_env(&dir.file("node.key"), &dir.file("copy"))
            .env("NET_ROOT_PASSPHRASE", new_passphrase)
            .args(["root", "import"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    assert_eq!(import.status.code(), Some(0), "{}", stderr(&import));
    assert_eq!(stdout(&import).trim_end(), exported.person);
    assert_eq!(exported.current.len(), 148);
    assert_eq!(exported.next.len(), 148);
    let show = copy(new_passphrase, &["show"]);
    assert_eq!(person_line(&show), exported.person);
    assert!(stdout(&show).contains("\nencrypted: yes\n"));
    let original = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["root", "show"])
        .output()
        .unwrap();
    let key_line = |output: &Output| stdout(output).lines().nth(1).unwrap().to_string();
    assert!(key_line(&show).starts_with("root key : ed25519+ml-dsa-65 "));
    assert_eq!(key_line(&show), key_line(&original));
    for name in ["current.key", "next.key"] {
        let length = std::fs::metadata(dir.file("copy").join(name))
            .unwrap()
            .len();
        assert_eq!(length, 2118, "{name}");
    }
    let again = copy(new_passphrase, &["export", "--current"]);
    assert_eq!(stdout(&again).trim_end(), exported.current);
    let old = copy(PASSPHRASE, &["export", "--current"]);
    assert_eq!(old.status.code(), Some(1));
    assert!(stdout(&old).is_empty());
    assert!(stderr(&old).contains("wrong passphrase."));
}

#[test]
fn a_plain_store_of_an_older_version_is_shown_and_exported_without_a_passphrase() {
    let dir = TempDir::new("old-store");
    old_store(&dir.file("root"));
    let run = |args: &[&str]| {
        net_env(&dir.file("node.key"), &dir.file("root"))
            .env_remove("NET_ROOT_PASSPHRASE")
            .stdin(Stdio::null())
            .arg("root")
            .args(args)
            .output()
            .unwrap()
    };

    let show = run(&["show"]);
    let export = run(&["export", "--next"]);

    assert!(show.status.success(), "{}", stderr(&show));
    assert_eq!(person_line(&show), OLD_PERSON);
    assert!(stdout(&show).contains("\nencrypted: no\n"));
    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));
    assert!(stdout(&export).starts_with("tnk_"));
    assert_eq!(stdout(&export).trim_end().len(), 83);
    assert_eq!(
        stdout(&show).lines().nth(1).unwrap(),
        "root key : ed25519 d2dd6e81a001b70a13607f6fbbb3b129"
    );
}

#[test]
fn the_keys_of_an_older_store_import_as_the_same_person_with_the_old_algorithm() {
    let dir = TempDir::new("old-import");
    old_store(&dir.file("root"));
    let export = |slot: &str| {
        let output = net_env(&dir.file("node.key"), &dir.file("root"))
            .env_remove("NET_ROOT_PASSPHRASE")
            .stdin(Stdio::null())
            .args(["root", "export", slot])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        stdout(&output)
    };
    let input = format!("{}{}", export("--current"), export("--next"));

    let imported = import(&dir, "copy", &["--expect", OLD_PERSON], &input);

    assert_eq!(imported.status.code(), Some(0), "{}", stderr(&imported));
    assert_eq!(stdout(&imported).trim_end(), OLD_PERSON);
    let show = net_env(&dir.file("node.key"), &dir.file("copy"))
        .args(["root", "show"])
        .output()
        .unwrap();
    assert_eq!(person_line(&show), OLD_PERSON);
    assert_eq!(
        stdout(&show).lines().nth(1).unwrap(),
        "root key : ed25519 d2dd6e81a001b70a13607f6fbbb3b129"
    );
    assert!(stdout(&show).contains("\nencrypted: yes\n"));
    for name in ["current.key", "next.key"] {
        let length = std::fs::metadata(dir.file("copy").join(name))
            .unwrap()
            .len();
        assert_eq!(length, 134, "{name}");
    }
}

fn root(dir: &TempDir, args: &[&str]) -> Output {
    net_env(&dir.file("node.key"), &dir.file("root"))
        .arg("root")
        .args(args)
        .output()
        .unwrap()
}

const WARNING: &str = "in plain text";

#[test]
fn root_export_prints_only_the_backup_string_on_stdout() {
    let dir = TempDir::new("export");
    stored(&dir);

    let export = root(&dir, &["export", "--current"]);

    assert_eq!(export.status.code(), Some(0), "{}", stderr(&export));
    let out = stdout(&export);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.starts_with("tnk_") && out.ends_with('\n'), "{out}");
    let err = stderr(&export);
    assert!(
        err.starts_with("This is the secret current root key in plain text.\n"),
        "{err}"
    );
    assert!(!err.contains(out.trim_end()), "{err}");
    assert!(!dir.file("node.key").exists());
}

#[test]
fn root_export_gives_a_different_string_for_each_key() {
    let dir = TempDir::new("export-both");
    stored(&dir);
    let before = files(&dir.file("root"));

    let current = root(&dir, &["export", "--current"]);
    let next = root(&dir, &["export", "--next"]);

    assert!(next.status.success(), "{}", stderr(&next));
    assert!(stdout(&next).starts_with("tnk_"));
    assert_ne!(stdout(&current), stdout(&next));
    assert!(
        stderr(&next).starts_with("This is the secret next root key in plain text.\n"),
        "{}",
        stderr(&next)
    );
    assert!(!stderr(&next).contains(stdout(&next).trim_end()));
    assert_eq!(files(&dir.file("root")), before);
}

#[test]
fn root_export_requires_exactly_one_key() {
    let dir = TempDir::new("export-flags");
    root(&dir, &["init"]);

    for flags in [&["export"][..], &["export", "--current", "--next"]] {
        let export = root(&dir, flags);

        assert_eq!(export.status.code(), Some(2), "{flags:?}");
        assert!(stdout(&export).is_empty(), "{flags:?}");
        assert!(!stderr(&export).contains(WARNING), "{flags:?}");
    }
}

#[test]
fn root_export_of_a_next_key_that_is_not_on_the_device_fails() {
    let dir = TempDir::new("export-no-next");
    stored(&dir);
    std::fs::remove_file(dir.file("root").join("next.key")).unwrap();

    let next = root(&dir, &["export", "--next"]);
    let current = root(&dir, &["export", "--current"]);

    assert_eq!(next.status.code(), Some(1));
    assert!(stdout(&next).is_empty());
    let err = stderr(&next);
    assert!(
        err.contains(&format!(
            "the next key is not on this device ({}). Nothing to export.",
            dir.file("root").display()
        )),
        "{err}"
    );
    assert!(!err.contains(WARNING), "{err}");
    assert!(current.status.success(), "{}", stderr(&current));
    assert!(stdout(&current).starts_with("tnk_"));
}

#[test]
fn root_export_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("export-empty");

    let export = root(&dir, &["export", "--current"]);

    assert_eq!(export.status.code(), Some(1));
    assert!(stdout(&export).is_empty());
    let err = stderr(&export);
    assert!(err.contains("Create one with `net root init`."), "{err}");
    assert!(!err.contains(WARNING), "{err}");
    assert!(!dir.file("root").exists());
    assert!(!dir.file("node.key").exists());
}

#[test]
fn root_export_refuses_a_key_of_another_identity() {
    let dir = TempDir::new("export-mismatch");
    let (mine, other) = (dir.file("root"), dir.file("other"));
    root(&dir, &["init"]);
    let init = net_env(&dir.file("node.key"), &other)
        .args(["root", "init"])
        .output()
        .unwrap();
    assert!(init.status.success());
    std::fs::copy(other.join("current.key"), mine.join("current.key")).unwrap();

    let export = root(&dir, &["export", "--current"]);

    assert_eq!(export.status.code(), Some(1));
    assert!(stdout(&export).is_empty());
    let err = stderr(&export);
    assert!(
        err.contains("current.key does not belong to the identity in"),
        "{err}"
    );
    assert!(!err.contains(WARNING) && !err.contains("tnk_"), "{err}");
}

struct Exported {
    person: String,
    current: String,
    next: String,
}

fn exported(dir: &TempDir) -> Exported {
    let line = |args: &[&str]| {
        let output = root(dir, args);
        assert!(output.status.success(), "{}", stderr(&output));
        stdout(&output).trim_end().to_string()
    };
    Exported {
        person: stdout(&stored(dir)).trim_end().to_string(),
        current: line(&["export", "--current"]),
        next: line(&["export", "--next"]),
    }
}

fn import(dir: &TempDir, target: &str, args: &[&str], input: &str) -> Output {
    use std::io::Write;

    let mut child = net_env(&dir.file("node.key"), &dir.file(target))
        .args(["root", "import"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn stored(dir: &TempDir) -> Output {
    let output = import(
        dir,
        "root",
        &[],
        &format!("{STORED_CURRENT}\n{STORED_NEXT}\n"),
    );
    assert_eq!(
        stdout(&output).trim_end(),
        STORED_PERSON,
        "{}",
        stderr(&output)
    );
    output
}

fn assert_no_backup_string(output: &Output, exported: &Exported) {
    let shown = format!("{}{}", stdout(output), stderr(output));
    for secret in [&exported.current, &exported.next] {
        assert!(!shown.contains(secret.as_str()), "{shown}");
    }
    assert!(!shown.contains("tnk_"), "{shown}");
}

#[test]
fn root_import_restores_the_exported_identity_in_another_directory() {
    let dir = TempDir::new("import");
    let exported = exported(&dir);
    let target = dir.file("copy");

    let output = import(
        &dir,
        "copy",
        &[],
        &format!("{}\n{}\n", exported.current, exported.next),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("{}\n", exported.person));
    assert_eq!(
        stderr(&output),
        format!(
            "Root keys stored in {}\nAnyone who has this directory controls your identity.\n",
            target.display()
        )
    );
    let shown = |root_dir: &Path| {
        let show = net_env(&dir.file("node.key"), root_dir)
            .args(["root", "show"])
            .output()
            .unwrap();
        let out = stdout(&show);
        out.lines().take(4).map(str::to_string).collect::<Vec<_>>()
    };
    assert_eq!(shown(&target), shown(&dir.file("root")));
    assert_eq!(shown(&target)[3], "encrypted: yes");
    assert_no_backup_string(&output, &exported);
    assert!(!dir.file("node.key").exists());
}

#[test]
fn root_import_accepts_the_expected_person_and_skips_empty_lines() {
    let dir = TempDir::new("import-expect");
    let exported = exported(&dir);

    let output = import(
        &dir,
        "copy",
        &["--expect", &exported.person],
        &format!("\n  {}  \r\n\n{}", exported.current, exported.next),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(stdout(&output).trim_end(), exported.person);
}

#[test]
fn root_import_refuses_bad_input_and_leaves_the_directory_empty() {
    let dir = TempDir::new("import-refused");
    let exported = exported(&dir);
    let Exported { current, next, .. } = &exported;
    let mistyped = {
        let at = current.len() - 6;
        let other = if current[at..].starts_with('a') {
            'b'
        } else {
            'a'
        };
        format!("{}{other}{}", &current[..at], &current[at + 1..])
    };
    let other = "tnp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let long = format!("{current}\n{}\n", "a".repeat(4096));

    for (args, input, text) in [
        (
            &[][..],
            format!("{next}\n{current}\n"),
            "the first line must be the current key and the second the next key.".to_string(),
        ),
        (
            &[],
            format!("{current}\n"),
            "expected two backup strings: current, then next.".to_string(),
        ),
        (
            &[],
            String::new(),
            "expected two backup strings: current, then next.".to_string(),
        ),
        (
            &[],
            format!("{mistyped}\n{next}\n"),
            "a backup string has a mistyped character. Nothing was changed.".to_string(),
        ),
        (
            &[],
            format!("hello\n{next}\n"),
            "a line is not a backup string. Nothing was changed.".to_string(),
        ),
        (
            &[],
            long,
            "the input is longer than 4096 bytes.".to_string(),
        ),
        (
            &["--expect", other],
            format!("{current}\n{next}\n"),
            format!(
                "these keys belong to {}, not to {other}. Nothing was changed.",
                exported.person
            ),
        ),
    ] {
        let output = import(&dir, "copy", args, &input);

        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(stdout(&output).is_empty(), "{text}");
        assert!(stderr(&output).contains(&text), "{}", stderr(&output));
        assert_no_backup_string(&output, &exported);
        assert!(!dir.file("copy").exists(), "{text}");
    }
    assert!(!dir.file("node.key").exists());
}

#[test]
fn root_import_rejects_an_expected_person_that_is_not_an_id() {
    let dir = TempDir::new("import-bad-expect");
    let exported = exported(&dir);

    let output = import(
        &dir,
        "copy",
        &["--expect", "someone"],
        &format!("{}\n{}\n", exported.current, exported.next),
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).is_empty());
    assert!(!dir.file("copy").exists());
}

#[test]
fn root_import_into_a_directory_with_an_identity_fails_without_reading_the_input() {
    let dir = TempDir::new("import-taken");
    let exported = exported(&dir);
    let before = files(&dir.file("root"));
    let mut child = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["root", "import"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let open_input = child.stdin.take().unwrap();

    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            panic!("import waits for the input");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    drop(open_input);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains(&format!(
            "an identity already exists in {}. Nothing was changed.",
            dir.file("root").display()
        )),
        "{}",
        stderr(&output)
    );
    assert_eq!(files(&dir.file("root")), before);
    assert_no_backup_string(&output, &exported);
}

#[test]
fn root_import_into_an_unfinished_directory_fails_and_changes_nothing() {
    let dir = TempDir::new("import-unfinished");
    let exported = exported(&dir);
    let target = dir.file("copy");
    create_dir_all(&target).unwrap();
    std::fs::copy(dir.file("root").join("next.key"), target.join("next.key")).unwrap();
    let before = files(&target);

    let output = import(
        &dir,
        "copy",
        &[],
        &format!("{}\n{}\n", exported.current, exported.next),
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("holds an unfinished identity"),
        "{}",
        stderr(&output)
    );
    assert_eq!(files(&target), before);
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

fn device_issue(dir: &TempDir, args: &[&str]) -> Output {
    net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["device", "issue"])
        .args(args)
        .output()
        .unwrap()
}

fn person(dir: &TempDir) -> String {
    let init = root(dir, &["init"]);
    assert!(init.status.success(), "{}", stderr(&init));
    stdout(&init).trim().to_string()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn device_issue_prints_only_the_proof_on_stdout() {
    let dir = TempDir::new("issue");
    let person = person(&dir);
    let node = node_id(&dir.file("device.key"));
    let before = files(&dir.file("root"));
    let started = now();

    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);

    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.starts_with("tnd_"), "{out}");
    assert_eq!(out.trim_end().len(), 7324);
    let proof: net_core::DeviceProof = out.parse().unwrap();
    proof.verify().unwrap();
    let cert = proof.cert();
    assert_eq!(cert.person_id().to_string(), person);
    assert_eq!(cert.node().to_string(), node);
    assert_eq!(*cert.role(), net_core::DeviceRole::Full);
    assert_eq!(cert.name().as_str(), "laptop");
    assert!((started..=now()).contains(&cert.issued_at()));
    let mut after = files(&dir.file("root"));
    after.retain(|(name, _)| name != "devices.list");
    assert_eq!(after, before);
}

struct Machine {
    dir: TempDir,
    own: String,
}

fn root_machine(name: &str) -> Machine {
    let dir = TempDir::new(name);
    person(&dir);
    let own = node_id(&dir.file("node.key"));
    let output = device_issue(&dir, &["--node", &own, "--name", "desktop"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let install = device(&dir.file("node.key"), &["install", stdout(&output).trim()]);
    assert!(install.status.success(), "{}", stderr(&install));
    Machine { dir, own }
}

impl Machine {
    fn issue(&self, name: &str, extra: &[&str]) -> String {
        let key = self.dir.file(&format!("{}.key", name.replace(' ', "-")));
        let _ = std::fs::remove_file(&key);
        let node = node_id(&key);
        let output = device_issue(
            &self.dir,
            &[&["--node", &node, "--name", name], extra].concat(),
        );
        assert!(output.status.success(), "{}", stderr(&output));
        node
    }

    fn run(&self, args: &[&str]) -> Output {
        net_env(&self.dir.file("node.key"), &self.dir.file("root"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn table(&self) -> Vec<Vec<String>> {
        let output = self.run(&["devices", "--offline"]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stderr(&output).is_empty(), "{}", stderr(&output));
        let cells = |line: &str| -> Vec<String> {
            line.split("  ")
                .filter(|cell| !cell.is_empty())
                .map(|cell| match cell.trim() {
                    date if is_a_date(date) => "<date>".to_string(),
                    other => other.to_string(),
                })
                .collect()
        };
        stdout(&output).lines().map(cells).collect()
    }

    fn own_list(&self) -> Option<net_core::RevocationList> {
        let path = self.dir.file("node.revoked");
        path.exists()
            .then(|| net_core::RevocationList::load(&path).unwrap())
    }
}

fn is_a_date(cell: &str) -> bool {
    let shape: Vec<bool> = cell.chars().map(|c| c.is_ascii_digit()).collect();
    cell.len() == 10
        && cell.as_bytes()[4] == b'-'
        && cell.as_bytes()[7] == b'-'
        && shape.iter().filter(|digit| **digit).count() == 8
}

#[test]
fn devices_lists_what_this_machine_issued_and_marks_the_revoked_ones() {
    let machine = root_machine("devices");
    let laptop = machine.issue("laptop", &[]);
    let phone = machine.issue("phone", &["--limited"]);
    let day = "<date>".to_string();
    let row = |name: &str, node: &str, role: &str| {
        vec![
            name.to_string(),
            node[..10].to_string(),
            role.to_string(),
            day.clone(),
        ]
    };
    let with = |mut row: Vec<String>, status: &str| {
        row.push(status.to_string());
        row
    };
    let head: Vec<String> = ["NAME", "ID", "ROLE", "ISSUED", "STATUS"]
        .map(str::to_string)
        .to_vec();

    assert_eq!(
        machine.table(),
        [
            head.clone(),
            with(row("desktop", &machine.own, "full"), "this machine"),
            row("laptop", &laptop, "full"),
            row("phone", &phone, "limited"),
        ]
    );

    let revoke = machine.run(&["device", "revoke", "phone"]);

    assert!(revoke.status.success(), "{}", stderr(&revoke));
    assert_eq!(stdout(&revoke), "phone is revoked (list version 1)\n");
    let err = stderr(&revoke);
    assert!(
        err.contains(&format!(
            "The list is stored in {}",
            machine.dir.file("node.revoked").display()
        )),
        "{err}"
    );
    assert!(
        err.contains("takes the list within a few seconds."),
        "{err}"
    );
    assert!(!err.contains(PASSPHRASE), "{err}");
    assert_eq!(
        machine.table(),
        [
            head,
            with(row("desktop", &machine.own, "full"), "this machine"),
            row("laptop", &laptop, "full"),
            with(row("phone", &phone, "limited"), "revoked"),
        ]
    );
    let list = machine.own_list().unwrap();
    assert_eq!(list.version(), 1);
    assert_eq!(list.nodes(), [phone.parse::<net_core::NodeId>().unwrap()]);
    assert_eq!(
        std::fs::read(machine.dir.file("node.revoked")).unwrap(),
        std::fs::read(machine.dir.file("root").join("revoked.list")).unwrap()
    );
    let show = device(&machine.dir.file("node.key"), &["show"]);
    assert!(
        stdout(&show).ends_with("revoked list: version 1 (1 device)\n"),
        "{}",
        stdout(&show)
    );
}

#[test]
fn devices_without_the_network_prints_the_local_table_or_checks_nothing() {
    let machine = root_machine("devices-local");
    let own_row = format!("desktop  {}  full", &machine.own[..10]);
    let help = stdout(&machine.run(&["devices", "--help"]));
    for text in [
        "List the devices that this machine issued a proof for, and show which are online",
        "Do not use the network: print the local table only",
    ] {
        assert!(help.contains(text), "missing `{text}` in:\n{help}");
    }

    let alone = machine.run(&["devices"]);

    assert!(alone.status.success(), "{}", stderr(&alone));
    assert!(stderr(&alone).is_empty(), "{}", stderr(&alone));
    let lines: Vec<String> = stdout(&alone).lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        [
            "NAME", "ID", "ROLE", "ISSUED", "ONLINE", "ROUTE", "RTT", "STATUS"
        ]
    );
    assert!(lines[1].starts_with(&own_row), "{}", lines[1]);
    assert!(
        lines[1].ends_with("-       -      -    this machine"),
        "{}",
        lines[1]
    );

    let laptop = machine.issue("laptop", &[]);
    let offline = machine.run(&["devices", "--offline"]);

    assert!(offline.status.success(), "{}", stderr(&offline));
    assert!(stderr(&offline).is_empty(), "{}", stderr(&offline));
    let lines: Vec<String> = stdout(&offline).lines().map(str::to_string).collect();
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "ID", "ROLE", "ISSUED", "STATUS"]
    );
    assert!(lines[1].ends_with("this machine"), "{}", lines[1]);
    assert!(lines[2].starts_with(&format!("laptop   {}  full", &laptop[..10])));
    assert_eq!(lines.len(), 3);

    std::fs::remove_file(machine.dir.file("node.proof")).unwrap();
    let no_proof = machine.run(&["devices"]);

    assert!(no_proof.status.success(), "{}", stderr(&no_proof));
    assert_eq!(
        stderr(&no_proof),
        "this machine has no device proof; showing the local table only\n"
    );
    assert_eq!(stdout(&no_proof), stdout(&offline));
}

#[test]
fn device_revoke_takes_a_full_key_also_of_a_device_that_the_registry_does_not_know() {
    let machine = root_machine("revoke-id");
    let laptop = machine.issue("laptop", &[]);
    let old = node_id(&machine.dir.file("old.key"));

    let known = machine.run(&["device", "revoke", &laptop]);
    let unknown = machine.run(&["device", "revoke", &old]);

    assert!(known.status.success(), "{}", stderr(&known));
    assert_eq!(stdout(&known), "laptop is revoked (list version 1)\n");
    assert!(unknown.status.success(), "{}", stderr(&unknown));
    assert_eq!(
        stdout(&unknown),
        format!("{} is revoked (list version 2)\n", &old[..10])
    );
    let list = machine.own_list().unwrap();
    assert_eq!(list.version(), 2);
    assert_eq!(list.nodes().len(), 2);
    let table = machine.table();
    assert_eq!(table.len(), 4);
    assert_eq!(table[3], ["-", &old[..10], "-", "-", "revoked"]);
}

#[test]
fn device_revoke_refuses_with_plain_texts_and_asks_no_passphrase_first() {
    let machine = root_machine("revoke-texts");
    let first = machine.issue("phone", &[]);
    let second = machine.issue("phone", &[]);
    machine.issue("laptop", &[]);
    let done = machine.run(&["device", "revoke", "laptop"]);
    assert!(done.status.success(), "{}", stderr(&done));
    let before = files(&machine.dir.file("root"));
    let refused = |target: &str| {
        let output = net_env(&machine.dir.file("node.key"), &machine.dir.file("root"))
            .env_remove("NET_ROOT_PASSPHRASE")
            .stdin(Stdio::null())
            .args(["device", "revoke", target])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{target}");
        assert!(stdout(&output).is_empty(), "{target}");
        let err = stderr(&output);
        assert!(!err.contains("passphrase"), "{err}");
        err
    };

    let unknown = refused("tablet");
    let ambiguous = refused("phone");
    let again = refused("laptop");
    let own_name = refused("desktop");
    let own_key = refused(&machine.own);

    assert!(
        unknown.contains("no device with the name \"tablet\" is in the registry of this machine."),
        "{unknown}"
    );
    assert!(
        ambiguous.contains("2 devices have the name \"phone\". Give the key of the one to revoke:"),
        "{ambiguous}"
    );
    assert!(
        ambiguous.contains(&first) && ambiguous.contains(&second),
        "{ambiguous}"
    );
    assert!(
        again.contains("laptop is already revoked. Nothing was changed."),
        "{again}"
    );
    for own in [own_name, own_key] {
        assert!(
            own.contains("this is the machine that holds the root keys. It cannot revoke itself."),
            "{own}"
        );
    }

    let wrong = net_env(&machine.dir.file("node.key"), &machine.dir.file("root"))
        .env("NET_ROOT_PASSPHRASE", "another horse battery")
        .args(["device", "revoke", &first])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stdout(&wrong).is_empty());
    assert!(
        stderr(&wrong).contains("wrong passphrase."),
        "{}",
        stderr(&wrong)
    );
    assert_eq!(files(&machine.dir.file("root")), before);
    assert_eq!(machine.own_list().unwrap().version(), 1);
}

fn reset(key_file: &Path, root_dir: &Path, args: &[&str], input: Stdio) -> Output {
    net_env(key_file, root_dir)
        .args([&["device", "reset"], args].concat())
        .stdin(input)
        .output()
        .unwrap()
}

#[test]
fn device_reset_forgets_the_proof_and_the_list_and_prints_both_keys() {
    let machine = root_machine("reset");
    machine.issue("laptop", &[]);
    let revoke = machine.run(&["device", "revoke", "laptop"]);
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    let key = machine.dir.file("node.key");
    assert!(machine.dir.file("node.proof").exists() && machine.dir.file("node.revoked").exists());
    std::fs::write(machine.dir.file("node.bundle"), b"a bundle").unwrap();
    std::fs::write(machine.dir.file("node.share"), b"a share").unwrap();
    let root_before = files(&machine.dir.file("root"));
    let secret_before = std::fs::read(&key).unwrap();

    let output = reset(&key, &machine.dir.file("root"), &["--yes"], Stdio::null());

    assert!(output.status.success(), "{}", stderr(&output));
    let new = node_id(&key);
    assert_ne!(new, machine.own);
    assert_eq!(
        stdout(&output),
        format!("old key : {}\nnew key : {new}\n", machine.own)
    );
    let err = stderr(&output);
    assert!(
        err.contains("This device no longer belongs to tnp_"),
        "{err}"
    );
    assert!(
        err.contains(&format!(
            "this machine holds your root keys. Revoke the old key here:\n  net device revoke {}",
            machine.own
        )),
        "{err}"
    );
    assert!(err.contains("The root keys stay on this machine."), "{err}");
    assert!(!err.contains("Revoke the old key now?"), "{err}");
    assert!(!err.contains("continue"), "{err}");
    assert!(!machine.dir.file("node.proof").exists());
    assert!(!machine.dir.file("node.revoked").exists());
    assert!(!machine.dir.file("node.bundle").exists());
    assert!(!machine.dir.file("node.share").exists());
    assert!(!machine.dir.file("node.key.tmp").exists());
    assert_eq!(files(&machine.dir.file("root")), root_before);
    let secret = std::fs::read(&key).unwrap();
    assert_eq!(secret.len(), 32);
    assert_ne!(secret, secret_before);
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
    for text in [stdout(&output), err] {
        assert!(!text.contains(&hex(&secret)) && !text.contains(&hex(&secret_before)));
    }

    let show = device(&key, &["show"]);
    assert!(
        stderr(&show).contains("no device proof installed"),
        "{}",
        stderr(&show)
    );
    let revoke = machine.run(&["device", "revoke", &machine.own]);
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    assert!(!machine.dir.file("node.revoked").exists());
}

#[test]
fn device_reset_of_a_device_without_a_proof_gives_only_a_new_key() {
    let dir = TempDir::new("reset-plain");
    let key = dir.file("node.key");
    let old = node_id(&key);

    let output = reset(&key, &dir.file("root"), &["--yes"], Stdio::null());

    assert!(output.status.success(), "{}", stderr(&output));
    let new = node_id(&key);
    assert_ne!(new, old);
    assert_eq!(
        stdout(&output),
        format!("old key : {old}\nnew key : {new}\n")
    );
    assert_eq!(stderr(&output), "This device had no proof.\n");
    let names: Vec<String> = files(&dir.file(""))
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, ["node.key"]);
}

#[test]
fn device_reset_without_a_terminal_and_without_yes_changes_nothing() {
    let machine = root_machine("reset-no-terminal");
    let key = machine.dir.file("node.key");
    let state = || {
        (
            files(&machine.dir.file("root")),
            std::fs::read(&key).unwrap(),
            std::fs::read(machine.dir.file("node.proof")).unwrap(),
            machine.dir.file("node.key.tmp").exists(),
        )
    };
    let before = state();

    for input in [Stdio::null(), Stdio::piped()] {
        let output = reset(&key, &machine.dir.file("root"), &[], input);

        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(err.contains("standard input is not a terminal"), "{err}");
        assert!(err.contains("Use `--yes`"), "{err}");
        assert!(!err.contains("Type \"reset\""), "{err}");
        assert_eq!(state(), before);
        assert_eq!(node_id(&key), machine.own);
    }
}

#[test]
fn device_reset_without_a_key_file_creates_nothing() {
    let dir = TempDir::new("reset-no-key");
    let key = dir.file("node.key");

    let output = reset(&key, &dir.file("root"), &["--yes"], Stdio::null());

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("this device has no node key, so there is nothing to reset"),
        "{}",
        stderr(&output)
    );
    assert!(!key.exists());
}

#[test]
fn device_reset_help_warns_about_running_nodes_and_the_disk() {
    let dir = TempDir::new("reset-help");
    let key = dir.file("node.key");

    let help = stdout(
        &net(&key)
            .args(["device", "reset", "--help"])
            .output()
            .unwrap(),
    );
    let device = stdout(&net(&key).args(["device", "--help"]).output().unwrap());

    for text in [
        "Forget the proof, the revocation list and the key of this device, and make a new key",
        "The directory of the root keys is not touched",
        "Stop the nodes that run on this device first",
        "the old key can stay readable on the disk until it is overwritten",
        "Do not ask for the confirmation",
    ] {
        assert!(help.contains(text), "missing `{text}` in:\n{help}");
    }
    let join = stdout(&net(&key).args(["pair", "join", "--help"]).output().unwrap());
    for text in [
        "If this device has a proof, reset it first: it forgets the proof and gets a new key",
        "Use this to give the device to another person",
        "With `--reset`: do not ask for the confirmation",
    ] {
        let help = &join;
        assert!(help.contains(text), "missing `{text}` in:\n{help}");
    }
    assert!(
        device.contains("Forget the proof, the revocation list and the key of this device"),
        "{device}"
    );
    assert!(!key.exists());
}

#[test]
fn device_revoke_on_a_machine_without_a_proof_keeps_the_list_in_the_root_directory() {
    let dir = TempDir::new("revoke-no-proof");
    person(&dir);
    let node = node_id(&dir.file("device.key"));
    let issue = device_issue(&dir, &["--node", &node, "--name", "laptop"]);
    assert!(issue.status.success(), "{}", stderr(&issue));

    let revoke = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["device", "revoke", "laptop"])
        .output()
        .unwrap();

    assert!(revoke.status.success(), "{}", stderr(&revoke));
    assert_eq!(stdout(&revoke), "laptop is revoked (list version 1)\n");
    assert!(
        stderr(&revoke).contains("This machine has no device proof"),
        "{}",
        stderr(&revoke)
    );
    assert!(!dir.file("node.revoked").exists());
    assert!(dir.file("root").join("revoked.list").exists());
}

#[test]
fn a_revoked_device_gets_no_new_proof_and_no_passphrase_is_asked() {
    let machine = root_machine("issue-revoked");
    let laptop = machine.issue("laptop", &[]);
    let revoke = machine.run(&["device", "revoke", "laptop"]);
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    let before = files(&machine.dir.file("root"));

    let output = net_env(&machine.dir.file("node.key"), &machine.dir.file("root"))
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null())
        .args(["device", "issue", "--node", &laptop, "--name", "laptop"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(
        err.contains(&format!(
            "the device {} is revoked. A revoked device gets no proof.",
            &laptop[..10]
        )),
        "{err}"
    );
    assert!(!err.contains("passphrase"), "{err}");
    assert_eq!(files(&machine.dir.file("root")), before);
}

#[test]
fn devices_reports_a_damaged_registry_and_a_missing_identity() {
    let machine = root_machine("devices-broken");
    let path = machine.dir.file("root").join("devices.list");
    std::fs::write(&path, b"broken").unwrap();

    let damaged = machine.run(&["devices"]);
    let revoke = machine.run(&["device", "revoke", "desktop"]);
    let empty = TempDir::new("devices-no-root");
    let missing = net_env(&empty.file("node.key"), &empty.file("root"))
        .arg("devices")
        .output()
        .unwrap();

    for output in [&damaged, &revoke] {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(output).is_empty());
        assert!(
            stderr(output).contains(&format!("{} is damaged:", path.display())),
            "{}",
            stderr(output)
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"broken");
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("Create one with `net root init`."),
        "{}",
        stderr(&missing)
    );
    assert!(!empty.file("node.key").exists());
}

#[test]
fn devices_without_an_issued_device_says_so() {
    let dir = TempDir::new("devices-none");
    person(&dir);

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .arg("devices")
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).starts_with("No device is in the registry of this machine."),
        "{}",
        stdout(&output)
    );
}

#[test]
fn device_issue_describes_the_certificate_on_stderr() {
    let dir = TempDir::new("issue-notice");
    let person = person(&dir);
    let node = node_id(&dir.file("device.key"));

    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);

    let err = stderr(&output);
    for line in [
        format!("person : {person}"),
        format!("device : {}", &node[..10]),
        "role   : full".to_string(),
        "name   : laptop".to_string(),
        "It is public, not a secret.".to_string(),
        "`--out <FILE>`".to_string(),
    ] {
        assert!(err.contains(&line), "missing `{line}` in:\n{err}");
    }
    assert!(!err.contains(PASSPHRASE), "{err}");
}

#[test]
fn device_issue_writes_the_proof_to_a_new_file_and_never_replaces_it() {
    let dir = TempDir::new("issue-out");
    person(&dir);
    let node = node_id(&dir.file("device.key"));
    let path = dir.file("laptop.proof");
    let out = path.to_str().unwrap();

    let first = device_issue(&dir, &["--node", &node, "--name", "laptop", "--out", out]);

    assert!(first.status.success(), "{}", stderr(&first));
    assert!(stdout(&first).is_empty(), "{}", stdout(&first));
    assert!(
        stderr(&first).contains(&format!("Proof written to {out}")),
        "{}",
        stderr(&first)
    );
    let bytes = std::fs::read(&path).unwrap();
    let proof = net_core::DeviceProof::from_canonical_bytes(&bytes).unwrap();
    proof.verify().unwrap();
    assert_eq!(proof.cert().name().as_str(), "laptop");

    let second = net_env(&dir.file("node.key"), &dir.file("root"))
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null())
        .args(["device", "issue", "--node", &node, "--name", "other"])
        .args(["--out", out])
        .output()
        .unwrap();

    assert_eq!(second.status.code(), Some(1));
    assert!(stdout(&second).is_empty());
    assert!(
        stderr(&second).contains(&format!("{out} already exists. Nothing was changed.")),
        "{}",
        stderr(&second)
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    let proofs = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains("proof"))
        .count();
    assert_eq!(proofs, 1);
}

#[test]
fn device_issue_gives_the_limited_role_when_asked() {
    let dir = TempDir::new("issue-limited");
    person(&dir);
    let node = node_id(&dir.file("device.key"));

    let output = device_issue(&dir, &["--node", &node, "--name", "sensor", "--limited"]);

    assert!(output.status.success(), "{}", stderr(&output));
    let proof: net_core::DeviceProof = stdout(&output).parse().unwrap();
    proof.verify().unwrap();
    assert_eq!(proof.cert().role().to_string(), "limited");
    assert_ne!(*proof.cert().role(), net_core::DeviceRole::Full);
    assert!(
        stderr(&output).contains("role   : limited"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn device_issue_refuses_a_bad_name_before_it_asks_for_the_passphrase() {
    let dir = TempDir::new("issue-name");
    person(&dir);
    let node = node_id(&dir.file("device.key"));
    let long = "a".repeat(65);

    for name in ["lap\x1b[2Jtop", long.as_str(), "two\nlines"] {
        let output = net_env(&dir.file("node.key"), &dir.file("root"))
            .env_remove("NET_ROOT_PASSPHRASE")
            .stdin(Stdio::null())
            .args(["device", "issue", "--node", &node, "--name", name])
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(2), "{name:?}");
        assert!(stdout(&output).is_empty(), "{name:?}");
        let err = stderr(&output);
        assert!(err.contains("the name of a device is not valid"), "{err}");
        assert!(!err.contains("passphrase"), "{err}");
    }

    let longest = "a".repeat(64);
    let output = device_issue(&dir, &["--node", &node, "--name", &longest]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn device_issue_does_not_create_the_node_key() {
    let dir = TempDir::new("issue-no-key");
    person(&dir);
    let node = node_id(&dir.file("device.key"));

    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!dir.file("node.key").exists());
    assert!(!stderr(&output).contains("New node key"));
}

#[test]
fn device_issue_with_a_wrong_passphrase_prints_and_writes_nothing() {
    let dir = TempDir::new("issue-wrong");
    person(&dir);
    let node = node_id(&dir.file("device.key"));
    let path = dir.file("laptop.proof");

    for out in [None, Some(path.to_str().unwrap())] {
        let output = net_env(&dir.file("node.key"), &dir.file("root"))
            .env("NET_ROOT_PASSPHRASE", "another horse battery")
            .args(["device", "issue", "--node", &node, "--name", "laptop"])
            .args(out.map(|file| ["--out", file]).into_iter().flatten())
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(err.contains("wrong passphrase."), "{err}");
        assert!(
            !err.contains("another horse") && !err.contains("person"),
            "{err}"
        );
    }
    assert!(!path.exists());
}

#[test]
fn device_issue_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("issue-no-root");
    let node = node_id(&dir.file("device.key"));

    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("Create one with `net root init`."),
        "{}",
        stderr(&output)
    );
    assert!(!dir.file("root").exists());
}

#[test]
fn device_issue_refuses_a_store_with_a_key_of_another_identity() {
    let dir = TempDir::new("issue-mismatch");
    person(&dir);
    let other = TempDir::new("issue-mismatch-other");
    person(&other);
    std::fs::copy(
        other.file("root").join("current.key"),
        dir.file("root").join("current.key"),
    )
    .unwrap();
    let node = node_id(&dir.file("device.key"));

    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("current.key does not belong to the identity in"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_plain_store_of_an_older_version_issues_without_a_passphrase() {
    let dir = TempDir::new("issue-plain");
    old_store(&dir.file("root"));
    let node = node_id(&dir.file("device.key"));

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null())
        .args(["device", "issue", "--node", &node, "--name", "laptop"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let proof: net_core::DeviceProof = stdout(&output).parse().unwrap();
    proof.verify().unwrap();
    assert_eq!(proof.cert().person_id().to_string(), OLD_PERSON);
    assert_eq!(stdout(&output).trim_end().len(), 4 + 306);
}

struct Issued {
    dir: TempDir,
    person: String,
    node: String,
    proof: String,
}

fn issued(name: &str) -> Issued {
    let dir = TempDir::new(name);
    let person = person(&dir);
    let node = node_id(&dir.file("device.key"));
    let output = device_issue(&dir, &["--node", &node, "--name", "laptop"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let proof = stdout(&output).trim().to_string();
    Issued {
        dir,
        person,
        node,
        proof,
    }
}

fn device(key_file: &Path, args: &[&str]) -> Output {
    net(key_file).arg("device").args(args).output().unwrap()
}

#[test]
fn an_issued_proof_is_installed_on_its_device_and_shown() {
    let issued = issued("install");
    let key_file = issued.dir.file("device.key");
    let stored = issued.dir.file("device.proof");

    let install = device(&key_file, &["install", &issued.proof]);

    assert!(install.status.success(), "{}", stderr(&install));
    assert!(stdout(&install).is_empty(), "{}", stdout(&install));
    let err = stderr(&install);
    for line in [
        format!("person : {}", issued.person),
        format!("device : {}", &issued.node[..10]),
        "role   : full".to_string(),
        "name   : laptop".to_string(),
        format!("Proof stored in {}", stored.display()),
    ] {
        assert!(err.contains(&line), "missing `{line}` in:\n{err}");
    }
    let proof = net_core::DeviceProof::load(&stored).unwrap();
    assert_eq!(proof.to_string(), issued.proof);

    let show = device(&key_file, &["show"]);

    assert!(show.status.success(), "{}", stderr(&show));
    assert_eq!(
        stdout(&show).lines().collect::<Vec<_>>(),
        [
            format!("person : {}", issued.person),
            format!("device : {}", &issued.node[..10]),
            "role   : full".to_string(),
            "name   : laptop".to_string(),
            format!("stored : {}", stored.display()),
        ]
    );
}

#[test]
fn a_proof_is_installed_from_standard_input_and_from_a_file() {
    let issued = issued("install-sources");
    let dir = &issued.dir;
    let (piped, filed) = (dir.file("piped.key"), dir.file("filed.key"));
    std::fs::copy(dir.file("device.key"), &piped).unwrap();
    std::fs::copy(dir.file("device.key"), &filed).unwrap();
    let out = dir.file("laptop.bin");
    let written = device_issue(
        dir,
        &["--node", &issued.node, "--name", "laptop"]
            .into_iter()
            .chain(["--out", out.to_str().unwrap()])
            .collect::<Vec<_>>(),
    );
    assert!(written.status.success(), "{}", stderr(&written));

    let mut child = net(&piped)
        .args(["device", "install", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "  {}  ", issued.proof).unwrap();
    }
    let from_stdin = child.wait_with_output().unwrap();
    let from_file = device(&filed, &["install", "--from-file", out.to_str().unwrap()]);

    assert!(from_stdin.status.success(), "{}", stderr(&from_stdin));
    assert!(from_file.status.success(), "{}", stderr(&from_file));
    let piped = net_core::DeviceProof::load(&dir.file("piped.proof")).unwrap();
    let filed = net_core::DeviceProof::load(&dir.file("filed.proof")).unwrap();
    assert_eq!(piped.to_string(), issued.proof);
    assert_eq!(filed.cert().node().to_string(), issued.node);
    assert_eq!(filed.cert().person_id().to_string(), issued.person);
    assert!(!dir.file("device.proof").exists());
}

#[test]
fn a_proof_is_not_installed_on_a_device_with_another_key() {
    let issued = issued("install-foreign");
    let key_file = issued.dir.file("other.key");
    let other = node_id(&key_file);

    let install = device(&key_file, &["install", &issued.proof]);

    assert_eq!(install.status.code(), Some(1));
    assert!(stdout(&install).is_empty());
    let expected = format!(
        "this proof is for device {}, this device is {}. Nothing was changed.",
        &issued.node[..10],
        &other[..10]
    );
    assert!(stderr(&install).contains(&expected), "{}", stderr(&install));
    assert!(!issued.dir.file("other.proof").exists());

    let show = device(&key_file, &["show"]);
    assert_eq!(show.status.code(), Some(1));
    assert!(
        stderr(&show).contains("no device proof installed."),
        "{}",
        stderr(&show)
    );
}

#[test]
fn a_second_install_fails_and_leaves_the_proof_unchanged() {
    let issued = issued("install-twice");
    let key_file = issued.dir.file("device.key");
    let stored = issued.dir.file("device.proof");
    assert!(
        device(&key_file, &["install", &issued.proof])
            .status
            .success()
    );
    let before = std::fs::read(&stored).unwrap();

    let second = device(&key_file, &["install", &issued.proof]);

    assert_eq!(second.status.code(), Some(1));
    assert!(
        stderr(&second).contains(&format!(
            "{} already holds a proof, and this proof is not newer than the installed one. \
             Nothing was changed.",
            stored.display()
        )),
        "{}",
        stderr(&second)
    );
    assert_eq!(std::fs::read(&stored).unwrap(), before);
}

#[test]
fn text_that_is_not_a_proof_is_not_installed() {
    let dir = TempDir::new("install-invalid");
    let key_file = dir.file("device.key");

    for (text, reason) in [
        ("hello", "the text does not start with `tnd_`"),
        ("tnd_!!!", "the text is not base64url"),
        ("tnd_AQ", "the bytes end too early"),
    ] {
        let install = device(&key_file, &["install", text]);

        assert_eq!(install.status.code(), Some(1), "{text}");
        assert!(
            stderr(&install).contains(&format!("this is not a device proof: {reason}.")),
            "{}",
            stderr(&install)
        );
    }
    let missing = device(
        &key_file,
        &[
            "install",
            "--from-file",
            dir.file("absent").to_str().unwrap(),
        ],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("does not exist"),
        "{}",
        stderr(&missing)
    );
    assert!(!dir.file("device.proof").exists());
    assert!(!key_file.exists());
}

#[test]
fn device_install_takes_exactly_one_source() {
    let dir = TempDir::new("install-args");
    let key_file = dir.file("device.key");

    let none = device(&key_file, &["install"]);
    let both = device(&key_file, &["install", "tnd_AQ", "--from-file", "x"]);

    assert_eq!(none.status.code(), Some(2));
    assert_eq!(both.status.code(), Some(2));
    assert!(!key_file.exists());
}

#[test]
fn device_show_prints_the_line_of_the_revocation_list() {
    let issued = issued("revoked");
    let key_file = issued.dir.file("device.key");
    let install = device(&key_file, &["install", &issued.proof]);
    assert!(install.status.success(), "{}", stderr(&install));
    let before = device(&key_file, &["show"]);
    let passphrase = net_core::Passphrase::new(PASSPHRASE.to_string());
    let store = test_store(&issued.dir.file("root"));
    let own: net_core::NodeId = issued.node.parse().unwrap();
    for _ in 0..2 {
        let other = net_core::Identity::generate().id();
        store.revoke(other, own, Some(&passphrase)).unwrap();
    }
    std::fs::copy(
        issued.dir.file("root").join("revoked.list"),
        issued.dir.file("device.revoked"),
    )
    .unwrap();

    let show = device(&key_file, &["show"]);

    assert!(show.status.success(), "{}", stderr(&show));
    assert!(!stdout(&before).contains("revoked list"));
    assert_eq!(
        stdout(&show).lines().last(),
        Some("revoked list: version 2 (2 devices)")
    );
    assert_eq!(
        stdout(&show).lines().count(),
        stdout(&before).lines().count() + 1
    );

    std::fs::write(issued.dir.file("device.revoked"), b"broken").unwrap();
    let broken = device(&key_file, &["show"]);

    assert!(!broken.status.success());
    assert!(
        stderr(&broken).contains("this is not a revocation list"),
        "{}",
        stderr(&broken)
    );
}

#[test]
fn device_show_without_a_proof_points_to_device_issue_and_creates_nothing() {
    let dir = TempDir::new("show-none");
    let key_file = dir.file("device.key");

    let show = device(&key_file, &["show"]);

    assert_eq!(show.status.code(), Some(1));
    assert!(stdout(&show).is_empty());
    assert!(
        stderr(&show).contains(
            "no device proof installed. Get one with `net device issue` on the root machine."
        ),
        "{}",
        stderr(&show)
    );
    assert!(!key_file.exists());
}

#[test]
fn device_show_refuses_a_proof_file_that_was_changed() {
    let issued = issued("show-tampered");
    let key_file = issued.dir.file("device.key");
    let stored = issued.dir.file("device.proof");
    assert!(
        device(&key_file, &["install", &issued.proof])
            .status
            .success()
    );
    let mut bytes = std::fs::read(&stored).unwrap();
    let issued_at = 1 + 2 + 2021 + 2 + 85;
    bytes[issued_at] ^= 0x01;
    std::fs::write(&stored, bytes).unwrap();

    let show = device(&key_file, &["show"]);

    assert_eq!(show.status.code(), Some(1));
    assert!(stdout(&show).is_empty());
    assert!(
        stderr(&show).contains("the device proof is not valid: the signature is not valid."),
        "{}",
        stderr(&show)
    );
}

#[test]
fn id_does_not_need_and_does_not_read_the_proof() {
    let dir = TempDir::new("id-proof");
    let key_file = dir.file("device.key");
    let id = node_id(&key_file);
    std::fs::write(dir.file("device.proof"), b"not a proof").unwrap();

    assert_eq!(node_id(&key_file), id);
}

const INVITE: &str = "tni_ahfj-hlax-aumh-a4ow-pob4-p7yo-72aq-r2hm-iuyf-oxlx-e2dz-gm63-3k7h-yaab-aibq-ibig-a4ea-scql-bqgq-4dyq-cf7a-tr4y";

fn pair(key_file: &Path, args: &[&str]) -> Output {
    net(key_file)
        .arg("pair")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn pair_join_on_a_device_that_has_a_proof_fails_before_it_dials() {
    let issued = issued("join-has-proof");
    let key_file = issued.dir.file("device.key");
    let installed = device(&key_file, &["install", &issued.proof]);
    assert!(installed.status.success(), "{}", stderr(&installed));
    let kept = |name: &str| std::fs::read(issued.dir.file(name)).unwrap();
    let before = (kept("device.key"), kept("device.proof"));
    let started = Instant::now();

    let output = pair(&key_file, &["join", INVITE]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(
        err.contains("This device already has a device proof."),
        "{err}"
    );
    assert!(!err.contains("root machine"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!((kept("device.key"), kept("device.proof")), before);
}

#[test]
fn pair_join_with_reset_and_a_mistyped_invite_resets_nothing() {
    let issued = issued("join-reset-mistyped");
    let key_file = issued.dir.file("device.key");
    let installed = device(&key_file, &["install", &issued.proof]);
    assert!(installed.status.success(), "{}", stderr(&installed));
    let kept = |name: &str| std::fs::read(issued.dir.file(name)).unwrap();
    let before = (kept("device.key"), kept("device.proof"));
    let mistyped = INVITE.replacen("ahfj", "bhfj", 1);
    let empty = issued.dir.file("no-root");

    for invite in [mistyped.as_str(), "hello"] {
        let output = net_env(&key_file, &empty)
            .args(["pair", "join", invite, "--reset", "--yes"])
            .stdin(Stdio::null())
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        assert!(!stderr(&output).contains("reset"), "{}", stderr(&output));
        assert_eq!((kept("device.key"), kept("device.proof")), before);
    }
}

#[test]
fn pair_join_with_reset_refuses_without_a_change_before_it_dials() {
    let issued = issued("join-reset-refused");
    let key_file = issued.dir.file("device.key");
    services_on(&key_file);
    let installed = device(&key_file, &["install", &issued.proof]);
    assert!(installed.status.success(), "{}", stderr(&installed));
    let kept = |name: &str| std::fs::read(issued.dir.file(name)).unwrap();
    let before = (kept("device.key"), kept("device.proof"));
    let started = Instant::now();

    let with_root = net_env(&key_file, &issued.dir.file("root"))
        .args(["pair", "join", INVITE, "--reset", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let no_terminal = net_env(&key_file, &issued.dir.file("no-root"))
        .args(["pair", "join", INVITE, "--reset"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let no_flag = pair(&key_file, &["join", INVITE]);
    let yes_alone = pair(&key_file, &["join", INVITE, "--yes"]);

    for (output, text) in [
        (
            &with_root,
            "This machine holds root keys. Giving it away would hand them over.",
        ),
        (
            &no_terminal,
            "standard input is not a terminal. Nothing was changed. Use `--yes`",
        ),
        (
            &no_flag,
            "To give this device to the person of the invite, add `--reset`.",
        ),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(output).is_empty());
        assert!(stderr(output).contains(text), "{}", stderr(output));
        assert!(
            !stderr(output).contains("root machine"),
            "{}",
            stderr(output)
        );
    }
    assert_eq!(yes_alone.status.code(), Some(2));
    assert!(
        stderr(&yes_alone).contains("--reset"),
        "{}",
        stderr(&yes_alone)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!((kept("device.key"), kept("device.proof")), before);
}

#[test]
fn pair_join_with_a_mistyped_invite_fails_with_the_checksum_text() {
    let dir = TempDir::new("join-mistyped");
    let key_file = dir.file("node.key");
    let mistyped = INVITE.replacen("ahfj", "bhfj", 1);

    for output in [
        pair(&key_file, &["join", &mistyped]),
        pair_join_from_stdin(&key_file, &format!("{mistyped}\n")),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(
            err.contains("the invite has a mistyped character."),
            "{err}"
        );
        assert!(!err.contains("bhfj"), "{err}");
    }
    assert!(!dir.file("node.proof").exists());
}

fn pair_join_from_stdin(key_file: &Path, input: &str) -> Output {
    use std::io::Write;

    let mut child = net(key_file)
        .args(["pair", "join", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn pair_join_with_text_that_is_not_an_invite_says_so() {
    let dir = TempDir::new("join-not-invite");
    let key_file = dir.file("node.key");

    for output in [
        pair(&key_file, &["join", "hello"]),
        pair_join_from_stdin(&key_file, ""),
    ] {
        assert_eq!(output.status.code(), Some(1));
        let err = stderr(&output);
        assert!(err.contains("this is not an invite."), "{err}");
    }
}

#[test]
fn pair_invite_with_a_wrong_passphrase_prints_no_invite_and_issues_nothing() {
    let dir = TempDir::new("invite-wrong");
    person(&dir);
    services_on(&dir.file("node.key"));

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .env("NET_ROOT_PASSPHRASE", "another horse battery")
        .args(["pair", "invite"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(err.contains("wrong passphrase."), "{err}");
    assert!(
        !err.contains("tni_") && !err.contains("another horse") && !err.contains("device of"),
        "{err}"
    );
    assert!(!dir.file("node.proof").exists());
}

#[test]
fn pair_invite_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("invite-no-root");

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["pair", "invite"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("net root init"));
    assert!(!dir.file("node.key").exists());
    assert!(!dir.file("node.proof").exists());
}

struct Paired {
    machine: Machine,
    phone: PathBuf,
    old_proof: String,
    lost: String,
}

fn paired(name: &str) -> Paired {
    let machine = root_machine(name);
    let phone = machine.dir.file("phone.key");
    let output = device_issue(
        &machine.dir,
        &["--node", &node_id(&phone), "--name", "phone", "--limited"],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let old_proof = stdout(&output).trim().to_string();
    let install = device(&phone, &["install", &old_proof]);
    assert!(install.status.success(), "{}", stderr(&install));

    let lost = machine.issue("lost", &[]);
    let revoke = machine.run(&["device", "revoke", "lost"]);
    assert!(revoke.status.success(), "{}", stderr(&revoke));
    Paired {
        machine,
        phone,
        old_proof,
        lost,
    }
}

fn names(dir: &Path) -> Vec<String> {
    files(dir).into_iter().map(|(name, _)| name).collect()
}

fn plain_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .filter(|entry| entry.file_name() != "rotation.lock")
        .map(|entry| {
            (
                entry.file_name().into_string().unwrap(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

#[test]
fn root_rotate_without_a_terminal_and_without_yes_changes_nothing() {
    let paired = paired("rotate-no-terminal");
    let dir = &paired.machine.dir;
    let before = (files(&dir.file("root")), plain_files(&dir.0));

    let output = paired.machine.run(&["root", "rotate"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "Error: a rotation needs your answer, and standard input is not a terminal. \
         Nothing was changed. Use `--yes` to rotate without the question.\n"
    );
    assert_eq!((files(&dir.file("root")), plain_files(&dir.0)), before);
}

#[test]
fn root_quorum_refuses_an_identity_that_cannot_use_it_and_changes_nothing() {
    let paired = paired("quorum-refused");
    let dir = &paired.machine.dir;
    let before = (files(&dir.file("root")), plain_files(&dir.0));

    let output = paired.machine.run(&["root", "quorum", "renew"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "Error: this identity is not in quorum mode. Nothing was changed. \
         See `net root quorum start`.\n"
    );

    let output = paired.machine.run(&["root", "quorum", "start", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "Error: a quorum with the threshold 2 needs at least 2 other devices that are not \
         revoked, and this identity has 1. The threshold is at least 2. Nothing was changed.\n\
         Add a device with `net pair invite` first.\n"
    );
    assert_eq!((files(&dir.file("root")), plain_files(&dir.0)), before);
}

#[test]
fn root_rotate_moves_the_machine_to_the_next_key_and_reports_it() {
    let paired = paired("rotate");
    let dir = &paired.machine.dir;
    let phone = node_id(&paired.phone);
    let table = paired.machine.table();

    let output = paired.machine.run(&["root", "rotate", "--yes"]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "Rotated to root key number 1. 2 devices got a new certificate.\n"
    );
    let err = stderr(&output);
    let proof_file = dir.file("node.proof");
    for text in [
        format!(
            "The new proof of this machine is stored in {}",
            proof_file.display()
        ),
        "A `net listen` that runs on this machine takes the new proof by itself in a few seconds."
            .to_string(),
        "A device that got its proof before the registry existed has no new certificate. Pair it again."
            .to_string(),
        "The next root key is not on this machine: your recovery phrase gives it.".to_string(),
        "The other devices take their new proofs by themselves: the next time one of them\n\
         connects to this machine, or to a device that already has its new proof."
            .to_string(),
        "Run `net listen` here, or `net devices` to reach the devices that are online now."
            .to_string(),
        "To bring a device its new proof by hand: `net root bundle --for <NAME>`.".to_string(),
        format!("Devices with a new proof:\n  {}  phone\n", &phone[..10]),
    ] {
        assert!(err.contains(&text), "missing `{text}` in:\n{err}");
    }
    assert!(!err.contains("lost"), "{err}");
    assert!(!err.contains("desktop"), "{err}");
    assert!(!err.contains(PASSPHRASE), "{err}");

    assert_eq!(
        names(&dir.file("root")),
        [
            "current.key",
            "devices.list",
            "inception.record",
            "key.log",
            "phrase.state",
            "revoked.list",
            "rotation.bundle",
            "rotation.lock"
        ]
    );
    assert_no_phrase(&dir.0, &[&output]);
    let own = net_core::DeviceProof::load(&proof_file).unwrap();
    assert_eq!(own.log().root_seq(), 1);
    assert_eq!(own.cert().node().to_string(), paired.machine.own);
    assert_eq!(
        std::fs::read(dir.file("node.bundle")).unwrap(),
        std::fs::read(dir.file("root").join("rotation.bundle")).unwrap()
    );
    let list = paired.machine.own_list().unwrap();
    assert_eq!((list.root_seq(), list.version()), (1, 2));
    assert_eq!(list.nodes().len(), 1);
    assert_eq!(list.nodes()[0].to_string(), paired.lost);
    list.verify(own.log()).unwrap();

    assert_eq!(paired.machine.table(), table);
    let show = paired.machine.run(&["root", "show"]);
    assert!(show.status.success(), "{}", stderr(&show));
    assert!(stdout(&show).contains("\nencrypted: yes\n"));
    let shown = paired.machine.run(&["device", "show"]);
    assert!(shown.status.success(), "{}", stderr(&shown));

    let again = paired.machine.run(&["root", "rotate", "--yes"]);
    assert!(again.status.success(), "{}", stderr(&again));
    assert_eq!(
        stdout(&again),
        "Rotated to root key number 2. 2 devices got a new certificate.\n"
    );
    let own = net_core::DeviceProof::load(&proof_file).unwrap();
    assert_eq!(own.log().root_seq(), 2);
    assert_eq!(paired.machine.own_list().unwrap().version(), 3);
    assert!(!dir.file("root").join("next.key").exists());
    assert_no_phrase(&dir.0, &[&again]);
}

#[test]
fn a_device_installs_its_new_proof_from_the_bundle_in_place_of_the_old_one() {
    let paired = paired("rotate-install");
    let dir = &paired.machine.dir;
    let phone = node_id(&paired.phone);
    let (stored, listed) = (dir.file("phone.proof"), dir.file("phone.revoked"));
    std::fs::copy(dir.file("root").join("revoked.list"), &listed).unwrap();

    let none = paired.machine.run(&["root", "bundle", "--for", "phone"]);
    assert_eq!(none.status.code(), Some(1));
    assert!(stdout(&none).is_empty());
    assert_eq!(
        stderr(&none),
        "Error: no rotation was made on this machine, so there is no new proof. See `net root rotate`.\n"
    );

    let rotate = paired.machine.run(&["root", "rotate", "--yes"]);
    assert!(rotate.status.success(), "{}", stderr(&rotate));

    let bundle = paired.machine.run(&["root", "bundle", "--for", "phone"]);
    assert!(bundle.status.success(), "{}", stderr(&bundle));
    let text = stdout(&bundle);
    assert_eq!(text.lines().count(), 1, "{text}");
    let new: net_core::DeviceProof = text.parse().unwrap();
    new.verify().unwrap();
    assert_eq!(new.log().root_seq(), 1);
    assert_eq!(new.cert().node().to_string(), phone);
    assert_eq!(new.cert().name().as_str(), "phone");
    assert!(matches!(
        new.cert().role(),
        net_core::DeviceRole::Limited(_)
    ));
    assert!(
        stderr(&bundle).contains("run `net device install -` there"),
        "{}",
        stderr(&bundle)
    );
    let by_key = paired.machine.run(&["root", "bundle", "--for", &phone]);
    assert_eq!(stdout(&by_key), text);

    let out = dir.file("phone.new");
    let to_file = [
        "root",
        "bundle",
        "--for",
        "phone",
        "--out",
        out.to_str().unwrap(),
    ];
    let written = paired.machine.run(&to_file);
    assert!(written.status.success(), "{}", stderr(&written));
    assert!(stdout(&written).is_empty());
    assert_eq!(std::fs::read(&out).unwrap(), new.to_canonical_bytes());
    let twice = paired.machine.run(&to_file);
    assert_eq!(twice.status.code(), Some(1));
    assert!(stderr(&twice).contains("already exists. Nothing was changed."));

    for unknown in ["lost", "tablet", &paired.lost] {
        let refused = paired.machine.run(&["root", "bundle", "--for", unknown]);
        assert_eq!(refused.status.code(), Some(1));
        assert!(stdout(&refused).is_empty());
        assert!(
            stderr(&refused).contains(&format!(
                "the last rotation made no certificate for `{unknown}`."
            )),
            "{}",
            stderr(&refused)
        );
    }

    let install = device(
        &paired.phone,
        &["install", "--from-file", out.to_str().unwrap()],
    );
    assert!(install.status.success(), "{}", stderr(&install));
    let err = stderr(&install);
    for expected in [
        format!(
            "The proof in {} was replaced: it follows a rotation of the root key (number 1).",
            stored.display()
        ),
        "The revocation list of this device was signed by the old root key and was removed."
            .to_string(),
        "A `net listen` that runs on this machine takes the new proof by itself in a few seconds."
            .to_string(),
    ] {
        assert!(err.contains(&expected), "missing `{expected}` in:\n{err}");
    }
    assert_eq!(std::fs::read(&stored).unwrap(), new.to_canonical_bytes());
    assert!(!listed.exists());

    for proof in [&paired.old_proof, text.trim()] {
        let refused = device(&paired.phone, &["install", proof]);
        assert_eq!(refused.status.code(), Some(1));
        assert!(
            stderr(&refused).contains(&format!(
                "{} already holds a proof, and this proof is not newer than the installed one. \
                 Nothing was changed.",
                stored.display()
            )),
            "{}",
            stderr(&refused)
        );
        assert_eq!(std::fs::read(&stored).unwrap(), new.to_canonical_bytes());
    }
}

#[test]
fn a_command_after_a_rotation_brings_the_files_of_the_machine_up_to_date() {
    let paired = paired("rotate-own-files");
    let dir = &paired.machine.dir;
    let old = std::fs::read(dir.file("node.proof")).unwrap();
    let rotate = paired.machine.run(&["root", "rotate", "--yes"]);
    assert!(rotate.status.success(), "{}", stderr(&rotate));
    std::fs::write(dir.file("node.proof"), old).unwrap();
    std::fs::remove_file(dir.file("node.bundle")).unwrap();

    let revoke = paired.machine.run(&["device", "revoke", "phone"]);

    assert!(revoke.status.success(), "{}", stderr(&revoke));
    let stored = dir.file("node.proof");
    assert!(
        stderr(&revoke).contains(&format!(
            "The root key was rotated. The new proof of this machine is now in {}",
            stored.display()
        )),
        "{}",
        stderr(&revoke)
    );
    let own = net_core::DeviceProof::load(&stored).unwrap();
    assert_eq!(own.log().root_seq(), 1);
    assert_eq!(
        std::fs::read(dir.file("node.bundle")).unwrap(),
        std::fs::read(dir.file("root").join("rotation.bundle")).unwrap()
    );
}

#[test]
fn a_new_proof_of_another_device_does_not_replace_a_proof() {
    let paired = paired("rotate-install-foreign");
    let dir = &paired.machine.dir;
    let before = std::fs::read(dir.file("phone.proof")).unwrap();
    let rotate = paired.machine.run(&["root", "rotate", "--yes"]);
    assert!(rotate.status.success(), "{}", stderr(&rotate));
    let desktop = paired.machine.run(&["root", "bundle", "--for", "desktop"]);
    assert!(desktop.status.success(), "{}", stderr(&desktop));

    let refused = device(&paired.phone, &["install", stdout(&desktop).trim()]);

    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains(
            "already holds a proof, and this proof is of another person or device. \
             Nothing was changed."
        ),
        "{}",
        stderr(&refused)
    );
    assert_eq!(std::fs::read(dir.file("phone.proof")).unwrap(), before);
}

#[test]
fn root_rotate_refuses_a_wrong_passphrase_or_a_wrong_phrase_and_changes_nothing() {
    let paired = paired("rotate-refused");
    let dir = &paired.machine.dir;
    let root_dir = dir.file("root");
    let before = (plain_files(&root_dir), plain_files(&dir.0));

    let wrong = net_env(&dir.file("node.key"), &root_dir)
        .env("NET_ROOT_PASSPHRASE", "another passphrase")
        .args(["root", "rotate", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stdout(&wrong).is_empty());
    assert_eq!(stderr(&wrong), "Error: wrong passphrase.\n");
    assert_eq!((plain_files(&root_dir), plain_files(&dir.0)), before);

    let rotate_with = |phrase: Option<&str>| {
        let mut command = net_env(&dir.file("node.key"), &root_dir);
        match phrase {
            Some(phrase) => command.env("NET_RECOVERY_PHRASE", phrase),
            None => command.env_remove("NET_RECOVERY_PHRASE"),
        };
        command
            .args(["root", "rotate", "--yes"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    for (phrase, refusal) in [
        (Some(OTHER_PHRASE), WRONG_PHRASE.to_string()),
        (
            Some("abacus abdomen"),
            "Error: a recovery phrase has 7 words, and this text has 2. Nothing was changed.\n"
                .to_string(),
        ),
        (
            None,
            "Error: the recovery phrase is needed, and standard input is not a terminal. \
             Nothing was changed. Set NET_RECOVERY_PHRASE to give the phrase without a terminal.\n"
                .to_string(),
        ),
    ] {
        let refused = rotate_with(phrase);
        assert_eq!(refused.status.code(), Some(1), "{phrase:?}");
        assert!(stdout(&refused).is_empty(), "{phrase:?}");
        assert_eq!(stderr(&refused), refusal);
        assert_eq!((plain_files(&root_dir), plain_files(&dir.0)), before);
    }

    let rotate = rotate_with(Some(PHRASE));
    assert!(rotate.status.success(), "{}", stderr(&rotate));
}

#[test]
fn root_rotate_of_a_stored_identity_without_the_next_key_changes_nothing() {
    let dir = TempDir::new("rotate-no-next");
    stored(&dir);
    let root_dir = dir.file("root");
    std::fs::remove_file(root_dir.join("next.key")).unwrap();
    let kept = plain_files(&root_dir);

    let missing = root(&dir, &["rotate", "--yes"]);

    assert_eq!(missing.status.code(), Some(1));
    assert!(stdout(&missing).is_empty());
    assert_eq!(
        stderr(&missing),
        format!(
            "Error: the next key is not on this device ({}), and a rotation needs it. Nothing was changed.\n\
             Bring `next.key` back from your backup with `net root import` in an empty directory.\n",
            root_dir.display()
        )
    );
    assert_eq!(plain_files(&root_dir), kept);
}

#[test]
fn root_init_makes_an_identity_in_phrase_mode_and_stores_no_next_key_and_no_phrase() {
    let dir = TempDir::new("init-phrase");
    let root_dir = dir.file("root");
    let init = |phrase: Option<&str>| {
        let mut command = net_env(&dir.file("node.key"), &root_dir);
        match phrase {
            Some(phrase) => command.env("NET_RECOVERY_PHRASE", phrase),
            None => command.env_remove("NET_RECOVERY_PHRASE"),
        };
        command
            .args(["root", "init"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    for (phrase, refusal) in [
        (
            None,
            "Error: a new identity gets a recovery phrase that you type again, and standard input \
             is not a terminal. Nothing was written. Set NET_RECOVERY_PHRASE to give a phrase \
             without a terminal.\n",
        ),
        (
            Some("abacus abdomen abide ablaze able abnormal notaword"),
            "Error: word 7 of the phrase is not a word of the list. Nothing was changed.\n",
        ),
    ] {
        let refused = init(phrase);
        assert_eq!(refused.status.code(), Some(1), "{phrase:?}");
        assert!(stdout(&refused).is_empty(), "{phrase:?}");
        assert_eq!(stderr(&refused), refusal);
        assert!(!root_dir.exists(), "{phrase:?}");
    }

    let made = init(Some(PHRASE));

    assert!(made.status.success(), "{}", stderr(&made));
    assert_eq!(stdout(&made).lines().count(), 1);
    assert!(!root_dir.join("next.key").exists());
    assert_eq!(
        std::fs::read(root_dir.join("phrase.state")).unwrap().len(),
        6
    );
    assert_no_phrase(&dir.0, &[&made]);

    let export = root(&dir, &["export", "--next"]);
    assert_eq!(export.status.code(), Some(1));
    assert!(stdout(&export).is_empty());
    assert_eq!(
        stderr(&export),
        "Error: this identity is in phrase mode: no file holds the next root key. \
         Your recovery phrase is the backup.\n"
    );
    let current = root(&dir, &["export", "--current"]);
    assert_eq!(current.status.code(), Some(1));
    assert!(stdout(&current).is_empty());
    assert!(
        stderr(&current).contains("net root export --out <FILE>"),
        "{}",
        stderr(&current)
    );

    let wrong = net_env(&dir.file("node.key"), &root_dir)
        .env("NET_RECOVERY_PHRASE", OTHER_PHRASE)
        .args(["root", "rotate", "--yes"])
        .output()
        .unwrap();
    assert!(stderr(&wrong).ends_with(WRONG_PHRASE), "{}", stderr(&wrong));
    let right = root(&dir, &["rotate", "--yes"]);
    assert!(right.status.success(), "{}", stderr(&right));
    assert_eq!(
        stdout(&right),
        "Rotated to root key number 1. 0 devices got a new certificate.\n"
    );
    assert_no_phrase(&dir.0, &[&export, &wrong, &right]);
}

#[test]
fn an_identity_of_a_test_build_is_refused_without_the_test_variable() {
    let dir = TempDir::new("test-identity");
    let init = root(&dir, &["init"]);
    assert!(init.status.success(), "{}", stderr(&init));
    let before = files(&dir.file("root"));

    for args in [&["root", "show"][..], &["root", "rotate", "--yes"]] {
        let output = net_env(&dir.file("node.key"), &dir.file("root"))
            .env_remove("NET_TEST_SMALL_RECOVERY")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(stdout(&output).is_empty(), "{args:?}");
        assert_eq!(
            stderr(&output),
            format!(
                "Error: this identity was made by a test build and cannot be used: {}\n",
                dir.file("root").display()
            )
        );
    }
    assert_eq!(files(&dir.file("root")), before);
}

#[test]
fn root_phrase_start_moves_a_stored_identity_to_phrase_mode() {
    let dir = TempDir::new("phrase-start");
    stored(&dir);
    let root_dir = dir.file("root");
    let before = plain_files(&root_dir);
    let start = |args: &[&str], phrase: Option<&str>| {
        let mut command = net_env(&dir.file("node.key"), &root_dir);
        match phrase {
            Some(phrase) => command.env("NET_RECOVERY_PHRASE", phrase),
            None => command.env_remove("NET_RECOVERY_PHRASE"),
        };
        command
            .args(["root", "phrase", "start"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    for (args, phrase, refusal) in [
        (
            &[][..],
            Some(PHRASE),
            "Error: the move to phrase mode needs your answer, and standard input is not a \
             terminal. Nothing was changed. Use `--yes` to continue without the question.\n",
        ),
        (
            &["--yes"][..],
            None,
            "Error: a new recovery phrase is typed again, and standard input is not a terminal. \
             Nothing was changed. Set NET_RECOVERY_PHRASE to give a phrase without a terminal.\n",
        ),
    ] {
        let refused = start(args, phrase);
        assert_eq!(refused.status.code(), Some(1), "{args:?}");
        assert!(stdout(&refused).is_empty(), "{args:?}");
        assert_eq!(stderr(&refused), refusal);
        assert_eq!(plain_files(&root_dir), before);
    }

    let started = start(&["--yes"], Some(PHRASE));

    assert!(started.status.success(), "{}", stderr(&started));
    assert_eq!(
        stdout(&started),
        "Rotated to root key number 1. 0 devices got a new certificate.\n\
         The identity is in phrase mode: `net root rotate` asks for the recovery phrase.\n"
    );
    assert!(!root_dir.join("next.key").exists());
    assert!(root_dir.join("phrase.state").exists());
    assert_no_phrase(&dir.0, &[&started]);

    let again = start(&["--yes"], Some(PHRASE));
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(
        stderr(&again),
        "Error: this identity is already in phrase mode. Nothing was changed.\n"
    );
    let wrong = net_env(&dir.file("node.key"), &root_dir)
        .env("NET_RECOVERY_PHRASE", OTHER_PHRASE)
        .args(["root", "rotate", "--yes"])
        .output()
        .unwrap();
    assert_eq!(stderr(&wrong), WRONG_PHRASE);
    let rotate = root(&dir, &["rotate", "--yes"]);
    assert!(rotate.status.success(), "{}", stderr(&rotate));
    assert_eq!(
        stdout(&rotate),
        "Rotated to root key number 2. 0 devices got a new certificate.\n"
    );
}

#[test]
fn root_quorum_start_from_phrase_mode_needs_the_phrase_of_the_identity() {
    let paired = paired("quorum-from-phrase");
    let dir = &paired.machine.dir;
    paired.machine.issue("tablet", &[]);
    services_on(&dir.file("node.key"));
    let before = (plain_files(&dir.file("root")), plain_files(&dir.0));

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .env("NET_RECOVERY_PHRASE", OTHER_PHRASE)
        .args(["root", "quorum", "start", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(stderr(&output), WRONG_PHRASE);
    assert_eq!(
        (plain_files(&dir.file("root")), plain_files(&dir.0)),
        before
    );
}

fn lost_phrase(key_file: &Path, root_dir: &Path) -> Output {
    net_env(key_file, root_dir)
        .args(["root", "rotate", "--lost-phrase", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn rotate_with_a_lost_phrase_is_refused_outside_quorum_mode_and_changes_nothing() {
    let dir = TempDir::new("lost-phrase-modes");
    person(&dir);
    let before = files(&dir.file("root"));

    let in_phrase = lost_phrase(&dir.file("node.key"), &dir.file("root"));

    assert_eq!(in_phrase.status.code(), Some(1));
    assert!(stdout(&in_phrase).is_empty());
    assert_eq!(
        stderr(&in_phrase),
        "Error: a lost recovery phrase cannot be replaced in phrase mode: \
         only the phrase gives the next root key. Nothing was changed.\n\
         The identity works as before, but it cannot rotate, so a stolen root key cannot be answered. \
         If you find the phrase, run `net root rotate`, or `net root quorum start` to add your devices.\n"
    );
    assert_eq!(files(&dir.file("root")), before);

    let other = TempDir::new("lost-phrase-stored");
    stored(&other);
    let before = files(&other.file("root"));
    let with_key = lost_phrase(&other.file("node.key"), &other.file("root"));
    assert_eq!(with_key.status.code(), Some(1));
    assert!(
        stderr(&with_key).contains("works only in quorum mode. Nothing was changed."),
        "{}",
        stderr(&with_key)
    );
    assert_eq!(files(&other.file("root")), before);

    let empty = TempDir::new("lost-phrase-empty");
    let none = lost_phrase(&empty.file("node.key"), &empty.file("root"));
    assert_eq!(none.status.code(), Some(1));
    assert!(stderr(&none).contains("net root init"), "{}", stderr(&none));
}

#[test]
fn rotate_with_a_lost_phrase_stops_before_the_network_without_enough_delivered_shares() {
    let paired = paired("lost-phrase-quorum");
    let dir = &paired.machine.dir;
    paired.machine.issue("tablet", &[]);
    services_on(&dir.file("node.key"));
    test_store(&dir.file("root"))
        .quorum_start(
            paired.machine.own.parse().unwrap(),
            now(),
            &net_core::Passphrase::new(PASSPHRASE.to_string()),
            &net_core::RecoveryPhrase::parse(PHRASE).unwrap(),
            2,
        )
        .unwrap();
    let snapshot = || {
        let root = dir.file("root");
        (
            plain_files(&root),
            plain_files(&root.join("pending-shares")),
        )
    };
    let before = snapshot();
    assert_eq!(before.1.len(), 2);
    let key_file = dir.file("node.key");

    let few = lost_phrase(&key_file, &dir.file("root"));

    assert_eq!(few.status.code(), Some(1));
    assert!(stdout(&few).is_empty());
    assert!(
        stderr(&few).ends_with(
            "Error: 0 of your devices hold a share and are not revoked, \
             and a rotation without the phrase needs 2. Nothing was changed, and no device was asked.\n\
             `net root status` shows which devices did not take their share yet.\n"
        ),
        "{}",
        stderr(&few)
    );

    let wrong = net_env(&key_file, &dir.file("root"))
        .env("NET_ROOT_PASSPHRASE", "not the passphrase")
        .args(["root", "rotate", "--lost-phrase", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stdout(&wrong).is_empty());
    assert!(stderr(&wrong).contains("passphrase"), "{}", stderr(&wrong));

    let unasked = net_env(&key_file, &dir.file("root"))
        .args(["root", "rotate", "--lost-phrase"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(unasked.status.code(), Some(1));
    assert_eq!(snapshot(), before);
    assert_no_phrase(&dir.0, &[&few, &wrong, &unasked]);
}

#[test]
fn help_describes_the_rotation_with_a_lost_phrase() {
    let help = net(Path::new("unused"))
        .args(["root", "rotate", "--help"])
        .output()
        .unwrap();

    let text = stdout(&help);
    for part in [
        "--lost-phrase",
        "As many devices as the threshold approve the request",
        "The old phrase restores nothing after it.",
        "In phrase mode a lost phrase cannot be replaced.",
    ] {
        assert!(text.contains(part), "missing `{part}` in:\n{text}");
    }
}

#[test]
fn root_rotate_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("rotate-no-root");

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["root", "rotate", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("net root init"),
        "{}",
        stderr(&output)
    );
    assert!(!dir.file("root").exists());
    assert!(!dir.file("node.key").exists());
}

#[test]
fn root_rotate_encrypts_a_plain_store_of_an_older_version() {
    let dir = TempDir::new("rotate-old-store");
    old_store(&dir.file("root"));

    let output = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["root", "rotate", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "Rotated to root key number 1. 0 devices got a new certificate.\n"
    );
    let err = stderr(&output);
    for text in [
        "The root keys of this identity are not encrypted. The rotation encrypts them: choose a passphrase.",
        "This machine has no device proof, so there was none to replace.",
    ] {
        assert!(err.contains(text), "missing `{text}` in:\n{err}");
    }
    assert!(!err.contains("To use a device now"), "{err}");
    let show = root(&dir, &["show"]);
    assert!(show.status.success(), "{}", stderr(&show));
    let shown = stdout(&show);
    assert!(shown.contains(OLD_PERSON), "{shown}");
    assert!(shown.contains("\nencrypted: yes\n"), "{shown}");
    assert!(dir.file("root").join("key.log").exists());
}

fn recover(key_file: &Path, root_dir: &Path, args: &[&str]) -> Output {
    net_env(key_file, root_dir)
        .args(["root", "recover"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn help_describes_the_two_commands_of_a_recovery() {
    let dir = TempDir::new("recover-help");
    let key_file = dir.file("node.key");
    let help = |args: &[&str]| stdout(&net(&key_file).args(args).output().unwrap());

    assert!(help(&["root", "--help"]).contains("recover"));
    assert!(help(&["device", "--help"]).contains("help-recover"));
    let recover = help(&["root", "recover", "--help"]);
    for text in [
        "after the machine with the root keys was lost",
        "one from each device that helps",
        "--keep-all",
        "--name",
        "A device that was revoked after the helper was last online stays yours",
    ] {
        assert!(recover.contains(text), "missing `{text}` in:\n{recover}");
    }
    let helper = help(&["device", "help-recover", "--help"]);
    for text in [
        "Prints an invite for one use and 10 minutes. It is a secret.",
        "Someone with your recovery phrase and this device, unlocked, can take your identity",
    ] {
        assert!(helper.contains(text), "missing `{text}` in:\n{helper}");
    }
    assert!(!key_file.exists());
}

#[test]
fn root_recover_without_a_terminal_needs_keep_all_and_writes_nothing() {
    let dir = TempDir::new("recover-no-terminal");

    let output = recover(&dir.file("node.key"), &dir.file("root"), &[INVITE]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "Error: the recovery asks which devices stay yours, and standard input is not a terminal. \
         Run it in a terminal, or pass --keep-all to keep every device of the list. \
         Nothing was written.\n"
    );
    assert!(!dir.file("node.key").exists());
    assert!(!dir.file("root").exists());
}

#[test]
fn root_recover_needs_at_least_one_invite() {
    let dir = TempDir::new("recover-no-invite");

    let output = recover(&dir.file("node.key"), &dir.file("root"), &["--keep-all"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("<INVITE>"));
    assert!(!dir.file("root").exists());
}

#[test]
fn root_recover_refuses_a_machine_that_has_an_identity_or_a_proof() {
    let machine = root_machine("recover-has-root");
    let root = machine.dir.file("root");
    let before = (files(&root), plain_files(&machine.dir.0));
    let started = Instant::now();

    let output = machine.run(&["root", "recover", INVITE, "--keep-all"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("an identity already exists in"),
        "{}",
        stderr(&output)
    );
    assert_eq!((files(&root), plain_files(&machine.dir.0)), before);

    let issued = issued("recover-has-proof");
    let key_file = issued.dir.file("device.key");
    let installed = device(&key_file, &["install", &issued.proof]);
    assert!(installed.status.success(), "{}", stderr(&installed));
    let empty = issued.dir.file("new-root");
    let before = plain_files(&issued.dir.0);

    let output = recover(&key_file, &empty, &[INVITE, "--keep-all"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(
        stderr(&output).contains("This machine already has a device proof"),
        "{}",
        stderr(&output)
    );
    assert!(!empty.exists());
    assert_eq!(plain_files(&issued.dir.0), before);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn root_recover_with_a_bad_invite_says_so_and_does_not_show_it() {
    let dir = TempDir::new("recover-bad-invite");
    let (key_file, root) = (dir.file("node.key"), dir.file("root"));
    let mistyped = INVITE.replacen("ahfj", "bhfj", 1);

    let output = recover(&key_file, &root, &[INVITE, &mistyped, "--keep-all"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    let err = stderr(&output);
    assert!(err.contains("an invite has a mistyped character."), "{err}");
    assert!(err.contains("Nothing was written."), "{err}");
    assert!(!err.contains("hfj"), "{err}");

    let output = recover(&key_file, &root, &["hello", "--keep-all"]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(err.contains("this is not an invite."), "{err}");
    assert!(err.contains("net device help-recover"), "{err}");
    assert!(!root.exists());
    assert!(!dir.file("node.proof").exists());
}

#[test]
fn device_help_recover_on_a_device_without_a_proof_prints_no_invite() {
    let dir = TempDir::new("help-recover-no-proof");
    let key_file = dir.file("node.key");

    for _ in 0..2 {
        let output = net_env(&key_file, &dir.file("root"))
            .args(["device", "help-recover"])
            .stdin(Stdio::null())
            .output()
            .unwrap();

        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        assert!(
            stderr(&output)
                .contains("This device has no device proof, so it cannot help with a recovery."),
            "{}",
            stderr(&output)
        );
        node_id(&key_file);
    }
    assert!(!dir.file("root").exists());
}

fn status(key_file: &Path, root_dir: &Path) -> Output {
    net_env(key_file, root_dir)
        .env_remove("NET_ROOT_PASSPHRASE")
        .args(["root", "status"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn phrase_check(key_file: &Path, root_dir: &Path, phrase: &str) -> Output {
    net_env(key_file, root_dir)
        .env_remove("NET_ROOT_PASSPHRASE")
        .env("NET_RECOVERY_PHRASE", phrase)
        .args(["root", "phrase", "check"])
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn root_status_of_a_stored_identity_warns_about_the_next_key_and_asks_nothing() {
    let dir = TempDir::new("status-stored");
    stored(&dir);
    let (key_file, root) = (dir.file("node.key"), dir.file("root"));
    let before = files(&root);

    let output = status(&key_file, &root);

    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    for text in [
        "mode           : stored next key\n",
        "restored by    : the file next.key, or your backup of it\n",
        "rotations left : 16 of 16\n",
        "[warning] The next root key lies next to the current key.",
        "The status knows only the files of this machine.",
    ] {
        assert!(out.contains(text), "missing `{text}` in:\n{out}");
    }
    assert!(!out.contains("phrase checked"), "{out}");
    assert_eq!(files(&root), before);

    let check = phrase_check(&key_file, &root, PHRASE);
    assert_eq!(check.status.code(), Some(1));
    assert!(stdout(&check).is_empty());
    assert!(
        stderr(&check).contains("this identity has no recovery phrase"),
        "{}",
        stderr(&check)
    );
    assert_eq!(files(&root), before);
}

#[test]
fn root_status_creates_no_node_key_and_changes_no_file() {
    for phrase_mode in [false, true] {
        let dir = TempDir::new(&format!("status-no-key-{phrase_mode}"));
        match phrase_mode {
            true => drop(person(&dir)),
            false => drop(stored(&dir)),
        }
        let (key_file, root) = (dir.file("node.key"), dir.file("root"));
        let _ = std::fs::remove_file(&key_file);
        let before = (plain_files(&dir.0), files(&root));
        assert!(!key_file.exists());

        let output = status(&key_file, &root);

        assert!(output.status.success(), "{}", stderr(&output));
        assert!(stdout(&output).starts_with("mode           : "));
        assert!(!key_file.exists());
        assert!(!stderr(&output).contains("New node key created"));
        assert_eq!((plain_files(&dir.0), files(&root)), before);
    }
}

#[test]
fn root_status_without_an_identity_points_to_root_init() {
    let dir = TempDir::new("status-no-root");

    let output = status(&dir.file("node.key"), &dir.file("root"));

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("net root init"));
    assert!(!dir.file("node.key").exists());
    assert!(!dir.file("root").exists());
}

#[test]
fn the_phrase_check_says_matches_or_does_not_match_and_a_variable_sets_no_date() {
    let dir = TempDir::new("status-phrase");
    person(&dir);
    let (key_file, root) = (dir.file("node.key"), dir.file("root"));
    let before = files(&root);

    let good = phrase_check(&key_file, &root, PHRASE);
    let bad = phrase_check(&key_file, &root, OTHER_PHRASE);
    let shown = status(&key_file, &root);
    let show = net_env(&key_file, &root)
        .args(["root", "show"])
        .output()
        .unwrap();

    assert!(good.status.success(), "{}", stderr(&good));
    assert_eq!(stdout(&good), "matches\n");
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(stdout(&bad), "does not match\n");
    assert!(stderr(&bad).is_empty(), "{}", stderr(&bad));
    assert_eq!(files(&root), before);
    assert!(!root.join("phrase.checked").exists());

    assert!(shown.status.success(), "{}", stderr(&shown));
    let out = stdout(&shown);
    for text in [
        "mode           : phrase\n",
        "restored by    : the recovery phrase\n",
        "rotations left : 16 of 16\n",
        "phrase checked : never\n",
        "[warning] You never typed the recovery phrase on this machine after you got it.",
    ] {
        assert!(out.contains(text), "missing `{text}` in:\n{out}");
    }
    assert!(stdout(&show).contains("next key : from the recovery phrase\n"));
    assert!(!stdout(&show).contains("not on this device"));
    assert_no_phrase(&root, &[&good, &bad, &shown, &show]);
}

#[test]
fn root_status_of_a_quorum_names_the_devices_and_sorts_the_warnings() {
    let paired = paired("status-quorum");
    let dir = &paired.machine.dir;
    paired.machine.issue("tablet", &[]);
    let (key_file, root) = (dir.file("node.key"), dir.file("root"));
    let phrase = net_core::RecoveryPhrase::parse(PHRASE)
        .unwrap()
        .typed_by_person();
    test_store(&root)
        .quorum_start(
            paired.machine.own.parse().unwrap(),
            now(),
            &net_core::Passphrase::new(PASSPHRASE.to_string()),
            &phrase,
            2,
        )
        .unwrap();

    let output = status(&key_file, &root);
    let show = net_env(&key_file, &root)
        .args(["root", "show"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "mode           : quorum");
    assert!(
        lines[1].starts_with("restored by    : any 2 of: the recovery phrase, phone ("),
        "{out}"
    );
    assert!(lines[1].contains("tablet ("), "{out}");
    assert!(!lines[1].contains("lost"), "{out}");
    assert_eq!(lines[2], "set of shares  : 1");
    for name in ["phone", "tablet"] {
        let waits = lines.iter().any(|line| {
            line.starts_with(&format!("share          : {name} ("))
                && line.ends_with("share waits on this machine")
        });
        assert!(waits, "{out}");
    }
    assert!(out.contains("rotations left : 15 of 16\n"), "{out}");
    assert!(out.contains("phrase checked : today\n"), "{out}");
    let marks: Vec<&str> = lines
        .iter()
        .filter(|line| line.starts_with('['))
        .map(|line| &line[..line.find(']').unwrap() + 1])
        .collect();
    assert_eq!(marks, ["[critical]", "[warning]", "[warning]"], "{out}");
    assert!(
        out.contains("[critical] The next root key cannot be restored now, also with the phrase: your devices hold 0 of the 1 shares"),
        "{out}"
    );
    assert!(
        out.contains("has not taken its share. Run `net listen`"),
        "{out}"
    );
    assert!(
        stdout(&show).contains("next key : in shares: the recovery phrase and your devices\n"),
        "{}",
        stdout(&show)
    );
    assert_no_phrase(&root, &[&output, &show]);
}

#[test]
fn a_damaged_file_of_the_last_check_stops_the_status_and_the_check_with_a_plain_text() {
    let dir = TempDir::new("status-damaged");
    person(&dir);
    let (key_file, root) = (dir.file("node.key"), dir.file("root"));
    std::fs::write(root.join("phrase.checked"), b"x").unwrap();

    for output in [
        status(&key_file, &root),
        phrase_check(&key_file, &root, PHRASE),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(err.contains("phrase.checked"), "{err}");
        assert!(
            err.contains("It holds no secret: remove it and run the command again."),
            "{err}"
        );
    }
    let rotate = net_env(&key_file, &root)
        .args(["root", "rotate", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(rotate.status.success(), "{}", stderr(&rotate));
}

#[test]
fn help_describes_the_status_and_the_phrase_check() {
    let dir = TempDir::new("status-help");
    let key_file = dir.file("node.key");
    let help = |args: &[&str]| stdout(&net(&key_file).args(args).output().unwrap());

    assert!(help(&["root", "--help"]).contains("status"));
    assert!(help(&["root", "phrase", "--help"]).contains("check"));
    assert!(
        help(&["root", "status", "--help"])
            .contains("It asks for no passphrase and no phrase, and it changes nothing.")
    );
    let check = help(&["root", "phrase", "check", "--help"]);
    for text in [
        "prints `matches` or `does not match`",
        "In quorum mode this machine holds nothing to compare the phrase with",
    ] {
        assert!(check.contains(text), "missing `{text}` in:\n{check}");
    }
    assert!(!key_file.exists());
}

const BACKUP_PASSPHRASE: &str = "backup horse staple";

fn export_to(dir: &TempDir, root_dir: &str, file: &Path) -> Output {
    net_env(&dir.file("node.key"), &dir.file(root_dir))
        .env("NET_BACKUP_PASSPHRASE", BACKUP_PASSPHRASE)
        .args(["root", "export", "--out"])
        .arg(file)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn import_from(dir: &TempDir, root_dir: &str, file: &Path, extra: &[&str]) -> Output {
    import_with(dir, root_dir, file, extra, BACKUP_PASSPHRASE, true)
}

fn import_with(
    dir: &TempDir,
    root_dir: &str,
    file: &Path,
    extra: &[&str],
    backup_passphrase: &str,
    yes: bool,
) -> Output {
    net_env(&dir.file("node.key"), &dir.file(root_dir))
        .env("NET_BACKUP_PASSPHRASE", backup_passphrase)
        .args(["root", "import", "--from"])
        .arg(file)
        .args(extra)
        .args(yes.then_some("--yes"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn a_backup_file_restores_a_phrase_identity_that_rotated_and_it_rotates_with_the_phrase() {
    let dir = TempDir::new("backup-phrase");
    let person = person(&dir);
    let rotated = root(&dir, &["rotate", "--yes"]);
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    let file = dir.file("identity.backup");

    let export = export_to(&dir, "root", &file);

    assert!(export.status.success(), "{}", stderr(&export));
    assert!(stdout(&export).is_empty());
    let err = stderr(&export);
    for text in [
        "Backup written to ",
        "It holds no next key: your recovery phrase gives it",
        "The root keys in it are encrypted with the passphrase of the backup.",
        "its next rotation makes a second branch of your key log",
        "It does not hold the list of your devices or the revocation list.",
    ] {
        assert!(err.contains(text), "missing `{text}` in:\n{err}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(&bytes[..5], b"tnkb\x02");

    let again = export_to(&dir, "root", &file);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        stderr(&again).contains("already exists"),
        "{}",
        stderr(&again)
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);

    let import = import_from(&dir, "copy", &file, &["--expect", &person]);
    assert!(import.status.success(), "{}", stderr(&import));
    assert_eq!(stdout(&import).trim_end(), person);
    let copy = dir.file("copy");
    assert!(!copy.join("next.key").exists());
    assert_eq!(
        std::fs::read(copy.join("key.log")).unwrap(),
        std::fs::read(dir.file("root").join("key.log")).unwrap()
    );
    let show = net_env(&dir.file("node.key"), &copy)
        .args(["root", "show"])
        .output()
        .unwrap();
    assert!(stdout(&show).contains("next key : from the recovery phrase\n"));

    let wrong = net_env(&dir.file("node.key"), &copy)
        .env("NET_RECOVERY_PHRASE", OTHER_PHRASE)
        .args(["root", "rotate", "--yes"])
        .output()
        .unwrap();
    assert!(stderr(&wrong).ends_with(WRONG_PHRASE), "{}", stderr(&wrong));
    let right = net_env(&dir.file("node.key"), &copy)
        .args(["root", "rotate", "--yes"])
        .output()
        .unwrap();
    assert!(right.status.success(), "{}", stderr(&right));
    assert!(
        stdout(&right).starts_with("Rotated to root key number 2."),
        "{}",
        stdout(&right)
    );
    assert_no_phrase(&copy, &[&export, &import, &right]);
}

#[test]
fn a_stored_identity_that_rotated_exports_a_file_and_no_string() {
    let dir = TempDir::new("backup-stored");
    stored(&dir);
    let rotated = root(&dir, &["rotate", "--yes"]);
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    assert!(
        stderr(&rotated).contains("net root export --out <FILE>"),
        "{}",
        stderr(&rotated)
    );

    for slot in ["--current", "--next"] {
        let string = root(&dir, &["export", slot]);
        assert_eq!(string.status.code(), Some(1));
        assert!(stdout(&string).is_empty());
        assert!(
            stderr(&string).contains("a backup string cannot restore it"),
            "{}",
            stderr(&string)
        );
    }

    let file = dir.file("identity.backup");
    let export = export_to(&dir, "root", &file);
    assert!(export.status.success(), "{}", stderr(&export));
    assert!(
        stderr(&export)
            .contains("It holds the key log and the root keys that this machine stores."),
        "{}",
        stderr(&export)
    );
    let import = import_from(&dir, "copy", &file, &[]);
    assert!(import.status.success(), "{}", stderr(&import));
    assert_eq!(stdout(&import).trim_end(), STORED_PERSON);
    assert!(dir.file("copy").join("next.key").exists());
    let again = net_env(&dir.file("node.key"), &dir.file("copy"))
        .args(["root", "rotate", "--yes"])
        .output()
        .unwrap();
    assert!(
        stdout(&again).starts_with("Rotated to root key number 2."),
        "{}",
        stderr(&again)
    );
}

#[test]
fn an_import_of_a_bad_backup_file_writes_nothing() {
    let dir = TempDir::new("backup-bad");
    stored(&dir);
    let file = dir.file("identity.backup");
    assert!(export_to(&dir, "root", &file).status.success());
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[20] ^= 1;
    let damaged = dir.file("damaged.backup");
    std::fs::write(&damaged, &bytes).unwrap();
    let text = dir.file("text.backup");
    std::fs::write(&text, STORED_CURRENT).unwrap();
    let copy = dir.file("copy");

    for (source, reason) in [
        (
            &damaged,
            "the check value does not match, so the file is damaged",
        ),
        (&text, "the file does not start as a backup file"),
    ] {
        let import = import_from(&dir, "copy", source, &[]);
        assert_eq!(import.status.code(), Some(1));
        assert!(stdout(&import).is_empty());
        let err = stderr(&import);
        assert!(err.contains("this is not a valid backup file"), "{err}");
        assert!(err.contains(reason), "{err}");
        assert!(!copy.exists());
    }
    let other = import_from(&dir, "copy", &file, &["--expect", OLD_PERSON]);
    assert_eq!(other.status.code(), Some(1));
    assert!(!copy.exists());

    let wrong = import_with(&dir, "copy", &file, &[], PASSPHRASE, true);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stdout(&wrong).is_empty());
    assert_eq!(
        stderr(&wrong),
        "Error: the passphrase of the backup is wrong. Nothing was changed.\n"
    );
    assert!(!copy.exists());

    let unasked = import_with(&dir, "copy", &file, &[], BACKUP_PASSPHRASE, false);
    assert_eq!(unasked.status.code(), Some(1));
    assert!(stdout(&unasked).is_empty());
    assert_eq!(
        stderr(&unasked),
        "Error: an import of a backup file needs your answer, and standard input is not a terminal. \
         Nothing was changed. Run it in a terminal, or give --yes if no rotation was made after the backup.\n"
    );
    assert!(!copy.exists());

    let weak = net_env(&dir.file("node.key"), &dir.file("root"))
        .env("NET_BACKUP_PASSPHRASE", "short")
        .args(["root", "export", "--out"])
        .arg(dir.file("weak.backup"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(weak.status.code(), Some(1));
    assert!(
        stderr(&weak).contains("at least 10 characters"),
        "{}",
        stderr(&weak)
    );
    assert!(!dir.file("weak.backup").exists());

    let before = files(&dir.file("root"));
    let taken = import_from(&dir, "root", &file, &[]);
    assert_eq!(taken.status.code(), Some(1));
    assert!(
        stderr(&taken).contains("an identity already exists in"),
        "{}",
        stderr(&taken)
    );
    assert_eq!(files(&dir.file("root")), before);
}

#[test]
fn a_quorum_has_no_backup_file_and_the_refusal_names_the_backup() {
    let paired = paired("backup-quorum");
    let dir = &paired.machine.dir;
    paired.machine.issue("tablet", &[]);
    test_store(&dir.file("root"))
        .quorum_start(
            paired.machine.own.parse().unwrap(),
            now(),
            &net_core::Passphrase::new(PASSPHRASE.to_string()),
            &net_core::RecoveryPhrase::parse(PHRASE).unwrap(),
            2,
        )
        .unwrap();
    let file = dir.file("identity.backup");

    let export = export_to(dir, "root", &file);

    assert_eq!(export.status.code(), Some(1));
    assert!(stdout(&export).is_empty());
    let err = stderr(&export);
    assert!(
        err.contains("is in quorum mode and has no backup file"),
        "{err}"
    );
    assert!(
        err.contains("Your recovery phrase and your devices are the backup"),
        "{err}"
    );
    assert!(err.contains("net root recover"), "{err}");
    assert!(!file.exists());
}

fn services(key_file: &Path, args: &[&str]) -> Output {
    net(key_file)
        .arg("services")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn services_shows_the_choice_and_what_the_public_servers_see() {
    let dir = TempDir::new("services-show");
    let key_file = dir.file("node.key");

    let unset = services(&key_file, &[]);

    assert!(unset.status.success(), "{}", stderr(&unset));
    assert!(stderr(&unset).is_empty(), "{}", stderr(&unset));
    let text = stdout(&unset);
    assert!(
        text.starts_with(
            "public relays and lookup: off (not chosen yet)\n\
             No relay: your devices cannot reach each other.\n"
        ),
        "{text}"
    );
    for part in [
        "belong to n0, another party",
        "They see:",
        "  - The internet address of this device, and the times when it is online.",
        "  - Which of your devices talk to each other, and when.",
        "They do not see:",
        "  - The content. Your devices encrypt it from end to end.",
        "  - The names of your devices.",
    ] {
        assert!(text.contains(part), "missing `{part}` in:\n{text}");
    }
    assert!(!key_file.exists());
    assert!(!dir.file("node.services").exists());
}

#[test]
fn services_on_tells_what_the_servers_see_and_needs_an_answer_or_yes() {
    let dir = TempDir::new("services-on");
    let key_file = dir.file("node.key");
    let stored = dir.file("node.services");

    let unanswered = services(&key_file, &["on"]);

    assert_eq!(unanswered.status.code(), Some(1));
    assert!(stdout(&unanswered).is_empty());
    let err = stderr(&unanswered);
    assert!(err.contains("belong to n0, another party"), "{err}");
    assert!(err.contains("They do not see:"), "{err}");
    assert!(
        err.ends_with(
            "Error: this choice needs your answer, and standard input is not a terminal. \
             Nothing was changed. Use `--yes` to turn the public relays on without the question.\n"
        ),
        "{err}"
    );
    assert!(!stored.exists());

    let on = services(&key_file, &["on", "--yes"]);

    assert!(on.status.success(), "{}", stderr(&on));
    assert_eq!(
        stdout(&on),
        "public relays and lookup: on\nThis device uses the public relays.\n"
    );
    assert!(stderr(&on).contains("They see:"), "{}", stderr(&on));
    assert_eq!(
        std::fs::read_to_string(&stored).unwrap(),
        "thenet-services v1\npublic: on\n"
    );
    assert!(stdout(&services(&key_file, &[])).starts_with("public relays and lookup: on\n"));

    let off = services(&key_file, &["off"]);

    assert!(off.status.success(), "{}", stderr(&off));
    assert_eq!(
        stdout(&off),
        "public relays and lookup: off\nNo relay: your devices cannot reach each other.\n"
    );
    assert_eq!(
        std::fs::read_to_string(&stored).unwrap(),
        "thenet-services v1\npublic: off\n"
    );
    assert!(!key_file.exists());
}

#[test]
fn a_damaged_choice_stops_services_and_the_commands_of_the_network() {
    let dir = TempDir::new("services-damaged");
    let key_file = dir.file("node.key");
    std::fs::write(dir.file("node.services"), "public: on\n").unwrap();

    for output in [
        services(&key_file, &[]),
        services(&key_file, &["on", "--yes"]),
        services(&key_file, &["off"]),
        net(&key_file).arg("listen").output().unwrap(),
    ] {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        let err = stderr(&output);
        assert!(
            err.contains("node.services does not hold a choice for the public relays."),
            "{err}"
        );
        assert!(err.contains("Remove the file"), "{err}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.file("node.services")).unwrap(),
        "public: on\n"
    );
}

#[test]
fn the_commands_of_the_network_refuse_while_the_public_relays_are_off() {
    let machine = root_machine("services-refusals");
    let key_file = machine.dir.file("node.key");
    let other = node_id(&machine.dir.file("other.key"));
    let fresh = TempDir::new("services-refusals-fresh");
    let fresh_key = fresh.file("node.key");

    for choice in [None, Some("off")] {
        if let Some(choice) = choice {
            assert!(services(&key_file, &[choice]).status.success());
            assert!(services(&fresh_key, &[choice]).status.success());
        }
        let refused = [
            machine.run(&["listen"]),
            machine.run(&["dial", &other]),
            machine.run(&["--relay", "https://relay.example", "listen"]),
            machine.run(&["pair", "invite"]),
            machine.run(&["device", "help-recover"]),
            net(&fresh_key).arg("listen").output().unwrap(),
            net_env(&fresh_key, &fresh.file("root"))
                .args(["pair", "join", INVITE])
                .stdin(Stdio::null())
                .output()
                .unwrap(),
            net_env(&fresh_key, &fresh.file("root"))
                .args(["root", "recover", INVITE, "--keep-all"])
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        ];
        for output in &refused {
            assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
            assert!(stdout(output).is_empty(), "{}", stdout(output));
            assert_eq!(stderr(output), SERVICES_OFF);
        }
        assert!(!fresh_key.exists());
        assert!(!fresh.file("root").exists());
    }
}

#[test]
fn devices_shows_the_local_table_while_the_public_relays_are_off() {
    let machine = root_machine("services-devices");
    let laptop = machine.issue("laptop", &[]);

    let output = machine.run(&["devices"]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "note: the public relays are off for this device, so the devices are not checked. \
         Turn them on with `net services on`.\n"
    );
    let lines: Vec<String> = stdout(&output).lines().map(str::to_string).collect();
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "ID", "ROLE", "ISSUED", "STATUS"]
    );
    assert!(lines[2].starts_with(&format!("laptop   {}  full", &laptop[..10])));
    assert_eq!(lines.len(), 3);
}

#[test]
fn the_quorum_commands_refuse_before_any_question_while_the_public_relays_are_off() {
    let paired = paired("services-quorum");
    let dir = &paired.machine.dir;
    paired.machine.issue("tablet", &[]);
    let before = (plain_files(&dir.file("root")), plain_files(&dir.0));

    let start = paired.machine.run(&["root", "quorum", "start", "--yes"]);

    assert_eq!(start.status.code(), Some(1));
    assert!(stdout(&start).is_empty());
    assert_eq!(stderr(&start), SERVICES_OFF);
    assert_eq!(
        (plain_files(&dir.file("root")), plain_files(&dir.0)),
        before
    );
}

struct Relays {
    machine: Machine,
    secrets: Vec<net_core::RelaySecret>,
}

fn relays(name: &str, count: usize) -> Relays {
    Relays {
        machine: root_machine(name),
        secrets: (0..count)
            .map(|_| net_core::RelaySecret::generate().unwrap())
            .collect(),
    }
}

impl Relays {
    fn list(&self, places: &[usize]) -> PathBuf {
        let keys: Vec<net_core::RelayKey> = places
            .iter()
            .map(|place| self.secrets[*place].public())
            .collect();
        let passphrase = net_core::Passphrase::new(PASSPHRASE.to_string());
        let list = test_store(&self.machine.dir.file("root"))
            .set_relays(&keys, Some(&passphrase))
            .unwrap();
        let path = self
            .machine
            .dir
            .file(&format!("relays-{}.list", list.version()));
        std::fs::write(&path, list.to_canonical_bytes()).unwrap();
        path
    }

    fn record(&self, place: usize, seq: u64, addresses: &[&str]) -> PathBuf {
        let addresses: Vec<std::net::SocketAddr> = addresses
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let record = net_core::AddressRecord::sign(&self.secrets[place], seq, &addresses).unwrap();
        let path = self
            .machine
            .dir
            .file(&format!("relay-{place}-{seq}.record"));
        std::fs::write(&path, record.to_canonical_bytes()).unwrap();
        path
    }

    fn import(&self, list: &Path, records: &[&Path]) -> Output {
        net(&self.machine.dir.file("node.key"))
            .args(["relay", "import"])
            .arg(list)
            .args(records)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn beside(&self) -> Vec<(String, Vec<u8>)> {
        let mut kept: Vec<(String, Vec<u8>)> = std::fs::read_dir(&self.machine.dir.0)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("node."))
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, std::fs::read(entry.path()).unwrap())
            })
            .collect();
        kept.sort();
        kept
    }
}

#[test]
fn a_device_with_own_relays_does_not_need_the_public_relays() {
    let relays = relays("relay-own-mode", 1);
    let other = node_id(&relays.machine.dir.file("other.key"));
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    };
    let list = relays.list(&[0]);

    assert!(relays.import(&list, &[]).status.success());
    let without_record = relays.machine.run(&["dial", &other]);
    assert_eq!(stderr(&without_record), SERVICES_OFF);

    let record = relays.record(0, 1, &[&closed]);
    assert!(relays.import(&list, &[&record]).status.success());
    let output = relays.machine.run(&["dial", &other]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no own relay answers"),
        "{}",
        stderr(&output)
    );
    assert!(!stderr(&output).contains("public relays"));
}

#[test]
fn relay_import_stores_the_list_and_the_records_next_to_the_key() {
    let relays = relays("relay-import", 2);
    let list = relays.list(&[0, 1]);
    let record = relays.record(0, 3, &["203.0.113.7:443", "192.168.1.5:8443"]);
    let mut keys = [relays.secrets[0].public(), relays.secrets[1].public()];
    keys.sort();
    let line = |key: &net_core::RelayKey| {
        if *key == relays.secrets[0].public() {
            format!("relay {key}: 203.0.113.7:443, 192.168.1.5:8443 (record 3)\n")
        } else {
            format!("relay {key}: no address yet\n")
        }
    };
    let expected = format!(
        "relay list: version 1, 2 relays\n{}{}",
        line(&keys[0]),
        line(&keys[1])
    );

    let output = relays.import(&list, &[&record]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), expected);
    assert!(stderr(&output).is_empty(), "{}", stderr(&output));
    assert_eq!(
        std::fs::read(relays.machine.dir.file("node.relays")).unwrap(),
        std::fs::read(&list).unwrap()
    );
    assert!(relays.machine.dir.file("node.addresses").exists());

    let before = relays.beside();
    let again = relays.import(&list, &[&record]);
    assert!(again.status.success(), "{}", stderr(&again));
    assert_eq!(stdout(&again), expected);
    assert_eq!(relays.beside(), before);
}

#[test]
fn relay_import_refuses_what_the_device_must_not_take_and_changes_nothing() {
    let relays = relays("relay-import-refused", 2);
    let first = relays.list(&[0, 1]);
    let second = relays.list(&[0]);
    let record = relays.record(0, 3, &["203.0.113.7:443"]);
    let imported = relays.import(&second, &[&record]);
    assert!(imported.status.success(), "{}", stderr(&imported));
    assert_eq!(
        stdout(&imported),
        format!(
            "relay list: version 2, 1 relay\nrelay {}: 203.0.113.7:443 (record 3)\n",
            relays.secrets[0].public()
        )
    );
    let before = relays.beside();
    let refused = |output: Output, expected: String| {
        assert_eq!(output.status.code(), Some(1));
        assert!(stdout(&output).is_empty());
        assert_eq!(stderr(&output), format!("Error: {expected}\n"));
        assert_eq!(relays.beside(), before);
    };

    refused(
        relays.import(&first, &[]),
        "this device already holds a relay list with the version 2, and the file has the version 1. Nothing was changed.".to_string(),
    );
    let removed = relays.record(1, 1, &["203.0.113.9:443"]);
    refused(
        relays.import(&second, &[&removed]),
        format!(
            "the relay {} is not in the relay list of the person. Nothing was changed.",
            relays.secrets[1].public()
        ),
    );
    let older = relays.record(0, 2, &["198.51.100.7:443"]);
    refused(
        relays.import(&second, &[&older]),
        "this device already holds the record 3 of this relay, and the file has the record 2. Nothing was changed.".to_string(),
    );
    let junk = relays.machine.dir.file("junk.record");
    std::fs::write(&junk, b"junk").unwrap();
    refused(
        relays.import(&second, &[&junk]),
        format!(
            "{} does not hold valid data of the relays: the bytes are not an address record of a relay: the version is not known. Nothing was changed.",
            junk.display()
        ),
    );

    let stranger = self::relays("relay-import-stranger", 1);
    let foreign = stranger.list(&[0]);
    refused(
        relays.import(&foreign, &[]),
        "the relay list belongs to another person. Nothing was changed.".to_string(),
    );
}

#[test]
fn relay_import_needs_the_proof_of_the_device() {
    let relays = relays("relay-import-no-proof", 1);
    let list = relays.list(&[0]);
    let key_file = relays.machine.dir.file("bare.key");

    let output = net(&key_file)
        .args(["relay", "import"])
        .arg(&list)
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).is_empty());
    assert_eq!(
        stderr(&output),
        "Error: no device proof installed, so this device cannot check a relay list. \
         Get one with `net device issue` on the root machine.\n"
    );
    assert!(!key_file.exists());
    assert!(!relays.machine.dir.file("bare.relays").exists());
}

#[test]
fn a_rotation_gives_the_root_machine_the_list_of_the_new_root_key_and_keeps_its_records() {
    let relays = relays("relay-rotate", 1);
    let list = relays.list(&[0]);
    let record = relays.record(0, 3, &["203.0.113.7:443"]);
    let imported = relays.import(&list, &[&record]);
    assert!(imported.status.success(), "{}", stderr(&imported));
    let dir = &relays.machine.dir;
    let addresses = std::fs::read(dir.file("node.addresses")).unwrap();

    let rotate = relays.machine.run(&["root", "rotate", "--yes"]);

    assert!(rotate.status.success(), "{}", stderr(&rotate));
    let signed_again = std::fs::read(dir.file("root").join("relays.list")).unwrap();
    assert_ne!(signed_again, std::fs::read(&list).unwrap());
    assert_eq!(
        std::fs::read(dir.file("node.relays")).unwrap(),
        signed_again
    );
    assert_eq!(
        std::fs::read(dir.file("node.addresses")).unwrap(),
        addresses
    );
    let new = net_core::RelayList::from_canonical_bytes(&signed_again).unwrap();
    assert_eq!((new.root_seq(), new.version()), (1, 1));
    assert_eq!(new.keys(), [relays.secrets[0].public()]);

    let old = relays.import(&list, &[]);
    assert_eq!(old.status.code(), Some(1));
    assert!(
        stderr(&old).starts_with(
            "Error: the current root key that this device knows did not sign the relay list: "
        ),
        "{}",
        stderr(&old)
    );
    assert_eq!(
        std::fs::read(dir.file("node.relays")).unwrap(),
        signed_again
    );
}

#[test]
fn relay_key_makes_the_key_once_and_prints_only_the_key_on_stdout() {
    let dir = TempDir::new("relay-key");
    let key_file = dir.file("node.key");
    let run = || {
        net(&key_file)
            .args(["relay", "key"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let first = run();
    let second = run();

    assert!(first.status.success(), "{}", stderr(&first));
    let key: net_core::RelayKey = stdout(&first).trim().parse().unwrap();
    assert_eq!(stdout(&first), format!("{key}\n"));
    assert!(stderr(&first).contains("new relay key"));
    assert!(stderr(&first).contains("net relay add"));
    assert_eq!(stdout(&second), stdout(&first));
    assert!(stderr(&second).is_empty(), "{}", stderr(&second));
    let path = dir.file("node.relay-key");
    let stored = net_core::RelaySecret::load(&path).unwrap().unwrap();
    assert_eq!(stored.public(), key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    std::fs::write(&path, [7u8; 32]).unwrap();
    let damaged = run();
    assert_eq!(damaged.status.code(), Some(1));
    assert!(stdout(&damaged).is_empty());
    assert!(
        stderr(&damaged).contains("node.relay-key does not hold the key of a relay"),
        "{}",
        stderr(&damaged)
    );
    assert_eq!(std::fs::read(&path).unwrap(), [7u8; 32]);
}

#[test]
fn relay_add_and_remove_change_the_list_of_the_root_and_of_the_node() {
    let relays = relays("relay-add", 2);
    let (first, second) = (relays.secrets[0].public(), relays.secrets[1].public());
    let run = |args: &[&str]| relays.machine.run(args);
    let own_list = || {
        let bytes = std::fs::read(relays.machine.dir.file("node.relays")).unwrap();
        net_core::RelayList::from_canonical_bytes(&bytes).unwrap()
    };

    let added = run(&["relay", "add", &first.to_string()]);
    assert!(added.status.success(), "{}", stderr(&added));
    assert_eq!(stdout(&added), "relay list: version 1, 1 relay\n");
    assert_eq!(own_list().keys(), [first]);
    assert_eq!(
        std::fs::read(relays.machine.dir.file("node.relays")).unwrap(),
        std::fs::read(relays.machine.dir.file("root").join("relays.list")).unwrap()
    );

    let again = run(&["relay", "add", &second.to_string()]);
    assert_eq!(stdout(&again), "relay list: version 2, 2 relays\n");
    assert!(own_list().contains(&first) && own_list().contains(&second));

    let before = (
        relays.beside(),
        plain_files(&relays.machine.dir.file("root")),
    );
    let twice = run(&["relay", "add", &first.to_string()]);
    assert_eq!(twice.status.code(), Some(1));
    assert!(stdout(&twice).is_empty());
    assert_eq!(
        stderr(&twice),
        format!("Error: the relay {first} is already in the relay list. Nothing was changed.\n")
    );
    let unknown = net_core::RelaySecret::generate().unwrap().public();
    let missing = run(&["relay", "remove", &unknown.to_string()]);
    assert_eq!(
        stderr(&missing),
        format!("Error: the relay {unknown} is not in the relay list. Nothing was changed.\n")
    );
    let not_a_key = run(&["relay", "add", "tnr_abc"]);
    assert_eq!(not_a_key.status.code(), Some(2));
    assert!(stderr(&not_a_key).contains("this is not the key of a relay"));
    let wrong = net_env(
        &relays.machine.dir.file("node.key"),
        &relays.machine.dir.file("root"),
    )
    .env("NET_ROOT_PASSPHRASE", "another passphrase")
    .args(["relay", "remove", &first.to_string()])
    .stdin(Stdio::null())
    .output()
    .unwrap();
    assert_eq!(wrong.status.code(), Some(1));
    assert!(stdout(&wrong).is_empty());
    assert_eq!(
        (
            relays.beside(),
            plain_files(&relays.machine.dir.file("root"))
        ),
        before
    );

    let removed = run(&["relay", "remove", &first.to_string()]);
    assert!(removed.status.success(), "{}", stderr(&removed));
    assert_eq!(stdout(&removed), "relay list: version 3, 1 relay\n");
    assert_eq!(own_list().keys(), [second]);
    let last = run(&["relay", "remove", &second.to_string()]);
    assert_eq!(stdout(&last), "relay list: version 4, no relay\n");
    assert!(own_list().keys().is_empty());
}

#[test]
fn relay_add_on_a_machine_without_a_proof_keeps_the_list_in_the_root_directory() {
    let dir = TempDir::new("relay-add-no-proof");
    person(&dir);
    let key = net_core::RelaySecret::generate().unwrap().public();

    let added = net_env(&dir.file("node.key"), &dir.file("root"))
        .args(["relay", "add", &key.to_string()])
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(added.status.success(), "{}", stderr(&added));
    assert_eq!(stdout(&added), "relay list: version 1, 1 relay\n");
    assert!(stderr(&added).contains("has no device proof"));
    assert!(dir.file("root").join("relays.list").exists());
    assert!(!dir.file("node.relays").exists());

    let no_root = TempDir::new("relay-add-no-root");
    let refused = net_env(&no_root.file("node.key"), &no_root.file("root"))
        .args(["relay", "add", &key.to_string()])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(stdout(&refused).is_empty());
    assert!(!no_root.file("node.key").exists());
}

struct Running {
    child: std::process::Child,
    out: std::sync::Arc<std::sync::Mutex<String>>,
    err: std::sync::Arc<std::sync::Mutex<String>>,
}

impl Running {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let collect = |mut from: Box<dyn std::io::Read + Send>| {
            let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
            let into = text.clone();
            std::thread::spawn(move || {
                let mut bytes = [0u8; 4096];
                while let Ok(read) = from.read(&mut bytes) {
                    if read == 0 {
                        break;
                    }
                    let part = String::from_utf8_lossy(&bytes[..read]).into_owned();
                    into.lock().unwrap().push_str(&part);
                }
            });
            text
        };
        let out = collect(Box::new(child.stdout.take().unwrap()));
        let err = collect(Box::new(child.stderr.take().unwrap()));
        Self { child, out, err }
    }

    fn out(&self) -> String {
        self.out.lock().unwrap().clone()
    }

    fn err(&self) -> String {
        self.err.lock().unwrap().clone()
    }

    fn until(&self, what: &str, done: impl Fn(&str, &str) -> bool) {
        let started = Instant::now();
        while !done(&self.out(), &self.err()) {
            if started.elapsed() > Duration::from_secs(40) {
                panic!(
                    "not in time: {what}\nstdout:\n{}\nstderr:\n{}",
                    self.out(),
                    self.err()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn say(&mut self, text: &str) {
        use std::io::Write;

        let input = self.child.stdin.as_mut().unwrap();
        input.write_all(text.as_bytes()).unwrap();
        input.flush().unwrap();
    }

    fn end_input(&mut self) {
        drop(self.child.stdin.take());
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn ended(&mut self) -> Option<i32> {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                std::thread::sleep(Duration::from_millis(100));
                return status.code();
            }
            if started.elapsed() > Duration::from_secs(40) {
                panic!(
                    "the command did not end\nstdout:\n{}\nstderr:\n{}",
                    self.out(),
                    self.err()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(feature = "relay")]
fn free_port() -> u16 {
    loop {
        let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

#[cfg(feature = "relay")]
const PAUSED: &str =
    "Another command of The Net is using this device. This one is paused until it ends.";
#[cfg(feature = "relay")]
const RESUMED: &str = "The other command of The Net ended. This one works again.";

#[cfg(feature = "relay")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one run of real processes: the relay, a pairing through it and a dial, each on the state of the step before"
)]
fn relay_serve_runs_the_relay_and_a_new_device_pairs_through_it_and_talks() {
    let dir = TempDir::new("serve-pair");
    let (key, root_dir) = (dir.file("node.key"), dir.file("root"));
    person(&dir);
    let port = free_port();
    let address = format!("127.0.0.1:{port}");

    let mut serve = net_env(&key, &root_dir);
    serve.args(["relay", "serve", "--port", &port.to_string(), "--address"]);
    serve.arg(&address);
    let serve = Running::start(serve);
    serve.until("the relay and its node run", |out, _| {
        out.contains("own relay: ") && out.contains("waiting for connections")
    });
    let (out, err) = (serve.out(), serve.err());
    assert!(out.contains("relay    : tnr_"), "{out}");
    assert!(
        out.contains(&format!("relay on : port {port}, TCP and UDP")),
        "{out}"
    );
    assert!(err.contains("This machine is now a device of"), "{err}");
    assert!(err.contains("relay list: version 1, 1 relay"), "{err}");
    assert!(dir.file("node.relay-key").exists());
    assert!(
        out.contains(&format!("address  : 127.0.0.1:{port}\n")),
        "{out}"
    );
    assert!(
        out.contains(
            "reach    : The relay uses the addresses that you gave. They are not tested yet: \
             a device of yours confirms them when it connects from another network."
        ),
        "{out}"
    );
    let status = || {
        let output = net_env(&key, &root_dir)
            .args(["relay", "status"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        stdout(&output)
    };
    let while_running = status();
    assert!(
        while_running.contains(&format!(
            "relay on : port {port}, TCP and UDP\naddress  : 127.0.0.1:{port}\nreach    : The relay uses"
        )),
        "{while_running}"
    );
    assert!(!while_running.contains("does not run"), "{while_running}");
    let names = |dir: &TempDir, start: &str| -> Vec<String> {
        std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with(start))
            .collect()
    };
    let running = |dir: &TempDir| names(dir, "node.running.").len();
    assert_eq!(running(&dir), 1);

    let mut invite = net_env(&key, &root_dir);
    invite.args(["pair", "invite"]);
    let mut invite = Running::start(invite);
    invite.until("the invite is shown", |out, _| out.contains("tni_"));
    let text = invite.out().trim().to_string();
    assert!(
        names(&dir, "node.guest").is_empty(),
        "{:?}",
        names(&dir, "node.guest")
    );
    serve.until("the first command says that it is paused", |out, _| {
        out.contains(PAUSED)
    });
    assert_eq!(running(&dir), 2);

    let phone = dir.file("phone.key");
    let mut join = net_env(&phone, &dir.file("phone-root"));
    join.env_remove("NET_ROOT_PASSPHRASE")
        .args(["pair", "join", "-", "--name", "phone"]);
    let mut join = Running::start(join);
    join.say(&format!("{text}\n"));
    join.end_input();
    invite.until("the root machine asks", |_, err| {
        err.contains("Do the 6 digits match the new device? Name: phone")
    });
    invite.say("yes\n");

    assert_eq!(join.ended(), Some(0), "{}", join.err());
    assert_eq!(invite.ended(), Some(0), "{}", invite.err());
    assert!(dir.file("phone.proof").exists());
    assert!(dir.file("phone.relays").exists());
    for output in [
        serve.out(),
        serve.err(),
        invite.err(),
        join.out(),
        join.err(),
    ] {
        assert!(!output.contains(&text), "{output}");
    }
    serve.until("the first command says that it works again", |out, _| {
        out.contains(RESUMED)
    });
    assert_eq!(serve.out().matches(PAUSED).count(), 1, "{}", serve.out());
    assert_eq!(running(&dir), 1);

    let root_node = node_id(&key);
    let mut dial = net_env(&phone, &dir.file("phone-root"));
    dial.env_remove("NET_ROOT_PASSPHRASE")
        .args(["dial", &root_node, "--count", "1"]);
    let mut dial = Running::start(dial);
    assert_eq!(dial.ended(), Some(0), "{}\n{}", dial.out(), dial.err());
    assert!(dial.out().contains("connected in"), "{}", dial.out());
    assert_eq!(serve.out().matches(RESUMED).count(), 1, "{}", serve.out());
    assert!(!serve.out().contains("ERROR"), "{}", serve.out());

    drop(serve);
    let stopped = status();
    assert!(
        stopped.contains(&format!("address  : 127.0.0.1:{port}\n"))
            && stopped.ends_with("[!] The relay of this machine does not run now.\n"),
        "{stopped}"
    );
}

#[cfg(feature = "relay")]
#[test]
fn relay_serve_refuses_without_an_identity_on_a_busy_port_and_with_too_many_addresses() {
    let dir = TempDir::new("serve-refusals");
    let (key, root_dir) = (dir.file("node.key"), dir.file("root"));
    let serve = |args: &[&str]| {
        net_env(&key, &root_dir)
            .args(["relay", "serve"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let help = stdout(&serve(&["--help"]));
    assert!(
        help.contains("Run the relay of this machine and its node")
            && help.contains("the port of the relay, for TCP and for UDP [default: 7842]")
            && help.contains("--address <IP:PORT>"),
        "{help}"
    );

    let no_root = serve(&[]);
    assert_eq!(no_root.status.code(), Some(1));
    let err = stderr(&no_root);
    assert!(err.contains("net root init"), "{err}");
    assert!(
        err.contains("This machine holds no root keys and no lists of a relay")
            && err.contains("net relay import FILE"),
        "{err}"
    );
    assert!(!dir.file("node.relay-key").exists());

    person(&dir);
    let never = net_env(&key, &root_dir)
        .args(["relay", "status"])
        .output()
        .unwrap();
    assert!(never.status.success(), "{}", stderr(&never));
    assert_eq!(
        stdout(&never),
        "This machine has run no relay yet. Start one with `net relay serve`.\n"
    );

    let mut alone = net_env(&key, &root_dir);
    let port = free_port().to_string();
    alone.args(["relay", "serve", "--no-port-mapping", "--port", &port]);
    let alone = Running::start(alone);
    alone.until("the relay says what it found", |out, err| {
        out.contains("reach    : ") || err.contains("The relay found no address")
    });
    let (out, err) = (alone.out(), alone.err());
    match out.contains("reach    : ") {
        true => {
            assert!(
                out.contains("This relay works only for devices on this network")
                    || out.contains("This machine has a public address"),
                "{out}"
            );
            assert!(!out.contains("A port is open on your router"), "{out}");
        }
        false => assert!(err.contains("--address IP:PORT"), "{err}"),
    }
    drop(alone);

    let taken = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let busy = serve(&["--port", &port, "--address", "127.0.0.1:1"]);
    assert_eq!(busy.status.code(), Some(1));
    let err = stderr(&busy);
    assert!(
        err.contains(&format!("the relay did not start on port {port}")) && err.contains("--port"),
        "{err}"
    );
    assert!(stdout(&busy).is_empty());

    let many = serve(&[
        "--address",
        "127.0.0.1:1",
        "--address",
        "127.0.0.1:2",
        "--address",
        "127.0.0.1:3",
        "--address",
        "127.0.0.1:4",
        "--address",
        "127.0.0.1:5",
    ]);
    assert_eq!(many.status.code(), Some(1));
    assert!(
        stderr(&many).contains("a relay has at most 4 addresses. Nothing was changed."),
        "{}",
        stderr(&many)
    );
}

#[cfg(feature = "relay")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one run of real processes over two machines: the pairing at home, the pack, the relay without root keys, a revocation and a newer pack, each on the state of the step before"
)]
fn a_relay_without_the_root_keys_serves_two_devices_that_were_paired_at_home() {
    let dir = TempDir::new("relay-only");
    let (key, root_dir) = (dir.file("node.key"), dir.file("root"));
    let (vps, no_root) = (dir.file("vps.key"), dir.file("vps-root"));
    person(&dir);
    let home = || net_env(&key, &root_dir);
    let relay = || {
        let mut command = net_env(&vps, &no_root);
        command
            .env_remove("NET_ROOT_PASSPHRASE")
            .stdin(Stdio::null());
        command
    };
    let ok = |mut command: Command, args: &[&str]| {
        let output = command.args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        stdout(&output)
    };
    let refused = |mut command: Command, args: &[&str]| {
        let output = command.args(args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stdout(&output)
        );
        stderr(&output)
    };

    let home_port = free_port();
    let mut serve = home();
    serve.args([
        "relay",
        "serve",
        "--port",
        &home_port.to_string(),
        "--address",
    ]);
    serve.arg(format!("127.0.0.1:{home_port}"));
    let serve = Running::start(serve);
    serve.until(
        "the relay of the root machine and its node run",
        |out, _| out.contains("own relay: ") && out.contains("waiting for connections"),
    );
    let mut invite = home();
    invite.args(["pair", "invite"]);
    let mut invite = Running::start(invite);
    invite.until("the invite is shown", |out, _| out.contains("tni_"));
    let text = invite.out().trim().to_string();
    let phone = dir.file("phone.key");
    let mut join = net_env(&phone, &dir.file("phone-root"));
    join.env_remove("NET_ROOT_PASSPHRASE")
        .args(["pair", "join", "-", "--name", "phone"]);
    let mut join = Running::start(join);
    join.say(&format!("{text}\n"));
    join.end_input();
    invite.until("the root machine asks about the new device", |_, err| {
        err.contains("Do the 6 digits match the new device? Name: phone")
    });
    invite.say("yes\n");
    assert_eq!(join.ended(), Some(0), "{}", join.err());
    assert_eq!(invite.ended(), Some(0), "{}", invite.err());
    drop(serve);

    let serve_early = refused(relay(), &["relay", "serve", "--address", "127.0.0.1:1"]);
    assert!(
        serve_early.contains("holds no root keys and no lists of a relay")
            && serve_early.contains("net relay export FILE"),
        "{serve_early}"
    );
    let relay_key = ok(relay(), &["relay", "key"]).trim().to_string();
    assert!(relay_key.starts_with("tnr_"), "{relay_key}");
    for change in ["add", "remove"] {
        let on_the_relay = refused(relay(), &["relay", change, &relay_key]);
        assert!(
            on_the_relay.contains("This command runs on the machine that holds the root keys."),
            "{on_the_relay}"
        );
    }
    let export_there = refused(relay(), &["relay", "export", "x"]);
    assert!(
        export_there.contains("This command runs on the machine that holds the root keys."),
        "{export_there}"
    );

    let pack = dir.file("relay.pack");
    let pack_text = pack.to_str().unwrap();
    let early = refused(
        relay(),
        &["relay", "import", dir.file("none").to_str().unwrap()],
    );
    assert!(early.contains("Nothing was changed."), "{early}");
    ok(home(), &["relay", "add", &relay_key]);
    let mut export = home();
    export
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null());
    let exported = ok(export, &["relay", "export", pack_text]);
    assert!(
        exported.starts_with("admitted : version 2, 2 devices\nrevoked  : none\n"),
        "{exported}"
    );
    assert!(exported.contains("It holds no secret."), "{exported}");

    let taken = ok(relay(), &["relay", "import", pack_text]);
    assert!(taken.contains("serves   : 2 devices"), "{taken}");
    assert!(taken.contains("admitted : version 2, signed 20"), "{taken}");
    let port = free_port();
    let address = format!("127.0.0.1:{port}");
    let mut serve = relay();
    serve.args([
        "relay",
        "serve",
        "--port",
        &port.to_string(),
        "--address",
        &address,
    ]);
    let serve = Running::start(serve);
    serve.until("the relay without the root keys serves", |out, _| {
        out.contains("The relay serves your devices. This machine runs no node.")
    });
    let out = serve.out();
    for line in [
        format!("relay    : {relay_key}\n"),
        format!("address  : {address}\n"),
        "reach    : The relay uses the addresses that you gave. They are not tested yet: a device of yours confirms them when it connects from another network.\n".into(),
        "relays   : version 2, received 20".into(),
        "mode     : relay only: no root keys and no device proof on this machine\n".into(),
        "serves 2 devices\n".into(),
        "revoked  : none\n".into(),
        "[!] This relay learns of a new device and of a revoked device from the machine with your root keys, while that machine is online, or from a file.".into(),
        "for example `net listen`. Without it: `net relay export` there and `net relay import` here.".into(),
        "`net relay record FILE` here".into(),
    ] {
        assert!(out.contains(&line), "{line}\n{out}");
    }
    assert!(!out.contains("node key"), "{out}");
    for absent in ["vps.key", "vps.proof", "vps-root"] {
        assert!(!dir.file(absent).exists(), "{absent}");
    }
    let names: Vec<String> = std::fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("vps.running"))
        .collect();
    assert!(names.is_empty(), "{names:?}");

    let record = dir.file("relay.record");
    let record_text = record.to_str().unwrap();
    let written = ok(relay(), &["relay", "record", record_text]);
    assert!(written.contains(&address), "{written}");
    let at_home = ok(home(), &["relay", "import", record_text]);
    assert!(
        at_home.contains(&format!("relay {relay_key}: {address}")),
        "{at_home}"
    );
    let twice = refused(home(), &["relay", "import", record_text]);
    assert!(twice.contains("this device took no record"), "{twice}");
    let list = root_dir.join("relays.list");
    let on_the_phone = ok(
        net_env(&phone, &dir.file("phone-root")),
        &["relay", "import", list.to_str().unwrap(), record_text],
    );
    assert!(
        on_the_phone.contains("relay list: version 2, 2 relays"),
        "{on_the_phone}"
    );
    assert!(!dir.file("node.services").exists() && !dir.file("phone.services").exists());

    let mut invite = home();
    invite.args(["pair", "invite"]);
    let mut invite = Running::start(invite);
    invite.until("the invite through the far relay is shown", |out, _| {
        out.contains("tni_")
    });
    let text = invite.out().trim().to_string();
    let tablet = dir.file("tablet.key");
    let mut join = net_env(&tablet, &dir.file("tablet-root"));
    join.env_remove("NET_ROOT_PASSPHRASE")
        .args(["pair", "join", "-", "--name", "tablet"]);
    let mut join = Running::start(join);
    join.say(&format!("{text}\n"));
    join.end_input();
    invite.until("the root machine asks about the tablet", |_, err| {
        err.contains("Do the 6 digits match the new device? Name: tablet")
    });
    invite.say("yes\n");
    assert_eq!(join.ended(), Some(0), "{}", join.err());
    assert_eq!(invite.ended(), Some(0), "{}", invite.err());
    assert!(dir.file("tablet.proof").exists());
    for output in [serve.out(), serve.err()] {
        assert!(!output.contains(&text), "{output}");
    }
    let mut export = home();
    export
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null());
    let after_the_pairing = ok(
        export,
        &["relay", "export", dir.file("third.pack").to_str().unwrap()],
    );
    assert!(
        after_the_pairing.starts_with("admitted : version 3, 3 devices\nrevoked  : none\n"),
        "{after_the_pairing}"
    );

    let mut listen = home();
    listen.arg("listen");
    let listen = Running::start(listen);
    listen.until(
        "the root machine is online through the far relay",
        |out, _| out.contains("own relay: ") && out.contains("waiting for connections"),
    );
    listen.until("the far relay took the lists of the root machine", |out, _| {
        out.contains(&format!(
            "relay {relay_key} took the lists of this machine: admitted version 3, no revoked device"
        ))
    });
    let root_node = node_id(&key);
    let dial = |more: &[&str]| {
        let mut dial = net_env(&phone, &dir.file("phone-root"));
        dial.args(["dial", &root_node]).args(more);
        Running::start(dial)
    };
    let mut first = dial(&["--count", "3"]);
    assert_eq!(first.ended(), Some(0), "{}\n{}", first.out(), first.err());
    assert!(first.out().contains("connected in"), "{}", first.out());

    let status = |wanted: &[&str]| {
        let mut last = String::new();
        for _ in 0..200 {
            last = ok(relay(), &["relay", "status"]);
            if wanted.iter().all(|text| last.contains(text)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("not in time: the status of the relay shows {wanted:?}\n{last}");
    };
    status(&["version 3,", "serves 3 devices"]);
    ok(home(), &["device", "revoke", "phone"]);
    status(&[
        "revoked  : version 1, 1 device",
        "version 4,",
        "serves 2 devices",
    ]);

    let old = refused(relay(), &["relay", "import", pack_text]);
    assert!(
        old.contains("the pack has the version 2: the pack is older.")
            && old.ends_with("Nothing was changed.\n"),
        "{old}"
    );
    let kept = ok(relay(), &["relay", "status"]);
    assert!(kept.contains("serves 2 devices"), "{kept}");
    let mut export = home();
    export
        .env_remove("NET_ROOT_PASSPHRASE")
        .stdin(Stdio::null());
    let exported = ok(export, &["relay", "export", pack_text]);
    assert!(
        exported.starts_with("admitted : version 4, 2 devices\nrevoked  : version 1, 1 device\n"),
        "{exported}"
    );
    let taken = ok(relay(), &["relay", "import", pack_text]);
    assert!(taken.contains("serves   : 2 devices"), "{taken}");
    let mut cut_off = dial(&[]);
    assert_eq!(cut_off.ended(), Some(1), "{}", cut_off.out());
    assert!(!cut_off.out().contains("connected in"), "{}", cut_off.out());

    drop(listen);
    drop(serve);
    let stopped = ok(relay(), &["relay", "status"]);
    assert!(
        stopped.ends_with("[!] The relay of this machine does not run now.\n"),
        "{stopped}"
    );
}

#[cfg(feature = "relay")]
#[test]
fn a_relay_with_an_ipv6_address_serves_a_pairing_and_a_dial_over_ipv6() {
    use std::net::{Ipv6Addr, TcpListener, UdpSocket};

    let loopback = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
        && UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    if !loopback {
        use std::io::Write;

        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED a_relay_with_an_ipv6_address_serves_a_pairing_and_a_dial_over_ipv6: \
             this machine has no IPv6 loopback address (::1)"
        );
        return;
    }
    let dir = TempDir::new("relay-ipv6");
    let (key, root_dir) = (dir.file("node.key"), dir.file("root"));
    person(&dir);
    let home = || net_env(&key, &root_dir);
    let port = loop {
        let port = free_port();
        let free = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok()
            && UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).is_ok();
        if free {
            break port;
        }
    };
    let address = format!("[::1]:{port}");

    let mut serve = home();
    serve.args([
        "relay",
        "serve",
        "--port",
        &port.to_string(),
        "--address",
        &address,
    ]);
    let serve = Running::start(serve);
    serve.until(
        "the relay with the IPv6 address and its node run",
        |out, _| out.contains("own relay: ") && out.contains("waiting for connections"),
    );
    let out = serve.out();
    assert!(out.contains(&format!("address  : {address}\n")), "{out}");
    assert!(
        out.contains("reach    : The relay uses the addresses that you gave."),
        "{out}"
    );
    for absent in ["router", ".invalid"] {
        assert!(!out.contains(absent), "{absent}\n{out}");
    }
    let one_family = "[!] This system does not serve IPv4 and IPv6 on one port.";
    assert_eq!(out.contains(one_family), cfg!(windows), "{out}");
    assert_eq!(out.contains("IPv4"), cfg!(windows), "{out}");
    let status = home().args(["relay", "status"]).output().unwrap();
    assert!(status.status.success(), "{}", stderr(&status));
    let status = stdout(&status);
    assert!(
        status.contains(&format!(
            "relay on : port {port}, TCP and UDP\naddress  : {address}\nreach    : The relay uses"
        )),
        "{status}"
    );

    let mut invite = home();
    invite.args(["pair", "invite"]);
    let mut invite = Running::start(invite);
    invite.until("the invite is shown", |out, _| out.contains("tni_"));
    let text = invite.out().trim().to_string();
    let phone = dir.file("phone.key");
    let mut join = net_env(&phone, &dir.file("phone-root"));
    join.env_remove("NET_ROOT_PASSPHRASE")
        .args(["pair", "join", "-", "--name", "phone"]);
    let mut join = Running::start(join);
    join.say(&format!("{text}\n"));
    join.end_input();
    invite.until("the root machine asks about the new device", |_, err| {
        err.contains("Do the 6 digits match the new device? Name: phone")
    });
    invite.say("yes\n");
    assert_eq!(join.ended(), Some(0), "{}", join.err());
    assert_eq!(invite.ended(), Some(0), "{}", invite.err());
    assert!(dir.file("phone.relays").exists());
    for output in [join.out(), join.err(), invite.err()] {
        assert!(!output.contains(".invalid"), "{output}");
    }

    let root_node = node_id(&key);
    let mut last = String::new();
    let dialed = (0..20).any(|_| {
        let mut dial = net_env(&phone, &dir.file("phone-root"));
        dial.args(["dial", &root_node, "--count", "1"]);
        let mut dial = Running::start(dial);
        let ended = dial.ended();
        last = format!("{}\n{}", dial.out(), dial.err());
        ended == Some(0) && dial.out().contains("connected in")
    });
    assert!(
        dialed,
        "not in time: the phone dials the root machine through the IPv6 address of the relay\n{last}"
    );
    assert!(!last.contains(".invalid"), "{last}");
    drop(serve);
}

#[cfg(feature = "relay")]
struct Home {
    dir: TempDir,
    serve: Running,
}

#[cfg(feature = "relay")]
impl Home {
    fn with_a_phone(name: &str) -> Self {
        let dir = TempDir::new(name);
        person(&dir);
        let port = free_port();
        let mut serve = net_env(&dir.file("node.key"), &dir.file("root"));
        serve.args(["relay", "serve", "--port", &port.to_string(), "--address"]);
        serve.arg(format!("127.0.0.1:{port}"));
        let serve = Running::start(serve);
        serve.until("the relay and its node run", |out, _| {
            out.contains("own relay: ") && out.contains("waiting for connections")
        });
        let home = Self { dir, serve };
        home.pair("phone");
        home
    }

    fn pair(&self, name: &str) {
        let pauses = self.serve.out().matches(PAUSED).count();
        let mut invite = self.root();
        invite.args(["pair", "invite"]);
        let mut invite = Running::start(invite);
        invite.until("the invite is shown", |out, _| out.contains("tni_"));
        let text = invite.out().trim().to_string();
        self.serve
            .until("the node of the relay is paused", |out, _| {
                out.matches(PAUSED).count() > pauses
            });
        let mut join = self.device(name);
        join.args(["pair", "join", "-", "--name", name]);
        let mut join = Running::start(join);
        join.say(&format!("{text}\n"));
        join.end_input();
        invite.until("the root machine asks", |_, err| {
            err.contains(&format!(
                "Do the 6 digits match the new device? Name: {name}"
            ))
        });
        invite.say("yes\n");
        assert_eq!(join.ended(), Some(0), "{}", join.err());
        assert_eq!(invite.ended(), Some(0), "{}", invite.err());
        self.serve
            .until("the node of the relay works again", |out, _| {
                out.matches(RESUMED).count() > pauses
            });
    }

    fn root(&self) -> Command {
        net_env(&self.dir.file("node.key"), &self.dir.file("root"))
    }

    fn device(&self, name: &str) -> Command {
        let mut device = net_env(
            &self.dir.file(&format!("{name}.key")),
            &self.dir.file(&format!("{name}-root")),
        );
        device.env_remove("NET_ROOT_PASSPHRASE");
        device
    }

    fn phone(&self) -> Command {
        self.device("phone")
    }

    fn listening(&self, name: &str) -> Running {
        let mut listen = self.device(name);
        listen.arg("listen");
        let listen = Running::start(listen);
        listen.until("the device listens", |out, _| {
            out.contains("own relay: ") && out.contains("waiting for connections")
        });
        listen
    }

    fn listening_phone(&self) -> Running {
        self.listening("phone")
    }

    fn helping(&self, name: &str) -> (Running, String) {
        let mut help = self.device(name);
        help.args(["device", "help-recover"]);
        let help = Running::start(help);
        help.until("the invite of the recovery is shown", |out, _| {
            out.contains("tni_")
        });
        let invite = help.out().trim().to_string();
        (help, invite)
    }

    fn new_machine(&self) -> Command {
        net_env(&self.dir.file("new.key"), &self.dir.file("new-root"))
    }

    fn person(&self, mut machine: Command) -> String {
        let show = machine
            .args(["root", "show"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(show.status.success(), "{}", stderr(&show));
        person_line(&show)
    }
}

#[cfg(feature = "relay")]
#[test]
fn a_listening_device_that_is_revoked_says_so_and_ends_when_the_root_machine_dials_it() {
    let home = Home::with_a_phone("revoked-listener");
    let mut listen = home.listening_phone();
    let phone = node_id(&home.dir.file("phone.key"));
    let run = |args: &[&str]| {
        home.root()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let devices = run(&["devices"]);
    assert!(devices.status.success(), "{}", stderr(&devices));
    let table = stdout(&devices);
    let cells = |start: &str| -> Vec<String> {
        let line = table.lines().find(|line| line.starts_with(start)).unwrap();
        line.split_whitespace().map(str::to_string).collect()
    };
    assert_eq!(
        cells("NAME ")[4..],
        ["ONLINE", "ROUTE", "RTT", "STATUS"],
        "{table}"
    );
    assert_eq!(cells("phone ")[4], "yes", "{table}");
    let revoked = run(&["device", "revoke", "phone"]);
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    assert_eq!(stdout(&revoked), "phone is revoked (list version 1)\n");

    let dial = run(&["dial", &phone, "--count", "1"]);
    assert_eq!(dial.status.code(), Some(1), "{}", stdout(&dial));
    assert!(
        stderr(&dial).contains(&format!(
            "{} is a revoked device of your person",
            &phone[..10]
        )),
        "{}",
        stderr(&dial)
    );

    assert_eq!(listen.ended(), Some(1), "{}", listen.out());
    let (out, err) = (listen.out(), listen.err());
    let root = &node_id(&home.dir.file("node.key"))[..10];
    let took = out.find(&format!("revocation list v1 from {root}\n"));
    let named = out.find("[x] revocation list v1 names this device\n");
    assert!(
        matches!((took, named), (Some(took), Some(named)) if took < named),
        "{out}"
    );
    assert!(
        err.contains(
            "this device is revoked: the revocation list of its person names it. \
             It does not connect to the devices of the person any more."
        ),
        "{err}"
    );

    let devices = run(&["devices"]);
    assert!(devices.status.success(), "{}", stderr(&devices));
    let table = stdout(&devices);
    let line = table
        .lines()
        .find(|line| line.starts_with("phone "))
        .unwrap();
    assert!(
        line.contains(&phone[..10]) && line.ends_with("revoked"),
        "{table}"
    );
    assert!(stderr(&devices).is_empty(), "{}", stderr(&devices));
}

#[cfg(feature = "relay")]
#[test]
fn after_a_rotation_a_listening_device_takes_its_new_proof_from_the_root_machine_and_dials_it() {
    let home = Home::with_a_phone("rotated-listener");
    let listen = home.listening_phone();
    let root = node_id(&home.dir.file("node.key"));
    let old_proof = std::fs::read(home.dir.file("phone.proof")).unwrap();
    let run = |args: &[&str]| {
        home.root()
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let rotated = run(&["root", "rotate", "--yes"]);
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    assert_eq!(
        stdout(&rotated),
        "Rotated to root key number 1. 2 devices got a new certificate.\n"
    );
    assert_eq!(
        std::fs::read(home.dir.file("phone.proof")).unwrap(),
        old_proof
    );

    let devices = run(&["devices"]);
    assert!(devices.status.success(), "{}", stderr(&devices));
    let table = stdout(&devices);
    let line = table
        .lines()
        .find(|line| line.starts_with("phone "))
        .unwrap();
    assert!(line.contains(" yes "), "{table}");
    listen.until("the phone has its new proof", |out, _| {
        out.contains(&format!(
            "[^] this device caught up from {}: it now has its proof of root key number 1",
            &root[..10]
        ))
    });
    assert_ne!(
        std::fs::read(home.dir.file("phone.proof")).unwrap(),
        old_proof
    );
    drop(listen);

    home.serve
        .until("the node of the relay has its new proof", |out, _| {
            out.contains("proof of root key number 1 from file")
                && out.matches(PAUSED).count() == out.matches(RESUMED).count()
        });
    let dial = home
        .phone()
        .args(["dial", &root, "--count", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        dial.status.success(),
        "{}\n{}",
        stdout(&dial),
        stderr(&dial)
    );
    assert!(stdout(&dial).contains("connected in"), "{}", stdout(&dial));
    assert!(!stdout(&dial).contains("caught up"), "{}", stdout(&dial));

    let devices = run(&["devices"]);
    assert!(devices.status.success(), "{}", stderr(&devices));
    let table = stdout(&devices);
    let line = table
        .lines()
        .find(|line| line.starts_with("phone "))
        .unwrap();
    assert_eq!(line.split_whitespace().nth(4), Some("no"), "{table}");
}

#[cfg(feature = "relay")]
const HELP_QUESTION: &str = "Do the 6 digits match the new machine?";

#[cfg(feature = "relay")]
#[test]
fn a_new_machine_recovers_the_identity_with_the_phrase_through_a_device_and_then_rotates() {
    let mut home = Home::with_a_phone("recover-phrase");
    let person = home.person(home.root());
    home.serve.stop();
    let (mut help, invite) = home.helping("phone");

    let mut recover = home.new_machine();
    recover.args(["root", "recover", &invite, "--keep-all", "--name", "laptop"]);
    let mut recover = Running::start(recover);
    recover.end_input();
    help.until("the phone asks about the new machine", |_, err| {
        err.contains(HELP_QUESTION)
    });
    help.say("yes\n");

    assert_eq!(recover.ended(), Some(0), "{}", recover.err());
    assert_eq!(help.ended(), Some(0), "{}", help.err());
    let (out, err) = (recover.out(), recover.err());
    assert!(!out.contains(&invite) && !out.contains(PHRASE), "{out}");
    for line in [
        "helped: root key number 0, no recovery share.\n",
        "root key number : 1\n",
        "NAME   ID          ROLE\nphone  ",
        "certificates    : 2\n",
        "The identity stays in phrase mode with the same phrase.\n",
        "This machine now holds the root key and is a device of yours.\n",
    ] {
        assert!(err.contains(line), "{line}\n{err}");
    }
    assert!(!err.contains(&invite) && !err.contains(PHRASE), "{err}");
    assert!(
        help.err()
            .contains("This device gave its help. Finish the recovery on the new machine."),
        "{}",
        help.err()
    );
    assert_eq!(home.person(home.new_machine()), person);
    assert!(home.dir.file("new.proof").exists());

    let rotated = home
        .new_machine()
        .args(["root", "rotate", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(rotated.status.success(), "{}", stderr(&rotated));
    assert_eq!(
        stdout(&rotated),
        "Rotated to root key number 2. 2 devices got a new certificate.\n"
    );
}

#[cfg(feature = "relay")]
#[test]
fn a_new_machine_recovers_a_quorum_identity_with_the_shares_of_two_devices() {
    let mut home = Home::with_a_phone("recover-quorum");
    home.pair("tablet");
    let person = home.person(home.root());
    let listeners = [home.listening("phone"), home.listening("tablet")];

    let start = home
        .root()
        .args(["root", "quorum", "start", "--threshold", "3", "--yes"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(start.status.success(), "{}", stderr(&start));
    let out = stdout(&start);
    assert!(
        out.contains(
            "The identity is in quorum mode: any 3 of your recovery phrase and 2 devices restore the next root key."
        ),
        "{out}"
    );
    assert!(
        stderr(&start).contains("2 of 2 devices have their new share."),
        "{}",
        stderr(&start)
    );
    drop(listeners);
    home.serve.stop();

    let (mut phone, first) = home.helping("phone");
    let (mut tablet, second) = home.helping("tablet");
    let mut recover = home.new_machine();
    recover.args([
        "root",
        "recover",
        &first,
        &second,
        "--keep-all",
        "--name",
        "laptop",
    ]);
    let mut recover = Running::start(recover);
    recover.end_input();
    phone.until("the phone asks about the new machine", |_, err| {
        err.contains(HELP_QUESTION)
    });
    phone.say("yes\n");
    tablet.until("the tablet asks about the new machine", |_, err| {
        err.contains(HELP_QUESTION)
    });
    tablet.say("yes\n");

    assert_eq!(recover.ended(), Some(0), "{}", recover.err());
    assert_eq!(phone.ended(), Some(0), "{}", phone.err());
    assert_eq!(tablet.ended(), Some(0), "{}", tablet.err());
    let err = recover.err();
    assert_eq!(
        err.matches("helped: root key number 1, with its recovery share.\n")
            .count(),
        2,
        "{err}"
    );
    for line in [
        "root key number : 2\n",
        "certificates    : 4\n",
        "The identity stays in quorum mode with the same phrase.",
    ] {
        assert!(err.contains(line), "{line}\n{err}");
    }
    for secret in [first.as_str(), second.as_str(), PHRASE] {
        assert!(!err.contains(secret), "{err}");
    }
    assert_eq!(home.person(home.new_machine()), person);
}

#[cfg(feature = "relay")]
#[test]
fn a_device_with_an_issued_proof_and_the_imported_relay_files_listens_and_the_root_machine_dials_it()
 {
    let home = Home::with_a_phone("issued-device");
    let tablet = node_id(&home.dir.file("tablet.key"));
    let run = |mut command: Command, args: &[&str]| {
        let output = command.args(args).stdin(Stdio::null()).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        stdout(&output)
    };

    let proof = run(
        home.root(),
        &["device", "issue", "--node", &tablet, "--name", "tablet"],
    );
    run(home.device("tablet"), &["device", "install", proof.trim()]);
    let record = home.dir.file("relay.record");
    let record = record.to_str().unwrap();
    run(home.root(), &["relay", "record", record]);
    let list = home.dir.file("root").join("relays.list");
    let imported = run(
        home.device("tablet"),
        &["relay", "import", list.to_str().unwrap(), record],
    );
    assert!(
        imported.contains("relay list: version 1, 1 relay"),
        "{imported}"
    );
    assert!(!home.dir.file("tablet.services").exists());

    let listen = home.listening("tablet");
    let dial = run(home.root(), &["dial", &tablet, "--count", "1"]);
    assert!(dial.contains("connected in"), "{dial}");
    listen.until("the tablet sees the root machine", |out, _| {
        out.contains(&node_id(&home.dir.file("node.key"))[..10])
    });
}

#[cfg(windows)]
const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

fn refused_with_an_open_pipe(mut command: Command) -> String {
    command.stdin(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NEW_CONSOLE);
    }
    let started = Instant::now();
    let mut running = Running::start(command);
    assert_eq!(running.ended(), Some(1), "{}", running.err());
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(running.out().is_empty(), "{}", running.out());
    running.err()
}

#[test]
fn a_command_that_needs_the_root_passphrase_refuses_at_once_when_standard_input_is_a_pipe() {
    let dir = TempDir::new("pipe-root-passphrase");
    person(&dir);
    let mut rotate = net_env(&dir.file("node.key"), &dir.file("root"));
    rotate
        .env_remove("NET_ROOT_PASSPHRASE")
        .args(["root", "rotate", "--yes"]);

    assert_eq!(
        refused_with_an_open_pipe(rotate),
        "Error: no terminal to ask for the passphrase. \
         Set `NET_ROOT_PASSPHRASE` or run in a terminal.\n"
    );
}

#[test]
fn a_command_that_needs_the_backup_passphrase_refuses_at_once_when_standard_input_is_a_pipe() {
    let dir = TempDir::new("pipe-backup-passphrase");
    person(&dir);
    let file = dir.file("identity.backup");
    let mut export = net_env(&dir.file("node.key"), &dir.file("root"));
    export
        .env_remove("NET_BACKUP_PASSPHRASE")
        .args(["root", "export", "--out"])
        .arg(&file);

    assert_eq!(
        refused_with_an_open_pipe(export),
        "Error: no terminal to ask for the passphrase of the backup. \
         Set `NET_BACKUP_PASSPHRASE` or run in a terminal.\n"
    );
    assert!(!file.exists());
}

#[test]
fn a_command_that_needs_the_recovery_phrase_refuses_at_once_when_standard_input_is_a_pipe() {
    let dir = TempDir::new("pipe-recovery-phrase");
    person(&dir);
    let mut rotate = net_env(&dir.file("node.key"), &dir.file("root"));
    rotate
        .env_remove("NET_RECOVERY_PHRASE")
        .args(["root", "rotate", "--yes"]);

    let err = refused_with_an_open_pipe(rotate);
    assert!(
        err.ends_with(
            "Error: the recovery phrase is needed, and standard input is not a terminal. \
             Nothing was changed. Set NET_RECOVERY_PHRASE to give the phrase without a terminal.\n"
        ),
        "{err}"
    );
}
