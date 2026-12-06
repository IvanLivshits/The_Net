use std::{io, path::Path, time::Duration};

use net_core::{DeviceProof, Error, NetEvent, RootSlot, RootStatus, Route};

use crate::{
    input::{InputError, LIMIT},
    passphrase::{ENV, PassphraseError},
};

const NOT_A_BACKUP: &str = "a line is not a backup string. Nothing was changed.";

pub fn init_notice(dir: &Path) -> String {
    format!(
        "Root keys stored in {}\n\
         The next key (next.key) is your recovery key.\n\
         Anyone who has this directory controls your identity.\n\
         Keep a copy of the next key off this device.",
        dir.display()
    )
}

pub fn root_refusal(error: &Error) -> Option<String> {
    match error {
        Error::RecordExists { path } => Some(identity_exists(path.parent().unwrap_or(path))),
        Error::IncompleteRoot { dir, present } => {
            let file = present.file_name().unwrap_or(present.as_os_str());
            Some(format!(
                "{dir} holds an unfinished identity: {file} is present, inception.record is missing.\n\
                 Nothing was changed. If an earlier `net root init` was interrupted, remove {dir} and run it again.",
                dir = dir.display(),
                file = Path::new(file).display(),
            ))
        }
        Error::NoRoot { dir } => Some(format!(
            "no identity in {}. Create one with `net root init`.",
            dir.display()
        )),
        Error::RootMismatch { path } => {
            let dir = path.parent().unwrap_or(path);
            let file = path.file_name().unwrap_or(path.as_os_str());
            Some(format!(
                "{file} does not belong to the identity in {dir}.",
                file = Path::new(file).display(),
                dir = dir.display(),
            ))
        }
        Error::NextNotOnDevice { dir } => Some(format!(
            "the next key is not on this device ({}). Nothing to export.",
            dir.display()
        )),
        Error::WrongRootSlot { .. } => {
            Some("the first line must be the current key and the second the next key.".to_string())
        }
        Error::BackupChecksum => {
            Some("a backup string has a mistyped character. Nothing was changed.".to_string())
        }
        Error::InvalidBackup => Some(NOT_A_BACKUP.to_string()),
        Error::PersonMismatch { expected, found } => Some(format!(
            "these keys belong to {found}, not to {expected}. Nothing was changed."
        )),
        Error::WeakPassphrase { min } => Some(format!(
            "the passphrase must have at least {min} characters. Nothing was written."
        )),
        Error::WrongPassphrase => Some("wrong passphrase.".to_string()),
        _ => None,
    }
}

pub fn passphrase_refusal(error: &PassphraseError) -> String {
    match error {
        PassphraseError::Mismatch => "the two passphrases differ. Nothing was written.".to_string(),
        PassphraseError::NotText => format!("`{ENV}` is not valid text."),
        PassphraseError::NoTerminal => {
            format!("no terminal to ask for the passphrase. Set `{ENV}` or run in a terminal.")
        }
    }
}

pub fn identity_exists(dir: &Path) -> String {
    format!(
        "an identity already exists in {}. Nothing was changed.",
        dir.display()
    )
}

pub fn input_refusal(error: &InputError) -> String {
    match error {
        InputError::TooFew => "expected two backup strings: current, then next.".to_string(),
        InputError::TooLong => format!("the input is longer than {LIMIT} bytes."),
        InputError::NotText => NOT_A_BACKUP.to_string(),
        InputError::Read(source) => format!("reading the input: {source}"),
    }
}

pub fn import_prompt(slot: RootSlot) -> String {
    format!(
        "Paste the backup string of the {slot} root key and press Enter. It will be visible on the screen."
    )
}

pub fn import_notice(dir: &Path) -> String {
    format!(
        "Root keys stored in {}\n\
         Anyone who has this directory controls your identity.",
        dir.display()
    )
}

pub fn export_warning(slot: RootSlot) -> String {
    format!(
        "This is the secret {slot} root key in plain text.\n\
         Anyone who has it controls your identity.\n\
         Keep it off this device and do not send it in a chat or by email."
    )
}

pub fn issue_notice(proof: &DeviceProof, out: Option<&Path>) -> String {
    let cert = proof.cert();
    let hint = match out {
        Some(path) => format!(
            "Proof written to {}\n\
             Copy this file to the device. It is public, not a secret.",
            path.display()
        ),
        None => {
            "Copy the line that starts with `tnd_` to the device. It is public, not a secret.\n\
                 The line is long. To get a file, use `--out <FILE>`."
                .to_string()
        }
    };

    format!(
        "person : {}\n\
         device : {}\n\
         role   : {}\n\
         name   : {}\n\
         {hint}",
        cert.person_id(),
        cert.node().short(),
        cert.role(),
        cert.name()
    )
}

pub fn file_exists(path: &Path) -> String {
    format!("{} already exists. Nothing was changed.", path.display())
}

pub fn save_refusal(error: &Error) -> Option<String> {
    match error {
        Error::WriteFile { path, source } if source.kind() == io::ErrorKind::AlreadyExists => {
            Some(file_exists(path))
        }
        _ => None,
    }
}

pub fn status_text(status: &RootStatus, dir: &Path) -> String {
    let algorithm = status.current().algorithm();
    let fingerprint: String = status
        .current()
        .fingerprint()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let next = if status.next_on_device() {
        "on this device"
    } else {
        "not on this device"
    };

    let encrypted = if status.encrypted() { "yes" } else { "no" };

    format!(
        "person   : {}\n\
         root key : {algorithm} {fingerprint}\n\
         next key : {next}\n\
         encrypted: {encrypted}\n\
         stored in: {}",
        status.person_id(),
        dir.display()
    )
}

pub fn event_line(event: &NetEvent) -> Option<String> {
    let line = match event {
        NetEvent::Online { relays } if relays.is_empty() => "online".to_string(),
        NetEvent::Online { relays } => {
            let relays: Vec<String> = relays.iter().map(ToString::to_string).collect();
            format!("relay    : {}", relays.join(", "))
        }
        NetEvent::RelayUnreachable => {
            "warning: no relay reachable within 10s. Other nodes cannot find this one by key; \
             try --relay with your own relay."
                .to_string()
        }
        NetEvent::Connected { peer } => format!("[+] {} connected", peer.short()),
        NetEvent::Disconnected { peer } => format!("[-] {} disconnected", peer.short()),
        NetEvent::ConnectionFailed { reason } => format!("connection error: {reason}"),
        NetEvent::StreamFailed { peer, reason } => {
            format!("  [{}] request failed: {reason}", peer.short())
        }
        NetEvent::EventsMissed { missed } => format!("({missed} events missed)"),
        NetEvent::RouteOpened { peer, route } => {
            format!("  [{}] path opened   {}", peer.short(), route_text(route))
        }
        NetEvent::RouteClosed { peer, route } => {
            format!("  [{}] path closed   {}", peer.short(), route_text(route))
        }
        NetEvent::RouteSelected { peer, route } => {
            format!("  [{}] now using  -> {}", peer.short(), route_text(route))
        }
        NetEvent::RouteEventsMissed { peer, missed } => {
            format!("  [{}] ({missed} path events missed)", peer.short())
        }
        _ => return None,
    };
    Some(line)
}

pub fn route_text(route: &Route) -> String {
    match route {
        Route::Direct(addr) => format!("DIRECT {addr}"),
        Route::Relay(url) => format!("RELAY {url}"),
        Route::Other(text) => text.clone(),
        _ => "unknown".to_string(),
    }
}

pub fn dial_hint(error: &Error) -> Option<&'static str> {
    match error {
        Error::ConnectTimeout => Some("hint: is the other node running `net listen`?"),
        _ => None,
    }
}

pub fn current_route_text(route: Option<&Route>) -> String {
    route.map_or_else(|| "unknown".to_string(), route_text)
}

pub fn ping_line(seq: u32, rtt: Duration, route: Option<&Route>) -> String {
    format!(
        "ping {seq:>3}  rtt {:>6.1} ms  via {}",
        ms(rtt),
        current_route_text(route)
    )
}

pub fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        path::{Path, PathBuf},
        time::Duration,
    };

    use net_core::{
        DeviceActions, DeviceProof, DeviceRole, Error, NetEvent, NodeId, PersonId, RootSlot,
        RootStore, Route,
    };

    use crate::{input::InputError, passphrase::PassphraseError};

    use super::{
        current_route_text, dial_hint, event_line, export_warning, file_exists, identity_exists,
        import_notice, import_prompt, init_notice, input_refusal, issue_notice, ms,
        passphrase_refusal, ping_line, root_refusal, route_text, save_refusal,
    };

    const OLD_PERSON: &str = "tnp_iwsoe3nyr37ijlzp24m6ctayr4w76vnuvm47g7jxkeimpec6sagq";
    const NODE: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    fn proof(name: &str, role: DeviceRole) -> DeviceProof {
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
                .collect()
        };
        let dir = std::env::temp_dir().join(format!(
            "net-cli-output-{}-{name}-{role}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("current.key"),
            hex(&format!("0101{}", "01".repeat(32))),
        )
        .unwrap();
        std::fs::write(
            dir.join("inception.record"),
            hex(
                "010021018a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\
                 01fc42064cb84c9d0e7cd27498ce700ab521c1e4156d5ab8381cfa60169e04e59f",
            ),
        )
        .unwrap();

        let proof = RootStore::new(&dir)
            .issue_device(
                NODE.parse().unwrap(),
                role,
                name.parse().unwrap(),
                1_765_000_000,
                None,
            )
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        proof
    }

    #[test]
    fn the_issue_notice_names_the_person_the_device_the_role_and_the_name() {
        let text = issue_notice(&proof("laptop", DeviceRole::Full), None);

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                format!("person : {OLD_PERSON}").as_str(),
                "device : bf585af6f8",
                "role   : full",
                "name   : laptop",
                "Copy the line that starts with `tnd_` to the device. It is public, not a secret.",
                "The line is long. To get a file, use `--out <FILE>`.",
            ]
        );
    }

    #[test]
    fn the_issue_notice_names_the_file_when_the_proof_is_written_to_one() {
        let limited = DeviceRole::Limited(DeviceActions::none());

        let text = issue_notice(
            &proof("sensor", limited),
            Some(&PathBuf::from("/tmp/sensor.proof")),
        );

        assert_eq!(
            text.lines().skip(2).collect::<Vec<_>>(),
            [
                "role   : limited",
                "name   : sensor",
                "Proof written to /tmp/sensor.proof",
                "Copy this file to the device. It is public, not a secret.",
            ]
        );
        assert!(!text.contains("tnd_"), "{text}");
    }

    #[test]
    fn a_file_that_exists_is_reported_as_unchanged() {
        assert_eq!(
            file_exists(&PathBuf::from("/tmp/laptop.proof")),
            "/tmp/laptop.proof already exists. Nothing was changed."
        );
    }

    #[test]
    fn only_a_write_that_found_a_file_in_the_way_has_a_special_text() {
        let write = |kind: std::io::ErrorKind| Error::WriteFile {
            path: PathBuf::from("/tmp/laptop.proof"),
            source: std::io::Error::new(kind, "an error with the words already exists"),
        };

        assert_eq!(
            save_refusal(&write(std::io::ErrorKind::AlreadyExists)).unwrap(),
            "/tmp/laptop.proof already exists. Nothing was changed."
        );
        assert_eq!(save_refusal(&write(std::io::ErrorKind::NotFound)), None);
        assert_eq!(
            save_refusal(&write(std::io::ErrorKind::PermissionDenied)),
            None
        );
        assert_eq!(save_refusal(&Error::EchoMismatch), None);
    }

    #[test]
    fn the_init_notice_names_the_directory_and_the_recovery_key() {
        let text = init_notice(&PathBuf::from("/home/u/.thenet/root"));

        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [
                "Root keys stored in /home/u/.thenet/root",
                "The next key (next.key) is your recovery key.",
                "Anyone who has this directory controls your identity.",
                "Keep a copy of the next key off this device.",
            ]
        );
    }

    #[test]
    fn a_complete_identity_is_reported_without_advice_to_remove_it() {
        let error = Error::RecordExists {
            path: PathBuf::from("/r/root/inception.record"),
        };

        let text = root_refusal(&error).unwrap();

        assert_eq!(
            text,
            "an identity already exists in /r/root. Nothing was changed."
        );
        assert!(!text.contains("remove"));
    }

    #[test]
    fn an_unfinished_identity_names_the_file_and_how_to_start_again() {
        let error = Error::IncompleteRoot {
            dir: PathBuf::from("/r/root"),
            present: PathBuf::from("/r/root/next.key"),
        };

        let text = root_refusal(&error).unwrap();

        assert_eq!(
            text,
            "/r/root holds an unfinished identity: next.key is present, inception.record is missing.\n\
             Nothing was changed. If an earlier `net root init` was interrupted, remove /r/root and run it again."
        );
    }

    #[test]
    fn a_missing_identity_points_to_root_init() {
        let error = Error::NoRoot {
            dir: PathBuf::from("/r/root"),
        };

        assert_eq!(
            root_refusal(&error).unwrap(),
            "no identity in /r/root. Create one with `net root init`."
        );
    }

    #[test]
    fn a_key_of_another_identity_is_named_without_advice_to_remove_it() {
        let error = Error::RootMismatch {
            path: PathBuf::from("/r/root/current.key"),
        };

        let text = root_refusal(&error).unwrap();

        assert_eq!(
            text,
            "current.key does not belong to the identity in /r/root."
        );
        assert!(!text.contains("remove"));
        assert!(!text.contains("delete"));
    }

    #[test]
    fn a_next_key_that_is_not_on_the_device_has_nothing_to_export() {
        let error = Error::NextNotOnDevice {
            dir: PathBuf::from("/r/root"),
        };

        assert_eq!(
            root_refusal(&error).unwrap(),
            "the next key is not on this device (/r/root). Nothing to export."
        );
    }

    #[test]
    fn the_export_warning_names_the_exported_key() {
        assert_eq!(
            export_warning(RootSlot::Current),
            "This is the secret current root key in plain text.\n\
             Anyone who has it controls your identity.\n\
             Keep it off this device and do not send it in a chat or by email."
        );
        assert!(
            export_warning(RootSlot::Next)
                .starts_with("This is the secret next root key in plain text.\n")
        );
    }

    #[test]
    fn refusals_of_import_say_what_is_wrong_with_the_strings() {
        let slot = Error::WrongRootSlot {
            expected: RootSlot::Current,
            found: RootSlot::Next,
        };

        assert_eq!(
            root_refusal(&slot).unwrap(),
            "the first line must be the current key and the second the next key."
        );
        assert_eq!(
            root_refusal(&Error::BackupChecksum).unwrap(),
            "a backup string has a mistyped character. Nothing was changed."
        );
        assert_eq!(
            root_refusal(&Error::InvalidBackup).unwrap(),
            "a line is not a backup string. Nothing was changed."
        );
    }

    #[test]
    fn keys_of_another_person_name_both_persons() {
        let expected: PersonId = "tnp_a6exg5ebngh62jvoiqfixjsjficlu2ncqunv66pa2aca2uwrxvma"
            .parse()
            .unwrap();
        let found: PersonId = "tnp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .parse()
            .unwrap();

        let text = root_refusal(&Error::PersonMismatch { expected, found }).unwrap();

        assert_eq!(
            text,
            "these keys belong to tnp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, \
             not to tnp_a6exg5ebngh62jvoiqfixjsjficlu2ncqunv66pa2aca2uwrxvma. Nothing was changed."
        );
    }

    #[test]
    fn an_existing_identity_names_its_directory() {
        assert_eq!(
            identity_exists(Path::new("/r/root")),
            "an identity already exists in /r/root. Nothing was changed."
        );
    }

    #[test]
    fn refusals_of_the_input_say_what_is_expected() {
        assert_eq!(
            input_refusal(&InputError::TooFew),
            "expected two backup strings: current, then next."
        );
        assert_eq!(
            input_refusal(&InputError::TooLong),
            "the input is longer than 4096 bytes."
        );
        assert_eq!(
            input_refusal(&InputError::NotText),
            "a line is not a backup string. Nothing was changed."
        );
        assert_eq!(
            input_refusal(&InputError::Read(std::io::Error::other("broken"))),
            "reading the input: broken"
        );
    }

    #[test]
    fn the_import_prompt_names_the_key_and_warns_that_it_is_visible() {
        assert_eq!(
            import_prompt(RootSlot::Current),
            "Paste the backup string of the current root key and press Enter. It will be visible on the screen."
        );
        assert!(import_prompt(RootSlot::Next).contains("of the next root key"));
    }

    #[test]
    fn the_import_notice_names_the_directory_and_gives_no_backup_advice() {
        let text = import_notice(Path::new("/r/root"));

        assert_eq!(
            text,
            "Root keys stored in /r/root\nAnyone who has this directory controls your identity."
        );
    }

    #[test]
    fn refusals_of_a_passphrase_say_what_to_do() {
        assert_eq!(
            root_refusal(&Error::WeakPassphrase { min: 10 }).unwrap(),
            "the passphrase must have at least 10 characters. Nothing was written."
        );
        assert_eq!(
            root_refusal(&Error::WrongPassphrase).unwrap(),
            "wrong passphrase."
        );
        assert_eq!(
            passphrase_refusal(&PassphraseError::Mismatch),
            "the two passphrases differ. Nothing was written."
        );
        assert_eq!(
            passphrase_refusal(&PassphraseError::NotText),
            "`NET_ROOT_PASSPHRASE` is not valid text."
        );
        assert_eq!(
            passphrase_refusal(&PassphraseError::NoTerminal),
            "no terminal to ask for the passphrase. Set `NET_ROOT_PASSPHRASE` or run in a terminal."
        );
    }

    #[test]
    fn other_errors_of_init_have_no_special_text() {
        assert_eq!(root_refusal(&Error::EchoMismatch), None);
        assert_eq!(
            root_refusal(&Error::RootKeyExists {
                path: PathBuf::from("/r/root/next.key")
            }),
            None
        );
    }

    const KEY: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    fn peer() -> NodeId {
        KEY.parse().unwrap()
    }

    fn direct() -> Route {
        Route::Direct(SocketAddr::from(([10, 0, 0, 7], 4000)))
    }

    fn line(event: NetEvent) -> String {
        event_line(&event).unwrap()
    }

    fn assert_close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-9, "{actual} != {expected}");
    }

    #[test]
    fn online_lists_the_relays() {
        let event = NetEvent::Online {
            relays: vec![
                "https://a.example".parse().unwrap(),
                "https://b.example".parse().unwrap(),
            ],
        };

        assert_eq!(
            line(event),
            "relay    : https://a.example/, https://b.example/"
        );
    }

    #[test]
    fn online_without_relays_says_only_online() {
        assert_eq!(line(NetEvent::Online { relays: Vec::new() }), "online");
    }

    #[test]
    fn an_unreachable_relay_is_a_warning() {
        assert!(line(NetEvent::RelayUnreachable).starts_with("warning: no relay reachable"));
    }

    #[test]
    fn connects_and_disconnects_name_the_peer_by_its_short_key() {
        assert_eq!(
            line(NetEvent::Connected { peer: peer() }),
            "[+] bf585af6f8 connected"
        );
        assert_eq!(
            line(NetEvent::Disconnected { peer: peer() }),
            "[-] bf585af6f8 disconnected"
        );
    }

    #[test]
    fn a_failed_connection_shows_the_reason() {
        let event = NetEvent::ConnectionFailed {
            reason: "stream failed".into(),
        };

        assert_eq!(line(event), "connection error: stream failed");
    }

    #[test]
    fn a_failed_request_shows_the_peer_and_the_reason() {
        let event = NetEvent::StreamFailed {
            peer: peer(),
            reason: "stream failed".into(),
        };

        assert_eq!(line(event), "  [bf585af6f8] request failed: stream failed");
    }

    #[test]
    fn missed_events_show_how_many() {
        assert_eq!(
            line(NetEvent::EventsMissed { missed: 4 }),
            "(4 events missed)"
        );
    }

    #[test]
    fn only_a_connect_timeout_gets_a_hint() {
        assert_eq!(
            dial_hint(&Error::ConnectTimeout),
            Some("hint: is the other node running `net listen`?")
        );
        assert_eq!(dial_hint(&Error::EchoMismatch), None);
    }

    #[test]
    fn route_changes_show_the_peer_and_the_route() {
        let (peer, route) = (peer(), direct());

        assert_eq!(
            line(NetEvent::RouteOpened {
                peer,
                route: route.clone()
            }),
            "  [bf585af6f8] path opened   DIRECT 10.0.0.7:4000"
        );
        assert_eq!(
            line(NetEvent::RouteClosed {
                peer,
                route: route.clone()
            }),
            "  [bf585af6f8] path closed   DIRECT 10.0.0.7:4000"
        );
        assert_eq!(
            line(NetEvent::RouteSelected { peer, route }),
            "  [bf585af6f8] now using  -> DIRECT 10.0.0.7:4000"
        );
    }

    #[test]
    fn missed_route_events_show_how_many() {
        let event = NetEvent::RouteEventsMissed {
            peer: peer(),
            missed: 3,
        };

        assert_eq!(line(event), "  [bf585af6f8] (3 path events missed)");
    }

    #[test]
    fn route_text_names_the_kind_of_route() {
        assert_eq!(route_text(&direct()), "DIRECT 10.0.0.7:4000");
        assert_eq!(
            route_text(&Route::Relay("https://relay.example".parse().unwrap())),
            "RELAY https://relay.example/"
        );
        assert_eq!(
            route_text(&Route::Other("carrier pigeon".into())),
            "carrier pigeon"
        );
    }

    #[test]
    fn a_missing_route_is_unknown() {
        assert_eq!(current_route_text(None), "unknown");
        assert_eq!(current_route_text(Some(&direct())), "DIRECT 10.0.0.7:4000");
    }

    #[test]
    fn ping_line_shows_number_time_and_route() {
        let text = ping_line(7, Duration::from_micros(12_340), Some(&direct()));

        assert_eq!(text, "ping   7  rtt   12.3 ms  via DIRECT 10.0.0.7:4000");
    }

    #[test]
    fn ms_of_zero_is_zero() {
        assert_close(ms(Duration::ZERO), 0.0);
    }

    #[test]
    fn ms_converts_whole_seconds() {
        assert_close(ms(Duration::from_secs(2)), 2000.0);
    }

    #[test]
    fn ms_keeps_fractions_of_a_millisecond() {
        assert_close(ms(Duration::from_micros(250)), 0.25);
    }
}
