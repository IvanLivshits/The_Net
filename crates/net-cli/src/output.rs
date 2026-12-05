use std::{path::Path, time::Duration};

use net_core::{Error, NetEvent, RootSlot, RootStatus, Route};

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
        Error::RecordExists { path } => {
            let dir = path.parent().unwrap_or(path);
            Some(format!(
                "an identity already exists in {}. Nothing was changed.",
                dir.display()
            ))
        }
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
        _ => None,
    }
}

pub fn export_warning(slot: RootSlot) -> String {
    format!(
        "This is the secret {slot} root key in plain text.\n\
         Anyone who has it controls your identity.\n\
         Keep it off this device and do not send it in a chat or by email."
    )
}

pub fn status_text(status: &RootStatus, dir: &Path) -> String {
    let key: String = status
        .current()
        .to_canonical_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let next = if status.next_on_device() {
        "on this device"
    } else {
        "not on this device"
    };

    format!(
        "person   : {}\n\
         root key : {key}\n\
         next key : {next}\n\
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
    use std::{net::SocketAddr, path::PathBuf, time::Duration};

    use net_core::{Error, NetEvent, NodeId, RootSlot, Route};

    use super::{
        current_route_text, dial_hint, event_line, export_warning, init_notice, ms, ping_line,
        root_refusal, route_text,
    };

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
