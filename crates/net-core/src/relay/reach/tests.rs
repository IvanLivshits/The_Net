use std::net::{IpAddr, SocketAddr, SocketAddrV4};

use super::{
    AddressSource, Found, OwnV6, RelayListsStatus, RelayNote, RelayReach, RelayStatus, Seen,
    Served, SharedStatus, find, find_with, is_outside, running_file, seen_file, sees_from_outside,
    stable_v6, status_file,
};
use crate::{
    error::Error, fs::testing::TempDir, id::NodeId, relay::testing::relay_key, running::Marker,
};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn v4(text: &str) -> SocketAddrV4 {
    text.parse().unwrap()
}

fn node(seed: u8) -> NodeId {
    NodeId::new(iroh::SecretKey::from_bytes(&[seed; 32]).public())
}

#[test]
fn private_carrier_and_local_addresses_are_not_outside() {
    for inside in [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.139",
        "127.0.0.1",
        "169.254.3.4",
        "0.0.0.0",
        "255.255.255.255",
        "224.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "::1",
        "::",
        "fe80::1",
        "fd12:3456::1",
        "fc00::1",
        "ff02::1",
    ] {
        assert!(!is_outside(ip(inside)), "{inside}");
    }
    for outside in [
        "203.0.113.7",
        "100.63.255.255",
        "100.128.0.1",
        "8.8.8.8",
        "172.32.0.1",
        "2001:db8::1",
        "2a00:1450::5",
    ] {
        assert!(is_outside(ip(outside)), "{outside}");
    }
}

#[test]
fn a_device_confirms_a_relay_only_from_another_network() {
    let relay = at("203.0.113.7:7842");

    assert!(sees_from_outside(relay, &[ip("198.51.100.4")]));
    assert!(sees_from_outside(
        relay,
        &[ip("192.168.1.20"), ip("198.51.100.4"), ip("2001:db8::9")]
    ));

    assert!(!sees_from_outside(relay, &[]));
    assert!(!sees_from_outside(relay, &[ip("192.168.1.20")]));
    assert!(!sees_from_outside(relay, &[ip("100.64.3.3")]));
    assert!(!sees_from_outside(relay, &[ip("203.0.113.7")]));
    assert!(!sees_from_outside(
        relay,
        &[ip("198.51.100.4"), ip("203.0.113.7")]
    ));
    assert!(!sees_from_outside(
        at("192.168.1.139:7842"),
        &[ip("198.51.100.4")]
    ));

    let relay6 = at("[2001:db8:1:2::7]:7842");
    assert!(sees_from_outside(relay6, &[ip("2001:db8:1:3::9")]));
    assert!(!sees_from_outside(relay6, &[ip("2001:db8:1:2:aaaa::9")]));
    assert!(sees_from_outside(relay6, &[ip("198.51.100.4")]));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of cases over the same addresses: each case is a whole expected result of several lines"
)]
fn an_ipv6_address_of_the_machine_is_added_and_the_notes_say_its_limits() {
    let home = Some(ip("192.168.1.139"));
    let mapped = Some(v4("203.0.113.7:40001"));
    let v6 = |stable| {
        Some(OwnV6 {
            ip: "2001:db8:1:2::7".parse().unwrap(),
            stable,
        })
    };
    let look = |given: &[&str], routed, mapped, own, served| {
        let given: Vec<SocketAddr> = given.iter().map(|text| at(text)).collect();
        let found = find_with(&given, routed, mapped, 7842, own, served);
        let texts: Vec<String> = found.addresses.iter().map(ToString::to_string).collect();
        (texts, found.source, found.notes)
    };
    let (router, interface, person) = (
        Some(AddressSource::Router),
        Some(AddressSource::Interface),
        Some(AddressSource::Person),
    );
    let own = "[2001:db8:1:2::7]:7842".to_string();
    let local = "192.168.1.139:7842".to_string();

    assert_eq!(
        look(&[], home, mapped, v6(true), Served::BOTH),
        (
            vec!["203.0.113.7:40001".to_string(), local.clone(), own.clone()],
            router,
            vec![]
        )
    );
    assert_eq!(
        look(&[], home, None, v6(true), Served::BOTH),
        (
            vec![local.clone(), own.clone()],
            interface,
            vec![RelayNote::Ipv6Only]
        )
    );
    assert_eq!(
        look(&[], home, None, v6(false), Served::BOTH),
        (
            vec![local.clone(), own.clone()],
            interface,
            vec![RelayNote::Ipv6MayChange, RelayNote::Ipv6Only]
        )
    );
    assert_eq!(
        look(&[], None, None, v6(true), Served::BOTH),
        (vec![own.clone()], interface, vec![RelayNote::Ipv6Only])
    );
    assert_eq!(
        look(&[], home, None, v6(true), Served::V4),
        (vec![local.clone()], None, vec![RelayNote::Ipv6NotServed])
    );
    assert_eq!(
        look(&[], home, None, None, Served::V4),
        (vec![local.clone()], None, vec![])
    );
    let private = Some(OwnV6 {
        ip: "fd00::7".parse().unwrap(),
        stable: true,
    });
    assert_eq!(
        look(&[], home, None, private, Served::BOTH),
        (vec![local.clone()], None, vec![])
    );

    let given = ["[2001:db8:9::1]:443", "198.51.100.1:443"];
    assert_eq!(
        look(&given, home, mapped, v6(false), Served::BOTH),
        (
            vec![
                "[2001:db8:9::1]:443".to_string(),
                "198.51.100.1:443".to_string(),
                local.clone()
            ],
            person,
            vec![]
        )
    );
    let only_v6 = Served {
        v4: false,
        v6: true,
    };
    assert_eq!(
        look(&given, home, mapped, None, only_v6),
        (
            vec!["[2001:db8:9::1]:443".to_string()],
            person,
            vec![RelayNote::Ipv4NotServed, RelayNote::Ipv6Only]
        )
    );
    assert_eq!(
        look(&given[..1], None, None, None, Served::BOTH),
        (
            vec!["[2001:db8:9::1]:443".to_string()],
            person,
            vec![RelayNote::Ipv6Only]
        )
    );
    assert_eq!(
        look(&given, home, None, None, Served::V4),
        (
            vec!["198.51.100.1:443".to_string(), local],
            person,
            vec![RelayNote::Ipv6NotServed]
        )
    );
    for note in [
        RelayNote::Ipv6Only,
        RelayNote::Ipv6MayChange,
        RelayNote::Ipv4NotServed,
        RelayNote::Ipv6NotServed,
    ] {
        let text = note.explain();
        assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));
        assert!(
            !text.contains("router") && !text.contains("port is open"),
            "{text}"
        );
        assert_eq!(RelayNote::of(note.word()), Some(note));
    }
    assert_eq!(RelayNote::of("other"), None);
}

#[test]
fn the_stable_ipv6_address_of_the_routed_interface_is_picked_from_the_table() {
    let table = "\
fe80000000000000ed91fe102bd9121a 03 40 20 80   wlp7s0
00000000000000000000000000000001 01 80 10 80       lo
2a0c5a85d500d900d17e2f65d1613700 03 40 00 01   wlp7s0
20010db8000000000000000000000099 04 40 00 80     eth1
2a0c5a85d500d90075d72c17663915e0 03 40 00 80   wlp7s0
a line that is not a row
";
    let temporary: std::net::Ipv6Addr = "2a0c:5a85:d500:d900:d17e:2f65:d161:3700".parse().unwrap();
    let stable: std::net::Ipv6Addr = "2a0c:5a85:d500:d900:75d7:2c17:6639:15e0".parse().unwrap();
    assert_eq!(stable_v6(table, temporary), Some(stable));
    assert_eq!(stable_v6(table, stable), Some(stable));

    let only_temporary = "2a0c5a85d500d900d17e2f65d1613700 03 40 00 01   wlp7s0\n";
    assert_eq!(stable_v6(only_temporary, temporary), None);
    let not_ready = "\
2a0c5a85d500d900d17e2f65d1613700 03 40 00 01   wlp7s0
2a0c5a85d500d90075d72c17663915e0 03 40 00 a0   wlp7s0
2a0c5a85d500d90075d72c17663915e1 03 40 00 c0   wlp7s0
fd00000000000000000000000000abcd 03 40 00 80   wlp7s0
";
    assert_eq!(stable_v6(not_ready, temporary), None);
    assert_eq!(stable_v6(table, "2001:db8::1".parse().unwrap()), None);
    assert_eq!(stable_v6("", temporary), None);
}

#[test]
fn the_addresses_of_a_relay_come_from_the_person_the_interface_or_the_router() {
    let home = Some(ip("192.168.1.139"));
    let mapped = Some(v4("203.0.113.7:40001"));
    let found = |addresses: &[&str], source| Found {
        addresses: addresses.iter().map(|text| at(text)).collect(),
        source,
        notes: Vec::new(),
    };

    assert_eq!(
        find(&[], home, mapped, 7842),
        found(
            &["203.0.113.7:40001", "192.168.1.139:7842"],
            Some(AddressSource::Router)
        )
    );
    assert_eq!(
        find(&[], home, None, 7842),
        found(&["192.168.1.139:7842"], None)
    );
    for not_outside in ["100.64.1.1:40001", "192.168.0.1:40001", "10.0.0.1:1"] {
        assert_eq!(
            find(&[], home, Some(v4(not_outside)), 7842),
            found(&["192.168.1.139:7842"], None),
            "{not_outside}"
        );
    }
    assert_eq!(find(&[], None, None, 7842), found(&[], None));
    assert_eq!(
        find(&[], Some(ip("100.64.1.5")), None, 7842),
        found(&[], None)
    );

    assert_eq!(
        find(&[], Some(ip("203.0.113.9")), mapped, 443),
        found(&["203.0.113.9:443"], Some(AddressSource::Interface))
    );

    let person = Some(AddressSource::Person);
    assert_eq!(
        find(&[at("198.51.100.1:443")], home, mapped, 7842),
        found(&["198.51.100.1:443", "192.168.1.139:7842"], person)
    );
    assert_eq!(
        find(
            &[at("198.51.100.1:443"), at("198.51.100.1:443")],
            None,
            None,
            7842
        ),
        found(&["198.51.100.1:443"], person)
    );
    assert_eq!(
        find(
            &[at("198.51.100.1:443"), at("192.168.1.50:7842")],
            home,
            None,
            7842
        ),
        found(&["198.51.100.1:443", "192.168.1.50:7842"], person)
    );
    let four = [
        "198.51.100.1:1",
        "198.51.100.1:2",
        "198.51.100.1:3",
        "198.51.100.1:4",
    ];
    let given: Vec<SocketAddr> = four.iter().map(|text| at(text)).collect();
    assert_eq!(find(&given, home, None, 7842), found(&four, person));
}

#[test]
fn each_state_has_its_own_sentence_that_names_no_command() {
    let states = [
        RelayReach::NotReachable,
        RelayReach::NotTested {
            source: AddressSource::Router,
        },
        RelayReach::NotTested {
            source: AddressSource::Interface,
        },
        RelayReach::NotTested {
            source: AddressSource::Person,
        },
        RelayReach::Confirmed { by: node(1), at: 5 },
    ];
    let texts: std::collections::HashSet<&str> = states.iter().map(RelayReach::explain).collect();

    assert_eq!(texts.len(), states.len());
    for text in texts.into_iter().chain([
        RelayStatus::NO_DIRECT_HINT,
        RelayStatus::NOT_RUNNING,
        RelayStatus::NO_ADDRESS,
    ]) {
        assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));
    }
    assert_eq!(
        RelayReach::NotReachable.explain(),
        "This relay works only for devices on this network: no one outside your network can reach it."
    );
    assert_eq!(
        states[1].explain(),
        "A port is open on your router. This is not tested from outside."
    );
    assert!(
        states[2]
            .explain()
            .ends_with("This is not tested from outside.")
    );
    assert_eq!(
        states[3].explain(),
        "The relay uses the addresses that you gave. They are not tested yet: \
             a device of yours confirms them when it connects from another network."
    );
}

#[test]
fn a_relay_without_the_root_keys_says_how_its_lists_come_and_keeps_them_in_its_status() {
    let lists = RelayListsStatus {
        admitted_version: 3,
        admitted_signed_at: 1_700_000_000,
        devices: 2,
        revoked_version: 1,
        revoked: 1,
        taken_at: 1_700_000_500,
        relays_version: 2,
    };
    let text = RelayStatus::LISTS_LAG;
    assert!(
        text.contains("revoked") && text.contains("while that machine is online, or from a file")
    );
    assert!(text.ends_with('.') && !text.contains("net ") && !text.contains('`'));

    let dir = TempDir::new("reach-status-lists");
    let base = dir.file("node.guest");
    only_lists(&base, lists);
}

fn only_lists(base: &std::path::Path, lists: RelayListsStatus) {
    let mut stored = status(RelayReach::NotTested {
        source: AddressSource::Person,
    });
    stored.lists = Some(lists);
    stored.notes = vec![RelayNote::Ipv6MayChange, RelayNote::Ipv6Only];
    stored.store(base).unwrap();
    assert_eq!(RelayStatus::load(base).unwrap(), Some(stored.clone()));

    let text = stored.to_text();
    assert!(
        text.contains("lists: 3 1700000000 2 1 1 1700000500 2\n"),
        "{text}"
    );
    assert!(
        text.contains("notes: ipv6-may-change ipv6-only\n"),
        "{text}"
    );
    let older = text.replace(" 1700000500 2\n", " 1700000500\n");
    let lists = RelayStatus::from_text(&older).unwrap().lists.unwrap();
    assert_eq!((lists.taken_at, lists.relays_version), (1_700_000_500, 0));
    assert!(RelayStatus::from_text(&text.replace("ipv6-only", "ipv7-only")).is_none());
}

fn status(reach: RelayReach) -> RelayStatus {
    RelayStatus {
        key: relay_key(7),
        port: 7842,
        udp_port: 7842,
        addresses: vec![at("203.0.113.7:40001"), at("192.168.1.139:7842")],
        reach,
        direct_hint: false,
        running: false,
        lists: None,
        notes: Vec::new(),
        shared: None,
    }
}

#[test]
fn the_status_of_a_shared_relay_has_one_more_line_with_its_clients_and_its_bytes_are_pinned() {
    let dir = TempDir::new("reach-shared");
    let base = dir.file("node.guest");
    let mut written = status(RelayReach::NotTested {
        source: AddressSource::Person,
    });
    written.addresses = vec![at("203.0.113.7:7842")];
    let plain = written.clone();
    written.shared = Some(SharedStatus {
        connected: 3,
        places: 256,
    });

    written.store(&base).unwrap();

    let text = std::fs::read_to_string(status_file(&base)).unwrap();
    assert_eq!(
        text,
        format!(
            "thenet-relay-status v1\nrelay: {}\nport: 7842\nudp-port: 7842\ndirect-hint: no\n\
             state: not-tested person\nshared: 3 256\naddress: 203.0.113.7:7842\n",
            relay_key(7)
        )
    );
    assert_eq!(RelayStatus::load(&base).unwrap(), Some(written.clone()));
    assert_eq!(text.replace("shared: 3 256\n", ""), plain.to_text());
    for damaged in [
        "shared: 3",
        "shared: 3 256 1",
        "shared: x 256",
        "shared: -1 256",
    ] {
        std::fs::write(status_file(&base), text.replace("shared: 3 256", damaged)).unwrap();
        assert!(
            matches!(
                RelayStatus::load(&base),
                Err(Error::InvalidRelayStatus { .. })
            ),
            "{damaged}"
        );
    }
}

#[test]
fn a_shared_relay_says_whom_it_serves_and_nothing_of_a_device_of_its_owner() {
    let mut status = status(RelayReach::NotTested {
        source: AddressSource::Person,
    });
    assert!(status.explain_reach().contains("a device of yours"));

    status.shared = Some(SharedStatus {
        connected: 1,
        places: 256,
    });

    assert_eq!(status.explain_reach(), SharedStatus::NOT_TESTED);
    assert_eq!(
        status.shared.unwrap().explain(),
        "1 of 256 node key is connected now."
    );
    let two = SharedStatus {
        connected: 2,
        places: 256,
    };
    assert_eq!(two.explain(), "2 of 256 node keys are connected now.");
    for text in [SharedStatus::SERVES, SharedStatus::NOT_TESTED] {
        assert!(
            !text.contains("of yours") && !text.contains("your devices"),
            "{text}"
        );
    }
    status.reach = RelayReach::NotReachable;
    assert_eq!(status.explain_reach(), RelayReach::NotReachable.explain());
}

#[test]
fn the_status_file_keeps_each_state_and_tells_if_a_relay_runs() {
    let dir = TempDir::new("reach-status");
    let base = dir.file("node.guest");
    assert_eq!(status_file(&base), dir.file("node.relay-status"));
    assert_eq!(running_file(&base), dir.file("node.relay-running"));
    assert_eq!(seen_file(&base), dir.file("node.relay-seen"));
    assert_eq!(RelayStatus::load(&base).unwrap(), None);

    for reach in [
        RelayReach::NotReachable,
        RelayReach::NotTested {
            source: AddressSource::Router,
        },
        RelayReach::NotTested {
            source: AddressSource::Interface,
        },
        RelayReach::NotTested {
            source: AddressSource::Person,
        },
        RelayReach::Confirmed {
            by: node(3),
            at: 1_800_000_000,
        },
    ] {
        let written = status(reach);
        written.store(&base).unwrap();
        assert_eq!(RelayStatus::load(&base).unwrap(), Some(written));
    }
    let mut bare = status(RelayReach::NotReachable);
    bare.addresses.clear();
    bare.direct_hint = true;
    bare.store(&base).unwrap();
    assert_eq!(RelayStatus::load(&base).unwrap(), Some(bare.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(status_file(&base))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let marker = Marker::place(&running_file(&base)).unwrap();
    assert!(RelayStatus::load(&base).unwrap().unwrap().running);
    drop(marker);
    assert!(!RelayStatus::load(&base).unwrap().unwrap().running);

    let text = std::fs::read_to_string(status_file(&base)).unwrap();
    for damaged in [
        "broken".to_string(),
        text.replace("v1", "v2"),
        text.replace("port: 7842", "port: x"),
        text.replace("state: not-reachable", "state: fine"),
        text.replace("state: not-reachable", "state: not-reachable now"),
        format!("{text}extra: 1\n"),
        text.replace("direct-hint: yes\n", ""),
    ] {
        std::fs::write(status_file(&base), &damaged).unwrap();
        assert!(
            matches!(
                RelayStatus::load(&base),
                Err(Error::InvalidRelayStatus { .. })
            ),
            "{damaged}"
        );
    }
}

#[test]
fn a_report_of_a_device_is_read_once_and_a_damaged_one_is_dropped() {
    let dir = TempDir::new("reach-seen");
    let base = dir.file("node.guest");
    let seen = Seen {
        relay: relay_key(7),
        address: at("203.0.113.7:40001"),
        record: 12,
        by: node(4),
        at: 99,
    };
    assert_eq!(Seen::take(&base), None);

    seen.store(&base).unwrap();
    assert_eq!(Seen::take(&base), Some(seen));
    assert_eq!(Seen::take(&base), None);
    assert!(!seen_file(&base).exists());

    let text = seen.to_text();
    for damaged in [
        "x".to_string(),
        text.replace("record: 12", "record: twelve"),
        format!("{text}more: 1\n"),
        text.replace("by: ", "from: "),
    ] {
        std::fs::write(seen_file(&base), damaged).unwrap();
        assert_eq!(Seen::take(&base), None);
        assert!(!seen_file(&base).exists());
    }
}
