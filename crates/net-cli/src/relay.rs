use std::error::Error as _;

use std::path::Path;

use net_core::{
    AddressRecord, Error, OwnRelays, RelayList, RelayLists, RelayPack, RelayReach, RelayStatus,
};

use crate::devices::date;

pub const NO_PROOF: &str = "no device proof installed, so this device cannot check a relay list. \
     Get one with `net device issue` on the root machine.";
const NOTHING: &str = "Nothing was changed.";

pub fn imported_text(relays: &OwnRelays) -> String {
    let Some(list) = relays.list() else {
        return "relay list: none".to_string();
    };
    let count = match list.keys().len() {
        1 => "1 relay".to_string(),
        count => format!("{count} relays"),
    };
    let mut lines = vec![format!("relay list: version {}, {count}", list.version())];
    for key in list.keys() {
        let record = relays
            .records()
            .iter()
            .find(|record| record.relay() == *key);
        lines.push(match record {
            Some(record) => {
                let addresses: Vec<String> =
                    record.addresses().iter().map(ToString::to_string).collect();
                format!(
                    "relay {key}: {} (record {})",
                    addresses.join(", "),
                    record.seq()
                )
            }
            None => format!("relay {key}: no address yet"),
        });
    }
    lines.join("\n")
}

pub const KEY_MADE: &str = "This machine has a new relay key. It is stored with no passphrase, so keep the machine safe. \
     To make it a relay of yours, run `net relay add` with this key on the machine that holds the root keys.";
pub const NOT_COPIED: &str = "The relay list is in the root directory. This machine has no device proof, so its node has no copy of the list.";
pub const HOW_TO_BRING: &str =
    "Copy the relay list and an address record to this device and run `net relay import`.";

#[cfg(feature = "relay")]
pub const SERVE_NEEDS_ROOT: &str = "This machine does not hold a complete identity, so it cannot run the relay of the root machine.";
#[cfg(feature = "relay")]
pub const SERVE_NEEDS_LISTS: &str = "This machine holds no root keys and no lists of a relay, so its relay would serve no device. \
     If this is the machine of your root keys, create the identity first with `net root init`. \
     If it is only a relay, on the machine with the root keys: `net relay add` with the key that `net relay key` prints here, then `net relay export FILE`. \
     Copy the file to this machine and run `net relay import FILE`, then `net relay serve --address IP:PORT`.";
#[cfg(feature = "relay")]
pub const RELAY_ONLY_WAITING: &str = "The relay serves your devices. This machine runs no node. Stop with Ctrl-C.\n\
     Carry the address record to the machine with the root keys: `net relay record FILE` here, then `net relay import FILE` there.";
pub const NEEDS_ROOT: &str = "This command runs on the machine that holds the root keys.";
pub const NO_RELAY_TO_EXPORT: &str = "the person has no relay, so there is nothing to export. \
     Add the key of the relay first: `net relay add KEY`.";
pub const NO_RELAY_KEY: &str = "this machine has no relay key. Make one with `net relay key`.";
pub const NO_RECORD_YET: &str = "the relay of this machine signed no address record yet. Start it with `net relay serve` first.";
pub const PACK_ALONE: &str =
    "a pack for a relay machine is imported alone: give only that file. Nothing was changed.";
pub const NO_RECORD_TAKEN: &str = "this device took no record: its relay list does not name the relay, or it already holds this record or a newer one. Nothing was changed.";
pub const AFTER_A_CHANGE: &str = "The lists come while a command that stays online runs on the machine with the root keys, for example `net listen`. \
     Without it: `net relay export` there and `net relay import` here.";

fn devices(count: usize) -> String {
    match count {
        1 => "1 device".to_string(),
        count => format!("{count} devices"),
    }
}

pub fn pack_made_text(pack: &RelayPack, file: &Path) -> String {
    let admitted = pack.admitted();
    let revoked = match pack.revoked() {
        Some(list) => format!(
            "revoked  : version {}, {}",
            list.version(),
            devices(list.nodes().len())
        ),
        None => "revoked  : none".to_string(),
    };
    format!(
        "admitted : version {}, {}\n{revoked}\nwritten to {}\n\
         Copy the file to the relay machine and run `net relay import` there. It holds no secret.",
        admitted.version(),
        devices(admitted.nodes().len()),
        file.display()
    )
}

pub fn pack_taken_text(lists: &RelayLists) -> String {
    let admitted = lists.admitted();
    let revoked = match lists.revoked() {
        Some(list) => format!(
            "revoked  : version {}, {}",
            list.version(),
            devices(list.nodes().len())
        ),
        None => "revoked  : none".to_string(),
    };
    format!(
        "person   : {}\nadmitted : version {}, signed {}\n{revoked}\nserves   : {}",
        lists.person_id(),
        admitted.version(),
        date(admitted.signed_at()),
        devices(lists.members().len())
    )
}

pub fn record_written_text(record: &AddressRecord, file: &Path) -> String {
    let addresses: Vec<String> = record.addresses().iter().map(ToString::to_string).collect();
    format!(
        "record {} of the relay {}: {}\nwritten to {}\n\
         Copy the file to the machine with the root keys and run `net relay import` there.",
        record.seq(),
        record.relay(),
        addresses.join(", "),
        file.display()
    )
}
#[cfg(feature = "relay")]
pub const NO_ADDRESS: &str =
    "Give the address that the devices reach this machine at: `net relay serve --address IP:PORT`.";
#[cfg(feature = "relay")]
pub const MAX_ADDRESSES: usize = 4;

#[cfg(feature = "relay")]
pub fn mapping_is_off_for_a_test() -> bool {
    cfg!(debug_assertions) && std::env::var_os("NET_TEST_NO_PORT_MAPPING").is_some()
}
#[cfg(feature = "relay")]
pub const TOO_MANY_ADDRESSES: &str = "a relay has at most 4 addresses. Nothing was changed.";
pub const NEVER_RAN: &str = "This machine has run no relay yet. Start one with `net relay serve`.";
pub const NOT_RUNNING: &str = "The invite names the relay of this machine, and the relay does not run. \
     A new device could not reach this machine through it, so no invite was shown. \
     Start `net relay serve` in another terminal and try again.";
pub const INVITE_REFUSED: &str = "The invite names a relay on another machine, and that relay holds too many live invites. \
     A new device could not reach this machine through it, so no invite was shown. \
     An invite ends after 10 minutes: try again then.";
pub const INVITE_NOT_TOLD: &str = "The invite names a relay on another machine, and that relay did not answer. \
     A new device could not reach this machine through it, so no invite was shown. \
     Look at `net relay status` on the relay machine and try again.";

fn reach_lines(status: &RelayStatus) -> Vec<String> {
    let addresses: Vec<String> = status.addresses.iter().map(ToString::to_string).collect();
    let mut lines = vec![match addresses.is_empty() {
        true => format!("address  : none. {}", RelayStatus::NO_ADDRESS),
        false => format!("address  : {}", addresses.join(", ")),
    }];
    lines.push(match status.reach {
        RelayReach::Confirmed { by, at } => format!(
            "reach    : {} Device: {}, {}. This holds for 24 hours without a new report.",
            status.reach.explain(),
            by.short(),
            date(at)
        ),
        _ => format!("reach    : {}", status.reach.explain()),
    });
    for note in &status.notes {
        lines.push(format!("[!] {}", note.explain()));
    }
    if !status.direct_hint && status.reach != RelayReach::NotReachable {
        lines.push(format!("[!] {}", RelayStatus::NO_DIRECT_HINT));
    }
    lines
}

pub fn status_text(status: &RelayStatus) -> String {
    let ports = match status.port == status.udp_port {
        true => format!("port {}, TCP and UDP", status.port),
        false => format!("TCP port {}, UDP port {}", status.port, status.udp_port),
    };
    let mut lines = vec![
        format!("relay    : {}", status.key),
        format!("relay on : {ports}"),
    ];
    lines.extend(reach_lines(status));
    if let Some(lists) = &status.lists {
        lines
            .push("mode     : relay only: no root keys and no device proof on this machine".into());
        lines.push(format!(
            "admitted : version {}, signed {}, serves {}",
            lists.admitted_version,
            date(lists.admitted_signed_at),
            devices(lists.devices)
        ));
        let received = date(lists.taken_at);
        lines.push(match lists.revoked_version {
            0 => "revoked  : none".to_string(),
            version => format!(
                "revoked  : version {version}, {}, received {received}",
                devices(lists.revoked)
            ),
        });
        lines.push(format!(
            "relays   : version {}, received {received}",
            lists.relays_version
        ));
        lines.push(format!("[!] {} {AFTER_A_CHANGE}", RelayStatus::LISTS_LAG));
    }
    if !status.running {
        lines.push(format!("[!] {}", RelayStatus::NOT_RUNNING));
    }
    lines.join("\n")
}

#[cfg(feature = "relay")]
pub fn change_text(before: &RelayStatus, now: &RelayStatus) -> String {
    let (old, new) = (reach_lines(before), reach_lines(now));
    let changed: Vec<String> = new.into_iter().filter(|line| !old.contains(line)).collect();
    match changed.is_empty() {
        true => reach_lines(now).join("\n"),
        false => changed.join("\n"),
    }
}

#[cfg(feature = "relay")]
pub fn start_refusal(error: &Error, port: u16) -> String {
    match error {
        Error::RelayStart(reason) => format!(
            "the relay did not start on port {port}: {reason}. \
             If another program uses the port, choose another with --port."
        ),
        other => other.to_string(),
    }
}

pub fn changed_text(list: &RelayList) -> String {
    let count = match list.keys().len() {
        0 => "no relay".to_string(),
        1 => "1 relay".to_string(),
        count => format!("{count} relays"),
    };
    format!("relay list: version {}, {count}", list.version())
}

pub fn change_refusal(error: &Error) -> Option<String> {
    let reason = match error {
        Error::RelayAlreadyListed { relay } => {
            format!("the relay {relay} is already in the relay list.")
        }
        Error::RelayNotListed { relay } => format!("the relay {relay} is not in the relay list."),
        Error::RelayListFull => "the relay list holds 8 relays, and that is the limit.".to_string(),
        Error::RelayListBusy { .. } => format!("{error}."),
        _ => return None,
    };
    Some(format!("{reason} {NOTHING}"))
}

pub fn refusal(error: &Error) -> String {
    let reason = match error {
        Error::ProofMissing { .. } => return NO_PROOF.to_string(),
        Error::RelayListNotNewer { held, found } => format!(
            "this device already holds a relay list with the version {held}, and the file has the version {found}."
        ),
        Error::RelayNotListed { relay } => {
            format!("the relay {relay} is not in the relay list of the person.")
        }
        Error::RelayRecordNotNewer { held, found } => format!(
            "this device already holds the record {held} of this relay, and the file has the record {found}."
        ),
        Error::OutdatedRootSeq { .. } | Error::UnknownRootSeq(_) => format!(
            "the current root key that this device knows did not sign the relay list: {error}."
        ),
        Error::RelayListPersonMismatch { .. } => {
            "the relay list belongs to another person.".to_string()
        }
        Error::AdmittedListNotNewer { held, found } => format!(
            "this relay already holds an admitted list with the version {held}, and the pack has the version {found}: the pack is older."
        ),
        Error::RevocationListNotNewer { held, found } => format!(
            "this relay already holds a revocation list with the version {held}, and the pack has the version {found}: the pack is older."
        ),
        Error::RelayTrustMismatch(reason) => {
            format!("the pack does not continue the key log that this relay trusts: {reason}.")
        }
        Error::RelayNotInPack { relay } => format!(
            "the relay list of the pack does not hold the relay {relay} of this machine. Run `net relay add` with this key on the machine with the root keys, and export again."
        ),
        Error::InvalidRelayKeyFile { .. } => NO_RELAY_KEY.to_string(),
        Error::InvalidRelayFile { .. } => match error.source() {
            Some(source) => format!("{error}: {source}."),
            None => format!("{error}."),
        },
        other => format!("{other}."),
    };
    format!("{reason} {NOTHING}")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use net_core::{Error, OwnRelays, RelaySecret};

    use super::{NO_PROOF, imported_text, refusal, status_text};

    fn status(reach: net_core::RelayReach, addresses: &[&str]) -> net_core::RelayStatus {
        net_core::RelayStatus {
            key: RelaySecret::generate().unwrap().public(),
            port: 7842,
            udp_port: 7842,
            addresses: addresses.iter().map(|text| text.parse().unwrap()).collect(),
            reach,
            direct_hint: true,
            running: true,
            lists: None,
            notes: Vec::new(),
        }
    }

    #[test]
    fn the_status_of_a_relay_without_the_root_keys_shows_its_lists_and_how_they_come() {
        use net_core::{AddressSource, RelayListsStatus, RelayReach};

        let by_person = RelayReach::NotTested {
            source: AddressSource::Person,
        };
        let mut only = status(by_person, &["203.0.113.7:443"]);
        only.lists = Some(RelayListsStatus {
            admitted_version: 4,
            admitted_signed_at: 1_797_854_952,
            devices: 3,
            revoked_version: 2,
            revoked: 1,
            taken_at: 1_797_941_352,
            relays_version: 2,
        });
        only.notes = vec![net_core::RelayNote::Ipv6Only];
        let text = status_text(&only);
        let lines: Vec<&str> = text.lines().skip(2).collect();
        assert_eq!(
            lines,
            [
                "address  : 203.0.113.7:443",
                "reach    : The relay uses the addresses that you gave. They are not tested yet: \
                 a device of yours confirms them when it connects from another network.",
                "[!] The relay has only an IPv6 address for the outside. \
                 A device on a network without IPv6 cannot reach it.",
                "mode     : relay only: no root keys and no device proof on this machine",
                "admitted : version 4, signed 2026-12-21, serves 3 devices",
                "revoked  : version 2, 1 device, received 2026-12-22",
                "relays   : version 2, received 2026-12-22",
                "[!] This relay learns of a new device and of a revoked device from the machine with your root keys, \
                 while that machine is online, or from a file. Until then it serves a device that you revoked. \
                 The lists come while a command that stays online runs on the machine with the root keys, for example `net listen`. \
                 Without it: `net relay export` there and `net relay import` here.",
            ]
        );

        let mut none = only.clone();
        none.lists = Some(RelayListsStatus {
            revoked_version: 0,
            revoked: 0,
            devices: 1,
            ..only.lists.unwrap()
        });
        let text = status_text(&none);
        assert!(
            text.contains("serves 1 device\nrevoked  : none\nrelays   : version 2, received"),
            "{text}"
        );

        let mut confirmed = only.clone();
        let by: net_core::NodeId =
            "9b84afa7bab14ac8e875b9921ea6b2fe780b4d84918887e0c1b6bedba5e06ce1"
                .parse()
                .unwrap();
        confirmed.reach = RelayReach::Confirmed {
            by,
            at: 1_797_941_352,
        };
        let text = status_text(&confirmed);
        assert!(
            text.contains(&format!(
                "reach    : A device of yours reached this relay from outside your network. \
                 Device: {}, 2026-12-22. This holds for 24 hours without a new report.\n",
                by.short()
            )),
            "{text}"
        );
    }

    #[test]
    fn the_refusals_of_a_pack_say_what_is_wrong_and_that_nothing_changed() {
        let relay = RelaySecret::generate().unwrap().public();
        for (error, part) in [
            (
                Error::AdmittedListNotNewer { held: 5, found: 4 },
                "an admitted list with the version 5, and the pack has the version 4: the pack is older.",
            ),
            (
                Error::RevocationListNotNewer { held: 2, found: 0 },
                "a revocation list with the version 2, and the pack has the version 0: the pack is older.",
            ),
            (
                Error::RelayTrustMismatch("it is shorter"),
                "the pack does not continue the key log that this relay trusts: it is shorter.",
            ),
            (
                Error::RelayNotInPack { relay },
                "Run `net relay add` with this key on the machine with the root keys, and export again.",
            ),
        ] {
            let text = refusal(&error);
            assert!(text.contains(part), "{text}");
            assert!(text.ends_with("Nothing was changed."), "{text}");
        }
        let no_key = refusal(&Error::InvalidRelayKeyFile {
            path: PathBuf::from("node.relay-key"),
        });
        assert!(no_key.contains("`net relay key`"), "{no_key}");
    }

    #[test]
    fn the_status_of_a_relay_names_its_ports_its_addresses_and_its_reach() {
        use net_core::{AddressSource, RelayReach};

        let by_router = RelayReach::NotTested {
            source: AddressSource::Router,
        };
        let mut mapped = status(by_router, &["203.0.113.7:40001", "192.168.1.139:7842"]);
        assert_eq!(
            status_text(&mapped),
            format!(
                "relay    : {}\nrelay on : port 7842, TCP and UDP\n\
                 address  : 203.0.113.7:40001, 192.168.1.139:7842\n\
                 reach    : A port is open on your router. This is not tested from outside.",
                mapped.key
            )
        );

        mapped.direct_hint = false;
        mapped.udp_port = 7843;
        mapped.running = false;
        let text = status_text(&mapped);
        assert!(
            text.contains("relay on : TCP port 7842, UDP port 7843\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "\n[!] The UDP port on your router has another number than the TCP port."
            ),
            "{text}"
        );
        assert!(
            text.ends_with("\n[!] The relay of this machine does not run now."),
            "{text}"
        );

        let mut inside = status(RelayReach::NotReachable, &["192.168.1.139:7842"]);
        inside.direct_hint = false;
        let text = status_text(&inside);
        assert!(
            text.ends_with(
                "reach    : This relay works only for devices on this network: \
                 no one outside your network can reach it."
            ),
            "{text}"
        );

        let nothing = status_text(&status(RelayReach::NotReachable, &[]));
        assert!(
            nothing.contains("address  : none. The relay found no address"),
            "{nothing}"
        );

        let by: net_core::NodeId =
            "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a"
                .parse()
                .unwrap();
        let confirmed = status(RelayReach::Confirmed { by, at: 5 }, &["203.0.113.7:40001"]);
        let text = status_text(&confirmed);
        assert!(
            text.ends_with(&format!(
                "reach    : A device of yours reached this relay from outside your network. \
                 Device: {}, 1970-01-01. This holds for 24 hours without a new report.",
                by.short()
            )),
            "{text}"
        );
    }

    #[cfg(feature = "relay")]
    #[test]
    fn a_change_of_the_status_prints_only_the_lines_that_changed() {
        use net_core::{AddressSource, RelayReach};

        use super::change_text;

        let by_router = RelayReach::NotTested {
            source: AddressSource::Router,
        };
        let before = status(by_router, &["203.0.113.7:40001"]);
        let mut moved = before.clone();
        moved.addresses = vec!["203.0.113.8:40001".parse().unwrap()];
        assert_eq!(change_text(&before, &moved), "address  : 203.0.113.8:40001");

        let mut lost = moved.clone();
        lost.reach = RelayReach::NotReachable;
        lost.addresses = vec!["192.168.1.139:7842".parse().unwrap()];
        assert_eq!(
            change_text(&moved, &lost),
            "address  : 192.168.1.139:7842\n\
             reach    : This relay works only for devices on this network: \
             no one outside your network can reach it."
        );

        let mut other_port = before.clone();
        other_port.direct_hint = false;
        assert!(change_text(&before, &other_port).starts_with("[!] The UDP port on your router"));

        let mut same_lines = before.clone();
        same_lines.running = false;
        assert_eq!(
            change_text(&before, &same_lines),
            "address  : 203.0.113.7:40001\n\
             reach    : A port is open on your router. This is not tested from outside."
        );
    }

    #[test]
    fn a_device_without_relays_has_no_list() {
        assert_eq!(imported_text(&OwnRelays::default()), "relay list: none");
    }

    #[test]
    fn each_refusal_says_what_is_wrong_and_that_nothing_changed() {
        let relay = RelaySecret::generate().unwrap().public();
        let missing = Error::ProofMissing {
            path: PathBuf::from("node.proof"),
        };
        assert_eq!(refusal(&missing), NO_PROOF);

        let cases = [
            (
                Error::RelayListNotNewer { held: 3, found: 2 },
                "this device already holds a relay list with the version 3, and the file has the version 2. Nothing was changed.".to_string(),
            ),
            (
                Error::RelayNotListed { relay },
                format!("the relay {relay} is not in the relay list of the person. Nothing was changed."),
            ),
            (
                Error::RelayRecordNotNewer { held: 5, found: 5 },
                "this device already holds the record 5 of this relay, and the file has the record 5. Nothing was changed.".to_string(),
            ),
            (
                Error::InvalidRelayFile {
                    path: PathBuf::from("a.list"),
                    source: Box::new(Error::InvalidRelayList("the bytes end too early")),
                },
                "a.list does not hold valid data of the relays: the bytes are not a relay list: the bytes end too early. Nothing was changed.".to_string(),
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(refusal(&error), expected);
        }
        assert!(refusal(&Error::UnknownRootSeq(2)).ends_with("Nothing was changed."));
    }
}
