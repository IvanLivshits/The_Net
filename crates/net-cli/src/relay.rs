use std::error::Error as _;

use net_core::{Error, OwnRelays, RelayList, RelayReach, RelayStatus};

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
pub const SERVE_NEEDS_ROOT: &str =
    "In this version `net relay serve` runs on the machine that holds the root keys.";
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

fn reach_lines(status: &RelayStatus) -> Vec<String> {
    let addresses: Vec<String> = status.addresses.iter().map(ToString::to_string).collect();
    let mut lines = vec![match addresses.is_empty() {
        true => format!("address  : none. {}", RelayStatus::NO_ADDRESS),
        false => format!("address  : {}", addresses.join(", ")),
    }];
    lines.push(match status.reach {
        RelayReach::Confirmed { by, .. } => {
            format!(
                "reach    : {} Device: {}",
                status.reach.explain(),
                by.short()
            )
        }
        _ => format!("reach    : {}", status.reach.explain()),
    });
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
        }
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
                "reach    : A device of yours reached this relay from outside your network. Device: {}",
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
