use std::error::Error as _;

use net_core::{Error, OwnRelays, RelayList};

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
pub const NO_ADDRESS: &str = "No address of this relay is known, so no device can find it. \
     Give the address that the devices reach this machine at: `net relay serve --address IP:PORT`.";
pub const NOT_RUNNING: &str = "The invite names the relay of this machine, and the relay does not run. \
     A new device could not reach this machine through it, so no invite was shown. \
     Start `net relay serve` in another terminal and try again.";

#[cfg(feature = "relay")]
pub fn serving_text(key: &impl std::fmt::Display, port: u16, quic_port: u16) -> String {
    let ports = match port == quic_port {
        true => format!("port {port}, TCP and UDP"),
        false => format!("TCP port {port}, UDP port {quic_port}"),
    };
    format!("relay    : {key}\nrelay on : {ports}")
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

    use super::{NO_PROOF, imported_text, refusal};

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
