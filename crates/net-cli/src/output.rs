use std::{io, path::Path, time::Duration};

use net_core::{
    Access, BackupInfo, ConnectionFailure, DeviceProof, Direction, Error, NetEvent, Node, NodeId,
    OpenDirectory, OwnRelayState, OwnRelays, PersonId, RevocationList, RootMode, RootSlot,
    RootStatus, Route,
};

use crate::status::next_key_text;
use crate::{
    input::{InputError, LIMIT},
    passphrase::{BACKUP_ENV, ENV, PassphraseError},
};

const NOT_A_BACKUP: &str = "a line is not a backup string. Nothing was changed.";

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
        Error::BackupNeedsFile { .. } => Some(
            "this identity has rotations or a recovery phrase, so a backup string cannot restore it. \
             Write the backup file: `net root export --out <FILE>`."
                .to_string(),
        ),
        Error::NoBackupInQuorumMode { .. } => Some(
            "this identity is in quorum mode and has no backup file. \
             Your recovery phrase and your devices are the backup: \
             `net root recover` restores the identity on a new machine with them. Nothing was written."
                .to_string(),
        ),
        Error::WrongBackupPassphrase => {
            Some("the passphrase of the backup is wrong. Nothing was changed.".to_string())
        }
        Error::InvalidBackupFile(reason) => Some(format!(
            "this is not a valid backup file: {reason}. Nothing was changed."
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

pub fn backup_passphrase_refusal(error: &PassphraseError) -> String {
    match error {
        PassphraseError::Mismatch => {
            "the two passphrases of the backup differ. Nothing was written.".to_string()
        }
        PassphraseError::NotText => format!("`{BACKUP_ENV}` is not valid text."),
        PassphraseError::NoTerminal => format!(
            "no terminal to ask for the passphrase of the backup. Set `{BACKUP_ENV}` or run in a terminal."
        ),
    }
}

pub const IMPORT_NEEDS_TERMINAL: &str = "an import of a backup file needs your answer, and standard input is not a terminal. \
     Nothing was changed. Run it in a terminal, or give --yes if no rotation was made after the backup.";

pub fn stale_question(info: &BackupInfo) -> String {
    format!(
        "This backup holds root key number {} of {}.\n\
         If you rotated after this backup was made, do not import it: the machine would be behind, \
         and its next rotation would make a second branch of your key log. Your devices report \
         that as a conflict.\n\
         Type \"yes\" if no rotation was made after this backup: ",
        info.root_seq(),
        info.person_id()
    )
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

pub fn backup_notice(path: &Path, mode: RootMode) -> String {
    let holds = match mode {
        RootMode::Phrase => {
            "It holds the key log and the current root key. It holds no next key: \
             your recovery phrase gives it, and a rotation after an import asks for the phrase."
        }
        _ => "It holds the key log and the root keys that this machine stores.",
    };
    format!(
        "Backup written to {}\n{holds}\n\
         The root keys in it are encrypted with the passphrase of the backup. \
         Without that passphrase the backup restores nothing, so keep the passphrase too.\n\
         The key log in it is not encrypted: it is public.\n\
         It does not hold the list of your devices or the revocation list.\n\
         Make a new backup after each rotation. A backup from before a rotation restores a machine \
         that is behind: its next rotation makes a second branch of your key log, \
         and your devices report that as a conflict.",
        path.display()
    )
}

pub fn export_warning(slot: RootSlot) -> String {
    format!(
        "This is the secret {slot} root key in plain text.\n\
         Anyone who has it controls your identity.\n\
         Keep it off this device and do not send it in a chat or by email."
    )
}

pub const NO_PROOF: &str =
    "no device proof installed. Get one with `net device issue` on the root machine.";

pub fn proof_refusal(error: &Error) -> Option<String> {
    match error {
        Error::ProofForAnotherDevice { expected, found } => Some(format!(
            "this proof is for device {}, this device is {}. Nothing was changed.",
            found.short(),
            expected.short()
        )),
        Error::InvalidDeviceProof(reason) => Some(format!("this is not a device proof: {reason}.")),
        Error::BadSignature | Error::CertPersonMismatch { .. } | Error::UnknownRootSeq(_) => {
            Some(format!("the device proof is not valid: {error}."))
        }
        _ => save_refusal(error),
    }
}

const REVOKED_PEER: &str = "the peer is a revoked device";
const PEER_NOT_REISSUED: &str = "the peer has an older key log and the rotation bundle has no certificate for it; \
     if it is your device, pair it again";
pub const NOT_NEWER: &str = "this proof is not newer than the installed one";
pub const OTHER_OWNER: &str = "this proof is of another person or device";

pub const THIS_DEVICE_IS_REVOKED: &str = "this device is revoked: the revocation list of its person names it. \
     It does not connect to the devices of the person any more.";

pub fn ends_the_node(event: &NetEvent) -> bool {
    matches!(event, NetEvent::ThisDeviceRevoked { .. })
}

fn list_source(peer: Option<NodeId>) -> String {
    match peer {
        Some(peer) => peer.short(),
        None => "file".to_string(),
    }
}

pub fn revocation_refusal(error: &Error) -> Option<String> {
    match error {
        Error::InvalidRevocationFile { source, .. } => Some(match source.downcast_ref::<Error>() {
            Some(Error::InvalidRevocationList(reason)) => {
                format!("this is not a revocation list: {reason}.")
            }
            _ => format!("this is not a revocation list: {source}."),
        }),
        Error::RevocationPersonMismatch { expected, found } => Some(format!(
            "this revocation list belongs to {found}, this device belongs to {expected}."
        )),
        Error::BadSignature | Error::UnknownRootSeq(_) => {
            Some(format!("the revocation list is not valid: {error}."))
        }
        _ => None,
    }
}

pub fn list_without_proof(path: &Path) -> String {
    format!(
        "{} is a revocation list, and this device has no device proof to check it with. \
         Install the proof, or remove the file.",
        path.display()
    )
}

pub fn revoked_line(list: &RevocationList) -> String {
    let count = list.nodes().len();
    let devices = if count == 1 { "device" } else { "devices" };
    format!(
        "revoked list: version {} ({count} {devices})",
        list.version()
    )
}

pub fn proof_text(proof: &DeviceProof) -> String {
    let cert = proof.cert();
    format!(
        "person : {}\n\
         device : {}\n\
         role   : {}\n\
         name   : {}",
        cert.person_id(),
        cert.node().short(),
        cert.role(),
        cert.name()
    )
}

pub fn install_notice(proof: &DeviceProof, path: &Path) -> String {
    format!("{}\nProof stored in {}", proof_text(proof), path.display())
}

pub fn show_text(proof: &DeviceProof, path: &Path) -> String {
    format!("{}\nstored : {}", proof_text(proof), path.display())
}

pub fn person_line(proof: &DeviceProof) -> String {
    format!("person   : {}", proof.cert().person_id())
}

pub fn issue_notice(proof: &DeviceProof, out: Option<&Path>) -> String {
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

    format!("{}\n{hint}", proof_text(proof))
}

pub fn file_exists(path: &Path) -> String {
    format!("{} already exists. Nothing was changed.", path.display())
}

pub fn not_replaced(path: &Path, reason: &str) -> String {
    format!(
        "{} already holds a proof, and {reason}. Nothing was changed.",
        path.display()
    )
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
    let next = next_key_text(status.mode(), status.next_on_device());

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

pub fn relay_addresses_not_kept(error: &Error) -> String {
    format!(
        "note: the addresses of your relays were not stored on this machine: {error}. \
         Bring them with `net relay import`."
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "one match arm for each event of the core: the function only gives each its line"
)]
pub fn event_line(event: &NetEvent) -> Option<String> {
    let line = match event {
        NetEvent::LocalMode => {
            "local mode: only nodes of the same local directory find this one".to_string()
        }
        NetEvent::Online { relays } if relays.is_empty() => "online, no relay".to_string(),
        NetEvent::Online { relays } => {
            let relays: Vec<String> = relays.iter().map(ToString::to_string).collect();
            format!("relay    : {}", relays.join(", "))
        }
        NetEvent::RelayUnreachable => {
            "warning: no relay reachable within 10s. Other nodes cannot find this one by key; \
             try --relay with your own relay."
                .to_string()
        }
        NetEvent::Connected { peer, direction } => {
            format!("[+] {} connected ({})", peer.short(), side(*direction))
        }
        NetEvent::Disconnected { peer, direction } => {
            format!("[-] {} disconnected ({})", peer.short(), side(*direction))
        }
        NetEvent::PeerIdentified { peer, person, .. } => peer_line(*peer, *person),
        NetEvent::HelloFailed { peer, reason, .. } => {
            format!("  [{}] hello failed: {reason}", peer.short())
        }
        NetEvent::RejectedByPeer { peer, .. } => {
            format!("[x] {} rejected this device", peer.short())
        }
        NetEvent::PeerRejected { peer, reason, .. } => {
            format!("[x] {} rejected: {reason}", peer.short())
        }
        NetEvent::ConnectionFailed { failure, .. } => {
            format!(
                "[!] incoming connection refused: {}",
                failure_text(*failure)
            )
        }
        NetEvent::StreamFailed { peer, reason } => {
            format!("  [{}] request failed: {reason}", peer.short())
        }
        NetEvent::RevocationListUpdated { from, version } => {
            format!("revocation list v{version} from {}", list_source(*from))
        }
        NetEvent::RevocationSyncFailed { peer, reason } => {
            format!(
                "[!] revocation list from {} not taken: {reason}",
                list_source(*peer)
            )
        }
        NetEvent::ThisDeviceRevoked { version } => {
            format!("[x] revocation list v{version} names this device")
        }
        NetEvent::KeyLogConflict { peer, .. } => format!(
            "[!!] KEY LOG CONFLICT with {}: its key log and the key log of this device have \
             different rotations with the same number. Somebody else may hold a root key of \
             your person. The connection was closed.",
            peer.short()
        ),
        NetEvent::CaughtUp { peer, root_seq, .. } => format!(
            "[^] this device caught up from {}: it now has its proof of root key number {root_seq}",
            peer.short()
        ),
        NetEvent::PeerCaughtUp { peer, root_seq, .. } => format!(
            "[^] {} caught up: it took its proof of root key number {root_seq} from this device",
            peer.short()
        ),
        NetEvent::NotReissued { peer, .. } => format!(
            "[x] this device missed a rotation of the root key, and {} has no new certificate \
             for it. Pair this device again.",
            peer.short()
        ),
        NetEvent::ProofUpdated { root_seq } => {
            format!("proof of root key number {root_seq} from file")
        }
        NetEvent::RotationBundleUpdated { from, root_seq } => format!(
            "rotation bundle of root key number {root_seq} from {}",
            list_source(*from)
        ),
        NetEvent::RotationSyncFailed { peer, reason } => format!(
            "[!] rotation data from {} not taken: {reason}",
            list_source(*peer)
        ),
        NetEvent::ShareStored {
            from,
            root_seq,
            set,
        } => format!(
            "recovery share of set {set} for root key number {root_seq} stored, from {}",
            from.short()
        ),
        NetEvent::ShareDelivered {
            peer,
            root_seq,
            set,
        } => format!(
            "recovery share of set {set} for root key number {root_seq} delivered to {}",
            peer.short()
        ),
        NetEvent::ShareGiven { to, root_seq, set } => format!(
            "recovery share of set {set} for root key number {root_seq} given to {}",
            to.short()
        ),
        NetEvent::ShareSyncFailed { peer, reason } => format!(
            "[!] recovery share not moved with {}: {reason}",
            peer.short()
        ),
        NetEvent::OwnRelayOnline { relays } => {
            let relays: Vec<String> = relays.iter().map(ToString::to_string).collect();
            format!("own relay: {}", relays.join(", "))
        }
        NetEvent::OwnRelayUnreachable => {
            format!("warning: {}", OwnRelayState::Unreachable.explain())
        }
        NetEvent::OwnRelaysUpdated { from: Some(peer) } => {
            format!(
                "relay list and relay addresses updated from {}",
                peer.short()
            )
        }
        NetEvent::OwnRelaysUpdated { from: None } => {
            "relay list and relay addresses updated from the files of this device".to_string()
        }
        NetEvent::OwnRelaySyncFailed { peer, reason } => {
            format!("[!] relay list not taken from {}: {reason}", peer.short())
        }
        NetEvent::RelayListNotTaken { .. } => format!("[!] {}", OwnRelays::NOT_TAKEN),
        NetEvent::RelayTookLists {
            relay,
            admitted,
            revoked: 0,
        } => format!(
            "relay {relay} took the lists of this machine: admitted version {admitted}, no revoked device"
        ),
        NetEvent::RelayTookLists {
            relay,
            admitted,
            revoked,
        } => format!(
            "relay {relay} took the lists of this machine: admitted version {admitted}, revoked version {revoked}"
        ),
        NetEvent::RelayRefusedLists { relay } => format!(
            "[!] relay {relay} did not take the lists of this machine: it holds newer lists, or lists of another person"
        ),
        NetEvent::FriendFileSkipped { path, reason } => {
            format!("[!] file of a friend skipped: {}: {reason}", path.display())
        }
        NetEvent::NodePaused => format!("[!] {}", Node::PAUSED),
        NetEvent::NodeResumed => Node::RESUMED.to_string(),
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

pub fn peer_line(node: NodeId, person: Option<PersonId>) -> String {
    let person = person.map_or_else(|| "none".to_string(), |person| person.to_string());
    format!("peer {} person {person}", node.short())
}

pub fn route_text(route: &Route) -> String {
    match route {
        Route::Direct(addr) => format!("DIRECT {addr}"),
        Route::Relay(url) => format!("RELAY {url}"),
        Route::Other(text) => text.clone(),
        _ => "unknown".to_string(),
    }
}

pub fn access_line(access: Access) -> String {
    let note = if access == Access::Open {
        " (no device proof)"
    } else {
        ""
    };
    format!("access   : {access}{note}")
}

fn failure_text(failure: ConnectionFailure) -> &'static str {
    match failure {
        ConnectionFailure::NoProtocol => {
            "the peer asked for a protocol that this node does not accept now"
        }
        ConnectionFailure::TimedOut => "the peer did not answer in time",
        _ => "the handshake failed",
    }
}

fn side(direction: Direction) -> &'static str {
    match direction {
        Direction::Outgoing => "out",
        _ => "in",
    }
}

pub fn dial_event_line(event: &NetEvent) -> Option<String> {
    match event {
        NetEvent::Connected { .. }
        | NetEvent::PeerIdentified { .. }
        | NetEvent::HelloFailed { .. }
        | NetEvent::PeerRejected { .. }
        | NetEvent::RejectedByPeer { .. }
        | NetEvent::KeyLogConflict { .. }
        | NetEvent::NotReissued { .. }
        | NetEvent::Disconnected { .. } => None,
        _ => event_line(event),
    }
}

pub fn dial_refusal(error: &Error, peer: NodeId, has_proof: bool) -> Option<String> {
    match error {
        Error::RejectedByPeer if has_proof => Some(format!(
            "{} rejected this device: it belongs to another person, or this device is revoked",
            peer.short()
        )),
        Error::RejectedByPeer => Some(format!(
            "this device has no device proof; {} accepts only devices of its person",
            peer.short()
        )),
        Error::PeerRejected(REVOKED_PEER) => Some(format!(
            "{} is a revoked device of your person",
            peer.short()
        )),
        Error::PeerRejected(PEER_NOT_REISSUED) => Some(format!(
            "{} has an older key log, and the rotation bundle of this device has no \
             certificate for it. If it is your device, pair it again: `net pair invite` on the \
             root machine, then `net pair join <invite>` on that device",
            peer.short()
        )),
        Error::KeyLogConflict => Some(format!(
            "KEY LOG CONFLICT with {}: its key log and the key log of this device have \
             different rotations with the same number. Somebody else may hold a root key of \
             your person. Nothing was taken from that device",
            peer.short()
        )),
        Error::NotReissued => Some(format!(
            "this device missed a rotation of the root key, and {} has no new certificate \
             for it. Nothing was changed. Pair this device again: `net pair invite` on the \
             root machine, then `net pair join <invite>` here",
            peer.short()
        )),
        Error::PeerRejected(reason) => Some(format!(
            "{} is not one of your devices: {reason}",
            peer.short()
        )),
        Error::Connect(_) | Error::ConnectTimeout => Some(format!(
            "cannot reach {}: the node is offline or the key is wrong. \
             Check the key, and run `net listen` on the other node.",
            peer.short()
        )),
        _ => None,
    }
}

pub fn open_directory_warning(found: &OpenDirectory) -> String {
    format!(
        "warning: {dir} can be written by other users of this machine (mode {:o}). \
         Someone who writes it can replace your keys. Fix it: chmod go-w {dir}",
        found.mode(),
        dir = found.path().display()
    )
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
        Access, ConnectionFailure, DeviceActions, DeviceProof, DeviceRole, Direction, Error,
        NetEvent, NodeId, PersonId, RootSlot, Route,
    };

    use crate::{
        input::InputError,
        passphrase::PassphraseError,
        testing::{OLD_PERSON, TempDir, plain_store, proof_for},
    };

    use super::{
        NO_PROOF, NOT_NEWER, OTHER_OWNER, THIS_DEVICE_IS_REVOKED, access_line, current_route_text,
        dial_event_line, dial_refusal, ends_the_node, event_line, export_warning, file_exists,
        identity_exists, import_notice, import_prompt, input_refusal, install_notice, issue_notice,
        list_without_proof, ms, not_replaced, passphrase_refusal, peer_line, person_line,
        ping_line, proof_refusal, proof_text, revocation_refusal, revoked_line, root_refusal,
        route_text, save_refusal, show_text,
    };

    #[test]
    fn a_peer_is_shown_with_its_person_or_with_none() {
        let node: NodeId = NODE.parse().unwrap();
        let person: PersonId = OLD_PERSON.parse().unwrap();

        assert_eq!(
            peer_line(node, Some(person)),
            format!("peer bf585af6f8 person {OLD_PERSON}")
        );
        assert_eq!(peer_line(node, None), "peer bf585af6f8 person none");
    }

    #[test]
    fn the_access_of_a_node_is_shown() {
        assert_eq!(
            access_line(Access::OwnDevices),
            "access   : own devices only"
        );
        assert_eq!(
            access_line(Access::Open),
            "access   : open (no device proof)"
        );
    }

    #[test]
    fn a_rejected_peer_is_shown_with_the_reason() {
        let peer: NodeId = NODE.parse().unwrap();

        assert_eq!(
            event_line(&NetEvent::PeerRejected {
                peer,
                person: Some(OLD_PERSON.parse().unwrap()),
                reason: "the peer is a device of another person",
                direction: Direction::Incoming
            })
            .unwrap(),
            "[x] bf585af6f8 rejected: the peer is a device of another person"
        );
        assert_eq!(
            event_line(&NetEvent::PeerRejected {
                peer,
                person: None,
                reason: "the peer has no device proof",
                direction: Direction::Incoming
            })
            .unwrap(),
            "[x] bf585af6f8 rejected: the peer has no device proof"
        );
    }

    #[test]
    fn a_dial_shows_the_routes_and_not_the_events_of_the_connection() {
        let peer: NodeId = NODE.parse().unwrap();
        let direction = Direction::Outgoing;

        for event in [
            NetEvent::Connected { peer, direction },
            NetEvent::PeerIdentified {
                peer,
                person: None,
                direction,
            },
            NetEvent::HelloFailed {
                peer,
                reason: "the proof is not valid",
                direction,
            },
            NetEvent::PeerRejected {
                peer,
                person: None,
                reason: "the peer has no device proof",
                direction,
            },
            NetEvent::RejectedByPeer { peer, direction },
            NetEvent::KeyLogConflict { peer, direction },
            NetEvent::NotReissued { peer, direction },
            NetEvent::Disconnected { peer, direction },
        ] {
            assert_eq!(dial_event_line(&event), None, "{event:?}");
            assert!(event_line(&event).is_some(), "{event:?}");
        }
        let route = NetEvent::RouteEventsMissed { peer, missed: 3 };
        assert!(dial_event_line(&route).is_some());
        assert_eq!(dial_event_line(&route), event_line(&route));
        for event in [
            NetEvent::CaughtUp {
                peer,
                root_seq: 1,
                direction,
            },
            NetEvent::PeerCaughtUp {
                peer,
                root_seq: 1,
                direction,
            },
        ] {
            assert!(dial_event_line(&event).is_some(), "{event:?}");
            assert_eq!(dial_event_line(&event), event_line(&event));
        }
    }

    #[test]
    fn the_events_of_a_rotation_say_who_caught_up_and_shout_about_a_conflict() {
        let direction = Direction::Incoming;

        assert_eq!(
            line(NetEvent::KeyLogConflict {
                peer: peer(),
                direction
            }),
            "[!!] KEY LOG CONFLICT with bf585af6f8: its key log and the key log of this device have \
             different rotations with the same number. Somebody else may hold a root key of \
             your person. The connection was closed."
        );
        assert_eq!(
            line(NetEvent::CaughtUp {
                peer: peer(),
                root_seq: 2,
                direction
            }),
            "[^] this device caught up from bf585af6f8: it now has its proof of root key number 2"
        );
        assert_eq!(
            line(NetEvent::PeerCaughtUp {
                peer: peer(),
                root_seq: 2,
                direction
            }),
            "[^] bf585af6f8 caught up: it took its proof of root key number 2 from this device"
        );
        assert_eq!(
            line(NetEvent::NotReissued {
                peer: peer(),
                direction
            }),
            "[x] this device missed a rotation of the root key, and bf585af6f8 has no new certificate \
             for it. Pair this device again."
        );
        assert_eq!(
            line(NetEvent::ProofUpdated { root_seq: 3 }),
            "proof of root key number 3 from file"
        );
        assert_eq!(
            line(NetEvent::RotationBundleUpdated {
                from: Some(peer()),
                root_seq: 3
            }),
            "rotation bundle of root key number 3 from bf585af6f8"
        );
        assert_eq!(
            line(NetEvent::RotationBundleUpdated {
                from: None,
                root_seq: 3
            }),
            "rotation bundle of root key number 3 from file"
        );
        assert_eq!(
            line(NetEvent::RotationSyncFailed {
                peer: Some(peer()),
                reason: "the bundle is not well formed"
            }),
            "[!] rotation data from bf585af6f8 not taken: the bundle is not well formed"
        );
        assert_eq!(
            line(NetEvent::ShareStored {
                from: peer(),
                root_seq: 2,
                set: 3
            }),
            "recovery share of set 3 for root key number 2 stored, from bf585af6f8"
        );
        assert_eq!(
            line(NetEvent::ShareDelivered {
                peer: peer(),
                root_seq: 2,
                set: 3
            }),
            "recovery share of set 3 for root key number 2 delivered to bf585af6f8"
        );
        assert_eq!(
            line(NetEvent::ShareGiven {
                to: peer(),
                root_seq: 2,
                set: 3
            }),
            "recovery share of set 3 for root key number 2 given to bf585af6f8"
        );
        assert_eq!(
            line(NetEvent::ShareSyncFailed {
                peer: peer(),
                reason: "the peer did not take its share"
            }),
            "[!] recovery share not moved with bf585af6f8: the peer did not take its share"
        );
        assert_eq!(
            line(NetEvent::RotationSyncFailed {
                peer: None,
                reason: "the file does not hold a rotation bundle"
            }),
            "[!] rotation data from file not taken: the file does not hold a rotation bundle"
        );
    }

    #[test]
    fn a_proof_that_does_not_replace_the_installed_one_says_why() {
        let path = Path::new("/h/node.proof");

        assert_eq!(
            not_replaced(path, NOT_NEWER),
            "/h/node.proof already holds a proof, and this proof is not newer than the installed one. \
             Nothing was changed."
        );
        assert_eq!(
            not_replaced(path, OTHER_OWNER),
            "/h/node.proof already holds a proof, and this proof is of another person or device. \
             Nothing was changed."
        );
    }

    #[test]
    fn a_revoked_peer_is_shown_in_the_format_of_a_rejection() {
        let peer: NodeId = NODE.parse().unwrap();

        assert_eq!(
            event_line(&NetEvent::PeerRejected {
                peer,
                person: Some(OLD_PERSON.parse().unwrap()),
                reason: "the peer is a revoked device",
                direction: Direction::Incoming
            })
            .unwrap(),
            "[x] bf585af6f8 rejected: the peer is a revoked device"
        );
    }

    #[test]
    fn the_line_of_the_list_gives_its_version_and_counts_its_devices() {
        let own: NodeId = NODE.parse().unwrap();
        let dir = TempDir::new("line");
        let store = plain_store(&dir);
        let one = store
            .revoke(net_core::Identity::generate().id(), own, None)
            .unwrap();
        let two = store
            .revoke(net_core::Identity::generate().id(), own, None)
            .unwrap();

        assert_eq!(revoked_line(&one), "revoked list: version 1 (1 device)");
        assert_eq!(revoked_line(&two), "revoked list: version 2 (2 devices)");
    }

    #[test]
    fn a_list_that_is_refused_is_explained() {
        let found: PersonId = OLD_PERSON.parse().unwrap();
        let invalid = Error::InvalidRevocationFile {
            path: PathBuf::from("/h/node.revoked"),
            source: Box::new(Error::InvalidRevocationList("the version is not known")),
        };

        assert_eq!(
            revocation_refusal(&invalid).unwrap(),
            "this is not a revocation list: the version is not known."
        );
        assert_eq!(
            revocation_refusal(&Error::InvalidRevocationFile {
                path: PathBuf::from("/h/node.revoked"),
                source: Box::new(Error::BadSignature),
            })
            .unwrap(),
            format!("this is not a revocation list: {}.", Error::BadSignature)
        );
        assert_eq!(
            revocation_refusal(&Error::RevocationPersonMismatch {
                expected: found,
                found
            })
            .unwrap(),
            format!(
                "this revocation list belongs to {OLD_PERSON}, this device belongs to {OLD_PERSON}."
            )
        );
        assert!(
            revocation_refusal(&Error::BadSignature)
                .unwrap()
                .starts_with("the revocation list is not valid: ")
        );
        assert!(
            revocation_refusal(&Error::UnknownRootSeq(4))
                .unwrap()
                .starts_with("the revocation list is not valid: ")
        );
        assert_eq!(revocation_refusal(&Error::ConnectTimeout), None);
        assert_eq!(
            list_without_proof(Path::new("/h/node.revoked")),
            "/h/node.revoked is a revocation list, and this device has no device proof to check it with. \
             Install the proof, or remove the file."
        );
        assert_eq!(
            THIS_DEVICE_IS_REVOKED,
            "this device is revoked: the revocation list of its person names it. \
             It does not connect to the devices of the person any more."
        );
    }

    #[test]
    fn a_rejected_dial_is_explained() {
        let peer: NodeId = NODE.parse().unwrap();

        assert_eq!(
            dial_refusal(&Error::RejectedByPeer, peer, true).unwrap(),
            "bf585af6f8 rejected this device: it belongs to another person, or this device is revoked"
        );
        assert_eq!(
            dial_refusal(
                &Error::PeerRejected(
                    "the peer has an older key log and the rotation bundle has no certificate for it; \
                     if it is your device, pair it again"
                ),
                peer,
                true
            )
            .unwrap(),
            "bf585af6f8 has an older key log, and the rotation bundle of this device has no \
             certificate for it. If it is your device, pair it again: `net pair invite` on the \
             root machine, then `net pair join <invite>` on that device"
        );
        for has_proof in [true, false] {
            assert_eq!(
                dial_refusal(&Error::KeyLogConflict, peer, has_proof).unwrap(),
                "KEY LOG CONFLICT with bf585af6f8: its key log and the key log of this device have \
                 different rotations with the same number. Somebody else may hold a root key of \
                 your person. Nothing was taken from that device"
            );
            assert_eq!(
                dial_refusal(&Error::NotReissued, peer, has_proof).unwrap(),
                "this device missed a rotation of the root key, and bf585af6f8 has no new certificate \
                 for it. Nothing was changed. Pair this device again: `net pair invite` on the \
                 root machine, then `net pair join <invite>` here"
            );
        }
        assert_eq!(
            dial_refusal(&Error::RejectedByPeer, peer, false).unwrap(),
            "this device has no device proof; bf585af6f8 accepts only devices of its person"
        );
        assert_eq!(
            dial_refusal(
                &Error::PeerRejected("the peer is a revoked device"),
                peer,
                true
            )
            .unwrap(),
            "bf585af6f8 is a revoked device of your person"
        );
        for has_proof in [true, false] {
            assert_eq!(
                dial_refusal(
                    &Error::PeerRejected("the peer has no device proof"),
                    peer,
                    has_proof
                )
                .unwrap(),
                "bf585af6f8 is not one of your devices: the peer has no device proof"
            );
            assert_eq!(dial_refusal(&Error::EchoMismatch, peer, has_proof), None);
            assert_eq!(
                dial_refusal(
                    &Error::HelloFailed("the proof is not valid"),
                    peer,
                    has_proof
                ),
                None
            );
        }
    }

    #[test]
    fn the_hello_events_are_shown() {
        let peer: NodeId = NODE.parse().unwrap();
        let person: PersonId = OLD_PERSON.parse().unwrap();

        assert_eq!(
            event_line(&NetEvent::PeerIdentified {
                peer,
                person: Some(person),
                direction: Direction::Incoming
            })
            .unwrap(),
            format!("peer bf585af6f8 person {OLD_PERSON}")
        );
        assert_eq!(
            event_line(&NetEvent::PeerIdentified {
                peer,
                person: None,
                direction: Direction::Incoming
            })
            .unwrap(),
            "peer bf585af6f8 person none"
        );
        assert_eq!(
            event_line(&NetEvent::HelloFailed {
                peer,
                reason: "the proof is for another node",
                direction: Direction::Incoming
            })
            .unwrap(),
            "  [bf585af6f8] hello failed: the proof is for another node"
        );
    }

    const NODE: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    fn proof(name: &str, role: DeviceRole) -> DeviceProof {
        proof_for(NODE.parse().unwrap(), name, role)
    }

    #[test]
    fn the_proof_text_is_shown_with_the_file_that_holds_it() {
        let proof = proof("laptop", DeviceRole::Full);
        let path = PathBuf::from("/h/.thenet/node.proof");
        let fields = [
            format!("person : {OLD_PERSON}"),
            "device : bf585af6f8".to_string(),
            "role   : full".to_string(),
            "name   : laptop".to_string(),
        ];

        assert_eq!(proof_text(&proof).lines().collect::<Vec<_>>(), fields);
        assert_eq!(
            install_notice(&proof, &path),
            format!(
                "{}\nProof stored in /h/.thenet/node.proof",
                fields.join("\n")
            )
        );
        assert_eq!(
            show_text(&proof, &path),
            format!("{}\nstored : /h/.thenet/node.proof", fields.join("\n"))
        );
        assert_eq!(person_line(&proof), format!("person   : {OLD_PERSON}"));
    }

    #[test]
    fn a_proof_for_another_device_names_both_devices() {
        let error = Error::ProofForAnotherDevice {
            expected: NODE.parse().unwrap(),
            found: "28bec47c723437afd16cd95cc1df332b1a01e95a7f43df458a5824145622fca0"
                .parse()
                .unwrap(),
        };

        assert_eq!(
            proof_refusal(&error).unwrap(),
            "this proof is for device 28bec47c72, this device is bf585af6f8. Nothing was changed."
        );
    }

    #[test]
    fn a_proof_that_is_not_valid_says_why() {
        assert_eq!(
            proof_refusal(&Error::InvalidDeviceProof("the bytes end too early")).unwrap(),
            "this is not a device proof: the bytes end too early."
        );
        assert_eq!(
            proof_refusal(&Error::BadSignature).unwrap(),
            "the device proof is not valid: the signature is not valid."
        );
        assert_eq!(
            proof_refusal(&Error::UnknownRootSeq(1)).unwrap(),
            "the device proof is not valid: unknown root key number 1."
        );
        let person: PersonId = OLD_PERSON.parse().unwrap();
        assert_eq!(
            proof_refusal(&Error::CertPersonMismatch {
                expected: person,
                found: person
            })
            .unwrap(),
            format!(
                "the device proof is not valid: the certificate belongs to {OLD_PERSON}, not to {OLD_PERSON}."
            )
        );
    }

    #[test]
    fn a_proof_file_in_the_way_and_other_errors_keep_their_texts() {
        let exists = Error::WriteFile {
            path: PathBuf::from("/h/node.proof"),
            source: std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        };

        assert_eq!(
            proof_refusal(&exists).unwrap(),
            "/h/node.proof already exists. Nothing was changed."
        );
        assert_eq!(proof_refusal(&Error::EchoMismatch), None);
        assert_eq!(
            NO_PROOF,
            "no device proof installed. Get one with `net device issue` on the root machine."
        );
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
    fn online_without_relays_and_local_mode_have_different_lines() {
        assert_eq!(
            line(NetEvent::Online { relays: Vec::new() }),
            "online, no relay"
        );
        assert_eq!(
            line(NetEvent::LocalMode),
            "local mode: only nodes of the same local directory find this one"
        );
    }

    #[test]
    fn the_events_of_own_relays_have_their_lines() {
        use net_core::RelaySecret;

        let relay = RelaySecret::generate().unwrap().public();
        assert_eq!(
            line(NetEvent::OwnRelayOnline {
                relays: vec![relay]
            }),
            format!("own relay: {relay}")
        );
        assert_eq!(
            line(NetEvent::OwnRelayUnreachable),
            "warning: This device cannot reach your own relay. \
             It cannot reach your other devices until it can."
        );
        assert_eq!(
            line(NetEvent::OwnRelaysUpdated { from: Some(peer()) }),
            format!(
                "relay list and relay addresses updated from {}",
                peer().short()
            )
        );
        assert_eq!(
            line(NetEvent::OwnRelaysUpdated { from: None }),
            "relay list and relay addresses updated from the files of this device"
        );
        assert_eq!(
            line(NetEvent::NodePaused),
            "[!] Another command of The Net is using this device. This one is paused until it ends."
        );
        assert_eq!(
            line(NetEvent::NodeResumed),
            "The other command of The Net ended. This one works again."
        );
        let relay = net_core::RelaySecret::generate().unwrap().public();
        assert_eq!(
            line(NetEvent::RelayTookLists {
                relay,
                admitted: 4,
                revoked: 0
            }),
            format!(
                "relay {relay} took the lists of this machine: admitted version 4, no revoked device"
            )
        );
        assert_eq!(
            line(NetEvent::RelayTookLists {
                relay,
                admitted: 4,
                revoked: 2
            }),
            format!(
                "relay {relay} took the lists of this machine: admitted version 4, revoked version 2"
            )
        );
        assert!(
            line(NetEvent::RelayRefusedLists { relay })
                .starts_with(&format!("[!] relay {relay} did not take the lists"))
        );
        assert_eq!(
            line(NetEvent::RelayListNotTaken { peer: peer() }),
            format!("[!] {}", net_core::OwnRelays::NOT_TAKEN)
        );
        assert_eq!(
            line(NetEvent::OwnRelaySyncFailed {
                peer: peer(),
                reason: "the relay list is not valid"
            }),
            format!(
                "[!] relay list not taken from {}: the relay list is not valid",
                peer().short()
            )
        );
    }

    #[test]
    fn an_unreachable_relay_is_a_warning() {
        assert!(line(NetEvent::RelayUnreachable).starts_with("warning: no relay reachable"));
    }

    #[test]
    fn connects_and_disconnects_name_the_peer_by_its_short_key() {
        assert_eq!(
            line(NetEvent::Connected {
                peer: peer(),
                direction: Direction::Incoming
            }),
            "[+] bf585af6f8 connected (in)"
        );
        assert_eq!(
            line(NetEvent::Connected {
                peer: peer(),
                direction: Direction::Outgoing
            }),
            "[+] bf585af6f8 connected (out)"
        );
        assert_eq!(
            line(NetEvent::Disconnected {
                peer: peer(),
                direction: Direction::Outgoing
            }),
            "[-] bf585af6f8 disconnected (out)"
        );
        assert_eq!(
            line(NetEvent::RejectedByPeer {
                peer: peer(),
                direction: Direction::Outgoing
            }),
            "[x] bf585af6f8 rejected this device"
        );
        assert_eq!(
            line(NetEvent::Disconnected {
                peer: peer(),
                direction: Direction::Incoming
            }),
            "[-] bf585af6f8 disconnected (in)"
        );
    }

    #[test]
    fn a_failed_incoming_connection_is_one_short_line_without_the_raw_error() {
        let raw = "the cryptographic handshake failed: error 120: peer doesn't support any \
                   known protocol";
        let refused = |failure| {
            line(NetEvent::ConnectionFailed {
                failure,
                reason: raw.into(),
            })
        };

        assert_eq!(
            refused(ConnectionFailure::NoProtocol),
            "[!] incoming connection refused: the peer asked for a protocol that this node \
             does not accept now"
        );
        assert_eq!(
            refused(ConnectionFailure::TimedOut),
            "[!] incoming connection refused: the peer did not answer in time"
        );
        assert_eq!(
            refused(ConnectionFailure::Other),
            "[!] incoming connection refused: the handshake failed"
        );
    }

    #[test]
    fn the_events_of_the_revocation_list_name_the_version_and_the_source() {
        assert_eq!(
            line(NetEvent::RevocationListUpdated {
                from: Some(peer()),
                version: 3
            }),
            "revocation list v3 from bf585af6f8"
        );
        assert_eq!(
            line(NetEvent::RevocationListUpdated {
                from: None,
                version: 12
            }),
            "revocation list v12 from file"
        );
        assert_eq!(
            line(NetEvent::RevocationSyncFailed {
                peer: Some(peer()),
                reason: "the list is not valid"
            }),
            "[!] revocation list from bf585af6f8 not taken: the list is not valid"
        );
        assert_eq!(
            line(NetEvent::RevocationSyncFailed {
                peer: None,
                reason: "the file does not hold a revocation list"
            }),
            "[!] revocation list from file not taken: the file does not hold a revocation list"
        );
        assert_eq!(
            line(NetEvent::ThisDeviceRevoked { version: 4 }),
            "[x] revocation list v4 names this device"
        );
        assert_eq!(
            dial_event_line(&NetEvent::RevocationListUpdated {
                from: Some(peer()),
                version: 3
            })
            .unwrap(),
            "revocation list v3 from bf585af6f8"
        );
    }

    #[test]
    fn only_a_list_that_names_the_device_ends_the_node() {
        assert!(ends_the_node(&NetEvent::ThisDeviceRevoked { version: 1 }));
        assert!(!ends_the_node(&NetEvent::RevocationListUpdated {
            from: None,
            version: 1
        }));
        assert!(!ends_the_node(&NetEvent::EventsMissed { missed: 1 }));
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
    fn a_node_that_cannot_be_reached_gets_one_line_without_the_cause_chain() {
        let peer: NodeId = NODE.parse().unwrap();
        let chain = Error::Connect(Box::new(std::io::Error::other(
            "Connecting: no addressing information available",
        )));
        let expected = format!(
            "cannot reach {}: the node is offline or the key is wrong. \
             Check the key, and run `net listen` on the other node.",
            peer.short()
        );

        for error in [chain, Error::ConnectTimeout] {
            let text = dial_refusal(&error, peer, true).unwrap();
            assert_eq!(text, expected);
            assert_eq!(text.lines().count(), 1);
        }
        assert_eq!(dial_refusal(&Error::EchoMismatch, peer, true), None);
    }

    #[test]
    fn an_open_directory_gets_a_warning_with_the_command_that_closes_it() {
        let dir = std::env::temp_dir().join(format!("net-cli-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set = |mode| {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap()
            };
            set(0o775);
            let found = net_core::OpenDirectory::check(&dir).unwrap();
            assert_eq!(
                super::open_directory_warning(&found),
                format!(
                    "warning: {dir} can be written by other users of this machine (mode 775). \
                     Someone who writes it can replace your keys. Fix it: chmod go-w {dir}",
                    dir = dir.display()
                )
            );
            set(0o700);
        }
        assert_eq!(net_core::OpenDirectory::check(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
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
