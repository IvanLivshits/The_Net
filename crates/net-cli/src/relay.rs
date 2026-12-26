use std::error::Error as _;

#[cfg(feature = "relay")]
use std::{net::SocketAddr, time::Duration};
use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    AddressRecord, DeviceProof, Error, Invite, Node, OwnRelays, RelayKey, RelayList, RelayLists,
    RelayPack, RelayReach, RelaySecret, RelayStatus, SharedStatus,
};
#[cfg(feature = "relay")]
use net_core::{Locations, PortMapping, RelayServer, RelayServerConfig};

use crate::{
    cli::default_root_dir,
    clock::seconds_since_epoch,
    context::{ask_failed, load_identity, refuse},
    devices::date,
    pair::unlocked,
    pair_output::CLOCK,
    passphrase::unlock,
    phrase::root_store,
    proof::beside,
};
#[cfg(feature = "relay")]
use crate::{
    context::{NodeArgs, bind},
    net::listen,
    pair::{Own, ROOT_FALLBACK, host_name, own_proof},
    pair_output::self_notice,
    proof::proof_path,
};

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
#[cfg(feature = "relay")]
pub const SHARED_WAITING: &str = "The relay serves the devices of each person. This machine runs no node. Stop with Ctrl-C.\n\
     A build of the app takes three values: the key and one address from the lines above, and the file of `net relay record FILE`.";
#[cfg(feature = "relay")]
pub const SHARED_NO_RECORD: &str = "The relay could not sign its address record, so no device would find it. \
     The relay list of this machine does not name the key of this relay.";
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
            status.explain_reach(),
            by.short(),
            date(at)
        ),
        _ => format!("reach    : {}", status.explain_reach()),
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
    if let Some(shared) = &status.shared {
        lines.push(match status.running {
            true => format!(
                "mode     : shared. {} {}",
                SharedStatus::SERVES,
                shared.explain()
            ),
            false => format!("mode     : shared. {}", SharedStatus::SERVES),
        });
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

const PACK_PROBE: usize = 4;

pub(crate) fn is_pack(path: &Path) -> bool {
    use std::io::Read;

    let mut head = [0u8; PACK_PROBE];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .is_ok_and(|()| RelayPack::is_pack(&head))
}

pub(crate) fn import_files(key_file: &Path, files: &[PathBuf], now: u64) -> Result<String> {
    let locations = beside(key_file);
    let refused = |error: Error| anyhow!(refusal(&error));
    if let [pack] = files
        && is_pack(pack)
    {
        let pack = RelayPack::load(pack).map_err(refused)?;
        let lists = locations.import_relay_pack(&pack, now).map_err(refused)?;
        return Ok(pack_taken_text(&lists));
    }
    if files.iter().any(|file| is_pack(file)) {
        bail!(PACK_ALONE);
    }
    let (list, records) = match files.split_first() {
        Some((first, rest)) if RelayList::load(first).is_ok_and(|list| list.is_some()) => {
            (Some(first), rest)
        }
        _ => (None, files),
    };
    let relays = match list {
        Some(list) => locations.import_relays(list, records).map_err(refused)?,
        None => {
            let loaded: Vec<AddressRecord> = records
                .iter()
                .map(|path| AddressRecord::load(path))
                .collect::<std::result::Result<_, Error>>()
                .map_err(refused)?;
            DeviceProof::load(&locations.proof_file()).map_err(refused)?;
            let taken = locations.keep_records(&loaded).map_err(refused)?;
            if taken == 0 {
                bail!(NO_RECORD_TAKEN);
            }
            locations.own_relays().map_err(refused)?
        }
    };
    Ok(imported_text(&relays))
}

pub(crate) async fn relay_import(key_file: PathBuf, files: Vec<PathBuf>) -> Result<()> {
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let text = tokio::task::spawn_blocking(move || import_files(&key_file, &files, now)).await??;
    println!("{text}");
    Ok(())
}

pub(crate) fn export_pack(dir: &Path, file: &Path) -> Result<String> {
    let store = root_store(dir);
    store
        .status()
        .map_err(|error| refuse(error).context(NEEDS_ROOT))?;
    let needs_key = store.relay_pack_needs_key().map_err(refuse)?;
    let passphrase = match needs_key {
        true => unlocked(&store, || unlock().map_err(ask_failed))?,
        false => None,
    };
    let pack = store
        .relay_pack(passphrase.as_ref())
        .map_err(|error| match error {
            Error::NoRelayListed => anyhow!(NO_RELAY_TO_EXPORT),
            other => refuse(other),
        })?;
    pack.store(file).map_err(refuse)?;
    Ok(pack_made_text(&pack, file))
}

pub(crate) async fn relay_export(root_dir: Option<PathBuf>, file: PathBuf) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let text = tokio::task::spawn_blocking(move || export_pack(&dir, &file)).await??;
    println!("{text}");
    Ok(())
}

pub(crate) fn write_record(key_file: &Path, file: &Path) -> Result<String> {
    let locations = beside(key_file);
    let record = locations
        .own_relay_record()
        .map_err(|error| anyhow!(refusal(&error)))?
        .ok_or_else(|| anyhow!(NO_RECORD_YET))?;
    std::fs::write(file, record.to_canonical_bytes())?;
    Ok(record_written_text(&record, file))
}

pub(crate) async fn relay_record(key_file: PathBuf, file: PathBuf) -> Result<()> {
    let text = tokio::task::spawn_blocking(move || write_record(&key_file, &file)).await??;
    println!("{text}");
    Ok(())
}

pub(crate) async fn relay_key(key_file: PathBuf) -> Result<()> {
    let (key, made) = tokio::task::spawn_blocking(move || {
        let path = beside(&key_file).relay_key_file();
        let made = !path.try_exists()?;
        let secret = RelaySecret::load_or_create(&path)?;
        Ok::<_, anyhow::Error>((secret.public(), made))
    })
    .await??;
    println!("{key}");
    if made {
        eprintln!("{}", KEY_MADE);
    }
    Ok(())
}

#[cfg(feature = "relay")]
pub(crate) async fn relay_serve(
    args: NodeArgs,
    port: u16,
    addresses: Vec<SocketAddr>,
    mapping: PortMapping,
    shared: bool,
) -> Result<()> {
    if addresses.len() > MAX_ADDRESSES {
        bail!(TOO_MANY_ADDRESSES);
    }
    if shared {
        let locations = beside(&args.key_file);
        let (file, machine) = (locations.relay_key_file(), locations.clone());
        let store = root_store(&std::path::absolute(&args.root_dir)?);
        let secret = tokio::task::spawn_blocking(move || {
            machine.check_for_shared_relay(&store)?;
            RelaySecret::load_or_create(&file)
        });
        let config = RelayServerConfig::shared(secret.await?.map_err(refuse)?, locations);
        return serve_relay_only(config, port, addresses, mapping, true).await;
    }
    let dir = std::path::absolute(&args.root_dir)?;
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let key_file = args.key_file.clone();
    let (root_dir, locations) = (dir.clone(), beside(&args.key_file));
    let only = tokio::task::spawn_blocking(move || relay_only_config(&root_dir, &locations));
    if let Some(config) = only.await?? {
        return serve_relay_only(config, port, addresses, mapping, false).await;
    }
    let prepared = tokio::task::spawn_blocking(move || prepare_relay(&dir, &key_file, now));
    let mut config = prepared.await??;
    config.port = port;
    config.locations = Some(beside(&args.key_file));
    config.addresses = addresses;
    config.mapping = mapping;

    let server = RelayServer::spawn(config)
        .await
        .map_err(|error| anyhow!(start_refusal(&error, port)))?;
    let status = server.status();
    if status.addresses.is_empty() {
        server.shutdown().await;
        bail!("{}\n{}", RelayStatus::NO_ADDRESS, NO_ADDRESS);
    }
    println!("{}", status_text(&status));
    let node = match bind(args).await {
        Ok(node) => node,
        Err(error) => {
            server.shutdown().await;
            return Err(error);
        }
    };
    let result = tokio::select! {
        result = listen(&node) => result,
        () = watch_relay(&server, &node, status) => Ok(()),
    };
    node.close().await;
    server.shutdown().await;
    result
}

#[cfg(feature = "relay")]
pub(crate) fn relay_only_config(
    dir: &Path,
    locations: &Locations,
) -> Result<Option<RelayServerConfig>> {
    if !matches!(root_store(dir).status(), Err(Error::NoRoot { .. })) {
        return Ok(None);
    }
    let lists = locations
        .relay_lists()
        .map_err(|error| anyhow!(refusal(&error)))?;
    if lists.is_none() {
        bail!(SERVE_NEEDS_LISTS);
    }
    let secret =
        RelaySecret::load(&locations.relay_key_file())?.ok_or_else(|| anyhow!(NO_RELAY_KEY))?;
    Ok(Some(RelayServerConfig::relay_only(
        secret,
        locations.clone(),
    )))
}

#[cfg(feature = "relay")]
pub(crate) async fn serve_relay_only(
    mut config: RelayServerConfig,
    port: u16,
    addresses: Vec<SocketAddr>,
    mapping: PortMapping,
    shared: bool,
) -> Result<()> {
    config.port = port;
    config.addresses = addresses;
    config.mapping = mapping;
    let record_of = config.locations.clone();
    let server = RelayServer::spawn(config)
        .await
        .map_err(|error| anyhow!(start_refusal(&error, port)))?;
    let mut seen = server.status();
    if seen.addresses.is_empty() {
        server.shutdown().await;
        bail!("{}\n{}", RelayStatus::NO_ADDRESS, NO_ADDRESS);
    }
    let signed = tokio::task::spawn_blocking(move || {
        record_of.is_some_and(|locations| matches!(locations.own_relay_record(), Ok(Some(_))))
    });
    if shared && !signed.await? {
        server.shutdown().await;
        bail!(SHARED_NO_RECORD);
    }
    println!("{}", status_text(&seen));
    let waiting = match shared {
        true => SHARED_WAITING,
        false => RELAY_ONLY_WAITING,
    };
    println!("\n{waiting}\n");
    loop {
        tokio::select! {
            next = server.status_after(&seen) => {
                let Some(next) = next else { break };
                if !shared || reach_lines(&seen) != reach_lines(&next) {
                    println!("{}", change_text(&seen, &next));
                }
                seen = next;
            }
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    server.shutdown().await;
    Ok(())
}

#[cfg(feature = "relay")]
const ASK_FIRST: Duration = Duration::from_secs(15);

#[cfg(feature = "relay")]
const ASK_EVERY: Duration = Duration::from_secs(600);

#[cfg(feature = "relay")]
const ASK_LIMIT: Duration = Duration::from_secs(20);

#[cfg(feature = "relay")]
pub(crate) async fn watch_relay(server: &RelayServer, node: &Node, mut seen: RelayStatus) {
    let mut ask_at = tokio::time::Instant::now() + ASK_FIRST;
    loop {
        tokio::select! {
            next = server.status_after(&seen) => {
                let Some(next) = next else {
                    return std::future::pending().await;
                };
                println!("{}", change_text(&seen, &next));
                seen = next;
            }
            () = tokio::time::sleep_until(ask_at) => {
                ask_at = tokio::time::Instant::now() + ASK_EVERY;
                let not_tested = matches!(seen.reach, RelayReach::NotTested { .. });
                if not_tested && !node.is_paused() {
                    server.ask_devices(node, ASK_LIMIT).await;
                }
            }
        }
    }
}

pub(crate) async fn relay_status(key_file: PathBuf) -> Result<()> {
    let status = tokio::task::spawn_blocking(move || beside(&key_file).relay_status()).await?;
    match status {
        Ok(Some(status)) => println!("{}", status_text(&status)),
        Ok(None) => println!("{}", NEVER_RAN),
        Err(error) => bail!(refusal(&error)),
    }
    Ok(())
}

#[cfg(feature = "relay")]
pub(crate) fn prepare_relay(dir: &Path, key_file: &Path, now: u64) -> Result<RelayServerConfig> {
    let store = root_store(dir);
    store
        .status()
        .map_err(|error| refuse(error).context(SERVE_NEEDS_ROOT))?;
    let own = load_identity(key_file)?.id();
    let locations = beside(key_file);
    let secret = RelaySecret::load_or_create(&locations.relay_key_file())?;
    let key = secret.public();

    let listed = store
        .relay_list()
        .map_err(refuse)?
        .is_some_and(|list| list.contains(&key));
    let path = std::path::absolute(proof_path(key_file))?;
    let has_proof = path.try_exists()?;
    if !listed || !has_proof {
        let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
        if !has_proof {
            let device = Own {
                store: &store,
                dir,
                node: own,
                path: &path,
                issued_at: now,
                passphrase: passphrase.as_ref(),
            };
            if let Some(proof) = own_proof(&device, || host_name(ROOT_FALLBACK))? {
                eprintln!("{}", self_notice(&proof));
            }
        }
        if !listed {
            let list =
                store
                    .add_relay(key, passphrase.as_ref())
                    .map_err(|error| match change_refusal(&error) {
                        Some(text) => anyhow!(text),
                        None => refuse(error),
                    })?;
            eprintln!("{}", changed_text(&list));
        }
    }
    locations
        .seed_relays(&store, own)
        .map_err(|error| anyhow!(refusal(&error)))?;
    let held = |locations: &Locations| {
        locations
            .own_relays()
            .map_err(|error| anyhow!(refusal(&error)))
    };
    if !held(&locations)?
        .list()
        .is_some_and(|list| list.contains(&key))
    {
        bail!("{}\n{}", NOT_COPIED, NO_PROOF);
    }
    Ok(RelayServerConfig::new(secret, store))
}

pub(crate) async fn relay_change(
    root_dir: Option<PathBuf>,
    key_file: PathBuf,
    key: RelayKey,
    add: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || change_relays(&dir, &key_file, key, add)).await?
}

pub(crate) fn change_relays(dir: &Path, key_file: &Path, key: RelayKey, add: bool) -> Result<()> {
    let store = root_store(dir);
    let held = store.relay_list().map_err(|error| match error {
        Error::NoRoot { .. } => refuse(error).context(NEEDS_ROOT),
        other => refuse(other),
    })?;
    let listed = held.is_some_and(|list| list.contains(&key));
    let early = match (add, listed) {
        (true, true) => Some(Error::RelayAlreadyListed { relay: key }),
        (false, false) => Some(Error::RelayNotListed { relay: key }),
        _ => None,
    };
    if let Some(error) = early {
        bail!(change_refusal(&error).unwrap_or_else(|| error.to_string()));
    }
    let own = load_identity(key_file)?.id();

    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let changed = match add {
        true => store.add_relay(key, passphrase.as_ref()),
        false => store.remove_relay(key, passphrase.as_ref()),
    };
    let list = changed.map_err(|error| match change_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    })?;
    println!("{}", changed_text(&list));

    let locations = beside(key_file);
    match locations.seed_relays(&store, own) {
        Ok(true) => {}
        Ok(false)
            if locations
                .own_relays()
                .is_ok_and(|held| held.list() == Some(&list)) => {}
        Ok(false) => eprintln!("{}", NOT_COPIED),
        Err(error) => bail!(refusal(&error)),
    }
    Ok(())
}

pub(crate) async fn announce(node: &Node, invite: &Invite) -> Result<()> {
    node.announce_invite(invite)
        .await
        .map_err(|error| match error {
            Error::RelayNotRunning => anyhow!(NOT_RUNNING),
            Error::RelayRefusedInvite => anyhow!(INVITE_REFUSED),
            Error::OwnRelayUnreachable => anyhow!(INVITE_NOT_TOLD),
            other => other.into(),
        })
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
            shared: None,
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
