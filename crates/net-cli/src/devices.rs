use std::{
    io::stdin,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Result, anyhow, bail};
use net_core::{
    DeviceName, DeviceProof, DeviceRole, Error, Identity, IssuedDevice, NodeId, ProbeStatus,
    RevocationList, RootStore, Route,
};

use crate::{
    ask_failed, bind,
    cli::default_root_dir,
    clock::seconds_since_epoch,
    context::{NodeArgs, load_identity},
    not_saved, online,
    output::{
        NO_PROOF, NOT_NEWER, OTHER_OWNER, file_exists, install_notice, issue_notice, ms,
        not_replaced, revoked_line, show_text,
    },
    own_files,
    pair::unlocked,
    pair_output::CLOCK,
    passphrase::unlock,
    phrase::root_store,
    proof::{
        chosen_services, drop_outdated_list, installed, own_copy, proof_path, read_text,
        refuse_proof, revocation, revoked_path,
    },
    quorum::REVOKED_NEEDS_ROTATION,
    refuse,
    rotate::replaced_notice,
    services,
};

pub const NO_DEVICES: &str = "No device is in the registry of this machine. `net device issue` and `net pair invite` add devices.";
pub const OWN_MACHINE: &str =
    "this is the machine that holds the root keys. It cannot revoke itself.";
pub const RUNNING_NODE: &str = "A `net listen` that runs on this machine takes the list within a few seconds.\n\
     Each other device takes the list when it connects to a device that has it.";

const SECONDS_PER_DAY: u64 = 86_400;
const UNNAMED: &str = "(no name)";
const NOT_CHECKED: &str = "not checked: another command of The Net is using this device";
const UNKNOWN: &str = "-";

pub fn date(seconds: u64) -> String {
    let days = seconds / SECONDS_PER_DAY + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    pub id: String,
    pub role: String,
    pub issued: String,
    pub status: String,
}

fn shown(name: &DeviceName) -> String {
    match name.as_str() {
        "" => UNNAMED.to_string(),
        name => name.to_string(),
    }
}

fn status(revoked: bool, own: bool) -> String {
    match (revoked, own) {
        (true, _) => "revoked".to_string(),
        (false, true) => "this machine".to_string(),
        (false, false) => String::new(),
    }
}

pub fn rows(
    devices: &[IssuedDevice],
    list: Option<&RevocationList>,
    own: Option<NodeId>,
) -> Vec<Row> {
    let revoked = |node: &NodeId| list.is_some_and(|list| list.contains(node));
    let issued = devices.iter().map(|device| Row {
        name: shown(device.name()),
        id: device.node().short(),
        role: device.role().to_string(),
        issued: date(device.issued_at()),
        status: status(revoked(&device.node()), own == Some(device.node())),
    });
    let only_revoked = list
        .map(RevocationList::nodes)
        .unwrap_or_default()
        .iter()
        .filter(|node| !devices.iter().any(|device| device.node() == **node))
        .map(|node| Row {
            name: UNKNOWN.to_string(),
            id: node.short(),
            role: UNKNOWN.to_string(),
            issued: UNKNOWN.to_string(),
            status: status(true, false),
        });
    issued.chain(only_revoked).collect()
}

pub fn table(rows: &[Row]) -> String {
    if rows.is_empty() {
        return NO_DEVICES.to_string();
    }
    let head = Row {
        name: "NAME".to_string(),
        id: "ID".to_string(),
        role: "ROLE".to_string(),
        issued: "ISSUED".to_string(),
        status: "STATUS".to_string(),
    };
    grid(
        std::iter::once(&head)
            .chain(rows)
            .map(|row| {
                [&row.name, &row.id, &row.role, &row.issued, &row.status]
                    .map(String::clone)
                    .to_vec()
            })
            .collect(),
    )
}

pub const NO_PROOF_LOCAL: &str = "this machine has no device proof; showing the local table only";

pub fn checking_notice(count: usize) -> String {
    match count {
        1 => "checking 1 device…".to_string(),
        count => format!("checking {count} devices…"),
    }
}

pub fn to_probe(
    devices: &[IssuedDevice],
    list: Option<&RevocationList>,
    own: Option<NodeId>,
) -> Vec<NodeId> {
    let mut nodes: Vec<NodeId> = Vec::new();
    for device in devices {
        let node = device.node();
        let revoked = list.is_some_and(|list| list.contains(&node));
        if !revoked && own != Some(node) && !nodes.contains(&node) {
            nodes.push(node);
        }
    }
    nodes
}

fn route_cell(route: Option<&Route>) -> &'static str {
    match route {
        Some(Route::Direct(_)) => "DIRECT",
        Some(Route::Relay(_)) => "RELAY",
        Some(_) => "OTHER",
        None => UNKNOWN,
    }
}

fn reach_cells(status: Option<&ProbeStatus>) -> [String; 4] {
    let (online, route, rtt, note) = match status {
        Some(ProbeStatus::Online { route, rtt }) => (
            "yes",
            route_cell(route.as_ref()),
            format!("{:.1} ms", ms(*rtt)),
            "",
        ),
        Some(ProbeStatus::Offline(reason)) => ("no", UNKNOWN, UNKNOWN.to_string(), *reason),
        Some(ProbeStatus::Paused) => (UNKNOWN, UNKNOWN, UNKNOWN.to_string(), NOT_CHECKED),
        _ => (UNKNOWN, UNKNOWN, UNKNOWN.to_string(), ""),
    };
    [online.to_string(), route.to_string(), rtt, note.to_string()]
}

pub fn online_table(
    devices: &[IssuedDevice],
    list: Option<&RevocationList>,
    own: Option<NodeId>,
    probes: &[(NodeId, ProbeStatus)],
) -> String {
    let rows = rows(devices, list, own);
    if rows.is_empty() {
        return NO_DEVICES.to_string();
    }
    let head = [
        "NAME", "ID", "ROLE", "ISSUED", "ONLINE", "ROUTE", "RTT", "STATUS",
    ];
    let lines = rows.into_iter().enumerate().map(|(index, row)| {
        let probed = devices
            .get(index)
            .filter(|_| row.status.is_empty())
            .and_then(|device| probes.iter().find(|(node, _)| *node == device.node()))
            .map(|(_, status)| status);
        let [online, route, rtt, note] = reach_cells(probed);
        let status = if row.status.is_empty() {
            note
        } else {
            row.status
        };
        vec![
            row.name, row.id, row.role, row.issued, online, route, rtt, status,
        ]
    });
    grid(
        std::iter::once(head.map(str::to_string).to_vec())
            .chain(lines)
            .collect(),
    )
}

pub fn grid(lines: Vec<Vec<String>>) -> String {
    let columns = lines.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|column| {
            lines
                .iter()
                .filter_map(|line| line.get(column))
                .map(|cell| cell.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    lines
        .iter()
        .map(|line| {
            line.iter()
                .zip(&widths)
                .map(|(cell, width)| format!("{cell:width$}"))
                .collect::<Vec<_>>()
                .join("  ")
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub node: NodeId,
    pub name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum NoTarget {
    Unknown(String),
    Ambiguous(String, Vec<IssuedDevice>),
    AlreadyRevoked(String),
    OwnMachine,
}

pub fn resolve(
    wanted: &str,
    devices: &[IssuedDevice],
    list: Option<&RevocationList>,
    own: NodeId,
) -> Result<Target, NoTarget> {
    let revoked = |node: &NodeId| list.is_some_and(|list| list.contains(node));
    let latest = |node: NodeId| devices.iter().rev().find(|device| device.node() == node);

    let node = match wanted.parse::<NodeId>() {
        Ok(node) => node,
        Err(_) => {
            let named = || {
                devices
                    .iter()
                    .filter(|device| device.name().as_str() == wanted)
            };
            let mut live: Vec<&IssuedDevice> = Vec::new();
            for device in named().filter(|device| !revoked(&device.node())) {
                if !live.iter().any(|known| known.node() == device.node()) {
                    live.push(device);
                }
            }
            match live.as_slice() {
                [] if named().next().is_some() => {
                    return Err(NoTarget::AlreadyRevoked(wanted.to_string()));
                }
                [] => return Err(NoTarget::Unknown(wanted.to_string())),
                [one] => one.node(),
                _ => {
                    let candidates = live.into_iter().cloned().collect();
                    return Err(NoTarget::Ambiguous(wanted.to_string(), candidates));
                }
            }
        }
    };

    let name = match latest(node) {
        Some(device) => shown(device.name()),
        None => node.short(),
    };
    if node == own {
        return Err(NoTarget::OwnMachine);
    }
    if revoked(&node) {
        return Err(NoTarget::AlreadyRevoked(name));
    }
    Ok(Target { node, name })
}

pub fn no_target(reason: &NoTarget) -> String {
    match reason {
        NoTarget::Unknown(name) => format!(
            "no device with the name \"{name}\" is in the registry of this machine. \
             `net devices` lists the devices. A device that is not in the list is revoked by its full key."
        ),
        NoTarget::Ambiguous(name, candidates) => {
            let lines: Vec<String> = candidates
                .iter()
                .map(|device| {
                    format!(
                        "  {}  {}  issued {}",
                        device.node(),
                        device.role(),
                        date(device.issued_at())
                    )
                })
                .collect();
            format!(
                "{} devices have the name \"{name}\". Give the key of the one to revoke:\n{}",
                candidates.len(),
                lines.join("\n")
            )
        }
        NoTarget::AlreadyRevoked(name) => {
            format!("{name} is already revoked. Nothing was changed.")
        }
        NoTarget::OwnMachine => OWN_MACHINE.to_string(),
    }
}

pub fn revoke_refusal(error: &Error) -> Option<String> {
    match error {
        Error::AlreadyRevoked { node } => Some(no_target(&NoTarget::AlreadyRevoked(node.short()))),
        Error::CannotRevokeSelf => Some(OWN_MACHINE.to_string()),
        Error::RevocationListFull => {
            Some("the revocation list is full. No more devices can be revoked.".to_string())
        }
        Error::RevocationBusy { path } => Some(format!(
            "{} exists: another revocation runs now, or an earlier one was interrupted. \
             If none runs, remove the file and try again.",
            path.display()
        )),
        _ => None,
    }
}

pub fn devices_refusal(error: &Error) -> Option<String> {
    match error {
        Error::DeviceIsRevoked { node } => Some(format!(
            "the device {} is revoked. A revoked device gets no proof. \
             Make a new key on the device and use the new key.",
            node.short()
        )),
        Error::InvalidDevicesFile { path, reason } => Some(format!(
            "{} is damaged: {reason}. Nothing was changed.",
            path.display()
        )),
        Error::DevicesBusy { path } => Some(format!(
            "{} exists: another proof is issued now, or an earlier issue was interrupted. \
             If none runs, remove the file and try again.",
            path.display()
        )),
        Error::DevicesFull => Some(
            "the registry of devices is full. No more proofs can be issued on this machine."
                .to_string(),
        ),
        _ => None,
    }
}

pub fn revoked_notice(name: &str, list: &RevocationList) -> String {
    format!("{name} is revoked (list version {})", list.version())
}

pub fn seeded_notice(list: &RevocationList) -> String {
    format!(
        "The revocation list (version {}) is stored next to the node key.",
        list.version()
    )
}

pub fn list_stored(path: &Path) -> String {
    format!("The list is stored in {}.\n{RUNNING_NODE}", path.display())
}

pub fn list_not_stored_without_proof(source: &Path) -> String {
    format!(
        "This machine has no device proof, so its node keeps no copy of the list. The list is in {}.",
        source.display()
    )
}

pub fn list_not_stored(source: &Path, target: &Path, error: &Error) -> String {
    format!(
        "The device is revoked, but the list was not copied to {}: {error}.\n\
         Copy {} to that file by hand.",
        target.display(),
        source.display()
    )
}

pub(crate) async fn device_issue(
    root_dir: Option<PathBuf>,
    node: NodeId,
    role: DeviceRole,
    name: DeviceName,
    out: Option<PathBuf>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let target = out.clone();

    let proof = tokio::task::spawn_blocking(move || {
        issue(&store, node, role, name, issued_at, target.as_deref())
    })
    .await??;
    eprintln!("{}", issue_notice(&proof, out.as_deref()));
    if out.is_none() {
        println!("{proof}");
    }
    Ok(())
}

pub(crate) fn issue(
    store: &RootStore,
    node: NodeId,
    role: DeviceRole,
    name: DeviceName,
    issued_at: u64,
    out: Option<&Path>,
) -> Result<DeviceProof> {
    if let Some(path) = out
        && path.try_exists()?
    {
        bail!(file_exists(path));
    }

    let proof = match store.issue_device(node, role.clone(), name.clone(), issued_at, None) {
        Err(Error::PassphraseRequired) => {
            let passphrase = unlock().map_err(ask_failed)?;
            store.issue_device(node, role, name, issued_at, Some(&passphrase))
        }
        other => other,
    }
    .map_err(refuse)?;

    if let Some(path) = out {
        proof.save(path).map_err(not_saved)?;
    }
    Ok(proof)
}

pub(crate) async fn device_install(
    key_file: PathBuf,
    text: Option<String>,
    from_file: Option<PathBuf>,
) -> Result<()> {
    let path = std::path::absolute(proof_path(&key_file))?;
    let target = path.clone();

    let (proof, replaced) =
        tokio::task::spawn_blocking(move || install(&key_file, &target, text, from_file)).await??;
    match replaced {
        Some(list_removed) => eprintln!("{}", replaced_notice(&proof, &path, list_removed)),
        None => eprintln!("{}", install_notice(&proof, &path)),
    }
    Ok(())
}

pub(crate) fn install(
    key_file: &Path,
    path: &Path,
    text: Option<String>,
    from_file: Option<PathBuf>,
) -> Result<(DeviceProof, Option<bool>)> {
    let stored = path.try_exists()?;
    if stored && !key_file.try_exists()? {
        bail!(file_exists(path));
    }
    let proof = match (from_file, text.as_deref()) {
        (Some(file), _) => DeviceProof::load(&file),
        (None, Some("-")) => read_text(stdin().lock())?.parse(),
        (None, Some(text)) => text.parse(),
        (None, None) => bail!("no proof was given."),
    };
    let proof = match proof {
        Ok(proof) => proof,
        Err(_) if stored => bail!(file_exists(path)),
        Err(error) => return Err(refuse_proof(error)),
    };

    let own = load_identity(key_file)?.id();
    if !stored {
        proof.install(path, &own).map_err(refuse_proof)?;
        return Ok((proof, None));
    }
    match proof.update(path, &own) {
        Ok(()) => {
            let list_removed = drop_outdated_list(key_file, &proof)?;
            Ok((proof, Some(list_removed)))
        }
        Err(error @ Error::WriteFile { .. }) => Err(error.into()),
        Err(_) => {
            let same_owner = installed(path, Some(own))
                .ok()
                .flatten()
                .is_some_and(|held| {
                    proof.cert().node() == own
                        && proof.cert().person_id() == held.cert().person_id()
                });
            let reason = if same_owner { NOT_NEWER } else { OTHER_OWNER };
            bail!(not_replaced(path, reason))
        }
    }
}

pub(crate) async fn device_show(key_file: PathBuf) -> Result<()> {
    let path = std::path::absolute(proof_path(&key_file))?;
    let target = path.clone();

    let (proof, list) = tokio::task::spawn_blocking(move || {
        let own = if key_file.try_exists()? {
            Some(Identity::load_or_create(&key_file)?.id())
        } else {
            None
        };
        let proof = installed(&target, own)?;
        let list = revocation(&revoked_path(&key_file), proof.as_ref())?;
        anyhow::Ok((proof, list))
    })
    .await??;
    match proof {
        Some(proof) => {
            println!("{}", show_text(&proof, &path));
            if let Some(list) = list {
                println!("{}", revoked_line(&list));
            }
            Ok(())
        }
        None => bail!(NO_PROOF),
    }
}

const PROBE_LIMIT: Duration = Duration::from_secs(15);

pub(crate) async fn devices(
    root_dir: Option<PathBuf>,
    args: NodeArgs,
    offline: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let key_file = args.key_file.clone();
    let (devices, list, own, proved) = tokio::task::spawn_blocking(move || {
        let store = root_store(&dir);
        let devices = store.devices().map_err(refuse)?;
        let list = store.revocation_list().map_err(refuse)?;
        let own = if key_file.try_exists()? {
            Some(load_identity(&key_file)?.id())
        } else {
            None
        };
        let proved = !offline
            && own.is_some()
            && installed(&std::path::absolute(proof_path(&key_file))?, own)?.is_some();
        anyhow::Ok((devices, list, own, proved))
    })
    .await??;

    if offline || !proved {
        if !offline {
            eprintln!("{NO_PROOF_LOCAL}");
        }
        println!("{}", table(&rows(&devices, list.as_ref(), own)));
        return Ok(());
    }

    let nodes = to_probe(&devices, list.as_ref(), own);
    let mut probes = Vec::new();
    if !nodes.is_empty() {
        if online(&args).await.is_err() {
            let key_file = args.key_file.clone();
            tokio::task::spawn_blocking(move || chosen_services(&key_file)).await??;
            eprintln!("{}", services::DEVICES_NOTE);
            println!("{}", table(&rows(&devices, list.as_ref(), own)));
            return Ok(());
        }
        eprintln!("{}", checking_notice(nodes.len()));
        let node = bind(args).await?;
        let found = node.probe(&nodes, PROBE_LIMIT).await;
        node.close().await;
        probes.extend(
            found
                .iter()
                .map(|probe| (probe.node(), probe.status().clone())),
        );
    }
    println!("{}", online_table(&devices, list.as_ref(), own, &probes));
    Ok(())
}

pub(crate) async fn device_revoke(
    root_dir: Option<PathBuf>,
    key_file: PathBuf,
    wanted: String,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || revoke(&dir, &key_file, &wanted)).await?
}

pub(crate) fn revoke(dir: &Path, key_file: &Path, wanted: &str) -> Result<()> {
    let store = root_store(dir);
    let devices = store.devices().map_err(refuse)?;
    let list = store.revocation_list().map_err(refuse)?;
    let own = load_identity(key_file)?.id();
    own_files(dir, key_file, own);
    let target = resolve(wanted, &devices, list.as_ref(), own)
        .map_err(|reason| anyhow!(no_target(&reason)))?;

    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let list = store
        .revoke(target.node, own, passphrase.as_ref())
        .map_err(refuse)?;
    println!("{}", revoked_notice(&target.name, &list));
    if store.after_revocation().map_err(refuse)?.is_some() {
        eprintln!("{REVOKED_NEEDS_ROTATION}");
    }

    let source = dir.join("revoked.list");
    let path = std::path::absolute(revoked_path(key_file))?;
    match own_copy(&list, key_file, &path, own) {
        Ok(true) => eprintln!("{}", list_stored(&path)),
        Ok(false) => eprintln!("{}", list_not_stored_without_proof(&source)),
        Err(error) => bail!(list_not_stored(&source, &path, &error)),
    }
    Ok(())
}

#[cfg(test)]
mod seeded {
    use net_core::Identity;

    use super::seeded_notice;
    use crate::testing::{TempDir, plain_store};

    #[test]
    fn the_notice_of_a_stored_list_names_its_version() {
        let dir = TempDir::new("seeded-notice");
        let store = plain_store(&dir);
        let (gone, own) = (Identity::generate().id(), Identity::generate().id());
        let list = store.revoke(gone, own, None).unwrap();

        assert_eq!(
            seeded_notice(&list),
            "The revocation list (version 1) is stored next to the node key."
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, time::Duration};

    use net_core::{
        DeviceActions, DeviceRole, Error, Identity, IssuedDevice, NodeId, ProbeStatus, RootStore,
        Route,
    };

    use super::{
        NO_DEVICES, NO_PROOF_LOCAL, NoTarget, OWN_MACHINE, Row, Target, checking_notice, date,
        devices_refusal, list_not_stored, list_not_stored_without_proof, list_stored, no_target,
        online_table, resolve, revoke_refusal, revoked_notice, rows, table, to_probe,
    };
    use crate::testing::{TempDir, plain_store};

    const DAY: u64 = 86_400;

    struct Root {
        _dir: TempDir,
        store: RootStore,
        own: NodeId,
    }

    fn root() -> Root {
        let dir = TempDir::new("devices");
        let store = plain_store(&dir);
        Root {
            _dir: dir,
            store,
            own: Identity::generate().id(),
        }
    }

    impl Root {
        fn issue(&self, name: &str, role: DeviceRole, at: u64) -> NodeId {
            let node = Identity::generate().id();
            self.issue_for(node, name, role, at);
            node
        }

        fn issue_for(&self, node: NodeId, name: &str, role: DeviceRole, at: u64) {
            self.store
                .issue_device(node, role, name.parse().unwrap(), at, None)
                .unwrap();
        }

        fn devices(&self) -> Vec<IssuedDevice> {
            self.store.devices().unwrap()
        }

        fn resolve(&self, wanted: &str) -> Result<Target, NoTarget> {
            let list = self.store.revocation_list().unwrap();
            resolve(wanted, &self.devices(), list.as_ref(), self.own)
        }

        fn revoke(&self, node: NodeId) {
            self.store.revoke(node, self.own, None).unwrap();
        }
    }

    #[test]
    fn a_date_is_the_day_in_utc() {
        for (seconds, day) in [
            (0, "1970-01-01"),
            (DAY - 1, "1970-01-01"),
            (DAY, "1970-01-02"),
            (58 * DAY, "1970-02-28"),
            (59 * DAY, "1970-03-01"),
            (364 * DAY, "1970-12-31"),
            (365 * DAY, "1971-01-01"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_709_164_800, "2024-02-29"),
            (1_735_689_599, "2024-12-31"),
            (1_735_689_600, "2025-01-01"),
            (1_765_000_000, "2025-12-06"),
            (4_107_542_400, "2100-03-01"),
            (4_102_444_800, "2100-01-01"),
        ] {
            assert_eq!(date(seconds), day, "{seconds}");
        }
    }

    #[test]
    fn the_rows_are_the_issued_devices_and_then_the_devices_that_are_only_revoked() {
        let root = root();
        let limited = DeviceRole::Limited(DeviceActions::none());
        let laptop = root.issue("laptop", DeviceRole::Full, 1_765_000_000);
        let phone = root.issue("phone", limited, 1_765_000_000 + DAY);
        let unnamed = root.issue("", DeviceRole::Full, 1_765_000_000);
        root.issue_for(root.own, "desktop", DeviceRole::Full, 1_765_000_000);
        let old = Identity::generate().id();
        root.revoke(phone);
        root.revoke(old);
        let list = root.store.revocation_list().unwrap();
        let row = |name: &str, node: NodeId, role: &str, issued: &str, status: &str| Row {
            name: name.to_string(),
            id: node.short(),
            role: role.to_string(),
            issued: issued.to_string(),
            status: status.to_string(),
        };

        assert_eq!(
            rows(&root.devices(), list.as_ref(), Some(root.own)),
            [
                row("laptop", laptop, "full", "2025-12-06", ""),
                row("phone", phone, "limited", "2025-12-07", "revoked"),
                row("(no name)", unnamed, "full", "2025-12-06", ""),
                row("desktop", root.own, "full", "2025-12-06", "this machine"),
                row("-", old, "-", "-", "revoked"),
            ]
        );
        assert_eq!(rows(&root.devices(), None, None)[1].status, "");
        assert_eq!(rows(&root.devices(), None, None)[3].status, "");
        assert_eq!(rows(&root.devices(), None, None).len(), 4);
        assert_eq!(rows(&[], list.as_ref(), None).len(), 2);
    }

    #[test]
    fn the_table_has_a_head_and_columns_as_wide_as_their_longest_cell() {
        let row = |name: &str, id: &str, role: &str, issued: &str, status: &str| Row {
            name: name.to_string(),
            id: id.to_string(),
            role: role.to_string(),
            issued: issued.to_string(),
            status: status.to_string(),
        };

        let text = table(&[
            row("laptop of Ivan", "bf585af6f8", "full", "2025-12-06", ""),
            row("phone", "0a1b2c3d4e", "limited", "2025-12-07", "revoked"),
            row("-", "99887766aa", "-", "-", "revoked"),
        ]);

        assert_eq!(
            text,
            "NAME            ID          ROLE     ISSUED      STATUS\n\
             laptop of Ivan  bf585af6f8  full     2025-12-06\n\
             phone           0a1b2c3d4e  limited  2025-12-07  revoked\n\
             -               99887766aa  -        -           revoked"
        );
        assert_eq!(table(&[]), NO_DEVICES);
    }

    fn online(route: Option<Route>, millis: u64) -> ProbeStatus {
        ProbeStatus::Online {
            route,
            rtt: Duration::from_micros(millis * 1000 + 240),
        }
    }

    #[test]
    fn the_online_table_shows_the_route_and_the_time_of_each_device_that_was_probed() {
        let root = root();
        root.issue_for(root.own, "desktop", DeviceRole::Full, 20_428 * DAY);
        let laptop = root.issue("laptop", DeviceRole::Full, 20_428 * DAY);
        let phone = root.issue(
            "phone",
            DeviceRole::Limited(DeviceActions::none()),
            20_429 * DAY,
        );
        let tablet = root.issue("tablet", DeviceRole::Full, 20_429 * DAY);
        let old = root.issue("old phone", DeviceRole::Full, 20_429 * DAY);
        let late = root.issue(
            "tv",
            DeviceRole::Limited(DeviceActions::none()),
            20_429 * DAY,
        );
        let unseen = root.issue(
            "watch",
            DeviceRole::Limited(DeviceActions::none()),
            20_429 * DAY,
        );
        let gone = Identity::generate().id();
        root.store.revoke(old, root.own, None).unwrap();
        let list = root.store.revoke(gone, root.own, None).unwrap();
        let relay: net_core::RelayAddr = "https://relay.example".parse().unwrap();
        let probes = [
            (tablet, ProbeStatus::Offline("no answer")),
            (
                laptop,
                online(Some(Route::Direct("192.168.1.7:4000".parse().unwrap())), 3),
            ),
            (phone, online(Some(Route::Relay(relay)), 48)),
            (late, online(None, 120)),
            (old, online(None, 1)),
            (root.own, online(None, 1)),
        ];

        let text = online_table(&root.devices(), Some(&list), Some(root.own), &probes);

        let short = |node: NodeId| node.short();
        assert_eq!(
            text,
            format!(
                "NAME       ID          ROLE     ISSUED      ONLINE  ROUTE   RTT       STATUS\n\
                 desktop    {}  full     2025-12-06  -       -       -         this machine\n\
                 laptop     {}  full     2025-12-06  yes     DIRECT  3.2 ms\n\
                 phone      {}  limited  2025-12-07  yes     RELAY   48.2 ms\n\
                 tablet     {}  full     2025-12-07  no      -       -         no answer\n\
                 old phone  {}  full     2025-12-07  -       -       -         revoked\n\
                 tv         {}  limited  2025-12-07  yes     -       120.2 ms\n\
                 watch      {}  limited  2025-12-07  -       -       -\n\
                 -          {}  -        -           -       -       -         revoked",
                short(root.own),
                short(laptop),
                short(phone),
                short(tablet),
                short(old),
                short(late),
                short(unseen),
                short(gone),
            )
        );
        assert_eq!(online_table(&[], None, None, &probes), NO_DEVICES);
    }

    #[test]
    fn a_route_that_this_version_does_not_know_is_shown_as_other() {
        let root = root();
        let laptop = root.issue("laptop", DeviceRole::Full, 20_428 * DAY);
        let probes = [(laptop, online(Some(Route::Other("x".to_string())), 2))];

        let text = online_table(&root.devices(), None, None, &probes);

        assert!(text.ends_with("yes     OTHER  2.2 ms"), "{text}");
    }

    #[test]
    fn only_devices_that_are_not_revoked_and_not_this_machine_are_probed() {
        let root = root();
        root.issue_for(root.own, "desktop", DeviceRole::Full, DAY);
        let laptop = root.issue("laptop", DeviceRole::Full, DAY);
        let phone = root.issue("phone", DeviceRole::Limited(DeviceActions::none()), DAY);
        let old = root.issue("old phone", DeviceRole::Full, DAY);
        root.issue_for(laptop, "laptop again", DeviceRole::Full, DAY);
        let list = root.store.revoke(old, root.own, None).unwrap();
        let devices = root.devices();

        assert_eq!(
            to_probe(&devices, Some(&list), Some(root.own)),
            [laptop, phone]
        );
        assert_eq!(
            to_probe(&devices, None, Some(root.own)),
            [laptop, phone, old]
        );
        assert_eq!(
            to_probe(&devices, Some(&list), None),
            [root.own, laptop, phone]
        );
        assert!(to_probe(&[], Some(&list), Some(root.own)).is_empty());
    }

    #[test]
    fn the_notices_of_the_online_check_are_plain() {
        assert_eq!(checking_notice(1), "checking 1 device…");
        assert_eq!(checking_notice(3), "checking 3 devices…");
        assert_eq!(checking_notice(0), "checking 0 devices…");
        assert_eq!(
            NO_PROOF_LOCAL,
            "this machine has no device proof; showing the local table only"
        );
    }

    #[test]
    fn a_wide_character_in_a_name_counts_as_one_column() {
        let text = table(&[Row {
            name: "ноутбук".to_string(),
            id: "bf585af6f8".to_string(),
            role: "full".to_string(),
            issued: "2025-12-06".to_string(),
            status: String::new(),
        }]);

        assert_eq!(
            text,
            "NAME     ID          ROLE  ISSUED      STATUS\nноутбук  bf585af6f8  full  2025-12-06"
        );
    }

    #[test]
    fn a_name_that_one_device_has_gives_that_device() {
        let root = root();
        let laptop = root.issue("laptop", DeviceRole::Full, 1);
        root.issue("phone", DeviceRole::Full, 2);

        assert_eq!(
            root.resolve("laptop"),
            Ok(Target {
                node: laptop,
                name: "laptop".to_string()
            })
        );
        assert_eq!(
            root.resolve("Laptop"),
            Err(NoTarget::Unknown("Laptop".to_string()))
        );
        assert_eq!(
            root.resolve("lap"),
            Err(NoTarget::Unknown("lap".to_string()))
        );
    }

    #[test]
    fn a_full_key_gives_the_device_also_when_the_registry_does_not_know_it() {
        let root = root();
        let laptop = root.issue("laptop", DeviceRole::Full, 1);
        root.issue_for(laptop, "laptop again", DeviceRole::Full, 2);
        let old = Identity::generate().id();

        assert_eq!(
            root.resolve(&laptop.to_string()),
            Ok(Target {
                node: laptop,
                name: "laptop again".to_string()
            })
        );
        assert_eq!(
            root.resolve(&old.to_string()),
            Ok(Target {
                node: old,
                name: old.short()
            })
        );
        assert_eq!(
            root.resolve(&old.short()),
            Err(NoTarget::Unknown(old.short()))
        );
    }

    #[test]
    fn a_name_that_several_devices_have_lists_them() {
        let root = root();
        let first = root.issue("phone", DeviceRole::Full, 1_765_000_000);
        root.issue_for(first, "phone", DeviceRole::Full, 1_765_000_001);
        let second = root.issue("phone", DeviceRole::Full, 1_765_000_000 + DAY);
        let third = root.issue("phone", DeviceRole::Full, 3);

        let Err(NoTarget::Ambiguous(name, candidates)) = root.resolve("phone") else {
            panic!("the name is not ambiguous");
        };
        assert_eq!(name, "phone");
        let nodes: Vec<NodeId> = candidates.iter().map(IssuedDevice::node).collect();
        assert_eq!(nodes, [first, second, third]);

        root.revoke(third);
        let Err(reason) = root.resolve("phone") else {
            panic!("the name is not ambiguous");
        };
        assert_eq!(
            no_target(&reason),
            format!(
                "2 devices have the name \"phone\". Give the key of the one to revoke:\n  \
                 {first}  full  issued 2025-12-06\n  \
                 {second}  full  issued 2025-12-07"
            )
        );

        root.revoke(first);
        assert_eq!(
            root.resolve("phone"),
            Ok(Target {
                node: second,
                name: "phone".to_string()
            })
        );
    }

    #[test]
    fn a_device_that_is_revoked_or_is_this_machine_is_not_revoked() {
        let root = root();
        let phone = root.issue("phone", DeviceRole::Full, 1);
        root.issue_for(root.own, "desktop", DeviceRole::Full, 1);
        let old = Identity::generate().id();
        root.revoke(phone);
        root.revoke(old);
        let revoked = |name: String| Err(NoTarget::AlreadyRevoked(name));

        assert_eq!(root.resolve("phone"), revoked("phone".to_string()));
        assert_eq!(
            root.resolve(&phone.to_string()),
            revoked("phone".to_string())
        );
        assert_eq!(root.resolve(&old.to_string()), revoked(old.short()));
        assert_eq!(root.resolve("desktop"), Err(NoTarget::OwnMachine));
        assert_eq!(
            root.resolve(&root.own.to_string()),
            Err(NoTarget::OwnMachine)
        );
    }

    #[test]
    fn the_refusals_of_a_target_are_plain_texts() {
        assert_eq!(
            no_target(&NoTarget::Unknown("tablet".to_string())),
            "no device with the name \"tablet\" is in the registry of this machine. \
             `net devices` lists the devices. A device that is not in the list is revoked by its full key."
        );
        assert_eq!(
            no_target(&NoTarget::AlreadyRevoked("phone".to_string())),
            "phone is already revoked. Nothing was changed."
        );
        assert_eq!(
            no_target(&NoTarget::OwnMachine),
            "this is the machine that holds the root keys. It cannot revoke itself."
        );
        assert_eq!(OWN_MACHINE, no_target(&NoTarget::OwnMachine));
    }

    #[test]
    fn the_errors_of_the_core_are_plain_texts() {
        let node = Identity::generate().id();
        let path = Path::new("/h/root/devices.list.tmp").to_path_buf();

        assert_eq!(
            revoke_refusal(&Error::AlreadyRevoked { node }).unwrap(),
            format!("{} is already revoked. Nothing was changed.", node.short())
        );
        assert_eq!(
            revoke_refusal(&Error::CannotRevokeSelf).unwrap(),
            OWN_MACHINE
        );
        assert_eq!(
            revoke_refusal(&Error::RevocationListFull).unwrap(),
            "the revocation list is full. No more devices can be revoked."
        );
        assert_eq!(
            revoke_refusal(&Error::RevocationBusy { path: path.clone() }).unwrap(),
            "/h/root/devices.list.tmp exists: another revocation runs now, or an earlier one was interrupted. \
             If none runs, remove the file and try again."
        );
        assert_eq!(revoke_refusal(&Error::ConnectTimeout), None);

        assert_eq!(
            devices_refusal(&Error::DeviceIsRevoked { node }).unwrap(),
            format!(
                "the device {} is revoked. A revoked device gets no proof. \
                 Make a new key on the device and use the new key.",
                node.short()
            )
        );
        assert_eq!(
            devices_refusal(&Error::InvalidDevicesFile {
                path: Path::new("/h/root/devices.list").to_path_buf(),
                reason: "the version is not known"
            })
            .unwrap(),
            "/h/root/devices.list is damaged: the version is not known. Nothing was changed."
        );
        assert_eq!(
            devices_refusal(&Error::DevicesBusy { path }).unwrap(),
            "/h/root/devices.list.tmp exists: another proof is issued now, or an earlier issue was interrupted. \
             If none runs, remove the file and try again."
        );
        assert_eq!(
            devices_refusal(&Error::DevicesFull).unwrap(),
            "the registry of devices is full. No more proofs can be issued on this machine."
        );
        assert_eq!(devices_refusal(&Error::ConnectTimeout), None);
    }

    #[test]
    fn the_notices_of_a_revocation_name_the_device_the_version_and_the_files() {
        let root = root();
        let phone = root.issue("phone", DeviceRole::Full, 1);
        root.revoke(Identity::generate().id());
        let list = root.store.revoke(phone, root.own, None).unwrap();
        let (source, target) = (
            Path::new("/h/root/revoked.list"),
            Path::new("/h/node.revoked"),
        );

        assert_eq!(
            revoked_notice("phone", &list),
            "phone is revoked (list version 2)"
        );
        assert_eq!(
            list_stored(target),
            "The list is stored in /h/node.revoked.\n\
             A `net listen` that runs on this machine takes the list within a few seconds.\n\
             Each other device takes the list when it connects to a device that has it."
        );
        assert_eq!(
            list_not_stored_without_proof(source),
            "This machine has no device proof, so its node keeps no copy of the list. \
             The list is in /h/root/revoked.list."
        );
        assert_eq!(
            list_not_stored(source, target, &Error::RevocationListFull),
            "The device is revoked, but the list was not copied to /h/node.revoked: the revocation list is full.\n\
             Copy /h/root/revoked.list to that file by hand."
        );
    }
}
