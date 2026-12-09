mod cli;
mod clock;
mod devices;
mod input;
mod output;
mod pair;
mod pair_output;
mod passphrase;
mod proof;
mod qr;
mod reset;
mod rotate;
#[cfg(test)]
mod testing;

use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use net_core::{
    DeviceName, DeviceProof, DeviceRole, Error, Events, Identity, Invite, NetEvent, Node, NodeId,
    Passphrase, PersonId, RelayAddr, RootSlot, RootStore,
};
use tracing_subscriber::{EnvFilter, fmt};
use zeroize::Zeroizing;

use crate::{
    cli::{
        Cli, Cmd, DeviceCmd, PairCmd, RootCmd, default_key_file, default_root_dir, device_role,
        export_slot,
    },
    clock::seconds_since_epoch,
    devices::{
        NO_PROOF_LOCAL, checking_notice, devices_refusal, list_not_stored,
        list_not_stored_without_proof, list_stored, no_target, online_table, resolve,
        revoke_refusal, revoked_notice, rows, seeded_notice, table, to_probe,
    },
    input::read_backups,
    output::{
        NO_PROOF, NOT_NEWER, OTHER_OWNER, THIS_DEVICE_IS_REVOKED, access_line, current_route_text,
        dial_event_line, dial_hint, dial_refusal, ends_the_node, event_line, export_warning,
        file_exists, identity_exists, import_notice, import_prompt, init_notice, input_refusal,
        install_notice, issue_notice, not_replaced, passphrase_refusal, peer_line, person_line,
        ping_line, revoked_line, root_refusal, save_refusal, show_text, status_text,
    },
    pair::{
        Console, NEW_FALLBACK, Own, ROOT_FALLBACK, confirmed, deadline, host, host_name, issuer,
        not_revoked, own_proof, stdin_lines, unlocked,
    },
    pair_output::{
        CLOCK, HAS_PROOF_HERE, INVITE_HINT, WAITING, code_notice, pair_refusal, paired_notice,
        self_notice,
    },
    passphrase::{PassphraseError, choose, unlock},
    proof::{
        catch_up, drop_bundle, drop_outdated_list, drop_share, installed, node_config, own_copy,
        proof_path, read_text, refresh_own, refuse_proof, revocation, revoked_path, seed_bundle,
        seed_list,
    },
    qr::Matrix,
    reset::{
        Asking, Files, Moved, OldKey, REVOKE_QUESTION, ROOT_KEYS_STAY, forgot, join_failed, no_key,
        offers_to_revoke, owner, permitted, previous_owner_hint, question, read_line, report,
        reset_for_join, revoke_failed, revoke_hint, revoked_here, settle_old_key,
    },
    rotate::{
        NO_BUNDLE, OwnProof, PLAIN_KEYS, bundle_notice, caught_up, next_steps, no_device, no_next,
        not_caught_up, own_text, pick, replaced_notice, report_text, rotation_refusal,
    },
};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();

    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Id => {
            println!("{}", load_identity(&key_file(cli.key_file))?.id());
            Ok(())
        }
        Cmd::Listen => {
            let node = bind(node_args(cli.root_dir, cli.key_file, cli.relay, cli.port)).await?;
            let result = listen(&node).await;
            node.close().await;
            result
        }
        Cmd::Dial { key, count } => {
            let node = bind(node_args(cli.root_dir, cli.key_file, cli.relay, cli.port)).await?;
            let result = dial(&node, key, count).await;
            node.close().await;
            result
        }
        Cmd::Root { cmd: RootCmd::Init } => root_init(cli.root_dir).await,
        Cmd::Root { cmd: RootCmd::Show } => root_show(cli.root_dir).await,
        Cmd::Root {
            cmd: RootCmd::Export { next, .. },
        } => root_export(cli.root_dir, export_slot(next)).await,
        Cmd::Root {
            cmd: RootCmd::Import { expect },
        } => root_import(cli.root_dir, expect).await,
        Cmd::Root {
            cmd: RootCmd::Rotate { yes },
        } => root_rotate(cli.root_dir, key_file(cli.key_file), yes).await,
        Cmd::Root {
            cmd: RootCmd::Bundle { device, out },
        } => root_bundle(cli.root_dir, device, out).await,
        Cmd::Device {
            cmd:
                DeviceCmd::Issue {
                    node,
                    name,
                    limited,
                    out,
                },
        } => device_issue(cli.root_dir, node, device_role(limited), name, out).await,
        Cmd::Device {
            cmd: DeviceCmd::Install { proof, from_file },
        } => device_install(key_file(cli.key_file), proof, from_file).await,
        Cmd::Device {
            cmd: DeviceCmd::Show,
        } => device_show(key_file(cli.key_file)).await,
        Cmd::Device {
            cmd: DeviceCmd::Revoke { device },
        } => device_revoke(cli.root_dir, key_file(cli.key_file), device).await,
        Cmd::Device {
            cmd: DeviceCmd::Reset { yes },
        } => device_reset(cli.root_dir, key_file(cli.key_file), yes).await,
        Cmd::Devices { offline } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            devices(cli.root_dir, node, offline).await
        }
        Cmd::Pair {
            cmd:
                PairCmd::Invite {
                    limited,
                    qr,
                    qr_invert,
                },
        } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            let qr = qr.then_some(qr_invert);
            pair_invite(cli.root_dir, node, device_role(limited), qr).await
        }
        Cmd::Pair {
            cmd:
                PairCmd::Join {
                    invite,
                    name,
                    reset,
                    yes,
                },
        } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            let root = std::path::absolute(cli.root_dir.unwrap_or_else(default_root_dir))?;
            let reset = reset.then_some(ResetFirst { yes, root });
            pair_join(node, Zeroizing::new(invite), name, reset).await
        }
    }
}

struct NodeArgs {
    root_dir: PathBuf,
    key_file: PathBuf,
    relay: Option<RelayAddr>,
    port: Option<u16>,
}

fn node_args(
    root_dir: Option<PathBuf>,
    key: Option<PathBuf>,
    relay: Option<RelayAddr>,
    port: Option<u16>,
) -> NodeArgs {
    NodeArgs {
        root_dir: root_dir.unwrap_or_else(default_root_dir),
        key_file: key_file(key),
        relay,
        port,
    }
}

fn key_file(key_file: Option<PathBuf>) -> PathBuf {
    key_file.unwrap_or_else(default_key_file)
}

fn load_identity(key_file: &Path) -> Result<Identity> {
    let is_new = !key_file.exists();
    let identity = Identity::load_or_create(key_file)?;
    if is_new {
        eprintln!("New node key created at {}", key_file.display());
    }
    Ok(identity)
}

async fn root_init(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);
    let target = dir.clone();

    let id = tokio::task::spawn_blocking(move || init(&store, &target)).await??;
    println!("{id}");
    eprintln!("{}", init_notice(&dir));
    Ok(())
}

fn init(store: &RootStore, dir: &Path) -> Result<PersonId> {
    vacant(store, dir)?;
    let passphrase = choose().map_err(ask_failed)?;
    store.init(&passphrase).map_err(refuse)
}

async fn root_show(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);

    match tokio::task::spawn_blocking(move || store.status()).await? {
        Ok(status) => {
            println!("{}", status_text(&status, &dir));
            Ok(())
        }
        Err(error) => Err(refuse(error)),
    }
}

async fn root_export(root_dir: Option<PathBuf>, slot: RootSlot) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);

    let text = tokio::task::spawn_blocking(move || export(&store, slot)).await??;
    eprintln!("{}", export_warning(slot));
    println!("{}", text.as_str());
    Ok(())
}

fn export(store: &RootStore, slot: RootSlot) -> Result<Zeroizing<String>> {
    match store.export(slot, None) {
        Err(Error::PassphraseRequired) => {
            let passphrase = unlock().map_err(ask_failed)?;
            store.export(slot, Some(&passphrase)).map_err(refuse)
        }
        other => other.map_err(refuse),
    }
}

async fn root_import(root_dir: Option<PathBuf>, expect: Option<PersonId>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);
    let target = dir.clone();

    let id =
        tokio::task::spawn_blocking(move || import(&store, &target, expect.as_ref())).await??;
    println!("{id}");
    eprintln!("{}", import_notice(&dir));
    Ok(())
}

fn import(store: &RootStore, dir: &Path, expect: Option<&PersonId>) -> Result<PersonId> {
    vacant(store, dir)?;

    let input = stdin();
    let terminal = input.is_terminal();
    let backups = read_backups(input.lock(), |slot| {
        if terminal {
            eprintln!("{}", import_prompt(slot));
        }
    })
    .map_err(|error| anyhow!(input_refusal(&error)))?;
    let passphrase = choose().map_err(ask_failed)?;

    store
        .import(backups.current(), backups.next(), expect, &passphrase)
        .map_err(refuse)
}

async fn root_rotate(root_dir: Option<PathBuf>, key_file: PathBuf, yes: bool) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    tokio::task::spawn_blocking(move || rotate(&dir, &key_file, issued_at, yes)).await?
}

fn rotate(dir: &Path, key_file: &Path, issued_at: u64, yes: bool) -> Result<()> {
    let store = RootStore::new(dir);
    let status = store.status().map_err(refuse)?;
    if !status.next_on_device() {
        bail!(no_next(dir));
    }
    rotate::permitted(yes, stdin().is_terminal(), || {
        eprint!("{}", rotate::question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let own = load_identity(key_file)?.id();
    let report = store
        .rotate(own, issued_at, &passphrase)
        .map_err(|error| match error {
            Error::NextNotOnDevice { dir } => anyhow!(no_next(&dir)),
            error => refuse(error),
        })?;
    println!("{}", report_text(&report));

    let path = std::path::absolute(proof_path(key_file))?;
    let replaced = refresh_own(&store, key_file, own).map_err(refuse_proof)?;
    let own_proof = match (replaced, installed(&path, Some(own))?) {
        (true, _) => OwnProof::Replaced,
        (false, Some(_)) => OwnProof::NoCertificate,
        (false, None) => OwnProof::NoProof,
    };
    if replaced {
        drop_outdated_list(key_file, &DeviceProof::load(&path).map_err(refuse_proof)?)?;
        if let Some(list) = seed_list(&store, key_file, own)? {
            eprintln!("{}", seeded_notice(&list));
        }
        seed_bundle(&store, key_file, own).map_err(refuse)?;
    }
    eprintln!("{}", own_text(own_proof, &path));
    if let Some(bundle) = store.rotation_bundle().map_err(refuse)? {
        eprintln!("{}", next_steps(&bundle, own));
    }
    Ok(())
}

async fn root_bundle(
    root_dir: Option<PathBuf>,
    wanted: String,
    out: Option<PathBuf>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let target = out.clone();
    let proof =
        tokio::task::spawn_blocking(move || bundled(&dir, &wanted, target.as_deref())).await??;
    eprintln!("{}", bundle_notice(&proof, out.as_deref()));
    if out.is_none() {
        println!("{proof}");
    }
    Ok(())
}

fn bundled(dir: &Path, wanted: &str, out: Option<&Path>) -> Result<DeviceProof> {
    if let Some(path) = out
        && path.try_exists()?
    {
        bail!(file_exists(path));
    }
    let Some(bundle) = RootStore::new(dir).rotation_bundle().map_err(refuse)? else {
        bail!(NO_BUNDLE);
    };
    let node = pick(wanted, &bundle).map_err(|reason| anyhow!(no_device(&reason)))?;
    let proof = bundle
        .proof_for(node)
        .ok_or_else(|| anyhow!(no_device(&rotate::NoDevice::Unknown(wanted.to_string()))))?;
    if let Some(path) = out {
        proof.save(path).map_err(not_saved)?;
    }
    Ok(proof)
}

async fn device_issue(
    root_dir: Option<PathBuf>,
    node: NodeId,
    role: DeviceRole,
    name: DeviceName,
    out: Option<PathBuf>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);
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

fn issue(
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

async fn device_install(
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

fn install(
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

async fn device_show(key_file: PathBuf) -> Result<()> {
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

async fn devices(root_dir: Option<PathBuf>, args: NodeArgs, offline: bool) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let key_file = args.key_file.clone();
    let (devices, list, own, proved) = tokio::task::spawn_blocking(move || {
        let store = RootStore::new(&dir);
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

async fn device_revoke(root_dir: Option<PathBuf>, key_file: PathBuf, wanted: String) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || revoke(&dir, &key_file, &wanted)).await?
}

fn revoke(dir: &Path, key_file: &Path, wanted: &str) -> Result<()> {
    let store = RootStore::new(dir);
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

    let source = dir.join("revoked.list");
    let path = std::path::absolute(revoked_path(key_file))?;
    match own_copy(&list, key_file, &path, own) {
        Ok(true) => eprintln!("{}", list_stored(&path)),
        Ok(false) => eprintln!("{}", list_not_stored_without_proof(&source)),
        Err(error) => bail!(list_not_stored(&source, &path, &error)),
    }
    Ok(())
}

async fn device_reset(root_dir: Option<PathBuf>, key_file: PathBuf, yes: bool) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || reset_device(&dir, &key_file, yes)).await?
}

fn reset_device(dir: &Path, key_file: &Path, yes: bool) -> Result<()> {
    if !key_file.try_exists()? {
        bail!(no_key(key_file));
    }
    let (proof_file, list_file) = (proof_path(key_file), revoked_path(key_file));
    let owner = owner(&proof_file);
    let terminal = stdin().is_terminal();
    permitted(yes, terminal, || {
        eprint!("{}", question(owner));
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let reset = Identity::reset(key_file, &proof_file, &list_file).map_err(refuse)?;
    drop_bundle(key_file);
    drop_share(key_file);
    println!("{}", report(&reset));
    eprintln!("{}", forgot(owner));
    if dir.try_exists()? {
        eprintln!("{ROOT_KEYS_STAY}");
    }

    let asking = Asking {
        interactive: offers_to_revoke(terminal, yes),
        revoke: || {
            eprint!("{REVOKE_QUESTION}");
            read_line(stdin().lock()).is_some_and(|line| confirmed(&line))
        },
        passphrase: |store: &RootStore| unlocked(store, || unlock().map_err(ask_failed)),
    };
    let settled = settle_old_key(&RootStore::new(dir), owner, &reset, asking);
    match (settled, reset.old_node()) {
        (Ok(OldKey::Revoked(list)), Some(old)) => eprintln!("{}", revoked_here(old, &list)),
        (Ok(OldKey::NotRevoked { here }), Some(old)) => eprintln!("{}", revoke_hint(old, here)),
        (Err(error), Some(old)) => {
            let error = match error.downcast::<Error>() {
                Ok(error) => refuse(error),
                Err(error) => error,
            };
            bail!(revoke_failed(old, &error));
        }
        (Err(error), None) => return Err(error),
        (Ok(_), _) => {}
    }
    Ok(())
}

async fn pair_invite(
    root_dir: Option<PathBuf>,
    args: NodeArgs,
    role: DeviceRole,
    qr: Option<bool>,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (root, key) = (dir.clone(), args.key_file.clone());
    let passphrase =
        tokio::task::spawn_blocking(move || prepare_root(&root, &key, issued_at)).await??;

    let node = bind(args).await?;
    let issuer = issuer(RootStore::new(&dir), passphrase, issued_at, SystemTime::now);
    let result = invite(&node, role, not_revoked(RootStore::new(&dir)), issuer, qr).await;
    node.close().await;
    eprintln!("{}", paired_notice(&result?));
    Ok(())
}

fn prepare_root(dir: &Path, key_file: &Path, issued_at: u64) -> Result<Option<Passphrase>> {
    let store = RootStore::new(dir);
    let person = *store.status().map_err(refuse)?.person_id();
    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let identity = load_identity(key_file)?;
    own_files(dir, key_file, identity.id());
    let path = std::path::absolute(proof_path(key_file))?;

    let own = Own {
        store: &store,
        dir,
        person,
        node: identity.id(),
        path: &path,
        issued_at,
        passphrase: passphrase.as_ref(),
    };
    if let Some(proof) = own_proof(&own, || host_name(ROOT_FALLBACK))? {
        eprintln!("{}", self_notice(&proof));
    }
    if let Some(list) = seed_list(&store, key_file, identity.id())? {
        eprintln!("{}", seeded_notice(&list));
    }
    Ok(passphrase)
}

async fn invite(
    node: &Node,
    role: DeviceRole,
    admit: impl Fn(NodeId) -> Result<(), Error> + Send + Sync + 'static,
    issuer: impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof, Error>
    + Send
    + Sync
    + 'static,
    qr: Option<bool>,
) -> Result<DeviceName> {
    let events = node.events();
    let until = deadline(tokio::time::Instant::now());
    let hosting = node.host_invite(role, admit, issuer).map_err(refuse_pair)?;
    let text = hosting.invite().to_text();
    let code = match qr {
        Some(invert) => Zeroizing::new(Matrix::of(&text)?.draw(invert)),
        None => Zeroizing::new(String::new()),
    };
    println!("{}", *text);
    eprint!("{}", *code);
    eprintln!("{INVITE_HINT}\n{WAITING}");

    let mut lines = stdin_lines();
    let console = Console {
        lines: &mut lines,
        discard_early: stdin().is_terminal(),
        say: |text: &str| eprint!("{text}"),
    };
    host(hosting, events, until, console).await
}

async fn pair_join(
    args: NodeArgs,
    text: Zeroizing<String>,
    name: Option<DeviceName>,
    reset: Option<ResetFirst>,
) -> Result<()> {
    let path = std::path::absolute(proof_path(&args.key_file))?;
    let (key, target) = (args.key_file.clone(), path.clone());
    let (invite, name, moved) =
        tokio::task::spawn_blocking(move || join_inputs(&key, &target, text, name, reset))
            .await??;

    let joined = join_and_install(args, &invite, name, &path).await;
    match (joined, moved) {
        (Ok(proof), moved) => {
            eprintln!("{}", install_notice(&proof, &path));
            if let Some(hint) = moved.as_ref().and_then(previous_owner_hint) {
                eprintln!("{hint}");
            }
            Ok(())
        }
        (Err(error), Some(moved)) => bail!(join_failed(&error, &moved)),
        (Err(error), None) => Err(error),
    }
}

async fn join_and_install(
    args: NodeArgs,
    invite: &Invite,
    name: DeviceName,
    path: &Path,
) -> Result<DeviceProof> {
    let node = bind(args).await?;
    let own = node.id();
    let joined = node
        .join(invite, name, |code| eprintln!("{}", code_notice(code)))
        .await;
    node.close().await;
    let proof = joined.map_err(refuse_pair)?;

    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        proof.install(&target, &own).map_err(refuse_proof)?;
        anyhow::Ok(proof)
    })
    .await?
}

struct ResetFirst {
    yes: bool,
    root: PathBuf,
}

fn join_inputs(
    key_file: &Path,
    path: &Path,
    text: Zeroizing<String>,
    name: Option<DeviceName>,
    reset: Option<ResetFirst>,
) -> Result<(Invite, DeviceName, Option<Moved>)> {
    let text = if *text == "-" {
        Zeroizing::new(read_text(stdin().lock())?)
    } else {
        text
    };
    let invite = Invite::parse(&text).map_err(refuse_pair)?;

    let identity = load_identity(key_file)?;
    let moved = match reset {
        Some(ResetFirst { yes, root }) => {
            let files = Files {
                key: key_file,
                proof: path,
                list: &revoked_path(key_file),
                root: &root,
            };
            let moved = reset_for_join(&files, yes, stdin().is_terminal(), |owner| {
                eprint!("{}", question(owner));
                read_line(stdin().lock())
            })?;
            if let Some(moved) = &moved {
                println!("{}", report(&moved.reset));
                eprintln!("{}", forgot(moved.owner));
            }
            moved
        }
        None => {
            if installed(path, Some(identity.id()))?.is_some() {
                bail!(HAS_PROOF_HERE);
            }
            None
        }
    };
    let name = match name {
        Some(name) => name,
        None => host_name(NEW_FALLBACK)?,
    };
    Ok((invite, name, moved))
}

fn refuse_pair(error: Error) -> anyhow::Error {
    match pair_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

fn not_saved(error: Error) -> anyhow::Error {
    match save_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

fn vacant(store: &RootStore, dir: &Path) -> Result<()> {
    match store.status() {
        Err(Error::NoRoot { .. }) => Ok(()),
        Ok(_) => bail!(identity_exists(dir)),
        Err(error) => Err(refuse(error)),
    }
}

fn ask_failed(error: PassphraseError) -> anyhow::Error {
    anyhow!(passphrase_refusal(&error))
}

fn refuse(error: Error) -> anyhow::Error {
    let text = root_refusal(&error)
        .or_else(|| rotation_refusal(&error))
        .or_else(|| devices_refusal(&error))
        .or_else(|| revoke_refusal(&error));
    match text {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

async fn bind(args: NodeArgs) -> Result<Node> {
    let identity = load_identity(&args.key_file)?;
    let config = tokio::task::spawn_blocking(move || {
        own_files(&args.root_dir, &args.key_file, identity.id());
        node_config(
            identity,
            &args.root_dir,
            &args.key_file,
            args.relay,
            args.port,
        )
    })
    .await??;
    Ok(Node::bind(config).await?)
}

fn own_files(root_dir: &Path, key_file: &Path, own: NodeId) {
    match catch_up(&RootStore::new(root_dir), key_file, own) {
        Ok((replaced, list)) => {
            if replaced {
                eprintln!("{}", caught_up(&proof_path(key_file)));
            }
            if let Some(list) = list {
                eprintln!("{}", seeded_notice(&list));
            }
        }
        Err(error) => eprintln!("{}", not_caught_up(&error)),
    }
}

async fn listen(node: &Node) -> Result<()> {
    println!("node key : {}", node.id());
    if let Some(proof) = node.proof() {
        println!("{}", person_line(&proof));
    }
    println!("{}", access_line(node.access()));
    println!("\n waiting for connections. on the other machine run:");
    println!(" net dial {}\n", node.id());

    tokio::select! {
        _ = print_events(node.events(), event_line) => bail!(THIS_DEVICE_IS_REVOKED),
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

async fn dial(node: &Node, key: NodeId, count: u32) -> Result<()> {
    println!("me       : {}", node.id().short());
    println!("dialing  : {key}");
    let printing = tokio::spawn(print_events(node.events(), dial_event_line));

    let started = Instant::now();
    let mut conn = match node.dial(key).await {
        Ok(conn) => conn,
        Err(error) => {
            printing.abort();
            if let Some(refusal) = dial_refusal(&error, key, node.proof().is_some()) {
                bail!(refusal);
            }
            if let Some(hint) = dial_hint(&error) {
                eprintln!("{hint}");
            }
            return Err(error.into());
        }
    };
    println!(
        "connected in {:?} via {}",
        started.elapsed(),
        current_route_text(conn.route().as_ref())
    );
    println!("{}\n", peer_line(conn.peer().node(), conn.peer().person()));

    let mut answered = 0u32;
    for seq in 0..count {
        match conn.ping().await {
            Ok(rtt) => {
                answered += 1;
                println!("{}", ping_line(seq, rtt, conn.route().as_ref()));
            }
            Err(error) => println!("ping {seq:>3}  failed: {:#}", anyhow::Error::from(error)),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    println!("\n{answered}/{count} pings answered");
    conn.close();
    printing.abort();
    if answered == 0 {
        bail!("no ping got through");
    }
    Ok(())
}

async fn print_events(mut events: Events, line_of: fn(&NetEvent) -> Option<String>) {
    while let Some(event) = events.next().await {
        if let Some(line) = line_of(&event) {
            println!("{line}");
        }
        if ends_the_node(&event) {
            return;
        }
    }
}
