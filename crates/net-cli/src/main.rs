mod cli;
mod clock;
mod devices;
mod input;
mod output;
mod pair;
mod pair_output;
mod passphrase;
mod phrase;
mod proof;
mod qr;
mod quorum;
mod recover;
mod relay;
mod reset;
mod rotate;
mod services;
mod status;
#[cfg(test)]
mod testing;

#[cfg(feature = "relay")]
use std::net::SocketAddr;
use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use net_core::{
    AddressRecord, CollectedShares, DeviceName, DeviceProof, DeviceRole, Error, Events, Identity,
    Invite, NetEvent, Node, NodeId, OpenDirectory, OwnRelays, PairFailure, Passphrase, PersonId,
    PublicServices, RecoveryKit, RecoveryPhrase, RelayAddr, RelayKey, RelayList, RelayPack,
    RelaySecret, RootMode, RootSlot, RootStore, RotationReport, ShareRequests,
};
#[cfg(feature = "relay")]
use net_core::{Locations, PortMapping, RelayReach, RelayServer, RelayServerConfig, RelayStatus};
use tracing_subscriber::{EnvFilter, fmt};
use zeroize::Zeroizing;

use crate::{
    cli::{
        Cli, Cmd, DeviceCmd, PairCmd, PhraseCmd, QuorumCmd, RelayCmd, RootCmd, ServicesCmd,
        default_key_file, default_root_dir, device_role, export_slot,
    },
    clock::seconds_since_epoch,
    devices::{
        NO_PROOF_LOCAL, checking_notice, devices_refusal, list_not_stored,
        list_not_stored_without_proof, list_stored, no_target, online_table, resolve,
        revoke_refusal, revoked_notice, rows, seeded_notice, table, to_probe,
    },
    input::read_backups,
    output::{
        IMPORT_NEEDS_TERMINAL, NO_PROOF, NOT_NEWER, OTHER_OWNER, THIS_DEVICE_IS_REVOKED,
        access_line, backup_notice, backup_passphrase_refusal, current_route_text, dial_event_line,
        dial_refusal, ends_the_node, event_line, export_warning, file_exists, identity_exists,
        import_notice, import_prompt, input_refusal, install_notice, issue_notice, not_replaced,
        open_directory_warning, passphrase_refusal, peer_line, person_line, ping_line,
        relay_addresses_not_kept, revoked_line, root_refusal, save_refusal, show_text,
        stale_question, status_text,
    },
    pair::{
        Console, NEW_FALLBACK, Own, ROOT_FALLBACK, confirmed, deadline, host, host_name, issuer,
        not_revoked, own_proof, recorder, stdin_lines, unlocked,
    },
    pair_output::{
        CLOCK, HAS_PROOF_HERE, INVITE_HINT, WAITING, code_notice, pair_refusal, paired_notice,
        self_notice,
    },
    passphrase::{PassphraseError, choose, choose_backup, unlock, unlock_backup},
    phrase::{init_notice, new_phrase, no_next_file, phrase_refusal, root_store},
    proof::{
        beside, catch_up, choose_services, chosen_services, drop_outdated_list, installed,
        join_config, node_config, own_copy, proof_path, read_text, refresh_own, refuse_proof,
        require_reach, require_services, revocation, revoked_path, seed_bundle, seed_list,
    },
    qr::Matrix,
    quorum::{
        NOT_A_TERMINAL, REJECTED, REVOKED_NEEDS_ROTATION, approval_question, approval_text,
        ask_phrase, collect_event_line, collect_notice, delivery, lost_phrase_notice, others,
        phrase_env, phrase_notice, quorum_refusal, renewed_notice, start_permitted, start_question,
        started_notice, too_few, too_few_holders,
    },
    recover::{
        DROP_QUESTION, HELPED, KEEP_NEEDS_TERMINAL, NOT_CONFIRMED, candidates, candidates_table,
        confirm_question, help_hint, help_refusal, kept, kit_line, recover_refusal,
        recovered_notice,
    },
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

const MAIN_STACK: usize = 8 * 1024 * 1024;

fn main() -> Result<()> {
    let main = std::thread::Builder::new()
        .stack_size(MAIN_STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(Box::pin(run()))
        })?;
    match main.join() {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

const LOG_FILTER: &str = "warn,iroh_relay::server::http_server=off";

async fn run() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| LOG_FILTER.into()))
        .init();

    let cli = Cli::parse();
    let dirs = secret_dirs(cli.key_file.clone(), cli.root_dir.clone());
    let open = tokio::task::spawn_blocking(move || open_directories(&dirs)).await?;
    for found in &open {
        eprintln!("{}", open_directory_warning(found));
    }

    match cli.cmd {
        Cmd::Id => {
            println!("{}", load_identity(&key_file(cli.key_file))?.id());
            Ok(())
        }
        Cmd::Services { cmd } => services(key_file(cli.key_file), cmd).await,
        Cmd::Relay {
            cmd: RelayCmd::Import { files },
        } => relay_import(key_file(cli.key_file), files).await,
        Cmd::Relay {
            cmd: RelayCmd::Export { file },
        } => relay_export(cli.root_dir, file).await,
        Cmd::Relay {
            cmd: RelayCmd::Record { file },
        } => relay_record(key_file(cli.key_file), file).await,
        Cmd::Relay { cmd: RelayCmd::Key } => relay_key(key_file(cli.key_file)).await,
        Cmd::Relay {
            cmd: RelayCmd::Add { key },
        } => relay_change(cli.root_dir, key_file(cli.key_file), key, true).await,
        Cmd::Relay {
            cmd: RelayCmd::Remove { key },
        } => relay_change(cli.root_dir, key_file(cli.key_file), key, false).await,
        #[cfg(feature = "relay")]
        Cmd::Relay {
            cmd:
                RelayCmd::Serve {
                    address,
                    no_port_mapping,
                },
        } => {
            let port = cli.port.unwrap_or(RelayServerConfig::DEFAULT_PORT);
            let args = node_args(cli.root_dir, cli.key_file, cli.relay, None);
            let mapping = match no_port_mapping || relay::mapping_is_off_for_a_test() {
                true => PortMapping::Off,
                false => PortMapping::Router,
            };
            relay_serve(args, port, address, mapping).await
        }
        Cmd::Relay {
            cmd: RelayCmd::Status,
        } => relay_status(key_file(cli.key_file)).await,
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
            cmd: RootCmd::Status,
        } => {
            let dir = std::path::absolute(cli.root_dir.unwrap_or_else(default_root_dir))?;
            let key_file = key_file(cli.key_file);
            let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
            let text = tokio::task::spawn_blocking(move || {
                let store = root_store(&dir);
                store.status().map_err(refuse)?;
                let own = match key_file.try_exists()? {
                    true => Some(load_identity(&key_file)?.id()),
                    false => None,
                };
                let status = store.recovery_status(own, now).map_err(refuse_check)?;
                anyhow::Ok(status::status_text(&status, now))
            })
            .await??;
            println!("{text}");
            Ok(())
        }
        Cmd::Root {
            cmd: RootCmd::Phrase {
                cmd: PhraseCmd::Check,
            },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            if phrase_check(node).await? {
                println!("{}", status::MATCHES);
                Ok(())
            } else {
                println!("{}", status::NO_MATCH);
                std::process::exit(1);
            }
        }
        Cmd::Root {
            cmd: RootCmd::Export { out: Some(out), .. },
        } => {
            let dir = std::path::absolute(cli.root_dir.unwrap_or_else(default_root_dir))?;
            let notice = tokio::task::spawn_blocking(move || export_file(&dir, &out)).await??;
            eprintln!("{notice}");
            Ok(())
        }
        Cmd::Root {
            cmd: RootCmd::Export { next, .. },
        } => root_export(cli.root_dir, export_slot(next)).await,
        Cmd::Root {
            cmd: RootCmd::Import { expect, from, yes },
        } => root_import(cli.root_dir, expect, from, yes).await,
        Cmd::Root {
            cmd: RootCmd::Rotate { yes, lost_phrase },
        } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            root_rotate(cli.root_dir, node, yes, lost_phrase).await
        }
        Cmd::Root {
            cmd:
                RootCmd::Quorum {
                    cmd: QuorumCmd::Start { threshold, yes },
                },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            quorum_start(node, threshold, yes).await
        }
        Cmd::Root {
            cmd: RootCmd::Quorum {
                cmd: QuorumCmd::Renew,
            },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            quorum_renew(node).await
        }
        Cmd::Root {
            cmd: RootCmd::Phrase {
                cmd: PhraseCmd::Start { yes },
            },
        } => {
            let key_file = key_file(cli.key_file);
            let dir = std::path::absolute(cli.root_dir.unwrap_or_else(default_root_dir))?;
            let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
            tokio::task::spawn_blocking(move || phrase_start(&dir, &key_file, issued_at, yes))
                .await?
        }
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
            cmd: DeviceCmd::HelpRecover,
        } => {
            let args = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            if !args.key_file.exists() || installed(&proof_path(&args.key_file), None)?.is_none() {
                bail!(help_refusal(PairFailure::NoOwnProof));
            }
            let node = bind(args).await?;
            let result = help_recover(&node).await;
            node.close().await;
            eprintln!("{}", result?);
            Ok(())
        }
        Cmd::Root {
            cmd:
                RootCmd::Recover {
                    invites,
                    name,
                    keep_all,
                },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            let invites = invites.into_iter().map(Zeroizing::new).collect();
            root_recover(node, invites, name, keep_all).await
        }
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

#[derive(Clone)]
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

fn secret_dirs(key: Option<PathBuf>, root_dir: Option<PathBuf>) -> Vec<PathBuf> {
    let key = key_file(key);
    let key_dir = match key.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let root = root_dir.unwrap_or_else(default_root_dir);
    if root == key_dir {
        vec![key_dir]
    } else {
        vec![key_dir, root]
    }
}

fn open_directories(dirs: &[PathBuf]) -> Vec<OpenDirectory> {
    dirs.iter()
        .filter_map(|dir| OpenDirectory::check(dir))
        .collect()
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
    let store = root_store(&dir);
    let target = dir.clone();

    let id = tokio::task::spawn_blocking(move || init(&store, &target)).await??;
    println!("{id}");
    eprintln!("{}", init_notice(&dir));
    Ok(())
}

fn init(store: &RootStore, dir: &Path) -> Result<PersonId> {
    vacant(store, dir)?;
    let env = phrase_env(std::env::var(quorum::ENV));
    if env.is_none() && !stdin().is_terminal() {
        bail!(phrase::INIT_NEEDS_TERMINAL);
    }
    let given = env
        .map(|text| ask_phrase(Some(text), rpassword::prompt_password))
        .transpose()
        .map_err(|refusal| anyhow!(refusal))?;
    let passphrase = choose().map_err(ask_failed)?;
    let phrase = match given {
        Some(phrase) => phrase,
        None => made_phrase(phrase::notice)?,
    };
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    store
        .init_with_phrase(&passphrase, &phrase, now)
        .map_err(refuse)
}

fn refuse_check(error: Error) -> anyhow::Error {
    match error {
        Error::InvalidCheckFile { path } => {
            anyhow!("{}: {}", path.display(), status::BAD_CHECK_FILE)
        }
        other => refuse_quorum(other),
    }
}

async fn phrase_check(args: NodeArgs) -> Result<bool> {
    let dir = std::path::absolute(&args.root_dir)?;
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let root = dir.clone();
    let asked = tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        match store.mode().map_err(refuse)? {
            RootMode::Stored => bail!(status::NO_PHRASE),
            RootMode::Phrase => {
                let phrase = typed_phrase()?;
                let matches = store.check_phrase(&phrase, now).map_err(refuse_check)?;
                Ok(Err(matches))
            }
            RootMode::Quorum => {
                let passphrase = unlock().map_err(ask_failed)?;
                store.load_current(Some(&passphrase)).map_err(refuse)?;
                Ok(Ok((Arc::new(passphrase), typed_phrase()?)))
            }
        }
    });
    let (passphrase, phrase) = match asked.await?? {
        Err(matches) => return Ok(matches),
        Ok(asked) => asked,
    };
    let (_, collected) = collect(args, &dir, passphrase).await?;
    tokio::task::spawn_blocking(move || {
        root_store(&dir)
            .quorum_check_phrase(&phrase, collected, now)
            .map_err(refuse_check)
    })
    .await?
}

fn made_phrase(notice: fn(&RecoveryPhrase) -> Zeroizing<String>) -> Result<RecoveryPhrase> {
    new_phrase(
        phrase_env(std::env::var(quorum::ENV)),
        stdin().is_terminal(),
        RecoveryPhrase::generate,
        notice,
        |text| println!("{text}"),
        rpassword::prompt_password,
    )
    .map_err(|refusal| anyhow!(refusal))
}

fn refuse_phrase(error: Error) -> anyhow::Error {
    match phrase_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    }
}

fn phrase_start(dir: &Path, key_file: &Path, issued_at: u64, yes: bool) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    match store.mode().map_err(refuse)? {
        RootMode::Phrase => bail!(phrase::ALREADY),
        RootMode::Quorum => bail!(quorum::ALREADY),
        RootMode::Stored if !status.next_on_device() => bail!(no_next(dir)),
        RootMode::Stored => {}
    }
    phrase::start_permitted(yes, stdin().is_terminal(), || {
        eprint!("{}", phrase::start_question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let phrase = made_phrase(phrase::notice)?;
    let own = load_identity(key_file)?.id();
    let report = store
        .phrase_start(own, issued_at, &passphrase, &phrase)
        .map_err(refuse_phrase)?;
    after_rotation(&store, key_file, own, &report)?;
    println!("{}", phrase::STARTED);
    Ok(())
}

async fn root_show(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);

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
    let store = root_store(&dir);

    let text = tokio::task::spawn_blocking(move || export(&store, slot)).await??;
    eprintln!("{}", export_warning(slot));
    println!("{}", text.as_str());
    Ok(())
}

fn export(store: &RootStore, slot: RootSlot) -> Result<Zeroizing<String>> {
    if slot == RootSlot::Next
        && let Some(refusal) = no_next_file(store.mode().map_err(refuse)?)
    {
        bail!(refusal);
    }
    match store.export(slot, None) {
        Err(Error::PassphraseRequired) => {
            let passphrase = unlock().map_err(ask_failed)?;
            store.export(slot, Some(&passphrase)).map_err(refuse)
        }
        other => other.map_err(refuse),
    }
}

fn export_file(dir: &Path, out: &Path) -> Result<String> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    if status.mode() == RootMode::Quorum {
        return Err(refuse(Error::NoBackupInQuorumMode {
            dir: dir.to_path_buf(),
        }));
    }
    if out.try_exists()? {
        bail!(file_exists(out));
    }
    let passphrase = match status.encrypted() {
        true => Some(unlock().map_err(ask_failed)?),
        false => None,
    };
    store.load_current(passphrase.as_ref()).map_err(refuse)?;
    let backup_passphrase = choose_backup().map_err(backup_ask_failed)?;
    store
        .export_backup(out, passphrase.as_ref(), &backup_passphrase)
        .map_err(refuse)?;
    Ok(backup_notice(out, status.mode()))
}

fn backup_ask_failed(error: PassphraseError) -> anyhow::Error {
    anyhow!(backup_passphrase_refusal(&error))
}

fn import_file(
    store: &RootStore,
    dir: &Path,
    file: &Path,
    expect: Option<&PersonId>,
    yes: bool,
) -> Result<PersonId> {
    vacant(store, dir)?;
    let info = store.backup_info(file).map_err(refuse)?;
    reset::typed(
        "yes",
        IMPORT_NEEDS_TERMINAL,
        yes,
        stdin().is_terminal(),
        || {
            eprint!("{}", stale_question(&info));
            read_line(stdin().lock())
        },
    )
    .map_err(|refusal| anyhow!(refusal))?;
    let backup_passphrase = unlock_backup().map_err(backup_ask_failed)?;
    let passphrase = choose().map_err(ask_failed)?;
    store
        .import_backup(file, &backup_passphrase, expect, &passphrase)
        .map_err(refuse)
}

async fn root_import(
    root_dir: Option<PathBuf>,
    expect: Option<PersonId>,
    from: Option<PathBuf>,
    yes: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = root_store(&dir);
    let target = dir.clone();

    let id = tokio::task::spawn_blocking(move || match from {
        Some(file) => import_file(&store, &target, &file, expect.as_ref(), yes),
        None => import(&store, &target, expect.as_ref()),
    })
    .await??;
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

async fn root_rotate(
    root_dir: Option<PathBuf>,
    node: NodeArgs,
    yes: bool,
    lost_phrase: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (store, key_file) = (root_store(&dir), node.key_file.clone());
    let mode = tokio::task::spawn_blocking(move || store.mode())
        .await?
        .map_err(refuse)?;
    match (lost_phrase, mode) {
        (true, RootMode::Quorum) => return lost_phrase_rotate(node, dir, issued_at, yes).await,
        (true, RootMode::Phrase) => bail!(quorum::LOST_IN_PHRASE_MODE),
        (true, RootMode::Stored) => bail!(quorum::LOST_NEEDS_QUORUM),
        (false, RootMode::Quorum) => return quorum_rotate(node, dir, issued_at, yes).await,
        (false, _) => {}
    }
    tokio::task::spawn_blocking(move || rotate(&dir, &key_file, issued_at, yes, mode)).await?
}

const COLLECT_LIMIT: Duration = Duration::from_secs(130);
const DELIVER_DIAL: Duration = Duration::from_secs(20);
const DELIVER_LIMIT: Duration = Duration::from_secs(30);

fn refuse_quorum(error: Error) -> anyhow::Error {
    match quorum_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    }
}

fn refuse_holders(error: Error) -> anyhow::Error {
    match error {
        Error::TooFewShares { have, need } => anyhow!(too_few_holders(have, need)),
        other => refuse_quorum(other),
    }
}

fn typed_phrase() -> Result<RecoveryPhrase> {
    let env = phrase_env(std::env::var(quorum::ENV));
    ask_phrase(env, rpassword::prompt_password).map_err(|refusal| anyhow!(refusal))
}

async fn collect(
    args: NodeArgs,
    dir: &Path,
    passphrase: Arc<Passphrase>,
) -> Result<(NodeId, CollectedShares)> {
    collect_for(args, dir, passphrase, true).await
}

async fn collect_for(
    args: NodeArgs,
    dir: &Path,
    passphrase: Arc<Passphrase>,
    with_phrase: bool,
) -> Result<(NodeId, CollectedShares)> {
    let node = bind(args).await?;
    let own = node.id();
    let (store, unlocking) = (root_store(dir), passphrase.clone());
    let call = tokio::task::spawn_blocking(move || match with_phrase {
        true => store.share_call(own, Some(&unlocking)),
        false => store.share_call_without_phrase(own, Some(&unlocking)),
    })
    .await;
    let collected = match call {
        Ok(Ok(call)) => {
            eprintln!("{}", collect_notice(call.code(), call.need()));
            let printing = tokio::spawn(print_events(node.events(), collect_event_line));
            let collected = node.collect_shares(&call, COLLECT_LIMIT).await;
            printing.abort();
            collected.map_err(refuse_quorum)
        }
        Ok(Err(error)) if !with_phrase => Err(refuse_holders(error)),
        Ok(Err(error)) => Err(refuse_quorum(error)),
        Err(error) => Err(error.into()),
    };
    node.close().await;
    Ok((own, collected?))
}

async fn deliver(args: NodeArgs, dir: &Path) -> Result<()> {
    let store = root_store(dir);
    let (state, issued) = tokio::task::spawn_blocking(move || {
        let state = store.quorum()?;
        Ok::<_, Error>((state, store.devices()?))
    })
    .await?
    .map_err(refuse)?;
    let Some(state) = state else {
        return Ok(());
    };
    let all = state.devices();

    let node = Arc::new(bind(args).await?);
    let mut events = node.events();
    let mut dials = tokio::task::JoinSet::new();
    for device in all.iter().copied() {
        let node = node.clone();
        dials.spawn(async move {
            let conn = tokio::time::timeout(DELIVER_DIAL, node.dial(device)).await;
            if matches!(conn, Ok(Ok(_))) {
                std::future::pending::<()>().await;
            }
        });
    }
    let mut delivered: Vec<NodeId> = Vec::new();
    let watching = async {
        while delivered.len() < all.len() {
            match events.next().await {
                Some(NetEvent::ShareDelivered { peer, .. }) => delivered.push(peer),
                Some(_) => {}
                None => break,
            }
        }
    };
    let _ = tokio::time::timeout(DELIVER_LIMIT, watching).await;
    dials.shutdown().await;
    if let Ok(node) = Arc::try_unwrap(node) {
        node.close().await;
    }

    let outcome = delivery(state.threshold(), &all, &delivered, &issued);
    if !outcome.enough {
        bail!(outcome.text);
    }
    eprintln!("{}", outcome.text);
    Ok(())
}

async fn quorum_start(args: NodeArgs, threshold: u8, yes: bool) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || start(&root, &key_file, issued_at, threshold, yes))
        .await??;
    deliver(args, &dir).await
}

fn start(dir: &Path, key_file: &Path, issued_at: u64, threshold: u8, yes: bool) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    let mode = store.mode().map_err(refuse)?;
    match mode {
        RootMode::Quorum => bail!(quorum::ALREADY),
        RootMode::Stored if !status.next_on_device() => bail!(no_next(dir)),
        _ => {}
    }
    let own = load_identity(key_file)?.id();
    let devices = store.devices().map_err(refuse)?;
    let list = store.revocation_list().map_err(refuse)?;
    let members = others(&devices, list.as_ref(), own);
    if let Some(refusal) = too_few(threshold, members.len()) {
        bail!(refusal);
    }
    require_services(key_file)?;
    let terminal = stdin().is_terminal();
    start_permitted(yes, terminal, || {
        eprint!("{}", start_question());
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let passphrase = if status.encrypted() {
        unlock().map_err(ask_failed)?
    } else {
        eprintln!("{PLAIN_KEYS}");
        choose().map_err(ask_failed)?
    };
    let phrase = match mode {
        RootMode::Phrase => typed_phrase()?,
        _ => made_phrase(phrase_notice)?,
    };

    let report = store
        .quorum_start(own, issued_at, &passphrase, &phrase, threshold)
        .map_err(|error| match (mode, error) {
            (RootMode::Phrase, Error::RecoveryMismatch) => anyhow!(phrase::WRONG),
            (_, error) => refuse_quorum(error),
        })?;
    after_rotation(&store, key_file, own, &report)?;
    println!("{}", started_notice(threshold, members.len()));
    Ok(())
}

async fn quorum_rotate(args: NodeArgs, dir: PathBuf, issued_at: u64, yes: bool) -> Result<()> {
    online(&args).await?;
    let asked = tokio::task::spawn_blocking(move || {
        rotate::permitted(yes, stdin().is_terminal(), || {
            eprint!("{}", rotate::question());
            read_line(stdin().lock())
        })
        .map_err(|refusal| anyhow!(refusal))?;
        let passphrase = unlock().map_err(ask_failed)?;
        Ok::<_, anyhow::Error>((Arc::new(passphrase), typed_phrase()?))
    });
    let (passphrase, phrase) = asked.await??;
    let (own, collected) = collect(args.clone(), &dir, passphrase.clone()).await?;

    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        let report = store
            .quorum_rotate(own, issued_at, &passphrase, &phrase, collected)
            .map_err(refuse_quorum)?;
        after_rotation(&store, &key_file, own, &report)
    })
    .await??;
    deliver(args, &dir).await
}

async fn lost_phrase_rotate(args: NodeArgs, dir: PathBuf, issued_at: u64, yes: bool) -> Result<()> {
    online(&args).await?;
    let early = (dir.clone(), args.key_file.clone());
    let asked = tokio::task::spawn_blocking(move || {
        rotate::permitted(yes, stdin().is_terminal(), || {
            eprint!("{}", rotate::question());
            read_line(stdin().lock())
        })
        .map_err(|refusal| anyhow!(refusal))?;
        let passphrase = Arc::new(unlock().map_err(ask_failed)?);
        let own = load_identity(&early.1)?.id();
        root_store(&early.0)
            .share_call_without_phrase(own, Some(&passphrase))
            .map_err(refuse_holders)?;
        Ok::<_, anyhow::Error>(passphrase)
    });
    let passphrase = asked.await??;
    let (own, collected) = collect_for(args.clone(), &dir, passphrase.clone(), false).await?;

    let (root, key_file) = (dir.clone(), args.key_file.clone());
    tokio::task::spawn_blocking(move || {
        let phrase = made_phrase(lost_phrase_notice)?;
        let store = root_store(&root);
        let report = store
            .quorum_rotate_lost_phrase(own, issued_at, &passphrase, &phrase, collected)
            .map_err(refuse_quorum)?;
        after_rotation(&store, &key_file, own, &report)
    })
    .await??;
    deliver(args, &dir).await
}

async fn quorum_renew(args: NodeArgs) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let (root, key_file) = (dir.clone(), args.key_file.clone());
    let asked = tokio::task::spawn_blocking(move || {
        let store = root_store(&root);
        if store.quorum().map_err(refuse)?.is_none() {
            bail!(quorum::RENEW_NEEDS_QUORUM);
        }
        require_services(&key_file)?;
        let passphrase = unlock().map_err(ask_failed)?;
        Ok::<_, anyhow::Error>((Arc::new(passphrase), typed_phrase()?))
    });
    let (passphrase, phrase) = asked.await??;
    let (own, collected) = collect(args.clone(), &dir, passphrase.clone()).await?;

    let root = dir.clone();
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let state = tokio::task::spawn_blocking(move || {
        root_store(&root)
            .quorum_renew(own, now, Some(&passphrase), &phrase, collected)
            .map_err(refuse_quorum)
    })
    .await??;
    println!("{}", renewed_notice(state.set(), state.devices().len()));
    deliver(args, &dir).await
}

async fn approve_shares(mut requests: ShareRequests) {
    let terminal = stdin().is_terminal();
    let mut lines = terminal.then(stdin_lines);
    while let Some(request) = requests.next().await {
        let Some(lines) = lines.as_mut() else {
            eprintln!(
                "{}{NOT_A_TERMINAL}",
                approval_question(request.peer(), request.code())
            );
            request.reject();
            continue;
        };
        while lines.try_recv().is_ok() {}
        eprint!("{}", approval_question(request.peer(), request.code()));
        match lines.recv().await {
            Some(line) if confirmed(&line) => {
                eprintln!("{}", approval_text(request.approve()));
            }
            _ => {
                request.reject();
                eprintln!("{REJECTED}");
            }
        }
    }
    std::future::pending::<()>().await;
}

fn rotate(dir: &Path, key_file: &Path, issued_at: u64, yes: bool, mode: RootMode) -> Result<()> {
    let store = root_store(dir);
    let status = store.status().map_err(refuse)?;
    if mode == RootMode::Stored && !status.next_on_device() {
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
    let report = match mode {
        RootMode::Phrase => {
            let phrase = typed_phrase()?;
            store
                .phrase_rotate(own, issued_at, &passphrase, &phrase)
                .map_err(refuse_phrase)?
        }
        _ => store
            .rotate(own, issued_at, &passphrase)
            .map_err(|error| match error {
                Error::NextNotOnDevice { dir } => anyhow!(no_next(&dir)),
                error => refuse(error),
            })?,
    };
    after_rotation(&store, key_file, own, &report)
}

fn after_rotation(
    store: &RootStore,
    key_file: &Path,
    own: NodeId,
    report: &RotationReport,
) -> Result<()> {
    println!("{}", report_text(report));

    let path = std::path::absolute(proof_path(key_file))?;
    let replaced = refresh_own(store, key_file, own).map_err(refuse_proof)?;
    let own_proof = match (replaced, installed(&path, Some(own))?) {
        (true, _) => OwnProof::Replaced,
        (false, Some(_)) => OwnProof::NoCertificate,
        (false, None) => OwnProof::NoProof,
    };
    if replaced {
        drop_outdated_list(key_file, &DeviceProof::load(&path).map_err(refuse_proof)?)?;
        if let Some(list) = seed_list(store, key_file, own)? {
            eprintln!("{}", seeded_notice(&list));
        }
        seed_bundle(store, key_file, own).map_err(refuse)?;
        beside(key_file).seed_relays(store, own).map_err(refuse)?;
    }
    eprintln!("{}", own_text(own_proof, &path));
    if let Some(bundle) = store.rotation_bundle().map_err(refuse)? {
        let mode = store.mode().map_err(refuse)?;
        eprintln!("{}", next_steps(&bundle, own, mode));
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
    let Some(bundle) = root_store(dir).rotation_bundle().map_err(refuse)? else {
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

async fn device_revoke(root_dir: Option<PathBuf>, key_file: PathBuf, wanted: String) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || revoke(&dir, &key_file, &wanted)).await?
}

fn revoke(dir: &Path, key_file: &Path, wanted: &str) -> Result<()> {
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

async fn device_reset(root_dir: Option<PathBuf>, key_file: PathBuf, yes: bool) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || reset_device(&dir, &key_file, yes)).await?
}

fn reset_device(dir: &Path, key_file: &Path, yes: bool) -> Result<()> {
    if !key_file.try_exists()? {
        bail!(no_key(key_file));
    }
    let proof_file = proof_path(key_file);
    let owner = owner(&proof_file);
    let terminal = stdin().is_terminal();
    permitted(yes, terminal, || {
        eprint!("{}", question(owner));
        read_line(stdin().lock())
    })
    .map_err(|refusal| anyhow!(refusal))?;

    let reset = beside(key_file).reset_device().map_err(refuse)?;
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
    let settled = settle_old_key(&root_store(dir), owner, &reset, asking);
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
    let issuer = issuer(root_store(&dir), passphrase, issued_at, SystemTime::now);
    let hosted = Hosted {
        role,
        admit: not_revoked(root_store(&dir)),
        issuer,
        record: recorder(root_store(&dir)),
    };
    let result = invite(&node, hosted, qr).await;
    node.close().await;
    eprintln!("{}", paired_notice(&result?));
    Ok(())
}

fn prepare_root(dir: &Path, key_file: &Path, issued_at: u64) -> Result<Option<Passphrase>> {
    let store = root_store(dir);
    store.status().map_err(refuse)?;
    require_services(key_file)?;
    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let identity = load_identity(key_file)?;
    own_files(dir, key_file, identity.id());
    let path = std::path::absolute(proof_path(key_file))?;

    let own = Own {
        store: &store,
        dir,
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

struct Hosted<A, I, R> {
    role: DeviceRole,
    admit: A,
    issuer: I,
    record: R,
}

async fn invite(
    node: &Node,
    hosted: Hosted<
        impl Fn(NodeId) -> Result<(), Error> + Send + Sync + 'static,
        impl Fn(NodeId, DeviceRole, DeviceName) -> Result<DeviceProof, Error> + Send + Sync + 'static,
        impl Fn(&DeviceProof) -> Result<(), Error> + Send + Sync + 'static,
    >,
    qr: Option<bool>,
) -> Result<DeviceName> {
    let events = node.events();
    let until = deadline(tokio::time::Instant::now());
    node.own_relay_ready().await;
    let hosting = node
        .host_invite(hosted.role, hosted.admit, hosted.issuer, hosted.record)
        .map_err(refuse_pair)?;
    if hosting.invite().is_local_only() {
        eprintln!("{}", Invite::LOCAL_ONLY);
    }
    announce(node, hosting.invite()).await?;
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

async fn help_recover(node: &Node) -> Result<&'static str> {
    let mut events = node.events();
    let until = deadline(tokio::time::Instant::now());
    node.own_relay_ready().await;
    let mut hosting = node.host_recovery().map_err(|error| match error {
        Error::PairFailed(reason) => anyhow!(help_refusal(reason)),
        other => other.into(),
    })?;
    if hosting.invite().is_local_only() {
        eprintln!("{}", Invite::LOCAL_ONLY);
    }
    announce(node, hosting.invite()).await?;
    println!("{}", *hosting.invite().to_text());
    eprintln!(
        "{}
{}",
        help_hint(hosting.root_seq()),
        recover::WAITING
    );

    let mut lines = stdin_lines();
    let request = hosting
        .request()
        .await
        .map_err(|reason| anyhow!(help_refusal(reason)))?;
    let peer = request.peer();
    if stdin().is_terminal() {
        while lines.try_recv().is_ok() {}
    }
    eprintln!("{}", recover::request_text(peer, request.code()));
    eprint!("{}", recover::QUESTION);
    match tokio::time::timeout_at(until, lines.recv()).await {
        Ok(Some(line)) if confirmed(&line) => request.approve(),
        Ok(_) => request.reject(),
        Err(_) => {
            eprintln!("{}", recover::TOO_LATE);
            request.reject();
        }
    }
    loop {
        let waiting = tokio::time::timeout(pair::OUTCOME_TIMEOUT, events.next());
        match waiting.await {
            Ok(Some(NetEvent::RecoveryHelped { peer: helped })) if helped == peer => {
                return Ok(HELPED);
            }
            Ok(Some(NetEvent::PairFailed {
                peer: failed,
                reason,
            })) if failed == peer => bail!(help_refusal(reason)),
            Ok(Some(_)) => {}
            _ => bail!(recover::NO_OUTCOME),
        }
    }
}

fn refuse_recover(error: Error) -> anyhow::Error {
    match recover_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse_pair(error),
    }
}

async fn root_recover(
    args: NodeArgs,
    texts: Vec<Zeroizing<String>>,
    name: Option<DeviceName>,
    keep_all: bool,
) -> Result<()> {
    let dir = std::path::absolute(&args.root_dir)?;
    let path = std::path::absolute(proof_path(&args.key_file))?;
    let key = args.key_file.clone();
    let (root, target) = (dir.clone(), path.clone());
    let (invites, name) = tokio::task::spawn_blocking(move || {
        if !keep_all && !stdin().is_terminal() {
            bail!(KEEP_NEEDS_TERMINAL);
        }
        vacant(&root_store(&root), &root)?;
        let invites = texts
            .iter()
            .map(|text| Invite::parse(text).map_err(refuse_recover))
            .collect::<Result<Vec<Invite>>>()?;
        if !key.try_exists()? {
            require_reach(&key, &invites)?;
        }
        let identity = load_identity(&key)?;
        if installed(&target, Some(identity.id()))?.is_some() {
            bail!(recover::HAS_PROOF);
        }
        require_reach(&key, &invites)?;
        let name = match name {
            Some(name) => name,
            None => host_name(ROOT_FALLBACK)?,
        };
        Ok((invites, name))
    })
    .await??;

    let node = bind_for(args.clone(), &invites).await?;
    let own = node.id();
    let mut kits = Vec::with_capacity(invites.len());
    for invite in &invites {
        let helper = invite.root();
        let asked = node
            .recover(invite, |code| {
                eprintln!("{}", recover::code_notice(helper, code));
            })
            .await;
        match asked {
            Ok(kit) => {
                eprintln!("{}", kit_line(&kit));
                kits.push(kit);
            }
            Err(error) => {
                node.close().await;
                return Err(refuse_recover(error));
            }
        }
    }
    node.close().await;
    drop(invites);

    let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let key = args.key_file;
    tokio::task::spawn_blocking(move || {
        recover_here(&dir, &key, &path, own, kits, name, keep_all, issued_at)
    })
    .await?
}

#[allow(clippy::too_many_arguments)]
fn recover_here(
    dir: &Path,
    key_file: &Path,
    path: &Path,
    own: NodeId,
    kits: Vec<RecoveryKit>,
    name: DeviceName,
    keep_all: bool,
    issued_at: u64,
) -> Result<()> {
    let store = root_store(dir);
    let phrase = typed_phrase()?;
    let plan = store
        .recovery_plan(kits, own, &phrase)
        .map_err(refuse_recover)?;
    drop(phrase);

    eprintln!("{}", candidates_table(plan.candidates()));
    let found = candidates(plan.candidates());
    let keep = if keep_all {
        found.iter().map(|candidate| candidate.node).collect()
    } else {
        eprint!("{DROP_QUESTION}");
        let line = read_line(stdin().lock()).unwrap_or_default();
        let keep = kept(&found, &line).map_err(|refusal| anyhow!(refusal))?;
        eprint!("{}", confirm_question(keep.len(), found.len() - keep.len()));
        if !read_line(stdin().lock()).is_some_and(|line| confirmed(&line)) {
            bail!(NOT_CONFIRMED);
        }
        keep
    };

    let passphrase = choose().map_err(ask_failed)?;
    let before = plan.mode();
    let records = plan.address_records().to_vec();
    let report = store
        .recover(plan, &keep, name, issued_at, &passphrase)
        .map_err(refuse_recover)?;

    let bundle = store.rotation_bundle().map_err(refuse)?;
    let proof = bundle
        .and_then(|bundle| bundle.proof_for(own))
        .ok_or_else(|| anyhow!(NO_BUNDLE))?;
    proof.install(path, &own).map_err(refuse_proof)?;
    own_files(dir, key_file, own);
    if let Err(error) = beside(key_file).keep_records(&records) {
        eprintln!("{}", relay_addresses_not_kept(&error));
    }
    let after = store.mode().map_err(refuse)?;
    eprintln!("{}", recovered_notice(&report, before, after, dir));
    Ok(())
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

    let joined = join_and_install(args, &invite, name).await;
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
) -> Result<DeviceProof> {
    let node = bind_for(args, std::slice::from_ref(invite)).await?;
    let mut events = node.events();
    let joined = node
        .join(invite, name, |code| eprintln!("{}", code_notice(code)))
        .await;
    if joined.is_ok() && without_relay_list(&mut events).await {
        eprintln!("{}\n{}", OwnRelays::NOT_TAKEN, relay::HOW_TO_BRING);
    }
    node.close().await;
    joined.map_err(|error| match pair_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse_proof(error),
    })
}

async fn without_relay_list(events: &mut Events) -> bool {
    let mut found = false;
    while let Ok(Some(event)) = tokio::time::timeout(Duration::ZERO, events.next()).await {
        found |= matches!(event, NetEvent::RelayListNotTaken { .. });
    }
    found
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
    let invites = std::slice::from_ref(&invite);

    if !key_file.try_exists()? {
        require_reach(key_file, invites)?;
    }
    let identity = load_identity(key_file)?;
    let moved = match reset {
        Some(ResetFirst { yes, root }) => {
            let files = Files {
                key: key_file,
                proof: path,
                root: &root,
            };
            let ready = || require_reach(key_file, invites);
            let moved = reset_for_join(&files, ready, yes, stdin().is_terminal(), |owner| {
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
            require_reach(key_file, invites)?;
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

const PACK_PROBE: usize = 4;

fn is_pack(path: &Path) -> bool {
    use std::io::Read;

    let mut head = [0u8; PACK_PROBE];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .is_ok_and(|()| RelayPack::is_pack(&head))
}

fn import_files(key_file: &Path, files: &[PathBuf], now: u64) -> Result<String> {
    let locations = beside(key_file);
    let refused = |error: Error| anyhow!(relay::refusal(&error));
    if let [pack] = files
        && is_pack(pack)
    {
        let pack = RelayPack::load(pack).map_err(refused)?;
        let lists = locations.import_relay_pack(&pack, now).map_err(refused)?;
        return Ok(relay::pack_taken_text(&lists));
    }
    if files.iter().any(|file| is_pack(file)) {
        bail!(relay::PACK_ALONE);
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
                bail!(relay::NO_RECORD_TAKEN);
            }
            locations.own_relays().map_err(refused)?
        }
    };
    Ok(relay::imported_text(&relays))
}

async fn relay_import(key_file: PathBuf, files: Vec<PathBuf>) -> Result<()> {
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let text = tokio::task::spawn_blocking(move || import_files(&key_file, &files, now)).await??;
    println!("{text}");
    Ok(())
}

fn export_pack(dir: &Path, file: &Path) -> Result<String> {
    let store = root_store(dir);
    store
        .status()
        .map_err(|error| refuse(error).context(relay::NEEDS_ROOT))?;
    let needs_key = store.relay_pack_needs_key().map_err(refuse)?;
    let passphrase = match needs_key {
        true => unlocked(&store, || unlock().map_err(ask_failed))?,
        false => None,
    };
    let pack = store
        .relay_pack(passphrase.as_ref())
        .map_err(|error| match error {
            Error::NoRelayListed => anyhow!(relay::NO_RELAY_TO_EXPORT),
            other => refuse(other),
        })?;
    pack.store(file).map_err(refuse)?;
    Ok(relay::pack_made_text(&pack, file))
}

async fn relay_export(root_dir: Option<PathBuf>, file: PathBuf) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let text = tokio::task::spawn_blocking(move || export_pack(&dir, &file)).await??;
    println!("{text}");
    Ok(())
}

fn write_record(key_file: &Path, file: &Path) -> Result<String> {
    let locations = beside(key_file);
    let record = locations
        .own_relay_record()
        .map_err(|error| anyhow!(relay::refusal(&error)))?
        .ok_or_else(|| anyhow!(relay::NO_RECORD_YET))?;
    std::fs::write(file, record.to_canonical_bytes())?;
    Ok(relay::record_written_text(&record, file))
}

async fn relay_record(key_file: PathBuf, file: PathBuf) -> Result<()> {
    let text = tokio::task::spawn_blocking(move || write_record(&key_file, &file)).await??;
    println!("{text}");
    Ok(())
}

async fn relay_key(key_file: PathBuf) -> Result<()> {
    let (key, made) = tokio::task::spawn_blocking(move || {
        let path = beside(&key_file).relay_key_file();
        let made = !path.try_exists()?;
        let secret = RelaySecret::load_or_create(&path)?;
        Ok::<_, anyhow::Error>((secret.public(), made))
    })
    .await??;
    println!("{key}");
    if made {
        eprintln!("{}", relay::KEY_MADE);
    }
    Ok(())
}

async fn announce(node: &Node, invite: &Invite) -> Result<()> {
    node.announce_invite(invite)
        .await
        .map_err(|error| match error {
            Error::RelayNotRunning => anyhow!(relay::NOT_RUNNING),
            Error::RelayRefusedInvite => anyhow!(relay::INVITE_REFUSED),
            Error::OwnRelayUnreachable => anyhow!(relay::INVITE_NOT_TOLD),
            other => other.into(),
        })
}

#[cfg(feature = "relay")]
async fn relay_serve(
    args: NodeArgs,
    port: u16,
    addresses: Vec<SocketAddr>,
    mapping: PortMapping,
) -> Result<()> {
    if addresses.len() > relay::MAX_ADDRESSES {
        bail!(relay::TOO_MANY_ADDRESSES);
    }
    let dir = std::path::absolute(&args.root_dir)?;
    let now = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
    let key_file = args.key_file.clone();
    let (root_dir, locations) = (dir.clone(), beside(&args.key_file));
    let only = tokio::task::spawn_blocking(move || relay_only_config(&root_dir, &locations));
    if let Some(config) = only.await?? {
        return serve_relay_only(config, port, addresses, mapping).await;
    }
    let prepared = tokio::task::spawn_blocking(move || prepare_relay(&dir, &key_file, now));
    let mut config = prepared.await??;
    config.port = port;
    config.locations = Some(beside(&args.key_file));
    config.addresses = addresses;
    config.mapping = mapping;

    let server = RelayServer::spawn(config)
        .await
        .map_err(|error| anyhow!(relay::start_refusal(&error, port)))?;
    let status = server.status();
    if status.addresses.is_empty() {
        server.shutdown().await;
        bail!("{}\n{}", RelayStatus::NO_ADDRESS, relay::NO_ADDRESS);
    }
    println!("{}", relay::status_text(&status));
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
fn relay_only_config(dir: &Path, locations: &Locations) -> Result<Option<RelayServerConfig>> {
    if !matches!(root_store(dir).status(), Err(Error::NoRoot { .. })) {
        return Ok(None);
    }
    let lists = locations
        .relay_lists()
        .map_err(|error| anyhow!(relay::refusal(&error)))?;
    if lists.is_none() {
        bail!(relay::SERVE_NEEDS_LISTS);
    }
    let secret = RelaySecret::load(&locations.relay_key_file())?
        .ok_or_else(|| anyhow!(relay::NO_RELAY_KEY))?;
    Ok(Some(RelayServerConfig::relay_only(
        secret,
        locations.clone(),
    )))
}

#[cfg(feature = "relay")]
async fn serve_relay_only(
    mut config: RelayServerConfig,
    port: u16,
    addresses: Vec<SocketAddr>,
    mapping: PortMapping,
) -> Result<()> {
    config.port = port;
    config.addresses = addresses;
    config.mapping = mapping;
    let server = RelayServer::spawn(config)
        .await
        .map_err(|error| anyhow!(relay::start_refusal(&error, port)))?;
    let mut seen = server.status();
    if seen.addresses.is_empty() {
        server.shutdown().await;
        bail!("{}\n{}", RelayStatus::NO_ADDRESS, relay::NO_ADDRESS);
    }
    println!("{}", relay::status_text(&seen));
    println!("\n{}\n", relay::RELAY_ONLY_WAITING);
    loop {
        tokio::select! {
            next = server.status_after(&seen) => {
                let Some(next) = next else { break };
                println!("{}", relay::change_text(&seen, &next));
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
async fn watch_relay(server: &RelayServer, node: &Node, mut seen: RelayStatus) {
    let mut ask_at = tokio::time::Instant::now() + ASK_FIRST;
    loop {
        tokio::select! {
            next = server.status_after(&seen) => {
                let Some(next) = next else {
                    return std::future::pending().await;
                };
                println!("{}", relay::change_text(&seen, &next));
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

async fn relay_status(key_file: PathBuf) -> Result<()> {
    let status = tokio::task::spawn_blocking(move || beside(&key_file).relay_status()).await?;
    match status {
        Ok(Some(status)) => println!("{}", relay::status_text(&status)),
        Ok(None) => println!("{}", relay::NEVER_RAN),
        Err(error) => bail!(relay::refusal(&error)),
    }
    Ok(())
}

#[cfg(feature = "relay")]
fn prepare_relay(dir: &Path, key_file: &Path, now: u64) -> Result<RelayServerConfig> {
    let store = root_store(dir);
    store
        .status()
        .map_err(|error| refuse(error).context(relay::SERVE_NEEDS_ROOT))?;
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
            let list = store.add_relay(key, passphrase.as_ref()).map_err(|error| {
                match relay::change_refusal(&error) {
                    Some(text) => anyhow!(text),
                    None => refuse(error),
                }
            })?;
            eprintln!("{}", relay::changed_text(&list));
        }
    }
    locations
        .seed_relays(&store, own)
        .map_err(|error| anyhow!(relay::refusal(&error)))?;
    let held = |locations: &Locations| {
        locations
            .own_relays()
            .map_err(|error| anyhow!(relay::refusal(&error)))
    };
    if !held(&locations)?
        .list()
        .is_some_and(|list| list.contains(&key))
    {
        bail!("{}\n{}", relay::NOT_COPIED, relay::NO_PROOF);
    }
    Ok(RelayServerConfig::new(secret, store))
}

async fn relay_change(
    root_dir: Option<PathBuf>,
    key_file: PathBuf,
    key: RelayKey,
    add: bool,
) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    tokio::task::spawn_blocking(move || change_relays(&dir, &key_file, key, add)).await?
}

fn change_relays(dir: &Path, key_file: &Path, key: RelayKey, add: bool) -> Result<()> {
    let store = root_store(dir);
    let held = store.relay_list().map_err(|error| match error {
        Error::NoRoot { .. } => refuse(error).context(relay::NEEDS_ROOT),
        other => refuse(other),
    })?;
    let listed = held.is_some_and(|list| list.contains(&key));
    let early = match (add, listed) {
        (true, true) => Some(Error::RelayAlreadyListed { relay: key }),
        (false, false) => Some(Error::RelayNotListed { relay: key }),
        _ => None,
    };
    if let Some(error) = early {
        bail!(relay::change_refusal(&error).unwrap_or_else(|| error.to_string()));
    }
    let own = load_identity(key_file)?.id();

    let passphrase = unlocked(&store, || unlock().map_err(ask_failed))?;
    let changed = match add {
        true => store.add_relay(key, passphrase.as_ref()),
        false => store.remove_relay(key, passphrase.as_ref()),
    };
    let list = changed.map_err(|error| match relay::change_refusal(&error) {
        Some(text) => anyhow!(text),
        None => refuse(error),
    })?;
    println!("{}", relay::changed_text(&list));

    let locations = beside(key_file);
    match locations.seed_relays(&store, own) {
        Ok(true) => {}
        Ok(false)
            if locations
                .own_relays()
                .is_ok_and(|held| held.list() == Some(&list)) => {}
        Ok(false) => eprintln!("{}", relay::NOT_COPIED),
        Err(error) => bail!(relay::refusal(&error)),
    }
    Ok(())
}

async fn services(key_file: PathBuf, cmd: Option<ServicesCmd>) -> Result<()> {
    let reading = key_file.clone();
    let before = tokio::task::spawn_blocking(move || chosen_services(&reading)).await??;
    let choice = match cmd {
        None => {
            println!("{}", services::status_text(before));
            println!();
            println!("{}", services::notice_text(&PublicServices::notice()));
            return Ok(());
        }
        Some(ServicesCmd::Off) => PublicServices::Off,
        Some(ServicesCmd::On { yes }) => {
            eprintln!("{}", services::notice_text(&PublicServices::notice()));
            eprintln!();
            let agreed = services::permitted(yes, stdin().is_terminal(), || {
                eprint!("{}", services::QUESTION);
                read_line(stdin().lock())
            })
            .map_err(|refusal| anyhow!(refusal))?;
            if !agreed {
                eprintln!("{}", services::NOT_CHANGED);
                return Ok(());
            }
            PublicServices::On
        }
    };
    tokio::task::spawn_blocking(move || choose_services(&key_file, choice)).await??;
    println!("{}", services::status_text(Some(choice)));
    if before != Some(choice) {
        eprintln!("{}", services::RESTART);
    }
    Ok(())
}

async fn online(args: &NodeArgs) -> Result<()> {
    let key_file = args.key_file.clone();
    tokio::task::spawn_blocking(move || require_services(&key_file)).await?
}

async fn bind(args: NodeArgs) -> Result<Node> {
    online(&args).await?;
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

async fn bind_for(args: NodeArgs, invites: &[Invite]) -> Result<Node> {
    let copies = invites
        .iter()
        .map(|invite| Invite::parse(&invite.to_text()))
        .collect::<std::result::Result<Vec<Invite>, _>>()?;
    let identity = load_identity(&args.key_file)?;
    let config = tokio::task::spawn_blocking(move || {
        require_reach(&args.key_file, &copies)?;
        own_files(&args.root_dir, &args.key_file, identity.id());
        join_config(
            identity,
            &args.root_dir,
            &args.key_file,
            args.relay,
            args.port,
            &copies,
        )
    })
    .await??;
    Ok(Node::bind(config).await?)
}

fn own_files(root_dir: &Path, key_file: &Path, own: NodeId) {
    match catch_up(&root_store(root_dir), key_file, own) {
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
        _ = approve_shares(node.share_requests()) => {}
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
