mod cli;
mod clock;
mod context;
mod devices;
mod input;
mod net;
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
mod root;
mod rotate;
mod services;
mod status;
#[cfg(test)]
mod testing;

use std::time::SystemTime;

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use net_core::PairFailure;
use tracing_subscriber::{EnvFilter, fmt};
use zeroize::Zeroizing;

use crate::{
    cli::{
        Cli, Cmd, DeviceCmd, PairCmd, PhraseCmd, QuorumCmd, RelayCmd, RootCmd, default_root_dir,
        device_role, export_slot,
    },
    clock::seconds_since_epoch,
    context::{bind, key_file, load_identity, node_args, open_directories, refuse, secret_dirs},
    output::open_directory_warning,
    pair_output::CLOCK,
    phrase::root_store,
    proof::{installed, proof_path},
    quorum::refuse_check,
    recover::help_refusal,
};

#[cfg(feature = "relay")]
use net_core::{PortMapping, RelayServerConfig};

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

#[expect(
    clippy::too_many_lines,
    reason = "one match arm for each command: the function only dispatches"
)]
async fn run() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| LOG_FILTER.into()))
        .with_writer(std::io::stderr)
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
        Cmd::Services { cmd } => services::services(key_file(cli.key_file), cmd).await,
        Cmd::Relay {
            cmd: RelayCmd::Import { files },
        } => relay::relay_import(key_file(cli.key_file), files).await,
        Cmd::Relay {
            cmd: RelayCmd::Export { file },
        } => relay::relay_export(cli.root_dir, file).await,
        Cmd::Relay {
            cmd: RelayCmd::Record { file },
        } => relay::relay_record(key_file(cli.key_file), file).await,
        Cmd::Relay { cmd: RelayCmd::Key } => relay::relay_key(key_file(cli.key_file)).await,
        Cmd::Relay {
            cmd: RelayCmd::Add { key },
        } => relay::relay_change(cli.root_dir, key_file(cli.key_file), key, true).await,
        Cmd::Relay {
            cmd: RelayCmd::Remove { key },
        } => relay::relay_change(cli.root_dir, key_file(cli.key_file), key, false).await,
        #[cfg(feature = "relay")]
        Cmd::Relay {
            cmd:
                RelayCmd::Serve {
                    address,
                    no_port_mapping,
                    shared,
                },
        } => {
            let port = cli.port.unwrap_or(RelayServerConfig::DEFAULT_PORT);
            let args = node_args(cli.root_dir, cli.key_file, cli.relay, None);
            let mapping = match no_port_mapping || relay::mapping_is_off_for_a_test() {
                true => PortMapping::Off,
                false => PortMapping::Router,
            };
            relay::relay_serve(args, port, address, mapping, shared).await
        }
        Cmd::Relay {
            cmd: RelayCmd::Status,
        } => relay::relay_status(key_file(cli.key_file)).await,
        Cmd::Listen => {
            let node = bind(node_args(cli.root_dir, cli.key_file, cli.relay, cli.port)).await?;
            let result = net::listen(&node).await;
            node.close().await;
            result
        }
        Cmd::Dial { key, count } => {
            let node = bind(node_args(cli.root_dir, cli.key_file, cli.relay, cli.port)).await?;
            let result = net::dial(&node, key, count).await;
            node.close().await;
            result
        }
        Cmd::Root { cmd: RootCmd::Init } => root::root_init(cli.root_dir).await,
        Cmd::Root { cmd: RootCmd::Show } => root::root_show(cli.root_dir).await,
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
            if phrase::phrase_check(node).await? {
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
            let notice =
                tokio::task::spawn_blocking(move || root::export_file(&dir, &out)).await??;
            eprintln!("{notice}");
            Ok(())
        }
        Cmd::Root {
            cmd: RootCmd::Export { next, .. },
        } => root::root_export(cli.root_dir, export_slot(next)).await,
        Cmd::Root {
            cmd: RootCmd::Import { expect, from, yes },
        } => root::root_import(cli.root_dir, expect, from, yes).await,
        Cmd::Root {
            cmd: RootCmd::Rotate { yes, lost_phrase },
        } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            root::root_rotate(cli.root_dir, node, yes, lost_phrase).await
        }
        Cmd::Root {
            cmd:
                RootCmd::Quorum {
                    cmd: QuorumCmd::Start { threshold, yes },
                },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            quorum::quorum_start(node, threshold, yes).await
        }
        Cmd::Root {
            cmd: RootCmd::Quorum {
                cmd: QuorumCmd::Renew,
            },
        } => {
            let node = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            quorum::quorum_renew(node).await
        }
        Cmd::Root {
            cmd: RootCmd::Phrase {
                cmd: PhraseCmd::Start { yes },
            },
        } => {
            let key_file = key_file(cli.key_file);
            let dir = std::path::absolute(cli.root_dir.unwrap_or_else(default_root_dir))?;
            let issued_at = seconds_since_epoch(SystemTime::now()).ok_or_else(|| anyhow!(CLOCK))?;
            tokio::task::spawn_blocking(move || {
                phrase::phrase_start(&dir, &key_file, issued_at, yes)
            })
            .await?
        }
        Cmd::Root {
            cmd: RootCmd::Bundle { device, out },
        } => root::root_bundle(cli.root_dir, device, out).await,
        Cmd::Device {
            cmd:
                DeviceCmd::Issue {
                    node,
                    name,
                    limited,
                    out,
                },
        } => devices::device_issue(cli.root_dir, node, device_role(limited), name, out).await,
        Cmd::Device {
            cmd: DeviceCmd::Install { proof, from_file },
        } => devices::device_install(key_file(cli.key_file), proof, from_file).await,
        Cmd::Device {
            cmd: DeviceCmd::Show,
        } => devices::device_show(key_file(cli.key_file)).await,
        Cmd::Device {
            cmd: DeviceCmd::Revoke { device },
        } => devices::device_revoke(cli.root_dir, key_file(cli.key_file), device).await,
        Cmd::Device {
            cmd: DeviceCmd::HelpRecover,
        } => {
            let args = node_args(cli.root_dir, cli.key_file, cli.relay, cli.port);
            if !args.key_file.exists() || installed(&proof_path(&args.key_file), None)?.is_none() {
                bail!(help_refusal(PairFailure::NoOwnProof));
            }
            let node = bind(args).await?;
            let result = recover::help_recover(&node).await;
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
            recover::root_recover(node, invites, name, keep_all).await
        }
        Cmd::Device {
            cmd: DeviceCmd::Reset { yes },
        } => reset::device_reset(cli.root_dir, key_file(cli.key_file), yes).await,
        Cmd::Devices { offline } => {
            let node = node_args(cli.root_dir.clone(), cli.key_file, cli.relay, cli.port);
            devices::devices(cli.root_dir, node, offline).await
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
            pair::pair_invite(cli.root_dir, node, device_role(limited), qr).await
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
            let reset = reset.then_some(pair::ResetFirst { yes, root });
            pair::pair_join(node, Zeroizing::new(invite), name, reset).await
        }
    }
}
