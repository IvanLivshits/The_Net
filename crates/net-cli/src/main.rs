mod cli;
mod input;
mod output;

use std::{
    io::{IsTerminal, stdin},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use net_core::{
    Discovery, Error, Events, Identity, Node, NodeConfig, NodeId, PersonId, RelayAddr, RootSlot,
    RootStore,
};
use tracing_subscriber::{EnvFilter, fmt};

use crate::{
    cli::{Cli, Cmd, RootCmd, default_key_file, default_root_dir, export_slot},
    input::read_backups,
    output::{
        current_route_text, dial_hint, event_line, export_warning, identity_exists, import_notice,
        import_prompt, init_notice, input_refusal, ping_line, root_refusal, status_text,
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
            println!("{}", load_identity(cli.key_file)?.id());
            Ok(())
        }
        Cmd::Listen => {
            let node = bind(load_identity(cli.key_file)?, cli.relay, cli.port).await?;
            let result = listen(&node).await;
            node.close().await;
            result
        }
        Cmd::Dial { key, count } => {
            let node = bind(load_identity(cli.key_file)?, cli.relay, cli.port).await?;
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
    }
}

fn load_identity(key_file: Option<PathBuf>) -> Result<Identity> {
    let key_file = key_file.unwrap_or_else(default_key_file);
    let is_new = !key_file.exists();
    let identity = Identity::load_or_create(&key_file)?;
    if is_new {
        eprintln!("New node key created at {}", key_file.display());
    }
    Ok(identity)
}

async fn root_init(root_dir: Option<PathBuf>) -> Result<()> {
    let dir = std::path::absolute(root_dir.unwrap_or_else(default_root_dir))?;
    let store = RootStore::new(&dir);

    match tokio::task::spawn_blocking(move || store.init()).await? {
        Ok(id) => {
            println!("{id}");
            eprintln!("{}", init_notice(&dir));
            Ok(())
        }
        Err(error) => Err(refuse(error)),
    }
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

    match tokio::task::spawn_blocking(move || store.export(slot)).await? {
        Ok(text) => {
            eprintln!("{}", export_warning(slot));
            println!("{}", text.as_str());
            Ok(())
        }
        Err(error) => Err(refuse(error)),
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
    match store.status() {
        Err(Error::NoRoot { .. }) => {}
        Ok(_) => bail!(identity_exists(dir)),
        Err(error) => return Err(refuse(error)),
    }

    let input = stdin();
    let terminal = input.is_terminal();
    let backups = read_backups(input.lock(), |slot| {
        if terminal {
            eprintln!("{}", import_prompt(slot));
        }
    })
    .map_err(|error| anyhow!(input_refusal(&error)))?;

    store
        .import(backups.current(), backups.next(), expect)
        .map_err(refuse)
}

fn refuse(error: Error) -> anyhow::Error {
    match root_refusal(&error) {
        Some(text) => anyhow!(text),
        None => error.into(),
    }
}

async fn bind(identity: Identity, relay: Option<RelayAddr>, port: Option<u16>) -> Result<Node> {
    let config = NodeConfig {
        identity,
        discovery: Discovery::Public { relay },
        port,
    };
    Ok(Node::bind(config).await?)
}

async fn listen(node: &Node) -> Result<()> {
    println!("node key : {}", node.id());
    println!("\n waiting for connections. on the other machine run:");
    println!(" net dial {}\n", node.id());

    tokio::select! {
        _ = print_events(node.events()) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

async fn dial(node: &Node, key: NodeId, count: u32) -> Result<()> {
    println!("me       : {}", node.id().short());
    println!("dialing  : {key}");
    let printing = tokio::spawn(print_events(node.events()));

    let started = Instant::now();
    let mut conn = match node.dial(key).await {
        Ok(conn) => conn,
        Err(error) => {
            printing.abort();
            if let Some(hint) = dial_hint(&error) {
                eprintln!("{hint}");
            }
            return Err(error.into());
        }
    };
    println!(
        "connected in {:?} via {}\n",
        started.elapsed(),
        current_route_text(conn.route().as_ref())
    );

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

async fn print_events(mut events: Events) {
    while let Some(event) = events.next().await {
        if let Some(line) = event_line(&event) {
            println!("{line}");
        }
    }
}
