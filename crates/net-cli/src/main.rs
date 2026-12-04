mod cli;
mod output;

use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use clap::Parser;
use net_core::{Discovery, Events, Identity, Node, NodeConfig, NodeId, RelayAddr};
use tracing_subscriber::{EnvFilter, fmt};

use crate::{
    cli::{Cli, Cmd, default_key_file},
    output::{current_route_text, dial_hint, event_line, ping_line},
};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();

    let cli = Cli::parse();
    let key_file = cli.key_file.unwrap_or_else(default_key_file);
    let is_new = !key_file.exists();
    let identity = Identity::load_or_create(&key_file)?;
    if is_new {
        eprintln!("New node key created at {}", key_file.display());
    }

    match cli.cmd {
        Cmd::Id => {
            println!("{}", identity.id());
            Ok(())
        }
        Cmd::Listen => {
            let node = bind(identity, cli.relay, cli.port).await?;
            let result = listen(&node).await;
            node.close().await;
            result
        }
        Cmd::Dial { key, count } => {
            let node = bind(identity, cli.relay, cli.port).await?;
            let result = dial(&node, key, count).await;
            node.close().await;
            result
        }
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
