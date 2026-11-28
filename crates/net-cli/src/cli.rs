use std::{net::SocketAddr, path::PathBuf};

use clap::{Parser, Subcommand};
use iroh::{EndpointId, RelayUrl};

#[derive(Parser, Debug)]
pub struct Cli {
    #[arg(long, global = true, env = "NET_KEY_FILE")]
    pub key_file: Option<PathBuf>,

    #[arg(long, global = true, env = "NET_RELAY")]
    pub relay: Option<RelayUrl>,

    #[arg(long, global = true, conflicts_with = "relay")]
    pub offline: bool,

    #[arg(long, global = true)]
    pub port: Option<u16>,

    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    Id,
    Listen,
    Dial {
        key: EndpointId,
        #[arg(long, default_value_t = 30)]
        count: u32,
        #[arg(long = "addr")]
        addrs: Vec<SocketAddr>,
    },
}

pub fn default_key_file() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| ".".into());

    home.join(".thenet").join("node.key")
}
