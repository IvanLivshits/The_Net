mod cli;

use anyhow::Result;
use clap::Parser;
use net_core::{NetOpts, dial, listen, load_or_create_key};
use tracing_subscriber::{EnvFilter, fmt};

use crate::cli::{Cli, Cmd, default_key_file};

#[tokio::main]
async fn main() -> Result<()> {
    fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .init();

    let cli = Cli::parse();
    let key_file = cli.key_file.unwrap_or_else(default_key_file);
    let secret = load_or_create_key(&key_file)?;
    let opts = NetOpts {
        relay: cli.relay,
        offline: cli.offline,
        port: cli.port,
    };

    match cli.cmd {
        Cmd::Id => {
            println!("{}", secret.public());
            Ok(())
        }
        Cmd::Listen => listen(secret, opts).await,
        Cmd::Dial { key, count, addrs } => dial(secret, opts, key, count, addrs).await,
    }
}
