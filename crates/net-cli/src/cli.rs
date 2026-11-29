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

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, path::Path};

    use clap::{Parser, error::ErrorKind};

    use super::{Cli, Cmd, default_key_file};

    const KEY: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    #[test]
    fn parses_id() {
        let cli = Cli::try_parse_from(["net", "id"]).unwrap();

        assert!(matches!(cli.cmd, Cmd::Id));
    }

    #[test]
    fn parses_listen() {
        let cli = Cli::try_parse_from(["net", "listen"]).unwrap();

        assert!(matches!(cli.cmd, Cmd::Listen));
        assert!(!cli.offline);
        assert_eq!(cli.port, None);
    }

    #[test]
    fn accepts_global_flags_after_the_subcommand() {
        let cli = Cli::try_parse_from(["net", "listen", "--offline", "--port", "4000"]).unwrap();

        assert!(cli.offline);
        assert_eq!(cli.port, Some(4000));
    }

    #[test]
    fn accepts_global_flags_before_the_subcommand() {
        let cli = Cli::try_parse_from(["net", "--key-file", "/tmp/node.key", "id"]).unwrap();

        assert_eq!(cli.key_file.as_deref(), Some(Path::new("/tmp/node.key")));
    }

    #[test]
    fn dial_uses_defaults_when_only_the_key_is_given() {
        let cli = Cli::try_parse_from(["net", "dial", KEY]).unwrap();

        let Cmd::Dial { key, count, addrs } = cli.cmd else {
            panic!("expected dial");
        };
        assert_eq!(key.to_string(), KEY);
        assert_eq!(count, 30);
        assert!(addrs.is_empty());
    }

    #[test]
    fn dial_reads_count_and_repeated_addresses() {
        let cli = Cli::try_parse_from([
            "net",
            "dial",
            KEY,
            "--count",
            "3",
            "--addr",
            "127.0.0.1:4000",
            "--addr",
            "127.0.0.1:4001",
        ])
        .unwrap();

        let Cmd::Dial { count, addrs, .. } = cli.cmd else {
            panic!("expected dial");
        };
        assert_eq!(count, 3);
        assert_eq!(
            addrs,
            [
                SocketAddr::from(([127, 0, 0, 1], 4000)),
                SocketAddr::from(([127, 0, 0, 1], 4001)),
            ]
        );
    }

    #[test]
    fn rejects_a_key_that_is_not_a_key() {
        let error = Cli::try_parse_from(["net", "dial", "hello"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn rejects_offline_together_with_relay() {
        let error =
            Cli::try_parse_from(["net", "--offline", "--relay", "https://relay.example", "id"])
                .unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn requires_a_subcommand() {
        assert!(Cli::try_parse_from(["net"]).is_err());
    }

    #[test]
    fn default_key_file_is_node_key_inside_the_thenet_directory() {
        let path = default_key_file();

        assert!(path.ends_with(Path::new(".thenet").join("node.key")));
    }
}
