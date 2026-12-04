use std::path::PathBuf;

use clap::{Parser, Subcommand};
use net_core::{NodeId, RelayAddr};

#[derive(Parser, Debug)]
#[command(
    name = "net",
    version,
    about = "Connect devices by public key instead of IP address"
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        env = "NET_KEY_FILE",
        help = "File with the secret key of this node [default: ~/.thenet/node.key]"
    )]
    pub key_file: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        env = "NET_RELAY",
        help = "URL of a relay to use instead of the default ones"
    )]
    pub relay: Option<RelayAddr>,

    #[arg(long, global = true, help = "UDP port to bind [default: a free port]")]
    pub port: Option<u16>,

    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    #[command(about = "Print the public key of this node")]
    Id,
    #[command(about = "Wait for connections and answer pings until Ctrl-C")]
    Listen,
    #[command(about = "Connect to a node by its key and send it pings")]
    Dial {
        #[arg(help = "Public key of the node to connect to, as printed by `net id`")]
        key: NodeId,
        #[arg(
            long,
            default_value_t = 30,
            help = "Number of pings to send, one per second"
        )]
        count: u32,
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
    use std::path::Path;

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
        assert_eq!(cli.port, None);
    }

    #[test]
    fn accepts_global_flags_after_the_subcommand() {
        let cli = Cli::try_parse_from(["net", "listen", "--port", "4000"]).unwrap();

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

        let Cmd::Dial { key, count } = cli.cmd else {
            panic!("expected dial");
        };
        assert_eq!(key.to_string(), KEY);
        assert_eq!(count, 30);
    }

    #[test]
    fn dial_reads_the_count() {
        let cli = Cli::try_parse_from(["net", "dial", KEY, "--count", "3"]).unwrap();

        let Cmd::Dial { count, .. } = cli.cmd else {
            panic!("expected dial");
        };
        assert_eq!(count, 3);
    }

    #[test]
    fn dial_does_not_take_an_address() {
        let error =
            Cli::try_parse_from(["net", "dial", KEY, "--addr", "127.0.0.1:4000"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }

    #[test]
    fn rejects_a_key_that_is_not_a_key() {
        let error = Cli::try_parse_from(["net", "dial", "hello"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn reads_the_relay_address() {
        let cli = Cli::try_parse_from(["net", "--relay", "https://relay.example", "id"]).unwrap();

        assert_eq!(cli.relay, Some("https://relay.example".parse().unwrap()));
    }

    #[test]
    fn rejects_a_relay_that_is_not_an_address() {
        let error = Cli::try_parse_from(["net", "--relay", "not an address", "id"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ValueValidation);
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
