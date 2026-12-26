#[cfg(feature = "relay")]
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{ArgGroup, Parser, Subcommand};
use net_core::{
    DeviceActions, DeviceName, DeviceRole, Locations, NodeId, PersonId, RelayAddr, RelayKey,
    RootSlot,
};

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
        env = "NET_ROOT_DIR",
        help = "Directory with the root keys of the person [default: ~/.thenet/root]"
    )]
    pub root_dir: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        env = "NET_RELAY",
        help = "URL of a relay to use instead of the public ones. It works only while the public relays are on: see `net services`"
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
    #[command(about = "Manage the identity of a person")]
    Root {
        #[command(subcommand)]
        cmd: RootCmd,
    },
    #[command(about = "Manage the devices of a person")]
    Device {
        #[command(subcommand)]
        cmd: DeviceCmd,
    },
    #[command(
        about = "List the devices that this machine issued a proof for, and show which are online"
    )]
    Devices {
        #[arg(long, help = "Do not use the network: print the local table only")]
        offline: bool,
    },
    #[command(
        about = "Show or change the choice for the public relays and the public lookup service on this device"
    )]
    Services {
        #[command(subcommand)]
        cmd: Option<ServicesCmd>,
    },
    #[command(about = "Add a device to the person with an invite")]
    Pair {
        #[command(subcommand)]
        cmd: PairCmd,
    },
    #[command(about = "Work with the own relays of the person on this device")]
    Relay {
        #[command(subcommand)]
        cmd: RelayCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum RelayCmd {
    #[command(
        about = "Take files from another machine and store their content next to the node key: \
                 on a device, a relay list and address records of its relays; \
                 on a relay machine without the root keys, the pack of `net relay export`"
    )]
    Import {
        #[arg(
            value_name = "FILE",
            required = true,
            help = "A relay list, an address record of one relay, or a pack for a relay machine"
        )]
        files: Vec<PathBuf>,
    },
    #[command(
        about = "Write the pack for a relay on a machine without the root keys: the key log, the relay list, \
                 the admitted list and the revocation list. Run it on the machine with the root keys, \
                 again after each device that you add or revoke"
    )]
    Export {
        #[arg(value_name = "FILE", help = "The file to write the pack to")]
        file: PathBuf,
    },
    #[command(
        about = "Write the address record of the relay of this machine to a file, to carry it to the machine with the root keys"
    )]
    Record {
        #[arg(value_name = "FILE", help = "The file to write the address record to")]
        file: PathBuf,
    },
    #[command(about = "Print the key of the relay of this machine, and make the key on first use")]
    Key,
    #[command(
        about = "Add the key of a relay to the relay list of the person, on the machine with the root keys"
    )]
    Add {
        #[arg(value_name = "KEY", help = "The key of the relay: tnr_...")]
        key: RelayKey,
    },
    #[command(
        about = "Remove the key of a relay from the relay list of the person, on the machine with the root keys"
    )]
    Remove {
        #[arg(value_name = "KEY", help = "The key of the relay: tnr_...")]
        key: RelayKey,
    },
    #[cfg(feature = "relay")]
    #[command(about = "Run the relay of this machine and its node, until Ctrl-C. \
                 On a machine without the root keys it runs the relay alone, with the lists of `net relay import`. \
                 With `--shared` it runs a relay for each person, and needs only the key of the relay. \
                 Here `--port` is the port of the relay, for TCP and for UDP [default: 7842]")]
    Serve {
        #[arg(
            long,
            value_name = "IP:PORT",
            help = "An address that the devices reach this relay at, up to 4. An IPv6 address is in brackets: [2001:db8::7]:7842. \
                    With an address the relay asks no router. \
                    Without it the relay finds its addresses: a public address of this machine, or a port that it asks the router of this network to open"
        )]
        address: Vec<SocketAddr>,
        #[arg(
            long,
            help = "Do not ask the router of this network to open a port. Without an address the relay then serves only the devices on this network"
        )]
        no_port_mapping: bool,
        #[arg(
            long,
            help = "Serve the devices of each person, not only your own. The relay reads no list and runs no node. \
                    It serves at most 256 devices at one time and reads at most 128 KiB in a second from each"
        )]
        shared: bool,
    },
    #[command(
        about = "Print what the relay of this machine said about itself last: its addresses and whether a device reached it from outside"
    )]
    Status,
}

#[derive(Subcommand, Debug)]
pub enum ServicesCmd {
    #[command(
        about = "Use the public relays and the public lookup service: say what they see, then ask"
    )]
    On {
        #[arg(long, help = "Do not ask for the confirmation")]
        yes: bool,
    },
    #[command(about = "Use no server of another party on this device")]
    Off,
}

#[derive(Subcommand, Debug)]
pub enum PairCmd {
    #[command(
        about = "On the root machine: print an invite for one new device and wait for that device"
    )]
    Invite {
        #[arg(
            long,
            help = "Give the new device the limited role instead of the full role"
        )]
        limited: bool,
        #[arg(
            long,
            help = "Also draw the invite as a QR code. \
                    If your phone cannot read the code, try `--qr-invert`"
        )]
        qr: bool,
        #[arg(
            long,
            requires = "qr",
            help = "Draw the QR code for a terminal with a light background"
        )]
        qr_invert: bool,
    },
    #[command(about = "On the new device: join the person with an invite")]
    Join {
        #[arg(
            value_name = "INVITE",
            help = "`-` to read the invite from standard input, or the invite as text. \
                    The invite is a secret, so standard input is better"
        )]
        invite: String,
        #[arg(
            long,
            help = "Name of this device, for people to read: at most 64 bytes [default: the host name]"
        )]
        name: Option<DeviceName>,
        #[arg(
            long,
            help = "If this device has a proof, reset it first: it forgets the proof and gets a new key. \
                    Use this to give the device to another person"
        )]
        reset: bool,
        #[arg(
            long,
            requires = "reset",
            help = "With `--reset`: do not ask for the confirmation"
        )]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    #[command(
        about = "Issue the proof that a device belongs to the person, signed by the root key"
    )]
    Issue {
        #[arg(
            long,
            value_name = "NODE_ID",
            help = "Public key of the device, as printed by `net id` on that device"
        )]
        node: NodeId,
        #[arg(
            long,
            help = "Name of the device, for people to read: at most 64 bytes"
        )]
        name: DeviceName,
        #[arg(
            long,
            help = "Give the device the limited role instead of the full role"
        )]
        limited: bool,
        #[arg(
            long,
            value_name = "FILE",
            help = "Write the proof to a new file instead of printing it"
        )]
        out: Option<PathBuf>,
    },
    #[command(
        about = "Store the proof on the device that it was issued for, next to the node key",
        group(ArgGroup::new("source").required(true).multiple(false))
    )]
    Install {
        #[arg(
            group = "source",
            value_name = "TND_STRING",
            help = "The proof as text, or `-` to read it from standard input"
        )]
        proof: Option<String>,
        #[arg(
            long,
            group = "source",
            value_name = "FILE",
            help = "Read the proof from a file that `net device issue --out` wrote"
        )]
        from_file: Option<PathBuf>,
    },
    #[command(about = "Show the proof that is stored on this device")]
    Show,
    #[command(
        about = "Forget the proof, the revocation list and the key of this device, and make a new key",
        long_about = "Forget the proof, the revocation list and the key of this device, and make a new key.\n\n\
                      The directory of the root keys is not touched. Stop the nodes that run on this device first: \
                      a running node keeps the old key.\n\
                      A removed file is not wiped: the old key can stay readable on the disk until it is overwritten."
    )]
    Reset {
        #[arg(long, help = "Do not ask for the confirmation")]
        yes: bool,
    },
    #[command(
        name = "help-recover",
        about = "On a device that you hold: help a new machine recover your identity",
        long_about = "On a device that you hold: help a new machine recover your identity, \
                      after the machine with the root keys was lost.\n\n\
                      Prints an invite for one use and 10 minutes. It is a secret. The new machine runs \
                      `net root recover <invite>`. Both machines show 6 digits, and you approve here. \
                      The new machine gets the key log, the list of your devices and the recovery share of this device. \
                      Someone with your recovery phrase and this device, unlocked, can take your identity this way."
    )]
    HelpRecover,
    #[command(about = "Revoke a device of the person, on the machine that holds the root keys")]
    Revoke {
        #[arg(
            value_name = "NAME | NODE_ID",
            help = "Name of the device as `net devices` shows it, or its full public key"
        )]
        device: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum RootCmd {
    #[command(
        about = "Create a new identity: a root key, a recovery phrase and the id of the person"
    )]
    Init,
    #[command(about = "Show the stored identity and check that its keys belong to it")]
    Show,
    #[command(
        about = "Show how the identity is protected against a loss, with warnings",
        long_about = "Show how the identity is protected against a loss, with warnings.\n\n\
                      Prints the mode, what restores the next root key, the shares of the devices, \
                      the rotations that are left and the date of the last phrase check. \
                      It asks for no passphrase and no phrase, and it changes nothing."
    )]
    Status,
    #[command(
        about = "Make a backup of the identity, to keep a copy off this device",
        long_about = "Make a backup of the identity, to keep a copy off this device.\n\n\
                      `--out <FILE>` writes the backup file: the key log, the mode, the current root key, \
                      and the next root key if this machine stores it. The root keys in the file are \
                      encrypted with a passphrase of the backup, which the command asks for. \
                      Use it for every identity that \
                      rotated or has a recovery phrase. `--current` and `--next` print the short backup \
                      string of one key, only for an identity without rotations and without a phrase. \
                      An identity in quorum mode has no backup file: its recovery phrase and its devices \
                      are the backup. A backup string is a secret in plain text.",
        group(ArgGroup::new("slot").required(true).multiple(false))
    )]
    Export {
        #[arg(
            long,
            group = "slot",
            value_name = "FILE",
            help = "Write the backup file of the identity to a new file"
        )]
        out: Option<PathBuf>,
        #[arg(long, group = "slot", help = "Export the current root key")]
        current: bool,
        #[arg(
            long,
            group = "slot",
            help = "Export the next root key, the recovery key"
        )]
        next: bool,
    },
    #[command(
        about = "Restore an identity from a backup file, or from its two backup strings on standard input"
    )]
    Import {
        #[arg(
            long,
            value_name = "FILE",
            help = "The backup file that `net root export --out` wrote. \
                    Without it, the two backup strings are read from standard input"
        )]
        from: Option<PathBuf>,
        #[arg(
            long,
            requires = "from",
            help = "Do not ask to confirm that no rotation was made after the backup"
        )]
        yes: bool,
        #[arg(
            long,
            value_name = "PERSON_ID",
            help = "Id of the person that the keys must belong to"
        )]
        expect: Option<PersonId>,
    },
    #[command(
        about = "Recover the identity on this machine with your devices and the recovery phrase",
        long_about = "Recover the identity on this machine, after the machine with the root keys was lost.\n\n\
                      Run `net device help-recover` on a device that you hold and give its invite here. \
                      In quorum mode with a threshold above 2, give one invite from each of several devices. \
                      The command asks for the recovery phrase, shows the devices that it found and asks which stay yours. \
                      Then it rotates the root key: this machine holds the new key and becomes a device of yours."
    )]
    Recover {
        #[arg(
            value_name = "INVITE",
            required = true,
            help = "Invites from `net device help-recover`, one from each device that helps. An invite is a secret"
        )]
        invites: Vec<String>,
        #[arg(
            long,
            help = "Name of this machine, for people to read: at most 64 bytes [default: the host name]"
        )]
        name: Option<DeviceName>,
        #[arg(
            long,
            help = "Keep every device that the helpers know, without a question. \
                    A device that was revoked after the helper was last online stays yours"
        )]
        keep_all: bool,
    },
    #[command(
        about = "Move to the next root key and make a new certificate for each device",
        long_about = "Move to the next root key and make a new certificate for each device.\n\n\
                      The next root key becomes the current one, and a new next key is made. \
                      Each device of the registry that is not revoked gets a new certificate. \
                      The revocation list is signed again. Use this when the current root key \
                      is lost or stolen.\n\
                      Devices that miss this rotation are not accepted by this machine until \
                      they have their new proof: see `net root bundle`.\n\n\
                      `--lost-phrase` is for quorum mode, when the recovery phrase is lost. \
                      As many devices as the threshold approve the request and give their shares, \
                      and no phrase is needed. The rotation makes a new phrase and shows it one time. \
                      The old phrase restores nothing after it. In phrase mode a lost phrase cannot \
                      be replaced."
    )]
    Rotate {
        #[arg(long, help = "Do not ask for the confirmation")]
        yes: bool,
        #[arg(
            long,
            help = "Quorum mode: rotate without the recovery phrase, with the shares of as many \
                    devices as the threshold, and get a new phrase"
        )]
        lost_phrase: bool,
    },
    #[command(about = "Print the new proof of a device, as the last rotation made it")]
    Bundle {
        #[arg(
            long = "for",
            value_name = "NAME | NODE_ID",
            help = "Name of the device as `net devices` shows it, or its full public key"
        )]
        device: String,
        #[arg(
            long,
            value_name = "FILE",
            help = "Write the proof to a new file instead of printing it"
        )]
        out: Option<PathBuf>,
    },
    #[command(about = "Keep the next root key as shares on your devices and in a recovery phrase")]
    Quorum {
        #[command(subcommand)]
        cmd: QuorumCmd,
    },
    #[command(about = "Derive the next root key from a recovery phrase and store it nowhere")]
    Phrase {
        #[command(subcommand)]
        cmd: PhraseCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum PhraseCmd {
    #[command(
        about = "Move an identity with a stored next key to phrase mode with one rotation",
        long_about = "Move an identity with a stored next key to phrase mode with one rotation.\n\n\
                      The rotation reveals the stored next key. The key after it is derived \
                      from a new recovery phrase. The phrase is shown one time. The next key \
                      is stored on this machine no more."
    )]
    Start {
        #[arg(
            long,
            help = "Do not ask for the confirmation. The new phrase is still typed again"
        )]
        yes: bool,
    },
    #[command(
        about = "Check that you still have the recovery phrase",
        long_about = "Check that you still have the recovery phrase.\n\n\
                      Asks for the phrase and prints `matches` or `does not match`. It changes nothing \
                      but the date of the last check. In phrase mode the check is offline. \
                      In quorum mode this machine holds nothing to compare the phrase with, so a device \
                      of yours must approve, as for a rotation: run `net listen` there."
    )]
    Check,
}

#[derive(Subcommand, Debug)]
pub enum QuorumCmd {
    #[command(
        about = "Move the identity to quorum mode with one rotation, and show the recovery phrase",
        long_about = "Move the identity to quorum mode with one rotation, and show the recovery phrase.\n\n\
                      The rotation reveals the stored next key. The key after it is split into \
                      shares: each other device of yours gets one, and the recovery phrase gives \
                      one. The phrase is shown one time. The next key is stored on this machine \
                      no more. At least two other devices are needed."
    )]
    Start {
        #[arg(
            long,
            default_value_t = 2,
            value_name = "N",
            help = "How many shares restore the next root key. The phrase is one share"
        )]
        threshold: u8,
        #[arg(
            long,
            help = "Do not ask for the confirmation. The new phrase is still typed again"
        )]
        yes: bool,
    },
    #[command(
        about = "Make a new set of shares for the devices of today, after a device joined",
        long_about = "Make a new set of shares for the devices of today, after a device joined.\n\n\
                      The next root key does not change, and no rotation happens. The command \
                      needs the recovery phrase and the approval on one of your devices that \
                      holds a share: run `net listen` there."
    )]
    Renew,
}

pub fn export_slot(next: bool) -> RootSlot {
    if next {
        RootSlot::Next
    } else {
        RootSlot::Current
    }
}

pub fn device_role(limited: bool) -> DeviceRole {
    if limited {
        DeviceRole::Limited(DeviceActions::none())
    } else {
        DeviceRole::Full
    }
}

pub fn default_key_file() -> PathBuf {
    Locations::from_env().key_file
}

pub fn default_root_dir() -> PathBuf {
    Locations::from_env().root_dir
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use clap::{Parser, error::ErrorKind};
    use net_core::{DeviceActions, DeviceRole, RootSlot};

    use super::{
        Cli, Cmd, DeviceCmd, PairCmd, PhraseCmd, QuorumCmd, RelayCmd, RootCmd, ServicesCmd,
        device_role, export_slot,
    };

    const KEY: &str = "bf585af6f83f9933d8b7c92122abc16d45585f5264e8c66e1c36c63126e2b48a";

    #[test]
    fn net_id_parses_to_the_id_command() {
        let cli = Cli::try_parse_from(["net", "id"]).unwrap();

        assert!(matches!(cli.cmd, Cmd::Id));
    }

    #[test]
    fn net_listen_parses_to_the_listen_command_with_no_port() {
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
    fn parses_root_init() {
        let cli = Cli::try_parse_from(["net", "root", "init"]).unwrap();

        assert!(matches!(cli.cmd, Cmd::Root { cmd: RootCmd::Init }));
        assert_eq!(cli.root_dir, None);
    }

    #[test]
    fn parses_root_show() {
        let cli = Cli::try_parse_from(["net", "root", "show"]).unwrap();

        assert!(matches!(cli.cmd, Cmd::Root { cmd: RootCmd::Show }));
    }

    fn parse_export(flags: &[&str]) -> Result<RootSlot, clap::Error> {
        let args = ["net", "root", "export"].iter().chain(flags);
        let Cmd::Root {
            cmd: RootCmd::Export { current, next, .. },
        } = Cli::try_parse_from(args)?.cmd
        else {
            panic!("expected root export");
        };
        assert_ne!(current, next);
        Ok(export_slot(next))
    }

    #[test]
    fn root_export_reads_the_slot_from_its_flag() {
        assert_eq!(parse_export(&["--current"]).unwrap(), RootSlot::Current);
        assert_eq!(parse_export(&["--next"]).unwrap(), RootSlot::Next);
    }

    #[test]
    fn root_export_requires_a_slot() {
        let error = parse_export(&[]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn root_export_takes_only_one_slot() {
        let error = parse_export(&["--current", "--next"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
    }

    const PERSON: &str = "tnp_a6exg5ebngh62jvoiqfixjsjficlu2ncqunv66pa2aca2uwrxvma";

    fn parse_import(args: &[&str]) -> Result<Option<String>, clap::Error> {
        let args = ["net", "root", "import"].iter().chain(args);
        let Cmd::Root {
            cmd: RootCmd::Import { expect, .. },
        } = Cli::try_parse_from(args)?.cmd
        else {
            panic!("expected root import");
        };
        Ok(expect.map(|id| id.to_string()))
    }

    #[test]
    fn root_import_expects_no_person_by_default() {
        assert_eq!(parse_import(&[]).unwrap(), None);
    }

    #[test]
    fn root_import_reads_the_expected_person() {
        assert_eq!(
            parse_import(&["--expect", PERSON]).unwrap().as_deref(),
            Some(PERSON)
        );
    }

    #[test]
    fn root_import_rejects_an_expected_person_that_is_not_an_id() {
        let error = parse_import(&["--expect", "tnp_short"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn root_import_does_not_take_a_backup_string_as_an_argument() {
        let error = parse_import(&["tnk_aeaq"]).unwrap_err();

        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }

    fn parse_issue(args: &[&str]) -> Result<DeviceCmd, clap::Error> {
        let args = ["net", "device", "issue"].iter().chain(args);
        let Cmd::Device { cmd } = Cli::try_parse_from(args)?.cmd else {
            panic!("expected device issue");
        };
        Ok(cmd)
    }

    #[test]
    fn device_issue_reads_the_node_and_the_name() {
        let DeviceCmd::Issue {
            node,
            name,
            limited,
            out,
        } = parse_issue(&["--node", KEY, "--name", "laptop"]).unwrap()
        else {
            panic!("expected device issue");
        };

        assert_eq!(node.to_string(), KEY);
        assert_eq!(name.as_str(), "laptop");
        assert!(!limited);
        assert_eq!(out, None);
    }

    #[test]
    fn device_issue_reads_the_limited_role_and_the_file() {
        let DeviceCmd::Issue { limited, out, .. } = parse_issue(&[
            "--node",
            KEY,
            "--name",
            "",
            "--limited",
            "--out",
            "/tmp/laptop.proof",
        ])
        .unwrap() else {
            panic!("expected device issue");
        };

        assert!(limited);
        assert_eq!(out.as_deref(), Some(Path::new("/tmp/laptop.proof")));
    }

    #[test]
    fn device_issue_requires_the_node_and_the_name() {
        for args in [&["--node", KEY][..], &["--name", "laptop"], &[]] {
            let error = parse_issue(args).unwrap_err();

            assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        }
    }

    #[test]
    fn device_issue_rejects_a_node_that_is_not_a_key_and_a_name_that_is_not_valid() {
        let long = "a".repeat(65);
        for args in [
            ["--node", "hello", "--name", "laptop"],
            ["--node", KEY, "--name", "lap\x1btop"],
            ["--node", KEY, "--name", long.as_str()],
        ] {
            let error = parse_issue(&args).unwrap_err();

            assert_eq!(error.kind(), ErrorKind::ValueValidation, "{args:?}");
        }
    }

    #[test]
    fn the_role_is_full_unless_limited_is_asked_for() {
        assert_eq!(device_role(false), DeviceRole::Full);
        assert_eq!(
            device_role(true),
            DeviceRole::Limited(DeviceActions::none())
        );
    }

    fn parse_install(args: &[&str]) -> Result<(Option<String>, Option<PathBuf>), clap::Error> {
        let args = ["net", "device", "install"].iter().chain(args);
        let Cmd::Device {
            cmd: DeviceCmd::Install { proof, from_file },
        } = Cli::try_parse_from(args)?.cmd
        else {
            panic!("expected device install");
        };
        Ok((proof, from_file))
    }

    #[test]
    fn device_install_reads_the_proof_from_an_argument_from_a_dash_or_from_a_file() {
        assert_eq!(
            parse_install(&["tnd_abc"]).unwrap(),
            (Some("tnd_abc".to_string()), None)
        );
        assert_eq!(
            parse_install(&["-"]).unwrap(),
            (Some("-".to_string()), None)
        );
        assert_eq!(
            parse_install(&["--from-file", "/tmp/laptop.proof"]).unwrap(),
            (None, Some(PathBuf::from("/tmp/laptop.proof")))
        );
    }

    #[test]
    fn device_install_takes_exactly_one_source() {
        assert_eq!(
            parse_install(&[]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            parse_install(&["tnd_abc", "--from-file", "/tmp/laptop.proof"])
                .unwrap_err()
                .kind(),
            ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn parses_device_show() {
        let cli = Cli::try_parse_from(["net", "device", "show"]).unwrap();

        assert!(matches!(
            cli.cmd,
            Cmd::Device {
                cmd: DeviceCmd::Show
            }
        ));
    }

    #[test]
    fn device_requires_a_subcommand() {
        assert!(Cli::try_parse_from(["net", "device"]).is_err());
    }

    #[test]
    fn root_requires_a_subcommand() {
        assert!(Cli::try_parse_from(["net", "root"]).is_err());
    }

    #[test]
    fn reads_the_root_directory_before_and_after_the_subcommand() {
        let before = Cli::try_parse_from(["net", "--root-dir", "/tmp/r", "root", "init"]).unwrap();
        let after = Cli::try_parse_from(["net", "root", "init", "--root-dir", "/tmp/r"]).unwrap();

        assert_eq!(before.root_dir.as_deref(), Some(Path::new("/tmp/r")));
        assert_eq!(after.root_dir.as_deref(), Some(Path::new("/tmp/r")));
    }

    #[test]
    fn parses_pair_invite_with_its_flags() {
        for (args, expected) in [
            (&["net", "pair", "invite"][..], (false, false, false)),
            (
                &["net", "pair", "invite", "--limited"],
                (true, false, false),
            ),
            (&["net", "pair", "invite", "--qr"], (false, true, false)),
            (
                &["net", "pair", "invite", "--qr", "--qr-invert"],
                (false, true, true),
            ),
        ] {
            let Cmd::Pair {
                cmd:
                    PairCmd::Invite {
                        limited,
                        qr,
                        qr_invert,
                    },
            } = Cli::try_parse_from(args).unwrap().cmd
            else {
                panic!("expected pair invite");
            };

            assert_eq!((limited, qr, qr_invert), expected);
        }
    }

    #[test]
    fn the_inverted_code_needs_the_code_and_the_help_names_it() {
        let error = Cli::try_parse_from(["net", "pair", "invite", "--qr-invert"]).unwrap_err();
        let help = Cli::try_parse_from(["net", "pair", "invite", "--help"])
            .unwrap_err()
            .to_string();

        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        assert!(
            help.contains("If your phone cannot read the code, try `--qr-invert`"),
            "{help}"
        );
    }

    #[test]
    fn parses_pair_join_with_the_invite_and_an_optional_name() {
        for (args, text, expected) in [
            (&["net", "pair", "join", "-"][..], "-", None),
            (
                &["net", "pair", "join", "tni_abc", "--name", "kitchen tablet"],
                "tni_abc",
                Some("kitchen tablet"),
            ),
        ] {
            let Cmd::Pair {
                cmd:
                    PairCmd::Join {
                        invite,
                        name,
                        reset,
                        yes,
                    },
            } = Cli::try_parse_from(args).unwrap().cmd
            else {
                panic!("expected pair join");
            };

            assert_eq!(invite, text);
            assert!(!reset && !yes);
            assert_eq!(name.as_ref().map(|name| name.as_str()), expected);
        }
    }

    #[test]
    fn relay_import_takes_one_file_or_more_and_export_and_record_take_one() {
        let parsed = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Relay {
                cmd: RelayCmd::Import { files },
            } => files,
            other => panic!("{other:?}"),
        };

        assert_eq!(
            parsed(&["net", "relay", "import", "a.list"]),
            [PathBuf::from("a.list")]
        );
        assert_eq!(
            parsed(&["net", "relay", "import", "a.list", "b.record", "c.record"]).len(),
            3
        );
        assert!(Cli::try_parse_from(["net", "relay", "import"]).is_err());

        let export = Cli::try_parse_from(["net", "relay", "export", "relay.pack"]).unwrap();
        assert!(matches!(
            export.cmd,
            Cmd::Relay { cmd: RelayCmd::Export { file } } if file.as_os_str() == "relay.pack"
        ));
        let record = Cli::try_parse_from(["net", "relay", "record", "relay.record"]).unwrap();
        assert!(matches!(
            record.cmd,
            Cmd::Relay { cmd: RelayCmd::Record { file } } if file.as_os_str() == "relay.record"
        ));
        assert!(Cli::try_parse_from(["net", "relay", "export"]).is_err());
        assert!(Cli::try_parse_from(["net", "relay", "record"]).is_err());
    }

    #[test]
    fn services_shows_the_choice_or_changes_it() {
        let parsed = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Services { cmd } => cmd,
            other => panic!("{other:?}"),
        };

        assert!(parsed(&["net", "services"]).is_none());
        assert!(matches!(
            parsed(&["net", "services", "on"]),
            Some(ServicesCmd::On { yes: false })
        ));
        assert!(matches!(
            parsed(&["net", "services", "on", "--yes"]),
            Some(ServicesCmd::On { yes: true })
        ));
        assert!(matches!(
            parsed(&["net", "services", "off"]),
            Some(ServicesCmd::Off)
        ));
        assert!(Cli::try_parse_from(["net", "services", "off", "--yes"]).is_err());
    }

    #[test]
    fn devices_uses_the_network_unless_offline_is_given() {
        let offline = |args: &[&str]| match Cli::try_parse_from(args).unwrap().cmd {
            Cmd::Devices { offline } => offline,
            _ => panic!("expected devices"),
        };

        assert!(!offline(&["net", "devices"]));
        assert!(offline(&["net", "devices", "--offline"]));
    }

    #[test]
    fn root_quorum_start_takes_a_threshold_and_yes_and_renew_takes_nothing() {
        let start = |args: &[&str]| {
            let all = [&["net", "root", "quorum", "start"], args].concat();
            Cli::try_parse_from(all).map(|cli| match cli.cmd {
                Cmd::Root {
                    cmd:
                        RootCmd::Quorum {
                            cmd: QuorumCmd::Start { threshold, yes },
                        },
                } => (threshold, yes),
                _ => panic!("expected root quorum start"),
            })
        };

        assert_eq!(start(&[]).unwrap(), (2, false));
        assert_eq!(start(&["--threshold", "3", "--yes"]).unwrap(), (3, true));
        assert!(start(&["--threshold", "many"]).is_err());
        assert!(start(&["--threshold", "256"]).is_err());

        let cli = Cli::try_parse_from(["net", "root", "quorum", "renew"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Root {
                cmd: RootCmd::Quorum {
                    cmd: QuorumCmd::Renew
                }
            }
        ));
        assert!(Cli::try_parse_from(["net", "root", "quorum", "renew", "--yes"]).is_err());
        assert!(Cli::try_parse_from(["net", "root", "quorum"]).is_err());
    }

    #[test]
    fn root_phrase_start_takes_only_yes() {
        for (args, expected) in [(&[][..], false), (&["--yes"][..], true)] {
            let all = [&["net", "root", "phrase", "start"], args].concat();
            match Cli::try_parse_from(all).unwrap().cmd {
                Cmd::Root {
                    cmd:
                        RootCmd::Phrase {
                            cmd: PhraseCmd::Start { yes },
                        },
                } => assert_eq!(yes, expected),
                _ => panic!("expected root phrase start"),
            }
        }
        assert!(Cli::try_parse_from(["net", "root", "phrase"]).is_err());
        assert!(Cli::try_parse_from(["net", "root", "phrase", "start", "now"]).is_err());
    }

    #[test]
    fn pair_join_takes_yes_only_together_with_reset() {
        let flags = |args: &[&str]| {
            let all = [&["net", "pair", "join", "-"], args].concat();
            Cli::try_parse_from(all).map(|cli| match cli.cmd {
                Cmd::Pair {
                    cmd: PairCmd::Join { reset, yes, .. },
                } => (reset, yes),
                _ => panic!("expected pair join"),
            })
        };

        assert_eq!(flags(&["--reset"]).unwrap(), (true, false));
        assert_eq!(flags(&["--reset", "--yes"]).unwrap(), (true, true));
        assert_eq!(flags(&["--yes", "--reset"]).unwrap(), (true, true));
        assert_eq!(
            flags(&["--yes"]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn pair_join_requires_the_invite_and_rejects_a_name_that_is_not_valid() {
        let missing = Cli::try_parse_from(["net", "pair", "join"]).unwrap_err();
        let name =
            Cli::try_parse_from(["net", "pair", "join", "-", "--name", "lap\x1btop"]).unwrap_err();

        assert_eq!(missing.kind(), ErrorKind::MissingRequiredArgument);
        assert_eq!(name.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn root_rotate_asks_unless_yes_is_given() {
        for (args, expected) in [
            (&["net", "root", "rotate"][..], (false, false)),
            (&["net", "root", "rotate", "--yes"][..], (true, false)),
            (
                &["net", "root", "rotate", "--lost-phrase"][..],
                (false, true),
            ),
            (
                &["net", "root", "rotate", "--lost-phrase", "--yes"][..],
                (true, true),
            ),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();

            let Cmd::Root {
                cmd: RootCmd::Rotate { yes, lost_phrase },
            } = cli.cmd
            else {
                panic!("expected root rotate");
            };
            assert_eq!((yes, lost_phrase), expected);
        }
    }

    #[test]
    fn root_bundle_needs_a_device_and_takes_a_file() {
        let cli = Cli::try_parse_from(["net", "root", "bundle", "--for", "phone"]).unwrap();
        let Cmd::Root {
            cmd: RootCmd::Bundle { device, out },
        } = cli.cmd
        else {
            panic!("expected root bundle");
        };
        assert_eq!((device.as_str(), out), ("phone", None));

        let cli = Cli::try_parse_from([
            "net",
            "root",
            "bundle",
            "--for",
            KEY,
            "--out",
            "/tmp/phone.proof",
        ])
        .unwrap();
        let Cmd::Root {
            cmd: RootCmd::Bundle { device, out },
        } = cli.cmd
        else {
            panic!("expected root bundle");
        };
        assert_eq!(device, KEY);
        assert_eq!(out.as_deref(), Some(Path::new("/tmp/phone.proof")));

        let error = Cli::try_parse_from(["net", "root", "bundle"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }
}
