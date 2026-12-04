# The Net

Devices connect to each other by public key instead of IP address. A node is
identified by its key; where it sits in the network is looked up for you.

The Net is built on [iroh](https://github.com/n0-computer/iroh). It is at an
early stage: phase 1 of the roadmap. Today it can do one thing, which is to
connect two nodes by key and exchange pings.

## Build

Install Rust with [rustup](https://rustup.rs), then:

```
cargo build --release
```

The binary is `target/release/net`.

## Usage

Print the key of this node. The key file is created on first use.

```
net id
```

Wait for connections and answer pings. Stop with Ctrl-C.

```
net listen
```

Connect to another node by its key and send it pings, one per second.

```
net dial <KEY> [--count N]
```

`--count` is the number of pings. The default is 30.

### Global flags

| Flag | Environment variable | Meaning |
|---|---|---|
| `--key-file <KEY_FILE>` | `NET_KEY_FILE` | Where the secret key of this node is stored. Default: `~/.thenet/node.key` |
| `--relay <RELAY>` | `NET_RELAY` | The URL of a relay to use instead of the default ones |
| `--port <PORT>` | | The UDP port to bind. A free one is picked when not set |

### Example

On the first machine:

```
net listen
```

It prints its key and the command to run on the other machine:

```
net dial <KEY>
```

Both nodes need internet access: they find each other through the public n0
lookup servers and relays. A connection starts through a relay and moves to a
direct path when one can be opened.

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md): rules for changing this repository.
- [docs/architecture.md](docs/architecture.md): how the code is organised.
- [docs/phase0-findings.md](docs/phase0-findings.md): results of the first network tests.
- [docs/adr](docs/adr): records of the main design decisions.
