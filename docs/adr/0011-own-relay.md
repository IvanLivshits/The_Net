# 0011: a relay of your own

## Context

The devices of a person reach each other through the public relays of n0 and find each other through the DNS service of n0. The rule of the project is: no server of another party is in the path by default. A person wants a relay on a machine that they own: a home server, a PC or a VPS. One command or one button starts it.

This ADR says what iroh 1.5.0 and iroh-relay 1.5.0 allow, and what The Net builds on it. Each answer names the file and the item of the source that it comes from. A spike runs the central claims. This ADR adds no product code.

Three kinds of statement appear below. "The code" means that the source says it. "The spike" means that a test ran it. "Not checked" means that neither is true.

## The spike

`crates/net-core/tests/own_relay_spike.rs` uses iroh directly and no code of the product. It runs with `cargo test`, on localhost, with no internet. Each node has `presets::Minimal`, a relay map with one relay, no address lookup and no IP transport (`Builder::clear_ip_transports`). So the relay is the only path, and no service of n0 is in use.

| Test | Result |
| --- | --- |
| Two nodes talk through a relay with a self-signed certificate | The selected path of the connection is the relay |
| Two nodes talk through a relay without TLS | The same |
| The relay refuses a node that is not on its list | The node reads the reason of the relay |
| A node gets a relay with a certificate that it does not trust | The node picks no home relay and stays offline |
| A node gets a relay with the certificate of another relay | The same |
| An address lookup names a relay outside the relay map | The node dials that relay |
| A hook refuses an address with a relay outside a list | The dial fails and the relay sees nothing |

The spike does not run QUIC address discovery, a pinned key, a port mapping or two machines.

## Decision

### 1. The relay runs in our process

- The crate is `iroh-relay`, with the feature `server`. `server::Server::spawn(ServerConfig)` starts the relay on the tokio runtime of the caller, and `Server::shutdown` stops it. No separate binary is necessary.
- `net-core` gets the relay behind a Cargo feature of its own. `net` starts it with one command. The desktop app can start it too: its bridge already runs the core on tokio. A relay in the app runs only while the app runs, so a home server uses `net`.
- What it listens on (`server::RelayConfig`, `TlsConfig`, `QuicConfig`, `defaults.rs`):
  - One TCP port for HTTPS. The relay protocol is a WebSocket on `/relay`. The same port serves `/ping` and `/healthz`. The default is 443, and each port can be set.
  - One more TCP port for plain HTTP when TLS is on. It serves only `/generate_204`. `Server::spawn` always binds it. We bind it to the loopback address.
  - One UDP port for QUIC address discovery, optional. The default is 7842. It needs a TLS configuration (`QuicSpawnError::TlsNotConfigured`).
  - A metrics port, optional. We leave it off.
- The feature `server` adds 36 packages to the lock file. All of them have the licence MIT or Apache-2.0. Among them are an ACME client (`tokio-rustls-acme`), `rcgen`, `dashmap`, `toml` and `x509-parser`. The feature is one block: the ACME client cannot be left out.
- A program that binds an endpoint and starts a relay is 2.2 MB larger than a program that only binds an endpoint: 17.2 MB and 14.9 MB, release build, stripped, Linux x86-64.
- Not checked: a build and a run of the relay on macOS and on Windows.

### 2. Transport security

- A relay needs no certificate of a public authority and no domain name.
- What a node accepts (`iroh_relay::tls::CaTlsConfig`, set with `endpoint::Builder::ca_tls_config`):
  - `embedded()` is the default: the public roots that the binary carries.
  - `custom_roots(certs)` trusts only the given certificates. The spike uses it with a self-signed certificate.
  - `custom_server_cert_verifier(builder)` takes our own check of the certificate. This is the way to pin a key.
  - `insecure_skip_verify()` exists only in a test build.
- Plain HTTP works: `client/tls.rs`, `use_tls`, turns TLS off for an `http` address. The spike shows it. The handshake still proves the key of the node (`protos/handshake.rs`), but nothing proves the relay. Everyone on the path then sees which node sends to which.
- An address with an IP number and a port works. The spike uses `https://127.0.0.1:<port>`.
- The decision: TLS with a self-signed certificate and a pinned key. Our check compares the key of the certificate with the relay keys of the person and ignores the name in the certificate. So a change of the address needs no new certificate. The Net does not use plain HTTP.
- A public certificate is possible and is not the default. `CertConfig::LetsEncrypt` has a built-in ACME client. It uses the challenge `tls-alpn-01`, so the relay must answer on port 443 under a domain name. This brings two outside parties: a certificate authority and a DNS provider. The certificate is free. A domain costs about 10 USD each year, or nothing with the name of a dynamic DNS provider, who then sees each change of the address.
- The two nodes encrypt the content of a connection end to end, so a relay cannot read it. A relay still sees (`protos/relay.rs`, `ClientToRelayMsg::Datagrams` and `RelayToClientMsg::Datagrams`):
  - the IP address of each node that connects, and the time
  - the key of that node, which the handshake proves
  - the key of the node that each packet goes to
  - the size and the time of each packet
- With TLS, someone on the path sees only the two IP addresses and the amount of traffic.

### 3. Trust: the root key vouches for a relay key

Trust and addresses are two records.

- A relay has a key of its own: an Ed25519 key, made on the relay machine, never the node key and never a root key.
- The relay list says which relay keys belong to the person. The root key signs it one time for each change. It holds the relay keys and a version number. It travels like the rotation bundle: a device gets it at pairing and from each own device that has a newer one. A device takes a list only with a valid signature of the current root key and a higher version.
- The address record says where a relay is now. The relay signs it with its relay key. It holds the addresses and a sequence number. The relay makes a new record without the person and without the passphrase of the store. A device takes an address record only if the relay key is in the relay list, and only with a higher sequence number.
- The pinned TLS key is the same relay key. The certificate of the relay is self-signed with it. Reasons:
  - The TLS handshake then proves the possession of the key that the root key vouched for. No second statement must bind a TLS key to a relay key.
  - A second key would be one more thing to store, to sign and to rotate.
  - Nobody can use a signature of one kind as the other kind. TLS 1.3 signs a text with a fixed prefix of its own, and the address record gets a prefix of ours.
- The cost: the relay key is online on the relay machine, without a passphrase. A thief of that machine can run a relay in the name of the person and sign false addresses. Such a relay sees what point 2 lists and can drop traffic. It reads no content and gets no identity. The person removes the key from the relay list with the root key.
- rustls with the `ring` provider verifies Ed25519 (`rustls/src/crypto/ring/mod.rs`). Task 4.1.2a checked the open point before it wrote code. A relay of `iroh-relay` 1.5.0 serves a self-signed certificate with an Ed25519 key. A verifier of ours takes the key from the certificate, compares it with the pinned key, and lets rustls verify the TLS 1.3 handshake signature. A node with that verifier picks the relay as its home relay. A node with another pinned key stays offline.
- A device refuses another relay in three places:
  - Its relay map holds only addresses from valid records.
  - The TLS check refuses each key that is not in the relay list. The spike shows the effect: the node picks no home relay.
  - Its own code builds each address that it dials. Point 9 gives the details.

Task 4.1.2a, part 1, made the two records and their storage. It has no network code.

- The relay list is `RelayList`. Its bytes are: the format version `0x01`, the id of the person (32 bytes), the number of the root key (4 bytes), the version of the list (8 bytes), the count of the keys (1 byte), the relay keys (32 bytes each, sorted, each one time), the length of the signature (2 bytes) and the signature of the root key. The root key signs all bytes before the length with the tag `thenet/relay-list/v1`. A list holds at most 8 keys. It can hold none: that is how a person removes the last relay. The largest list has 8,496 bytes.
- The address record is `AddressRecord`. Its bytes are: the format version `0x01`, the relay key (32 bytes), the sequence number (8 bytes), the count of the addresses (1 byte), the addresses, and the Ed25519 signature of the relay key (64 bytes). An address is the kind (`0x04` or `0x06`), the IP address (4 or 16 bytes) and the port (2 bytes). The relay key signs all bytes before the signature with the tag `thenet/relay-address/v1`. A record holds 1 to 4 different addresses. The largest record has 182 bytes.
- An address is an IP address with a port. A record holds no domain name, so a device makes no DNS query for a relay. A person with a domain name puts its IP address into the record. A record refuses the port 0, an unspecified address, a multicast address and an IPv4 address in its IPv6 form.
- The order of two lists is the number of the root key, then the version. A rotation of the root key signs the list again with the new key and the same version, in the same commit as the rotation bundle. So the new list replaces each list of an older root key. The revocation list does this in another way: a rotation gives it a version that is one higher.
- A device that is behind a rotation keeps its list, because a root key of its key log signed it. It refuses the list of the new root key until it has the new key log. It never takes a list from outside that an old root key signed.
- A list that leaves a relay key out removes that relay. The device drops the address record of the key in the same step. After that it refuses each record of the key, with each sequence number.
- The root store makes the list with `RootStore::set_relays`. The call takes the whole set of keys and the passphrase of the store, and the version grows by one. The list is in `relays.list` of the root directory.
- A device keeps the list in `node.relays` and the records in `node.addresses`, next to its key. `OwnRelays` loads them and holds only checked data. `net relay import` takes a list and records from files. Task 4.1.2b and the tests use it.
- Recovery on a new machine: the kit of a helper has a place for its relay list. The recovery takes the newest list of the kits and signs it again with the new root key and the same version.

Task 4.1.2a, part 2, made the node that runs on own relays.

- The mode is `Discovery::OwnRelays`. `Locations::node_config` chooses it when the device holds a valid list and at least one address record. It then ignores the choice for the public services: the node uses only the own relays, also when the public services are on. Without a list, or without a record, a node starts as after task 4.1.3a.
- The list and the records are in `NodeConfig::relays`, and their files are in `NodeConfig::relays_files`. They are not inside the `Discovery` value, because each node keeps and spreads them. A node on the public relays does it too, and so does a node of a test with a local directory.
- The endpoint starts with an empty relay map, with no lookup service and with no port mapping. The node makes no DNS query: a relay URL is `https://` with an IP address and a port.
- The TLS check is a verifier of ours. It reads the key of the certificate through `rustls-webpki`. It accepts only an Ed25519 key that is on the relay list. It ignores the name. It refuses TLS 1.2. It accepts only the Ed25519 signature scheme, and `rustls::crypto::verify_tls13_signature` verifies the handshake signature. A key that matches is never enough alone.
- Each key of the list is good for each address. The verifier reads the keys of the list at each handshake. So a list that leaves a key out stops the trust in that key at once.
- The probe: for each relay key, the node opens a TLS 1.3 connection to all addresses of the record at the same time. The check is the same, with one pinned key. It sends no HTTP request. So the relay sees no node key and registers no client: a test counts the clients of the relay. The first address that answers becomes the active URL of that relay, and the node puts it into the relay map. An address has 10 seconds.
- The node probes each active address again every 30 seconds. It also does this when its own addresses change, when the state of its relay connection changes, and when the list or the records change. An address that does not answer leaves the relay map, and the node probes all addresses of the record again. While a relay has no active address, the pause grows from 1 second to 60 seconds.
- When the node leaves a relay URL, it closes each connection whose route is that URL. The reason: iroh keeps the old route of an open connection to a peer, and a new dial to that peer fails while the old connection is open. A test showed it. So after a move to another address of the relay, the open connections end and a new dial works. The node does not dial again by itself.
- The dialling rule of point 5 is in one function. It builds each address that the node dials: the node key with the active URL of each relay. `dial`, the probe of devices, the request for a share, `join` and `recover` use it. With no active URL, a dial fails with `Error::OwnRelayUnreachable` and makes no connection.
- The hook: `before_connect` of iroh gets the address that our code passes, before any lookup. The hook refuses each address with a relay URL that is not an active URL of the node. A test dials an address with a foreign relay, and that relay sees no connection of the node.
- The state: `node.own_relay_state()` gives `OwnRelayState::Online` or `OwnRelayState::Unreachable`, and each has one sentence in the core. The events are `NetEvent::OwnRelayOnline` with the relay keys and `NetEvent::OwnRelayUnreachable`. They come when the set of the relays that answer changes.
- The sync is service byte `0x06` on a connection between two devices of one person. Each side sends all that it holds in one message: the length of the list (2 bytes) and the list, the count of the records (1 byte), and each record behind its length (1 byte). The device that opened the connection starts the exchange after the hello and after the sync of the rotation bundle. Each side has 10 seconds. A node that took something new offers it to its other open connections. A node reads its files in each exchange. If the new thing came from the files, the node offers it also to the peer of that exchange, because that peer does not have it. `NetEvent::OwnRelaysUpdated` names a peer only for what that peer sent. For a change from the files it names no peer. A node that takes what it already holds offers nothing.
- The checks of the sync are those of the storage. The node skips four things with no event: a list or a record that is not newer, a record of a key that is not on the list, a list of a root key that the device does not know, and a list of an old root key. A list of another person, a wrong signature and bytes that are not well formed give `NetEvent::OwnRelaySyncFailed`.
- A running node also reads its two files every 2 seconds, so `net relay import` reaches a node that runs. The node reads the files before it stores, so it never writes over a newer list of the files.
- A list that leaves a relay out, on a running node: the node drops the record of the key and removes the URL from the relay map. It closes the connections through that relay, and the TLS check stops the trust in that key. A test does this on two devices.
- The recovery kit carries the relay list and the address records of the helper as one more part, in the layout of the sync. The new machine checks them with the key log of the helper. A part that does not verify makes the whole kit invalid. `RecoveryPlan::address_records` gives the newest record of each relay, and `Locations::keep_records` stores them next to the node key after the recovery. The kit of this version does not open with a helper of an older version, and the reverse.
- Changed from the plan: the pairing message with the relay list (`0x07`) moved to part 3, together with version 2 of the invite.

Task 4.1.2a, part 3, made version 2 of the invite and the join side. With it, task 4.1.2a is done.

- The layout of version 2: the version `0x02`, the `NodeId` (32 bytes), the secret (18 bytes), one byte of parts, the parts, and the checksum (4 bytes). The byte of parts has three bits: `0x01` a relay on IPv4, `0x02` a relay on IPv6, `0x04` a local address. A relay part is the hash of the relay key (16 bytes), the IP address and the port (2 bytes, big-endian). A local part is an IPv4 address and a port.
- Changed from the plan of point 10: the byte of parts is new. Without it an invite cannot say "local address only" or "relay and no local address", and the first of the two is what a root machine gives when its relay is down. Also, an IPv4 address with a port is 6 bytes and not 7. Point 10 has the real sizes.
- A parser refuses a byte of parts that is zero, that has both relay bits or an unknown bit, a port 0, and bytes after the last part. Each changed character is a checksum error, as in version 1.
- The hash of the relay key is the first 16 bytes of `hash("thenet/relay-pin/v1", relay key)`.
- A node gives an invite of version 2 only when it runs on own relays. The relay part names the relay that the node is connected to at that moment, with the address that the node itself uses. `node.own_relay_ready()` waits for the first look at the relays, so an invite that a command makes right after the start names the relay.
- The local part is the address of the interface that holds the default route. The node finds it with no packet: it binds a UDP socket, connects it to `192.0.2.1:9` and reads the local address of the socket. A UDP connect only picks a route. The node skips the local part when that address is not a private IPv4 address (10/8, 172.16/12, 192.168/16), so an address of a VPN with public numbers, a loopback address and a link-local address never go into an invite. The port is the port of the IPv4 socket of the node. This way has no list of interfaces, so the first address of a Docker bridge cannot win by its place in a list.
- A node on own relays whose relay does not answer gives an invite with the local part only. `Invite::is_local_only` tells it, and `Invite::LOCAL_ONLY` is the sentence of point 10. With no relay and no private address, `host_invite` and `host_recovery` return `Error::OwnRelayUnreachable`.
- A node on the public relays gives version 1, as before. A device with an older version of The Net does not read version 2.
- The new device builds its node with `Locations::node_config_for_join`. If an invite names a place, the node runs on own relays as a guest, also when the choice for the public services is on. It holds the places in `NodeConfig::places`. It trusts the relay by the hash of the invite, with the same TLS check: the key of the certificate must give that hash, and rustls verifies the handshake signature. It sends the guest token of point 10 to that relay and to no other.
- The new device dials the node key of the invite with the relay URL and the local address in one address. With a local address it waits at most 3 seconds for the relay, and then it dials with what it has. Without one it waits 15 seconds, as each node on own relays.
- Pairing message `0x07`: when the invite was of version 2, the answer with the two proofs continues with the version `0x01`, the type `0x07`, and the relay list and the address records in the layout of the sync, at most 9963 bytes. The new device stores its proof, then the list and the records, and only then sends `STORED`. So the next start of the device is a start on own relays. A list or a record that fails its check is skipped, as in the sync, and the pairing still ends well. With an invite of version 1 the exchange does not change.
- `net root recover` on a new machine reaches a helper by the same means. `net device help-recover` on a device on own relays prints an invite of version 2, by the same rules. The new machine builds one node from all the invites that it got, and it asks each helper through the place of its invite. The kit already carries the list and the records (part 2), so the recovery needs no message `0x07`. A node sends one token to one relay. When two invites name the same relay, the node sends the token of the first one, and the relay of 4.1.2b must keep that guest for the time of both.
- The guest token is in no `Debug` form, no error and no event. The relay of the tests admits an unknown key only with the token of the invite, and it refuses a second key with the same token.
- Tested with a relay on localhost: a join through the relay with a node that has no IP transport, a join over the local address with the relay down, a join with an invite that has only a local address, a relay with another key at the address of the invite, a guest without the right token, a recovery with two helpers on one relay.
- Not tested, because it needs real machines: a dial over the local address between two machines, the choice of the default route on a machine with several networks, and a scan of the larger QR code with a camera.

What task 4.1.2b must still open:

- The UDP port of the relay and QUIC address discovery. Part 2 of 4.1.2b opened it.
- The port mapping for the relay machine. Part 3 does it.
- The relay side of the guest token. The relay takes the token and the end time of an invite from the root machine. It admits one unknown key for each token. It cuts that key off when the invite ends, unless the registry holds the key by then. Part 2 of 4.1.2b made this for a relay on the root machine. When the relay is not on the root machine, the token goes there over a connection of The Net: part 4.

Task 4.1.2b makes the relay itself. It has five parts:

| Part | Content | State |
| --- | --- | --- |
| 1 | The file of the relay key, `net relay key`, `net relay add`, `net relay remove`, the event of a pairing that brings no relay list | done |
| 2 | The server behind the Cargo feature `relay`, on the root machine: TLS on the relay key, the UDP port with QUIC address discovery, the access check, the guest token, the limits, `net relay serve`. Also the pause of a node while another process uses its key | done |
| 3 | The addresses and the address record, the port mapping, the three states of reachability with the check from outside, `net relay status` | done |
| 4a | A relay on a machine without the root keys: the signed list of admitted node keys, the pack that carries it as a file, `net relay export`, `net relay record`, and `net relay serve` with no root directory | done |
| 4b | The control endpoint of a relay without the root keys: a new device pairs through such a relay, and the root machine brings it newer lists by the network | done |
| 4c | IPv6 for the relay, a time limit for a confirmed reach, and the confirmation of a relay without the root keys | done |
| 5 | The button of the app, the guides and the size of the binary | open |

Decided before the code of 4.1.2b:

- The relay key is in `node.relay-key`, next to the node key: a format version (`0x01`) and the 32 bytes of the key, with mode `0600` and no passphrase. So a relay starts with no person at the machine. `RelaySecret::load_or_create` makes the file on first use. A reset of the device removes it.
- `RootStore::add_relay` and `RootStore::remove_relay` sign a new relay list with one key more or one key less. The list reaches the devices by the sync of point 3.
- TCP and UDP use one port number. The default is 7842. So an address record keeps its format.
- A relay that is not on the root machine gets a list of admitted node keys. The root key signs the list, and it travels like the relay list. Part 4 writes it and records what a thief of the relay machine gains.
- `net relay serve` also runs the node of its machine. On the same machine, another command gives a hash of the guest token of an invite to the relay through a file next to the node key. The command shows the invite only after the relay took the entry.
- Two nodes with one node key on one relay, checked with the relay of the tests: the relay sends each packet to the node that connected last. The first node gets nothing, its dials fail, and it gets no event. When the second node closes, the first one works again without a new connection. In the check the second node got 20 of 20 dials and the first got none; after the second closed, the first got 8 of 8.
- A pairing through an invite of version 2 that brings no usable relay list does not end silently. The new device emits `NetEvent::RelayListNotTaken`, and `OwnRelays::NOT_TAKEN` is the sentence for the person. The pairing itself stays valid: the device has its proof, and it takes the list later from files.

Part 2 as built:

- The server is `RelayServer` in `net-core`, behind the Cargo feature `relay`. `net` has the feature by default. A build of `net` with `--no-default-features` has no relay code and no `net relay serve`. The app gets the feature with its button, in part 5.
- The feature turns on the feature `server` of `iroh-relay`. That brings an ACME client (`tokio-rustls-acme`) into the binary. The Net never configures it, so it makes no request: the relay gets its certificate only through `CertConfig::Manual`.
- The relay serves TLS 1.3 only, with a self-signed certificate on the relay key. `iroh-relay` also needs a plain HTTP listener. It is bound to `127.0.0.1` on a free port, so no other machine reaches it. There is no metrics port.
- The UDP port has the number of the TCP port and serves QUIC address discovery with the same certificate. A node on own relays now asks it: the node sets the QUIC port of each relay to the port of the address that it uses. The pinned TLS check of point 2 covers this connection too. A test shows that the network report of a node gets its UDP address from the relay, and that two nodes then open a direct path. With the relay of the tests, which has no UDP port, the same node gets no report and still works through the relay. On localhost this cannot show two different NATs.
- Access. The relay admits a node key only if the registry of the root directory holds it and the revocation list does not. It reads both every 2 seconds. When an unknown key connects, it reads them once more, at most one time in a second, so a device that was issued a moment ago is not refused. A revoked device is disconnected at the next read: within about 2 seconds, not at once. The reason that a refused node gets names no key.
- Guests. The relay holds a tagged hash of each guest token (`thenet/relay-guest/v1`) with the end time of its invite, and at most 16 of them. It admits one unknown key for each token: a second key with the same token is refused. The rule for the end is simple: a guest stays while the relay holds any live invite. When the last one ends, the relay disconnects each guest that the registry does not hold. So the guest of a recovery with two invites on one relay stays for both. The cost: a guest of an invite that ended can stay until the last live invite of that relay ends, which is at most 10 minutes later.
- The token on one machine. `net pair invite` and `net device help-recover` run in another process than the relay. `Node::announce_invite` writes `node.guest.<id>`: a version, the hash of the token and the end time. The relay looks every 250 milliseconds, takes the entry and renames the file to `node.guest.<id>.taken`. The command waits at most 5 seconds for that name, removes the file and only then shows the invite. With no answer it shows no invite and returns `Error::RelayNotRunning`. The call does nothing if the invite does not name the relay of this machine. The file holds a hash, so its reader cannot act as the guest. A process that runs the relay and the node in one calls `RelayServer::admit_guest`.
- Limits. The relay reads at most 4 MiB in a second from one client, with a burst of 8 MiB. Not limited: the number of connections of admitted keys, the rate of new connections and TLS handshakes, and the sum of the traffic.
- `net relay serve` runs the relay and the node of the machine until Ctrl-C. Under this command `--port` is the port of the relay, and the node takes a free UDP port. The command makes the relay key on first use, adds it to the relay list, and makes the machine a device of the person if it is not one. It asks for the passphrase only for these two steps. `--address IP:PORT`, up to 4 times, is the address that the devices use: the relay signs an address record with it. Without an address and without a stored record the command refuses. Part 3 finds the address.
- The log of `iroh-relay` for each connection is off by default. The probe of a node is a handshake with no request, and the server reports each one as an error.
- The tests of part 2 run the real server. The tests of 4.1.2a stay on the relay of the tests: they count its visitors and change its access at run time, and the real server has no such hooks.

Two processes with one node key (part 2):

- Each process that starts a node writes a marker next to the node key: `node.running.<process id>.<start time>`. The start time is in nanoseconds since 1970. The process holds a lock of the operating system on the file and removes the file when the node closes.
- A marker counts only while its process runs. The check is the same on Linux, macOS and Windows: the reader tries to take the lock (`File::try_lock` of the standard library: `flock` on Linux and macOS, `LockFileEx` on Windows). The system releases the lock when the process ends, also after a crash or a kill. A marker that the reader can lock belongs to no process: the reader ignores it and removes it, unless it is younger than 5 seconds and may still be on its way to the lock. The process id in the name is for people, and no code asks the system about it. A network file system that does not support locks breaks this check.
- A running node reads the markers every 2 seconds, with its other files. While a marker with a later start belongs to another process, the node is paused: `Node::is_paused`, `NetEvent::NodePaused` and `NetEvent::NodeResumed`, and the sentences `Node::PAUSED` and `Node::RESUMED`. So the process that started last is the active one, for each pair of processes: `net listen` and `net pair invite`, the app and a `net` command, `net relay serve` and the app.
- A paused node on own relays leaves its relays, and it joins them again when the pause ends. So a new connection of the paused node cannot take the place of the active one on the relay. On the public relays the paused node stays connected.
- A paused node does not report a device as offline from its own failed dials: `Node::probe` gives `ProbeStatus::Paused` for each device that it could not reach.
- `net listen` and `net relay serve` print the sentence one time when the pause starts and one time when it ends. The app shows it in the state line and goes back to the earlier state after the pause.
- The pause can take up to 2 seconds to start. In that time the first process still believes that it is online.
- The later fix is a single process for each machine: a daemon that holds the node, and that the other commands ask.

Part 3 as built:

- The relay finds its addresses and signs its address record itself. The source of the outside address is one of three, in this order: the addresses that the person gave (`--address`), a public address on the interface with the default route, a port on the router. With addresses of the person the relay asks no router.
- The record also holds the local address of the machine on the interface with the default route, when that address is private. A device at home behind a router without hairpin NAT cannot use the outside address, and the probe of point 8 then finds the local one. With addresses of the person the relay adds the local address unless the person gave a local one. The order of the addresses in a record means nothing to the probe.
- When the relay has no outside address, it still signs a record with the local address alone. Then it serves the devices on its network. With no address at all, `net relay serve` refuses.
- The port mapping uses `portmapper` 0.20.2 with one client for TCP and one for UDP. The crate sends its requests only to the router of the local network: PCP and NAT-PMP to the gateway, UPnP to the device that answers the search on the local network. It makes no DNS query and contacts no other machine. The relay first probes the three protocols and then asks for the mapping: without the probe the crate tries UPnP alone. While a port is missing, the relay probes and asks again every minute.
- The crate cannot ask for an outside port number. The router chooses it. So the outside TCP port can differ from 7842, and the outside UDP port can differ from the outside TCP port. The record holds the address of the TCP mapping. When the UDP mapping has another port or does not exist, a device outside cannot ask the relay for its own outside address, so it gets no hint for a direct path. The status says so with `RelayStatus::NO_DIRECT_HINT`. The record keeps its format.
- A mapping whose outside address is private or a carrier NAT address (`100.64.0.0/10`) is not an outside address. The relay ignores it.
- The lease of a mapping: 2 hours with UPnP and NAT-PMP, 1 hour with PCP. The crate renews it at half of that time. `net relay serve` releases both mappings on Ctrl-C and waits at most 3 seconds for that. After a kill or a crash the mappings stay on the router until the lease ends: at most 2 hours.
- The relay looks at its addresses every second. When the set changes, it signs a new record with a higher number, and the node of the machine takes it from the file and gives it to the devices by the sync of point 3.
- The three states are `RelayReach`: `NotReachable`, `NotTested` with the source of the address, and `Confirmed` with the device and the time. Each has one sentence in the core. In `NotReachable` the relay keeps running, and it looks for a mapping again.
- The check from outside. The relay cannot see the source address of a client: `iroh-relay` does not give it. So the device reports. A device says "I reached relay K at address A of record N" only when all of this holds: it is connected to the relay through A, A is an outside address, the device has at least one public address of its own, and none of its addresses is on the network of A (the same IPv4 address, or the same `/64` for IPv6). The last two rules stop a false success through hairpin NAT: a device at home that reaches the outside address through its own router has either no public address of its own, or the address of the relay.
- The limit of this rule: a device learns its public address from the UDP port of the relay. If the UDP port is not reachable, or the device is behind a carrier NAT that the relay shares with it, the device says nothing. The state then stays `NotTested`. The rule can miss a success, and it does not invent one.
- The report goes to the node of the relay machine, over a connection of The Net, with the service byte `0x08`. Each device sends it after the hello of each connection. The node takes it only from a device of the same person, only for its own relay key, only for the number of its current record, and only for an outside address of that record. It writes `node.relay-seen`, and the relay reads and removes the file. `RelayServer::ask_devices` dials the devices of the registry, so that an online device reports at once. `net relay serve` calls it 15 seconds after the start and then every 10 minutes while the state is `NotTested`.
- A confirmation ends when its address leaves the record. The first version did not end it with time. Now it ends after 24 hours: see "The time limit of a confirmation" below.
- `net relay status` reads `node.relay-status`, which the relay writes at each change. A lock of the operating system on `node.relay-running.<process id>.<start time>` tells whether a relay process runs, as for the marker of a node.
- The sentence for a device whose relay is silent now says only what the device knows: "This device cannot reach its relay. It cannot reach your other devices until it can." The relay may run and serve other devices.
- `net relay serve --no-port-mapping` asks no router. A debug build also reads `NET_TEST_NO_PORT_MAPPING`, and the tests of the command line set it for each process, so no test can ask a router.
- Checked on one home network: a router that answers none of UPnP, NAT-PMP and PCP. The relay ran with its local address alone and the state `NotReachable`. Not checked: a router that opens the port, and the report of a device from another network. The tests use a fake router and the address rule alone.

Part 4a as built:

- The relay machine has two modes. Relay-only is the default and the one for a rented machine: it holds the relay key and signed lists, and no root key, no node key and no device proof. The device mode, where the relay machine is also a paired device and gets its lists by sync, is not built in part 4a. It stays an option for later.
- Why relay-only is the default. A rented machine is the least trusted machine of the person. A device proof on it gives a thief an identity that each device of the person accepts, and roles are not enforced until part 5 of the plan. The table in [the threat model](../threat-model.md) lists what such a proof reaches today.
- The admitted list (`AdmittedList`) holds the node keys that the relays of the person serve: each device of the registry that is not revoked. It holds keys only, with no name, no role and no certificate. It has a version, the time of its signature, and the signature of the current root key with the domain tag `thenet/relay-admitted/v1`. The layout is fixed: a format version, the person, the number of the root key, the version, the time, the count as two bytes, the keys sorted and unique, the signature behind its length. It holds at most 4096 keys, the limit of the registry. A golden test fixes the bytes.
- The root machine keeps the list current with the root key that a change already reads: `issue_device`, `revoke`, and each change of the relay list sign a new version. A pairing reads the root key only when it signs the certificate, before the device is recorded. So `sign_device` signs the list with the new device and keeps it aside in `admitted.next`, and `record_device` makes it the current list in the step that writes the registry. Nothing asks for the passphrase a second time. The list is kept only while the person has a relay.
- After a rotation of the root key the stored list is of the old key. `RootStore::relay_pack` then signs a new one, and that needs the passphrase. In each other case the export reads no root key.
- The pack (`RelayPack`) is one file: the key log, the relay list, the admitted list and the revocation list. It holds no secret, and each part is signed. `net relay export FILE` writes it on the root machine.
- `net relay import FILE` on the relay machine checks the pack and stores its parts next to the relay key: `node.relay-trust` (the key log and the time), `node.relay-admitted`, `node.relay-revoked` and `node.relays`.
- The trust anchor. The first pack fixes the person of the relay: the one who brings the file decides. Each later pack must hold the stored key log or a log that continues it, so a rotation of the root key is accepted. A log of another person, a shorter log and a log with another rotation at the same place are refused. An admitted list or a revocation list that is older than the stored one is refused too. The relay list of the pack must name the relay key of the machine. On a refusal nothing is stored.
- The relay serves a node key if the admitted list holds it and the revocation list does not. It reads the files every 2 seconds, so a new pack takes effect while the relay runs.
- The limit that the person must know. In relay-only mode the lists reach the relay only by `net relay import`. After the person revokes a device at home, the relay serves that device until a new pack is imported. The other devices refuse the revoked device themselves, as before: the revocation list reaches them by sync. What the stale relay still gives the revoked device is a place on the relay: it can stay connected and try its dials. `net relay status` shows the version and the date of the admitted list, the version of the revocation list and the date of the import, and it states this limit.
- The address record goes the other way by file. The relay signs it with the relay key, checked against the key log of the pack. `net relay record FILE` writes it, and `net relay import FILE` on the root machine takes it. The devices get it by the sync of point 3.
- `net relay serve` on a machine with no root directory runs the relay alone. It starts no node, writes no node key and no marker of a node. With no imported pack it refuses and says the steps. `net relay add`, `net relay remove` and `net relay export` refuse there: they run on the machine with the root keys.
- The reach of a relay-only machine stays "not tested". The report of point "Part 3" goes to a node, and this machine has none. The sentence says so and promises no confirmation: "This relay cannot test them: they work if a device of yours on another network connects through it."
- Pairing through a relay-only machine is not possible in part 4a: no connection of The Net reaches a machine without a node. A new device pairs at home, and the person imports a new pack on the relay. Part 4b decides how a guest token reaches such a relay.
- The first bring-up has three file copies: the relay key as text to the root machine, the pack to the relay machine, the address record to the root machine.
- Checked with real processes on localhost: a device pairs through the relay of the root machine; a second process with its own directory and no root keys imports the pack and serves; the two devices connect through it with the public services off; after a revocation and a new import the revoked device cannot connect.

Part 4b as built. It changes three statements of part 4a: the relay machine now runs one endpoint, the lists also arrive by the network, and a new device can pair through the relay.

- The control endpoint. A relay with `Admission::Lists` opens one iroh endpoint in its own process. The key of the endpoint is the relay key, so the machine gets no new key and no new file. The endpoint is bound to the loopback address and is a client of its own relay, so the machine opens no new port. It accepts one protocol, `thenet/relay-control/0`. It is not a node: it has no device proof, it speaks no hello, and it serves none of the services of a node.
- A device dials the control endpoint by the relay key, through that relay, at the address of the relay that the device already uses. The device knows the key from the signed relay list. This follows the rule of point 2: the address comes from the own records of the device.
- Who can speak. The relay accepts a connection only from a node key that the admitted list holds and the revocation list does not. The QUIC handshake proves the key. The device shows no proof, so the relay learns no name and no role. A guest of an invite and each other key are closed at once.
- Two messages. Each is one stream: one byte for the kind, the bytes, then a reply of one byte.
- `0x0A`, a guest: the tagged hash of the guest token and its end time, 41 bytes, the same bytes as in the file of point "Part 2". The relay cuts the end time to 10 minutes from now. It holds at most 16 guests. The token itself does not leave the root machine.
- `0x09`, a pack: the bytes of a `RelayPack`. The relay checks it with the code of `net relay import` and reads its lists again at once.
- `Node::announce_invite` picks the way. For the relay of the same machine it writes the file, as before. For a relay on another machine it sends the guest message and waits at most 5 seconds. A relay that is full gives `Error::RelayRefusedInvite`, and no answer gives `Error::OwnRelayUnreachable`. The invite is not shown in both cases.
- The root machine brings the lists. A node that knows the root directory looks at it every 5 seconds. When the directory holds a current admitted list, it sends the pack to each relay on another machine that it is online through, once for each state of the lists. It reads no root key. `NetEvent::RelayTookLists` and `NetEvent::RelayRefusedLists` say what the relay answered. A relay that gives no answer is tried again after one minute.
- So the limit of part 4a is smaller. A relay learns of a new device and of a revoked device within seconds while a node runs on the root machine. With no node there, the relay serves a revoked device until that machine is online again or the person imports a pack.
- After a rotation of the root key the stored admitted list is of the old key, and the node sends nothing until `net relay export` or a change of the devices signs a new one.
- No rollback. Each admitted device can send a pack, and an old pack has a valid signature. The relay takes a pack, from the network or from a file, only if it moves nothing backward: the key log is the stored one or continues it; the admitted list is the stored one or newer by the number of the root key and then the version; the revocation list has a version that is not lower and holds each key of the stored list; a pack with no revocation list is refused when the relay holds one; the relay list is the stored one or newer. A refused pack changes no file. A test sends each kind of old pack and checks that the revoked device stays cut off.
- A pack that equals the stored lists is answered as taken and writes nothing.
- The first pack still comes by a file: before it the relay trusts no one and serves no one, so no device can reach its control endpoint.
- The reach of such a relay is still not confirmed. That is part 4c.
- Checked with real processes on localhost: a tablet pairs through the relay process that has no root keys; `net listen` on the root machine brings the lists, and the relay serves the tablet with no file; after `net device revoke` the relay cuts the phone off with no file; an old pack file is refused.

Part 4c as built. With it, part 4.1.2b is complete.

IPv6:

- `iroh-relay` 1.5.0 takes one listen address. Its UDP socket on `[::]` serves both families on each system, because the library clears the IPv6-only flag. Its TCP socket is a plain bind: `[::]` serves both families on Linux and macOS, and only IPv6 on Windows and on a Linux with `bindv6only`. Two servers for the two families are two relays, and their clients do not meet.
- So the relay listens on `[::]` when an IPv6 address is in use: the person gave one, or the person gave no address and the machine has a public IPv6 address. In each other case it listens on `0.0.0.0`, as before.
- After the start the relay checks itself with a TLS handshake on `127.0.0.1` and on `::1`. The rule: it listens on each family whose address it publishes. If the system serves only IPv6 on `[::]`, a relay with an IPv6 address of the person stays there, publishes no IPv4 address and says so. A relay that only found an IPv6 address starts again on `0.0.0.0` and publishes no IPv6 address. `RelayNote` carries these facts to the status. On a Linux machine this case does not occur.
- The address of the machine. The relay takes the public IPv6 address of the interface of the default route. On Linux it reads `/proc/net/if_inet6` and takes an address that is not temporary, not deprecated and not tentative. A temporary address changes each day, and each change makes a new record that devices away from home do not have. On another system, or with only a temporary address, the relay takes the address that the system uses for outgoing traffic, and the status says that the address can change often. `netwatch`, which is in the tree through iroh, knows the flag on each system; the relay does not use it yet.
- An address of the machine is published as not tested. A home router normally drops incoming IPv6 traffic until the person adds a rule.
- The record needs no change: the format had the IPv6 address from the start. A device probes each address of a record and uses the first that answers, so it takes the family that works on its network.
- A defect of iroh-relay 1.5.0. Its client cannot connect to a relay URL that holds an IPv6 address: it takes the TLS server name from the URL with the brackets, and rustls refuses that text. The issue is [n0-computer/iroh#4792](https://github.com/n0-computer/iroh/issues/4792).
- The way around it, for IPv6 only. The node gives iroh a URL with a name that carries the address: `v6-<32 hex digits>.relay.thenet.invalid`. A resolver in the process of the node turns that name back into the exact address, from memory. It answers no other name: not a real host and not a name of n0. The name is under `.invalid`, which no DNS server resolves, so a mistake fails closed. No DNS packet leaves the machine. The TLS check is the same: it pins the relay key and ignores the name. An IPv4 address stays in the URL as before. What a person sees is the address, not the name.
- The status claims no port on a router for an IPv6 address. The router sentence comes only with an IPv4 port mapping.
- The rule of the same network stays: for IPv6, two addresses with the same first 64 bits are on one network.
- The limits. Both ends need IPv6: a device on a network without IPv6 cannot reach a relay that has only an IPv6 address. The address and the prefix can change, and devices away from home then lose the relay until they meet a device with the new record. This is the open case of point 4, with or without IPv6.
- Tested on `::1`: both families on one port; a record with an IPv6 address; two devices that use it and talk; address discovery over UDP on IPv6; a pairing and a dial with real processes; no name asked except the own name. Tested as pure functions: the choice of a stable address, the notes, the choice of the family when the system serves one. The Windows case runs in the Windows job of the workflow: there the relay serves only IPv6 and the status has the note. iroh sends an IPv6 probe for address discovery only if the machine has an IPv6 address other than `::1`, so that part of the test runs only on such a machine and prints `SKIPPED` on another. Reasoned, not tested: a network without IPv6, a prefix that changes.

The time limit of a confirmation:

- A `Confirmed` state holds for 24 hours (`RelayReach::CONFIRMED_FOR`) after the last report. It also ends when the relay starts again and when the address or the port of the record changes. A report that was written before the start of the relay is not taken.
- After the end the state is `NotTested`, and `net relay serve` asks the devices again every 10 minutes, as before. A device that is on another network confirms again.

The confirmation of a relay without the root keys:

- The control endpoint of part 4b takes a third message, `0x08`: the report of part 3, with the same bytes. The relay takes it only from an admitted device, and only if it names this relay, the number of the current record, an address of that record, and an address that is not a private one.
- The rule against a false "reachable" is on the device, as in part 3: it reports only if it uses an outside address of the relay and is itself on another network.
- A device reports when it is online through such a relay, and again every 6 hours, so the confirmation of a relay that can ask no one does not end while a device outside uses it.
- So the sentence for a relay with addresses of the person is the same on each machine: the addresses are not tested yet, and a device confirms them when it connects from another network.

The status of a relay without the root keys shows the version of the admitted list with the date of its signature, and the version of the revocation list and of the relay list with the date when the relay received them. The last two lists carry no date of their own, and their formats did not change.

### 4. Reachability

A relay is a TCP listener. A node behind a router makes an outgoing connection, and a relay must take an incoming one.

- What works without another party:
  - A public IPv4 address on the machine, as on a VPS.
  - A router that opens a port on request. The crate `portmapper` is already in the lock file, because iroh uses it for its UDP socket. `portmapper::Config` has `protocol: Protocol::Tcp`, and the crate speaks UPnP, NAT-PMP and PCP. `Client::watch_external_address` gives the outside address of the mapping.
  - A port that the person forwards by hand.
  - IPv6 with an inbound rule in the firewall of the router. The PCP code of `portmapper` takes only IPv4 addresses (`pcp.rs`), so the software cannot open an IPv6 rule. The person does it.
- What does not work: carrier NAT without IPv6. The router of the provider takes no request from us. Two routers in a row have the same effect.
- QUIC address discovery on the relay gives the other devices their outside UDP address. Without it they have only their local addresses and the address of a port mapping as candidates for a direct path. So the relay opens the UDP port too. Not checked in the spike.
- Task 4.1.2a left QUIC address discovery off. Part 2 of task 4.1.2b opened the UDP port, and the nodes on own relays use it. Not checked: two devices behind two real NATs.
- The software cannot see from inside that the machine is reachable. It says what it knows:
  - No router answered, or the outside address of the mapping is a private or a carrier NAT address (`100.64.0.0/10`): "This relay works only for devices on this network: no one outside your network can reach it."
  - A mapping exists: "A port is open on your router. This is not tested from outside."
  - Another own device that is outside the network reports that it uses the relay: then the result is a fact, and the status shows it. Part 3 of task 4.1.2b gives the rule.
- Not checked: `portmapper` with `Protocol::Tcp` against a real router.

### 5. Discovery

An own relay does not find a device. Today `bind_public` in `net-core` uses `presets::N0`, also with the flag `--relay`. That preset publishes to the pkarr service of n0 and resolves through the DNS and pkarr services of n0 (`endpoint/presets.rs`, `N0`).

- A device of a person already knows the node keys of the other devices: the rotation bundle holds their certificates. With the address records it knows the relays. So our code builds the address of an own device, and no lookup service is necessary.
- The address that a device dials is the node key of the other device with one URL for each relay key: the URL that the dialling device itself uses for that relay now. It is never the URL that the other device uses, and never two URLs of one relay. The reason: a relay routes by node key and keeps one active connection for each node key. iroh opens a connection to each relay URL of an address that it dials. A second connection of the same node to the same relay, under another address, takes the place of the first one, and the first one goes silent. A check before the code of 4.1.2a showed it: with two URLs of one relay in a dialled address, one exchange passed and the next 15 did not. With the own URL of the dialling device, all 16 passed, and each device had one connection.
- The first version does this and nothing more. It finds the devices of the same person. It turns the n0 lookup off. It does not find a device of another person.
- The DHT of part 2 publishes the address record of a person under a name that others can find. Two things wait for it: the first contact with another person, and a relay whose address changed while a device was away.

### 6. Fallback and consent

- The relay map of a device that holds a relay list has only own relays, also when the person turned the public services on. The public relays serve only a device without a relay list, and only after the person turned them on (task 4.1.3a).
- Task 4.1.3a made this choice. It is one setting for each device, in the file `node.services` next to the node key. Without the file, or with `public: off`, a node binds with no relay, no lookup service and no port mapping. It makes no connection and no DNS query to a server of n0. Until 4.1.2a, such a node reaches no other device, also on the same local network. It says so with `NetEvent::PublicServicesOff`, and a dial fails at once with `Error::PublicServicesOff`.
- The person answers one time for each device: in the app before the node starts, and with `net services on` on the command line. `PublicServices::notice` in `net-core` holds what the person reads before the answer. It is a short form of the section of the [threat model](../threat-model.md) on the servers of n0.
- The flag `--relay` did not change its meaning. It replaces the public relays and keeps the lookup service of n0, so it works only while the choice is on. Task 4.1.2a decides if the flag stays, because an own relay then comes from the relay list.
- One relay map cannot express "own first". `RelayConfig` has no priority, and the home relay is the one with the lowest latency (`net_report.rs`, `add_report_history_and_set_preferred_relay`). So the plan was to add the public relays with consent only while no own relay answers, with `Endpoint::insert_relay`, and to remove them with `Endpoint::remove_relay`. That was task 4.1.3b, and it is deferred: point 8 says why.
- When the own relay is down (`socket/transports/relay/actor.rs`):
  - A device dials it again and again, with a pause that grows to 16 seconds (`build_backoff`).
  - `Endpoint::online` does not return. `net-core` reports `NetEvent::RelayUnreachable` after 10 seconds.
  - An open direct connection goes on. A new connection to a device has no path, also on the same local network.
  - The person sees: "This device cannot reach its relay. It cannot reach your other devices until it can." The sentence says only what the device knows: the relay may run and serve other devices. The software does not switch to a public relay without consent.
- Two own relays, for example at home and on a VPS, remove this single point.

### 7. Abuse and limits

- The relay serves only the devices of its person. `server::AccessControl::on_connect` runs after the handshake proved the key of the node, and it can answer `Access::Deny` with a reason. Our check admits a key only if the registry of devices holds it and the revocation list does not. The spike shows the refusal: the node reads the reason through `RelayStatus::auth_denied_reason`.
- The relay cuts off a revoked device with `Clients::disconnect` of `RelayService::clients`, at its next read of the revocation list: within about 2 seconds.
- So the relay runs on a machine that has the registry: the root machine, or a machine that gets a signed list of admitted keys. The second form is a decision of task 4.1.2b.
- A person with a grant, later, is one more key on the list.
- Limits that exist: `ClientRateLimit` limits the bytes per second that the relay reads from one client, and `RelayService::set_client_rate_limit` changes it at run time. A new connection has 30 seconds for the upgrade and the handshake (`http_server.rs`, `ESTABLISH_TIMEOUT`).
- Limits that do not exist: `Limits::accept_conn_limit` and `accept_conn_burst` have no effect, as their documentation says. A stranger can open TCP connections and TLS handshakes until each one times out. The relay refuses each of them before it forwards anything. A limit of connections for each address would be our code.

### 7a. The shared relay of the project

Task 4.2.1 adds one relay that serves the devices of each person. A tester then needs no server of their own and no server of n0.

- `net relay serve --shared` starts it. The machine needs only the relay key. It holds no root key, no device proof, no list of a person, and it runs no node.
- The relay admits each node key. The handshake still proves the key. The relay serves at most 256 node keys at a time and refuses the next one with a reason. A key that is connected can always connect again. It reads at most 128 KiB each second from one node key, with a burst of 256 KiB. One call sends about 19 KiB each second to the relay when no direct path exists, measured in a test.
- The control endpoint of the relay answers the announcement of an invite with "taken" and stores nothing, because the relay admits each key anyway. It refuses a pack and a report of reach.
- The relay signs its address record with its key alone. The record is in `node.addresses`, and the sequence number grows only when the addresses change.
- Nothing changes on the wire, in a signed format or in a stored file. For a device, the shared relay is one more key in the signed relay list of its person, with an address record.
- A build of the app can hold three public values: the relay key, one address and the address record. The build script reads them from the variables `NET_SHARED_RELAY_KEY`, `NET_SHARED_RELAY_ADDRESS` and `NET_SHARED_RELAY_RECORD`, or from files in `app/shared-relay/`. The values of the relay of the project are variables of the repository on GitHub, not files: the workflows give them to the build, and the workflow of the packages fails without them. `SharedRelay::from_build` checks that the three fit each other. A build without them behaves as before.
- When a person plants an identity or finishes the device of the root machine in such a build, the app adds the relay key to the relay list of the person and stores the record: `Locations::use_shared_relay`. The node then starts on that relay, whatever the choice for the public services is. A pairing carries the list and the record to each next device, as for an own relay.
- A node dials each node key as "the key at my own active relay". So two persons on the same relay reach each other with no lookup service.
- A node brings no pack and no report of reach to the shared relay.
- A node on the shared relay says "the relay of The Net project", never "your own relay": `OwnRelayState::SharedOnline` and `SharedUnreachable`. The app shows `SharedRelay::NOTICE` next to the state line and in the step of the public relays. On a build with the shared relay, the planting of an identity shows that sentence in the place of the question about the public relays, as the join does for an invite of that relay. The choice stays reachable from the screen of the identity, and for a device on the shared relay it says `SharedRelay::NO_PUBLIC_RELAY`.
- A person with an older identity moves to the shared relay by hand, with `net relay add` and `net relay import`. Until then the app shows `SharedRelay::NOT_USED`.
- A relay that served one person goes on for that person when it starts again with `--shared` and the same key file: the key and the record stay, so the devices need no step. A test proves it.
- The status of a shared relay says that it serves the devices of each person and how many node keys are connected out of its places. The status file has one more line for it: `shared: <connected> <places>`. The status says nothing about a confirmation by a device, because no device reports to such a relay.
- `net relay serve --shared` refuses a machine that holds root keys or a device proof: a shared relay runs on a machine of its own.
- A new device whose invite names the shared relay of its build is asked for no public relay. The app takes the invite first, asks the core with `SharedRelay::is_named_by`, and shows `SharedRelay::NOTICE` in the place of the question. `net pair join` has no such question: an invite that names a place never needed the public services there.
- Not built: a screen to choose a relay, a second shared relay, a limit for each IP address, the delivery of a changed address of the shared relay. A new address needs a new build, or the import of the new record by hand.

### 8. Address changes

A home address can change each day. The new address record must reach the devices, and the relay was their meeting point.

The assumption of the first version: an own relay runs on a machine with a static address. When the address changes all the same, the new record reaches each device that is connected at that time, through the sync of the address records. A device that was away at that time does not learn the new address by itself.

- A device on the same local network: iroh 1.5.0 has no local discovery of its own. Its lookups are `MemoryLookup`, `DnsAddressLookup` and the pkarr ones (`address_lookup.rs`). mDNS is a separate crate, `iroh-mdns-address-lookup`, and it is not in the lock file. The first version writes the local address of the relay into the address record. That address changes less often. A new local address stays unsolved without mDNS, and mDNS is a new dependency to decide later.
- A device that holds a connection to another own device: the record travels over that connection, as a revocation list does. This helps only while a connection is open. The Net keeps no permanent connections today.
- A relay with several addresses: the record lists all of them. A device uses one of them at a time for each relay key, because of the rule of point 5. It probes all addresses of the record at the same time with a request that runs the pinned TLS check, and it takes the first that answers with the right key. It probes again when that address stops answering and when its network changes. Part 2 of task 4.1.2a writes this. One address that still works carries the new record.
- Two relays, at home and on a VPS: the home machine is also a device. It reaches the VPS relay and sends its new record through it. This is the answer that works without another party.
- Public relays with consent: deferred. This was task 4.1.3b. "Considered and deferred" below gives the design and the reasons.
- By hand: the record is public and signed. `net relay record FILE` writes it on the relay machine, and `net relay import` stores it on a device. A record as a text or a QR code is not decided here.
- One case stays unsolved until part 2. The person has one relay, at home. The address changes while a device is away. That device does not find the relay by itself.
- The first version works with a static address, a VPS or a domain name of the person. It works with IPv6 and a stable prefix. It works with a home relay and a second relay together.
- It does not work behind carrier NAT without IPv6. It does not work with a single home relay whose address changes while devices are away.
- Changed in task 4.1.2a: an address record holds no domain name. The person, or the relay of 4.1.2b, resolves the name and signs a record with the IP address.

What a person does today when the address changed while a device was away:

- A second own relay on the list. The home machine reaches it and sends the new record through it, and the device that was away gets the record there.
- By hand. The person carries the new record to the device as a file, and `net relay import` stores it. A node that runs takes it within 2 seconds.
- The device comes back to the local network of the relay. The record holds the local address of the relay machine, so the device reaches the relay there and gets the new record. The local network of another own device is not enough: without the relay, two devices on one local network do not find each other.

#### Considered and deferred: task 4.1.3b

The task was the order "own first", and the delivery of a new address record through the public relays, with the consent of the person. It is deferred. No code of it exists.

The design of the plan was symmetric: two devices meet on a public relay. It cannot work. A device at home reaches its own relay, at the local address of the record. So it never goes to a public relay, and the device that is away meets nobody there.

A design that works is asymmetric. Both devices need the consent of the person.

- The device that waits. Its own relays were silent for 60 seconds. It adds the four public relays to its relay map. It publishes its node key with its public home relay to the lookup service of n0, with no IP address. It dials nobody.
- When an own relay answers again, the device that waits stops the publisher, removes the public relays and closes each connection through them. It adds them again only after 60 more seconds of silence, so the two states do not flap.
- The device that searches. Its own relay answers. It knows the node keys of the other devices from the rotation bundle or from the registry of the root machine. For some days after it took a record with new addresses, it asks the lookup service for each device that did not connect since then.
- The lookup is the pkarr one over HTTPS. The DNS one sends the node key in plain text through the resolver of the provider. A lookup of ours wraps the pkarr one and drops each relay address that is not in the list of public relays.
- The device that searches dials through the public relay of the answer. After the hello, the usual sync carries the revocation list, the rotation bundle, the relay list and the address records. Then the device closes the connection. It adds no public relay to its own relay map, and it does not publish itself.
- No other traffic goes this way. A dial of the person on the device that waits still fails with `Error::OwnRelayUnreachable`.
- What iroh 1.5.0 gives for it, from its source: `Endpoint::insert_relay` and `remove_relay` change the relay map of a running node. A pkarr publisher and a pkarr resolver can start after the bind, and the publisher stops when it is dropped. The record at n0 cannot be deleted and stays for its time to live. `CaTlsConfig::embedded().server_cert_verifier` gives the usual check against the root certificates, so the design needs no new dependency.
- Three things are not checked by a run. A dial to an address with a relay that is not in the relay map. The home relay of the device that searches, while it holds a connection to a public relay. A dial to a node that has only public relays in its map.

Why it is deferred:

- It opens the own-relays mode to another party. Today a node on own relays trusts only the keys of the relay list, resolves no name and has no lookup service. The design adds three things: the root certificates of the web, the names of the public relays and of `dns.iroh.link`, and the lookup service of n0. Each of the three then needs its own guard.
- It shows n0 more than the person may expect. Each time the own relays of a device are silent for a minute, the four public relays see the IP address of that device. The lookup service gets its node key and its public relay, and anyone who knows the node key can ask for that record. A relay that is down for a short time has the same effect as an address that changed.
- The case is narrow: one relay, at home, with an address that changes while a device is away. The assumption of the first version is a static address, and the three ways above serve the rest.

### 9. A relay address from outside our lists

`RelayActor::active_relay_handle_for_endpoint` (`socket/transports/relay/actor.rs`) starts a connection to each relay address that it gets. It does not read the relay map. So the question is where a relay address can come from. `socket/remote_map.rs`, `Source`, names all three sources:

- `App`: the address that our code gives to `Endpoint::connect`.
- `AddressLookup`: an answer of a lookup service.
- `Connection`: a path that a connection opened.

What each one allows:

- A connected peer cannot name a relay. iroh 1.5.0 has no message that carries a relay address. The two sides exchange candidates for a direct path as IP socket addresses (`remote_state.rs`, `update_qnt_candidates` and `do_holepunching`). A relay path has a made-up IPv6 address with 64 random bits that only the local table resolves (`mapped_addrs.rs`, `RelayMappedAddr`). The node drops a packet for an address that the table does not hold (`transports.rs`, "unknown RelayMappedAddr"). On the receiving side the table gets an entry only for a relay that this node has a connection to.
- A lookup service can. The n0 lookup returns the record that the other node signed with its node key, and that record names a relay of its choice. So today each node that we dial by key can make our node connect to a relay that it chose. That relay sees our IP address and our node key. The spike shows it with `MemoryLookup`.
- A ticket cannot: neither iroh 1.5.0 nor The Net has one. `Node::connect` dials by key only.

The fix is in our code, in two layers:

- With own relays the node has no lookup service. Our code builds each address from valid address records.
- A hook, `EndpointHooks::before_connect`, refuses an address with a relay that is not in the list. The spike shows it. The hook sees only the address that our code passes, and not the answer of a lookup. So it guards against our own mistakes, and the first layer is the real one.
- A lookup of ours that wraps the n0 lookup and drops each relay address that is not in the list of public relays was part of task 4.1.3b. That task is deferred (point 8), so a node on own relays has no lookup service at all.

### 10. Pairing through an own relay

A new device has no certificate. So the relay does not admit it (point 7), and it knows neither the address of the relay nor its key. The invite and the relay each get one change.

What the invite carries:

- Today an invite is 55 bytes: a version, the `NodeId` of the root machine, a secret and a checksum ([ADR 0005](0005-pairing.md)). The text has 113 characters. The QR code holds 92 bytes and is version 6 at level M, 41 modules on each side.
- Version 2 of the invite adds three things:
  - The hash of the relay key, 16 bytes. The new device pins the relay with it, by the same TLS check as each other device. The full relay list comes after the pairing.
  - One address of the relay: 6 bytes for IPv4 and a port, 18 bytes for IPv6 and a port. A relay with a domain name puts the address that the name gives at that moment.
  - One local address of the root machine, 6 bytes. The last part of this point uses it.
  - One byte that says which of these parts the invite holds. Task 4.1.2a added it.
- An invite holds at most one relay address and one local address.
- The sizes:

| Invite | Bytes | Text | In the QR code | QR code at level M |
| --- | --- | --- | --- | --- |
| Today | 55 | 113 characters | 92 bytes | version 6, 41 modules |
| Local address only | 62 | 128 characters | 104 bytes | version 6, 41 modules |
| Relay on IPv4 | 78 | 160 characters | 129 bytes | version 8, 49 modules |
| Relay on IPv4, local address | 84 | 172 characters | 139 bytes | version 8, 49 modules |
| Relay on IPv6 | 90 | 183 characters | 148 bytes | version 8, 49 modules |
| Relay on IPv6, local address | 96 | 196 characters | 158 bytes | version 9, 53 modules |

- Version 6 holds 106 bytes, version 8 holds 152 and version 9 holds 180. The code grows from 41 to 49 or 53 modules on each side. A person who types the invite types 59 or 83 more characters. Task 4.1.2a checked both sizes: the `qrcode` crate makes them, and the `rqrr` crate reads the drawing of the app back to the same invite. The drawing of the terminal is 57 or 61 columns wide. Not checked: a scan with a camera.
- An invite without a relay stays version 1.

How the relay admits the new device:

- A node can send a token to a relay (`RelayConfig::with_auth_token`), and the access check of the relay reads it (`ClientRequest::auth_token`). The token goes inside TLS.
- The new device sends `hash("thenet/relay-admit/v1", secret of the invite)`. It never sends the secret. A relay cannot compute the secret from the token.
- While an invite is live, the root machine gives the same token to the relay, with the end time of the invite. The relay admits one unknown key that shows this token. The relay refuses a second key with the same token. When the invite ends, the relay forgets the token and cuts off that key, unless the registry holds it now.
- The relay cannot limit where an admitted key sends: the access check has no hook for a packet. So the guest can send packets to each connected device of the person whose `NodeId` it knows. Each of those devices refuses it in the hello, as it refuses each stranger today.
- An attacker without the invite cannot compute the token. The relay refuses them as before. The opening adds nothing for them.
- An attacker who read the invite can take the one place before the new device does. For at most 10 minutes they use the relay as a guest. They see no traffic of other devices: a relay sends a node only the packets that are for it. The relay then refuses the new device of the person, and the person sees that the pairing fails. The 6 digits and the approval still protect the certificate, as today.
- The token is a secret for the same 10 minutes. It appears in no log and no error.

When the relay does not run on the root machine:

- The root machine is a device, and so it has a connection to the relay. It sends the token and the end time to the relay machine over a connection of The Net. The relay machine accepts this message only from a device with a full role of the same person.
- If the root machine cannot reach the relay machine, the invite names no relay. The person reads: "This device cannot reach its relay. Pair the device on the same local network." The pairing then uses the local address only.

Pairing on the same local network without the relay:

- It must work. A person pairs a new phone at home, next to the root machine, also when the relay is down or does not exist.
- The local address of the root machine in the invite makes this possible without mDNS. The new device dials the `NodeId` at that address. The key in the invite still proves the root machine, so a wrong address only fails.
- The new device tries the local address and the relay at the same time. iroh does this for an address with several parts.
- This does not break the rule of key-only addressing: no person types or sees an address. The core writes it into the invite and reads it there.
- Checked in a test on one machine, over the loopback address, with the relay down. Not checked: the same between two machines.
- A new device that is not on the network of the root machine sends its packets to that private address on its own network. The host there is not the root machine, so the check of the node key fails and the dial ends.

The work goes to two tasks. Task 4.1.2a made version 2 of the invite, the local address and the join side. Task 4.1.2b gets the token on the relay and the message from the root machine.

### 11. The tasks

The task list is not in the repository, so this is a proposal.

| Task | Content | Size |
| --- | --- | --- |
| 4.1.1 | This ADR and the spike | done |
| 4.1.2a, part 1 | The relay key, the relay list, the address record, their files, the signing in the root store, a rotation and a recovery that sign the list again, `net relay import` | done |
| 4.1.2a, part 2 | The sync of the list and the records, a node that runs on own relays with no lookup, the pinned TLS check, the probe of the addresses, the hook, the kit of a recovery with the list and the records | done |
| 4.1.2a, part 3 | Version 2 of the invite, the join and the recovery through the relay or over the local address, the guest token on the side of the device, the pairing message with the relay list | done |
| 4.1.2b | The relay in `net-core` behind a feature, the access check, the relay side of the guest token, the UDP port with QUIC address discovery, the port mapping, the status texts, the command of `net` and the button of the app | large |
| 4.1.3a | The consent switch: the public relays and the n0 lookup are off until the person turns them on | done |
| 4.1.3b | The order "own first", and the delivery of an address record through a public relay | deferred, see point 8 |

A relay serves only the devices of its person, and grants to other people come with part 5. So a tester cannot use the relay of another tester. For a live test, each tester needs a reachable relay of their own, or consent to the public relays. A tester behind carrier NAT without IPv6 has only the second way, or a VPS. Task 4.2.1 added a third way: the shared relay of point 7a, which serves the devices of each person, so the testers need no relay of their own and no public relay.

What this means for the order:

- If the goal is a live test with friends soon, task 4.1.3a comes first. It is small. Each tester turns the public relays on and knows what n0 then sees ([threat model](../threat-model.md)). The test runs on the path that works today, and the default is honest: nothing of another party without consent.
- Tasks 4.1.2a and 4.1.2b follow. The relay of the spike is enough to test the first. After them, a tester with a reachable machine moves to an own relay and turns the consent off.
- Task 4.1.3b was last, because it needs both the own relays and the consent. It is deferred: point 8 gives the design and the reasons.
- A live test with no server of another party waits for 4.1.2a and 4.1.2b. Each tester then needs a VPS or a home line that others can reach.

## Consequences

- `net-core` gets `iroh-relay` as a direct dependency behind a feature, and `portmapper` as a direct dependency. Both are in the lock file today. The feature `server` adds 36 packages.
- Today the spike takes `iroh-relay` with `server` and `test-utils` as a dev-dependency of `net-core`. The release binary of `net` is the same file, byte for byte, with and without it.
- The feature `server` brings `serde_json` into the build of the tests of `net-core`. Four older tests compared bytes with `[]`, and the compiler could no longer find the type. They now compare with `[0u8; 0]`.
- The flag `--relay` and `Discovery::Public { relay }` keep the n0 lookup. They work only without own relays: a device with a relay list and an address record ignores the flag and uses its own relays.
- The first version found only the devices of the same person. Two persons on the same shared relay now reach each other (point 7a).
- With the own relay down, two devices on the same local network cannot open a new connection. They have no way to learn the local address of each other. mDNS (`iroh-mdns-address-lookup`) fixes this. It is a new dependency and a later decision. Pairing is the one exception, because the invite carries a local address.
- The invite grows, and its QR code grows from version 6 to version 8 or 9.
- A relay machine holds a relay key without a passphrase.
- The relay list is one more signed file that a rotation of the root key must sign again. Task 4.1.2a does it in the commit of the rotation, and a recovery does the same.
