# The Net

Devices connect to each other by public key instead of IP address. A node is
identified by its key. The Net finds where it sits in the network.

The Net is built on [iroh](https://github.com/n0-computer/iroh). It is at an
early stage. Today a person has an identity with several devices, a recovery
phrase and a relay, adds friends, and calls a friend. The command line `net`
has the identity, the devices, the pairing, the recovery, the rotation and the
relay. It has no command for friends and none for calls. The desktop app in
`app/` plants an identity, adds and removes devices, and it alone has the
friends and the calls.

The formats can change between versions. Until 1.0, all devices update together:
a device with an older version does not connect to a device with a newer one.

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

Choose if this device uses the public relays.

```
net services
net services on [--yes]
net services off
```

Another party, n0, runs the public relays and the public lookup service. A device uses them only after you turn them on, and the choice is off at the start. `net services` shows the choice, and what these servers see and do not see. `net services on` prints the same text and asks for your answer. `--yes` skips the question. Without a terminal and without `--yes`, the command changes nothing. `net services off` turns them off. A node that runs takes the new choice when it starts again.

With the choice off, a device contacts no server of another party. It reaches another device only through a relay of your own ([ADR 0011](docs/adr/0011-own-relay.md)): a device that holds your relay list and an address record runs on your relays, whatever the choice is. `net relay serve --address <IP:PORT>` runs your relay and the node of the machine until Ctrl-C, on the machine that holds the root keys. The address is the one that your devices reach the machine at, and you can give up to 4. The relay listens on port 7842, for TCP and for UDP, and `--port` changes it. It serves only your devices, and the new device of a live invite. On first use the command makes the relay key and adds it to your relay list, and it asks for the passphrase for that. While `net relay serve` runs, start `net pair invite` in another terminal: the first command says that it is paused, and it works again when the second ends. `net relay key` prints the key of the relay of a machine and makes it on first use. `net relay add <KEY>` and `net relay remove <KEY>` run on the machine that holds the root keys: they ask for the passphrase and sign a new relay list. `net relay import <LIST> [<RECORD>...]` stores the relay list of the person and the address records of its relays next to the node key, after it checks their signatures. With the choice off and no relay of your own, each command that needs another device stops with one line that names `net services on`, before it asks for a passphrase or changes a file: `listen`, `dial`, `pair invite`, `pair join`, `device help-recover`, `root recover`, `root quorum start`, `root quorum renew` and `root rotate` in quorum mode. `pair join` and `root recover` do not stop when the invite says where the other machine is. `net devices` prints the local table and a note. The [threat model](docs/threat-model.md) has the full list of what the servers see.

### A relay on another machine

A relay can run on a machine that holds no root keys, for example a rented server with a public address. That machine holds the relay key and signed lists. It holds no root key and no device proof.

1. On the relay machine: `net relay key`. It prints the key of the relay, which starts with `tnr_`.
2. On the machine with the root keys: `net relay add <KEY>`, then `net relay export relay.pack`. The pack holds no secret.
3. Copy `relay.pack` to the relay machine. There: `net relay import relay.pack`, then `net relay serve --address <IP:PORT>`. The command runs until Ctrl-C.
4. On the relay machine, in another terminal: `net relay record relay.record`. Copy the file to the machine with the root keys. There: `net relay import relay.record`. Your devices get the record from that machine when they connect to it.

After that the machine with the root keys brings newer lists to the relay by itself, while a command that stays online runs there, for example `net listen`. A new device can pair through the relay.

When you revoke a device: `net device revoke <NAME>`, and then keep `net listen` running on the machine with the root keys until `net relay status` on the relay machine shows the new version of the revocation list. If that machine cannot reach the relay, run `net relay export relay.pack` again, copy the file, and run `net relay import relay.pack` on the relay machine. Until one of the two is done, the relay still serves the revoked device. Your other devices refuse it at once.

`net relay status` shows the addresses of the relay, what it knows about its reach from outside, and on a relay machine the version of each list. The admitted list has the date of its signature. The revocation list and the relay list show the date when the relay received them. A confirmed reach holds for 24 hours without a new report of a device.

A relay for the devices of each person: `net relay serve --shared --address <IP:PORT>`. The machine needs only the relay key, and it runs no node. The relay admits each node key, at most 256 at a time, and reads at most 128 KiB each second from one key. It cannot read what it forwards. The command prints the key and the addresses, and `net relay record FILE` writes the address record. These are the three values that a build of the app takes ([app/README.md](app/README.md)). `net relay status` says there that the relay serves the devices of each person, and how many node keys are connected now out of 256. A shared relay runs on a machine of its own: on a machine with root keys or a device proof the command refuses to start. A person who has an identity already uses such a relay with `net relay add <KEY>` and `net relay import <RECORD FILE>` on the machine with the root keys.

IPv6: give the address in brackets, `net relay serve --address [2001:db8::7]:7842`. The relay then listens on IPv4 and IPv6. You can give both addresses, up to 4. The limits:

- Both ends need IPv6. A device on a network without IPv6 cannot reach a relay that has only an IPv6 address. Give an IPv4 address too if the machine has one.
- An IPv6 address of a home network can change, and the prefix with it. Devices away from home then lose the relay until they meet a device that knows the new address. A server with a fixed address does not have this limit.
- A home router normally drops incoming IPv6 traffic. Add a rule for the port of the relay on the router.
- On Windows the relay serves one family on a port. With an IPv6 address from you it serves only IPv6, and the status says so.


Wait for connections and answer pings. Stop with Ctrl-C.

```
net listen
```

Connect to another node by its key and send it pings, one per second.

```
net dial <KEY> [--count N]
```

`--count` is the number of pings. The default is 30.

If the other node is offline or the key is wrong, the command prints one line that says so.

Each command warns if the group or other users of the machine can write the directory of the node key or the root directory. The warning gives the command that fixes it, `chmod go-w <DIR>`. The command still runs. Only Unix has this check.

Create the identity of a person: a root key, a recovery phrase and the id of the person.

```
net root init
```

The command asks for a new passphrase two times and does not show it. The passphrase must have at least 10 characters. It encrypts the root key on disk.

Then the command shows a recovery phrase of 7 words, one time. Write it down and keep it off this device. The command asks you to type the phrase again. The next root key comes from this phrase and is stored nowhere: this is phrase mode. Whoever has the phrase controls your identity, and without it you cannot rotate the root key.

The command prints the id of the person as the last line. It starts with `tnp_`. The key is stored in the root directory. A second run changes nothing and fails. If `NET_RECOVERY_PHRASE` holds a phrase, the command uses that phrase and shows none. Without that variable and without a terminal, the command writes nothing.

Show the stored identity and check that the keys on disk belong to it.

```
net root show
```

The command needs no passphrase. The `person` line is the id that you give to other people. The `root key` line names the algorithm of the root key and a short fingerprint of the key. It is for a check by eye only. Do not send it in place of the id. The `encrypted` line tells if a passphrase protects the key files.

See how the identity is protected against a loss:

```
net root status
```

The command asks for nothing and changes nothing. It prints the mode, what restores the next root key, the share of each device, the rotations that are left of 16 and the date of the last phrase check. Then it prints the warnings, the most important first: `[critical]`, `[warning]` or `[info]`. The status knows only the files of this machine. It cannot see where your phrase and your devices are: keep the phrase away from your devices, and do not keep as many devices as the threshold in one place.

Check that you still have the recovery phrase:

```
net root phrase check
```

The command prints `matches` or `does not match`. In phrase mode it works offline. In quorum mode this machine holds nothing to compare the phrase with, so run `net listen` on a device and answer `y` there, as for a rotation. The status reminds you 90 days after the last check. A phrase from `NET_RECOVERY_PHRASE` does not count as a check.

Make a backup of the identity, to keep a copy off this device.

```
net root export --out identity.backup
```

The command asks for the passphrase of the root keys. Then it asks two times for a passphrase of the backup, with at least 10 characters. It can be the same passphrase. It writes a new file and never replaces a file. The file holds the key log, the mode of the identity, the current root key, and the next root key if this machine stores it. In phrase mode it holds no next key: the recovery phrase gives it. The root keys in the file are encrypted with the passphrase of the backup. Without that passphrase the file restores nothing, so keep the passphrase too. The key log in the file is public and is not encrypted. The file does not hold the list of your devices or the revocation list.

Make a new backup after each rotation. A backup from before a rotation restores a machine that is behind. Its next rotation makes a second branch of your key log, and your devices report that as a conflict.

A script can give the passphrase of the backup in the environment variable `NET_BACKUP_PASSPHRASE`. `NET_ROOT_PASSPHRASE` is never used for the backup.

An identity in quorum mode has no backup file. Its recovery phrase and its devices are the backup, and `net root recover` restores it.

Restore the identity on another machine from the backup file.

```
net root import --from identity.backup
net root import --from identity.backup --expect <PERSON_ID>
```

The command prints the number of the root key of the backup and asks you to confirm that you made no rotation after it. `--yes` skips this question. Then it asks for the passphrase of the backup, and two times for a new passphrase of the root keys. The identity comes back with its rotations and its mode. In phrase mode the next `net root rotate` asks for the phrase. A wrong passphrase or a damaged file changes nothing.

An identity without rotations and without a recovery phrase also has a short backup string for each key. An identity that rotated or has a phrase refuses these two commands and names `--out`.

```
net root export --current
net root export --next
```

The string starts with `tnk_`. It is the secret key in plain text. Only the string goes to standard output. Restore the identity from the two strings.

```
net root import
net root import --expect <PERSON_ID>
```

The command reads two lines from standard input: the current key, then the next key. The strings are never command-line arguments. In a terminal the lines that you type are visible, so a pipe is safer.

With `--expect`, the command fails if the keys belong to another person. The root directory must be empty. The command asks for a new passphrase two times, on the terminal, so a pipe still works. It prints the id of the person.

A script can give the passphrase in the environment variable `NET_ROOT_PASSPHRASE`. The command then does not ask. Other processes of the same user can read the environment, so use the variable only for tests and scripts.

A root directory that an older version made holds plain keys, and `net root show` prints `encrypted: no` for it. To encrypt the keys, import them into a new directory and then replace the old one. `net root export` prints plain secrets, so send them through a pipe and not into a file. If the identity already rotated, use `net root export --out <FILE>` and `net root import --from <FILE>`.

```
{ net root export --current; net root export --next; } | net --root-dir ~/.thenet/root-new root import
net --root-dir ~/.thenet/root-new root show
rm -r ~/.thenet/root && mv ~/.thenet/root-new ~/.thenet/root
```

Before the last command, check that `show` prints the same person and `encrypted: yes`.

Issue the proof that a device belongs to you. Run the command on the machine that holds the root keys.

```
net device issue --node <NODE_ID> --name <NAME>
net device issue --node <NODE_ID> --name <NAME> --limited --out <FILE>
```

`<NODE_ID>` is the key that `net id` prints on the device. The command does not read or create the node key of this machine. `<NAME>` is for people to read. It has at most 64 bytes and no control characters.

The command asks for the passphrase. It prints the proof as one line that starts with `tnd_`. The line has about 7300 characters. With `--out`, the command writes the proof to a new file and prints nothing to standard output. It never replaces a file.

The proof holds the key log of the person and the certificate of the device. It is public, not a secret. Copy it to the device. With `--limited`, the device gets the limited role. This version defines no actions for that role.

Store the proof on the device. Run the command on the device that the proof was issued for.

```
net device install <TND_STRING>
net device install -
net device install --from-file <FILE>
```

The proof is public, so it can be an argument. With `-`, the command reads the proof from standard input. With `--from-file`, it reads a file that `net device issue --out` wrote. The command creates the node key if there is none, as `net id` does. It refuses a proof that was issued for another node. It stores the proof next to the node key, as `~/.thenet/node.proof`.

The command replaces a stored proof only with the new proof of the same device after a rotation of the root key. For another proof it changes nothing and says why: `this proof is not newer than the installed one` or `this proof is of another person or device`.

Show the proof that is stored on this device.

```
net device show
```

If a revocation list is stored next to the node key, the command also prints one line for it: `revoked list: version 2 (3 devices)`.

List the devices that this machine issued a proof for, and see which of them are online. Run it on the machine that holds the root keys.

```
net devices
```

```
NAME     ID          ROLE     ISSUED      ONLINE  ROUTE   RTT      STATUS
desktop  bf585af6f8  full     2025-12-06  -       -       -        this machine
laptop   0a1b2c3d4e  full     2025-12-06  yes     DIRECT  3.2 ms
tablet   5566778899  full     2025-12-07  no      -       -        no answer
phone    99887766aa  limited  2025-12-07  -       -       -        revoked
```

The command connects to each device that is not revoked, sends it one ping and closes the connection. `ROUTE` is `DIRECT` or `RELAY`. A device that is not online has the reason in `STATUS`: `no answer`, `rejected`, `hello failed`, `not checked in time`, `key log conflict` or `not re-issued`. A device that missed a rotation of the root key takes its new proof during this check and is then shown as online. The command checks 8 devices at once and stops after 15 seconds. It does not pass the revocation list on.

`net devices --offline` does not use the network. It prints the table without the columns `ONLINE`, `ROUTE` and `RTT`. A machine without its own device proof also gets this table.

The list holds the devices that got a proof from `net device issue` or `net pair invite` on this machine. A device that got its proof before this version is not in the list.

Revoke a device, for example a lost phone. Give its name, or its full key.

```
net device revoke phone
```

The command asks for the passphrase and prints `phone is revoked (list version 1)`. If two devices have the name, the command lists their keys and you give the key. A device that is not in the list of `net devices` is revoked by its full key. A revoked device never gets a proof again, from `net device issue` or from an invite: it needs a new node key. The machine that holds the root keys cannot revoke itself.

Reset a device before you give it to someone else, or to pair it again. Stop the nodes that run on the device first.

```
net device reset
```

The command asks you to type `reset`. Then the device forgets its proof and its revocation list, and it gets a new node key. The command prints the old key and the new key. It does not touch the root keys: on the machine that holds them, the person stays, and the command prints `The root keys stay on this machine.` `--yes` skips the question, for scripts. Without a terminal and without `--yes` the command changes nothing.

The certificate of the device names the old key, so revoke the old key: `net device revoke <old key>` on the machine that holds the root keys. If the reset runs on that machine, it offers to revoke the old key at once. The machine has no proof after the reset: the next `net pair invite` issues a new one and stores the revocation list next to the new key. A removed file is not wiped: the old key can stay readable on the disk until the disk overwrites it.

To give a device to another person, run `net pair join <their invite> --reset` on the device: it resets the device and then joins the new owner. The command refuses to run on a machine that has a root directory. The guide [docs/give-a-device.md](docs/give-a-device.md) has each case.

Add a device to your person with an invite. This is the short way: it replaces `net id`, `net device issue` and `net device install`.

On the machine that holds the root keys:

```
net pair invite
net pair invite --limited
net pair invite --qr
```

The command asks for the passphrase of the root keys. If this machine is not a device of the person yet, the command makes it one. Then it prints an invite, which starts with `tni_`. The invite works once, for 10 minutes. It is a secret until then. On a machine that runs on your own relays, the invite is longer: it also says where the new device finds this machine, through your relay or on the local network. The new device then needs no public service. If your relay does not answer, the command says so, and the invite works only on the same local network.

On the new device:

```
net pair join -
net pair join <INVITE>
net pair join <INVITE> --name <NAME>
```

With `-`, the command reads the invite from standard input, so the invite does not stay in the history of the shell. The name is the host name of the device unless `--name` gives one.

Both machines then show the same 6 digits. Compare them. On the root machine, answer `y` if they match. To give the device another name, type the name and then confirm it. Any other answer rejects the device. A device that shows a wrong invite cancels the invite, and you start again with `net pair invite`.

With `--qr`, the command also draws the invite as a QR code, for a device that has a camera. The drawing is for a terminal with a dark background. If your phone cannot read the code, try `--qr-invert`.

After your answer the new device stores its proof next to its node key and prints the person, the device, the role and the name.

`net listen` and `net dial` read the stored proof at start. `net listen` then prints a `person` line. Two nodes exchange their proofs when they connect, and each prints a line for the other: `peer <key> person <id>`. A node with a proof talks to the devices of its person. A device of a friend gets an answer to a ping and to a call, and nothing else. The node rejects every other node. A node without a proof is open: it talks to every node, and the person of such a peer is `none`. `net listen` prints its policy in the `access` line.

A node keeps the revocation list of its person in the file `~/.thenet/node.revoked`. `net device revoke` writes this file on the machine that holds the root keys, and a `net listen` that runs there takes the new list within a few seconds. When two of your devices connect, the one with the newer list gives it to the other, and that device stores it. `net listen` and `net dial` print `revocation list v2 from <key>` for a list from another device and `revocation list v2 from file` for a list from the file. A node with the list rejects each device on it, and `net listen` prints `[x] <key> rejected: the peer is a revoked device`. A device that was off gets the list when it next connects to one of your devices that has it. A node does not start if the list is damaged, belongs to another person, or names the node itself. A running node that takes a list with its own name stops.

Move to the next root key. Do this when the current root key is lost or stolen. Run the command on the machine that holds the root keys.

```
net root rotate
```

The command asks you to type `rotate`, and then it asks for the passphrase. `--yes` skips the question. Without a terminal and without `--yes`, the command changes nothing.

The next root key becomes the current one, and the command makes a new next key. Each device in the list of `net devices` that is not revoked gets a new certificate. The revocation list is signed again with the new key. The old current key is removed. The id of the person does not change.

The command prints one line: `Rotated to root key number 1. 2 devices got a new certificate.`

After a rotation:

- With a stored next key or in phrase mode: make a new backup with `net root export --out <FILE>` and keep it off this device. Do not import an older backup: it restores a machine that is behind, and its next rotation makes a conflict. In quorum mode there is no backup file: the phrase and the devices are the backup.
- The machine stores its own new proof. A `net listen` that runs on it takes the new proof by itself in a few seconds.
- Your other devices take their new proofs by themselves. A device catches up the next time it connects to this machine, or to a device that already caught up. So a phone that was off can catch up from the laptop while this machine is off. `net listen` prints `[^] <key> caught up` on the device that gave the proof, and `[^] this device caught up from <key>` on the device that took it. `net dial` and `net devices` do the same and then go on.
- If two of your devices know different rotations with the same number, they stop and `net listen` prints `[!!] KEY LOG CONFLICT`. Somebody else then holds one of your root keys. Rotate again on the machine that holds the root keys, and reset and pair again each device that reports the conflict with it.
- A device that is not in the list of `net devices` has no new certificate. It gets the answer `not re-issued`. Pair it again.
- A root directory with plain keys gets encrypted keys. The command then asks for a new passphrase two times.

In phrase mode the command also asks for the recovery phrase. A phrase that does not match changes nothing. The same phrase serves each rotation. An identity from `net root import` or from an older version has its next key in `next.key`: there a rotation needs that file on this machine and asks for no phrase.

If a crash or a power loss stops a rotation, the next command finishes it or goes back to the state before it. You repair nothing by hand.

Move an identity with a stored next key to phrase mode:

```
net root phrase start
```

The command asks you to type `phrase`, rotates the root key one time, and shows a new recovery phrase that you type again. After it, `next.key` is gone and `net root rotate` asks for the phrase.

Keep the next root key off the machine, as shares. This is quorum mode. You need at least two other devices.

```
net root quorum start
net root quorum start --threshold 3
```

The command rotates the root key one time. In phrase mode it asks for your recovery phrase, and that phrase stays your phrase in quorum mode. With a stored next key it shows a new recovery phrase of 7 words, one time: write it down. Then it asks you to type the phrase again, also with `--yes`. If `NET_RECOVERY_PHRASE` holds a phrase, the command uses that phrase and shows none. The next root key is then stored nowhere as a whole. Each of your other devices holds one share, and the phrase gives one share. Any 2 of them restore the key, or as many as `--threshold` says. The machine that holds the root keys holds no share. The command sends the shares to your devices and tells you how many have theirs. A device that was off gets its share when it connects to a `net listen` on this machine.

In quorum mode `net root rotate` asks for the phrase and shows a code of 6 digits. Run `net listen` on one of your devices. It shows a question with the same code: answer `y` there. Answer `y` only if you started the command yourself and the codes are the same. A device shows one question at a time. After you answer no, it shows no question from that machine for 60 seconds. A request that you did not start can come from a thief of your root machine.

After a new device joined, give it a share:

```
net root quorum renew
```

The command asks for the phrase and for the approval on a device, as a rotation does. The next root key does not change. After you revoke a device, run `net root rotate`: the share of the revoked device is then useless.

`NET_RECOVERY_PHRASE` gives the phrase to a script.

If you lost the phrase, rotate without it:

```
net root rotate --lost-phrase
```

The command works only in quorum mode. It asks as many devices as the threshold for their shares: run `net listen` on each and answer `y` there, as for a rotation. It needs no phrase. It rotates the root key, makes a new phrase, shows it one time and asks you to type it again. The old phrase restores nothing after it. The command needs as many devices as the threshold that are not revoked and took their share: `net root status` shows them. In phrase mode a lost phrase cannot be replaced.

So as many devices as the threshold, each with your approval, control the identity without the phrase. Approve a request only if you started it and the 6 digits match.

If you lose the machine that holds the root keys, recover the identity on a new machine. You need your recovery phrase and one of your devices. On the device:

```
net device help-recover
```

The command prints an invite and the number of the root key that the device knows. Use the device that you used most recently. On the new machine:

```
net root recover <INVITE>
net root recover <INVITE> <INVITE>
```

Both machines show 6 digits. Answer `y` on the device only if the digits are the same. The new machine then asks for the recovery phrase and shows the devices that it found. Type the names of the devices to drop: the machine that you lost, and each device that you do not hold any more. A dropped device is revoked. Then you choose a new passphrase. The command rotates the root key, and the new machine becomes a device of yours.

Run `net listen` on the new machine. Each device takes its new certificate when it meets the new machine or a device that already has it. A device that joined after the last rotation can be missing from the list: pair it again.

In quorum mode with `--threshold 3` or more, run `net device help-recover` on as many devices as the threshold less one, and give all the invites to one `net root recover`. If the phrase does not match, either the phrase is wrong, or the identity is in quorum mode and the device holds no share: then use another device.

Someone who has your recovery phrase and one of your devices, unlocked, can recover your identity in the same way. Keep the phrase away from your devices. Without a terminal, `net root recover` needs `--keep-all`, which keeps every device that it found.

Print the new proof of a device after a rotation. Give the name of the device, or its full key.

```
net root bundle --for phone
net root bundle --for phone --out <FILE>
```

You need this command only for a device that cannot reach another device of yours. The proof is public. Copy it to the device and store it there with `net device install`. The command on the device replaces the old proof. It also removes a revocation list that the old root key signed. The device takes the new list when it connects to another of your devices.

### Global flags

| Flag | Environment variable | Meaning |
|---|---|---|
| `--key-file <KEY_FILE>` | `NET_KEY_FILE` | Where the secret key of this node is stored. Default: `~/.thenet/node.key` |
| `--root-dir <ROOT_DIR>` | `NET_ROOT_DIR` | Where the root keys of the person are stored. Default: `~/.thenet/root` |
| `--relay <RELAY>` | `NET_RELAY` | The URL of a relay to use instead of the public ones. It works only while the public relays are on, because the node still uses the public lookup service |
| `--port <PORT>` | | The UDP port to bind. A free one is picked when not set. With `net relay serve`: the port of the relay, for TCP and for UDP. Default: 7842 |

### Example

On each machine, one time:

```
net services on
```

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

## Word list

The Net includes the EFF Large Wordlist for passphrases, © 2016 Electronic Frontier Foundation, under the [Creative Commons Attribution 3.0 United States](https://creativecommons.org/licenses/by/3.0/us/) licence. The file is not changed. [ATTRIBUTION.md](crates/net-core/src/wordlist/ATTRIBUTION.md) names its source.

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md): rules for changing this repository.
- [docs/architecture.md](docs/architecture.md): how the code is organised.
- [docs/give-a-device.md](docs/give-a-device.md): how to give a device to another person.
- [docs/storage.md](docs/storage.md): the files that The Net keeps on a device.
- [docs/threat-model.md](docs/threat-model.md): what The Net protects today and what it does not.
- [docs/phase0-findings.md](docs/phase0-findings.md): results of the first network tests.
- [docs/adr](docs/adr): records of the main design decisions.
- [app/README.md](app/README.md): how to build and run the desktop app.
