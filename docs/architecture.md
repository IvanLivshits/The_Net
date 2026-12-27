# Architecture

This page describes the code as it is on `main`. Plans are marked "planned".

The [threat model](threat-model.md) lists what the code protects today and its known gaps.

## Crates

The project is a Cargo workspace with three crates:

- `net-core` is the library. It holds everything about nodes and connections.
- `net-cli` is the `net` binary. It parses the command line, drives a node and
  prints what happens.
- `net-voice` is the sound of a call: the microphone, the speaker, Opus and the
  jitter buffer. It has no dependency on `net-core`.

`net-cli` has no dependency on iroh. It uses only the types that `net-core`
exports.

The desktop app is a second Cargo workspace, in `app/`. It uses `net-core` and
`net-voice` in its own process and adds nothing to the crates. [ADR 0009](adr/0009-desktop-app.md) decides
its stack, and `app/README.md` tells how to build it.

The app plants a new identity with the functions that the command line uses:
`Passphrase::check_new`, `RecoveryPhrase::first_difference`, `RootStore::init_with_phrase`
and `RootStore::own_device`. `Locations::proof_file` gives both programs the path of the
proof of the machine.

The app runs one node in its process. `Locations::node_config` builds the configuration
of that node from the files next to the key, for the app and for the command line. The
app pairs devices with `Node::host_invite` and `Node::join`. `RootStore::admits` is the
check of a new device against the revocation list. `PairFailure::explain` gives each
failure in plain sentences for the root machine (`PairSide::Root`) or the new device
(`PairSide::Device`). The command line adds its hints with commands to the same sentences.

The app lists the devices of the person on the root machine. `Node::probe` tells which
of them answer, and `ProbeStatus::explain` gives the sentence for each. A removal calls
`RootStore::revoke`, and `RootStore::after_revocation` tells if a rotation is necessary
after it. `Locations::reset_device` resets a device for both programs. When a node
starts, both programs call `Locations::catch_up`: it brings the proof, the rotation
bundle and the revocation list next to the node key up to date from the root directory.

`Locations::from_env` in `net-core` gives the default key file and root directory. The
command line and the app both call it, so they work on one identity.

```mermaid
flowchart LR
    cli["net-cli<br/>(net binary)"]
    core["net-core<br/>(library)"]
    iroh["iroh"]

    cli -- "bind, dial, ping, close" --> core
    core -- "NetEvent" --> cli
    core -- "configures and calls" --> iroh
    iroh -- "connections, path changes" --> core
```

## Public API of net-core

A node:

- `Node::bind(NodeConfig)` starts a node. It accepts connections from then on.
- `node.id()` returns the `NodeId` of the node.
- `node.dial(NodeId)` connects to another node and returns a `Connection`.
- `node.events()` returns the stream of events (`Events`).
- `node.proof()` returns the device proof of the node, if it has one.
- `node.access()` returns the `Access` of the node: `OwnDevices` with a proof, `Open` without one.
- `node.friends()`, `node.host_friend_invite()`, `node.join_friend(invite)`, `node.remove_friend(person)` and `node.ping_friend(person, limit)` are the API of the friends. [ADR 0012](adr/0012-friends.md) describes them.
- `node.call(person)` and `node.calls()` are the API of a call with a friend. The core carries the frames of the sound as bytes, and `net-voice` makes and plays them. [ADR 0013](adr/0013-calls.md) describes the call.
- `node.close()` stops the node.
- `node.host_recovery()` and `node.recover(invite, on_code)` are the two sides of the help with a recovery. The section on recovery describes them.

A `Connection`:

- `peer()` is the `Peer` on the other end: its `NodeId`, and its device proof and `PersonId` if it sent a proof.
- `route()` is the `Route` traffic takes now: `Direct`, `Relay` or `Other`.
- `ping()` sends one ping and returns how long the reply took.
- `close()` closes the connection. Dropping the `Connection` does the same.

Configuration and identity:

- `NodeConfig` holds the identity, the discovery, the port and the proof of a node, and the files and lists that a node of a device keeps: `crates/net-core/src/config.rs` has each field.
- `Identity` is the secret key of a node. It is loaded from a key file or
  generated, and it is never printed.
- `NodeId` is the public key. It can be parsed from text and printed.
- `RelayAddr` is the address of a relay server.

Failures are returned as `Error`.

The root key of a person:

- `RootKey` is the secret root key. It has no link to `Node` or `Identity` and never goes into iroh. A new key is hybrid: an Ed25519 key and an ML-DSA-65 key (FIPS 204). The secret is two 32-byte seeds.
- `RootPublicKey` verifies a `RootSignature` for a context string and a payload. Its canonical bytes are the algorithm id followed by the key.
- `RootAlgorithm` names the signature scheme. `Ed25519MlDsa65`, with id `0x02`, is the hybrid from [ADR 0003](adr/0003-person-identity.md). A hybrid signature is valid only if both parts verify. `Ed25519`, with id `0x01`, is the scheme of older stores. Such keys still load, sign and verify.
- Sizes follow the algorithm. A hybrid public key is 1985 bytes: the id, 32 bytes of Ed25519 and 1952 bytes of ML-DSA-65. A hybrid signature is 3374 bytes: the id, 64 bytes and 3309 bytes. An Ed25519 public key is 33 bytes and its signature is 65 bytes.
- `RootPublicKey::fingerprint` returns the first 16 bytes of the SHA-256 hash of the canonical bytes. `net root show` prints it after the name of the algorithm, for a check by eye. Nothing uses it as an id.
- `RootStore` keeps the identity of a person in four files of one directory: `current.key`, `next.key`, `key.log` and `inception.record`. The caller names the directory. A stored key or record is never replaced. A `Passphrase` encrypts the two key files.
- `RootStore::init` creates a new person. It writes the record last, so a directory with a record is complete. A directory with a key and no record is unfinished: `init` refuses it and changes nothing. `net root init` and the app start an identity in phrase mode, with `RootStore::init_with_phrase`.
- `RootStore::status` reads the stored identity and returns a `RootStatus`: the id of the person, the current root public key, and if the next key is on the device. It fails if a key on disk is not the key that the record names. The next key may be absent. It needs no passphrase: an encrypted key file names its public key. That name is not protected until the key is decrypted, so `status` finds files that were mixed up, not files that were forged. `net root show` calls it.
- `RootStore::export_backup` writes the backup file of the identity, and `RootStore::import_backup` restores a person from it. The file holds the key log, the mode, the current root key, and the next root key if the machine stores it. Phrase mode gives a file without a next key. Quorum mode returns `NoBackupInQuorumMode`. The root keys in the file are sealed with a passphrase of the backup: `sealed::Sealing` is the Argon2id and XChaCha20-Poly1305 of a key file, and the public bytes of the file are its associated data. The import checks the file before it writes: the check value, the key log, the passphrase of the backup (`WrongBackupPassphrase`), and each key against the log. It writes `phrase.state` for phrase mode, so the next rotation asks for the phrase. `RootStore::backup_info` reads the person, the number of the root key and the mode without a passphrase, as a `BackupInfo`. `net root export --out` and `net root import --from` call them. The import prints the number of the root key and asks the person to confirm that no rotation came after the backup. `--yes` skips the question. The passphrase of the backup comes from the terminal or from `NET_BACKUP_PASSPHRASE`, never from `NET_ROOT_PASSPHRASE`.
- `RootStore::export` returns `BackupNeedsFile` for an identity that rotated or is not in stored mode: a string of one key cannot restore it.
- `RootStore::export` returns the backup string of the current key or the next key. It runs the checks of `status` first. Then it decrypts the key with the passphrase and checks the key against the inception record, so it exports only a key that belongs to the stored identity. It fails if the next key is asked for and is not on the device. `net root export` calls it.
- `RootStore::import` restores a person from the backup strings of the current key and the next key. It can check that the keys belong to an expected person. It writes the same files as `init`, in the same order, encrypted with a new passphrase, and refuses a directory that is not empty. `net root import` calls it and reads the strings from standard input, at most 4096 bytes.
- An encrypted key file is 2118 bytes for a hybrid key and 134 bytes for an Ed25519 key: the format `0x02`, the id of the hash (`0x01`, Argon2id), its memory in KiB, its passes and its lanes, a 16-byte salt, a 24-byte nonce, the root public key, then the secret key sealed with XChaCha20-Poly1305. Argon2id turns the passphrase and the salt into the 32-byte key of the cipher. Every byte before the sealed key is authenticated, so a changed parameter, salt or public key stops the decryption.
- A new file uses 64 MiB of memory, 3 passes and 1 lane. A file is read only if its memory is from 19 MiB to 1 GiB, its passes are from 1 to 10 and its lanes are from 1 to 4. The check runs before the hash, so a file cannot ask for too little or too much work.
- A new passphrase must have at least 10 characters. A passphrase that opens a store has no such limit. A wrong passphrase is its own error and is not a broken file.
- `RecoveryPhrase` is the recovery phrase of a person ([ADR 0008](adr/0008-recovery.md)): 7 words from the EFF Large Wordlist. The module `phrase` holds it. The list is the file `src/wordlist/eff_large_wordlist.txt` in its original format, compiled into the binary. The file `ATTRIBUTION.md` next to it names the source, the licence and the SHA-256 of the file, and a test compares that hash.
- `RecoveryPhrase::generate` takes 2 random bytes from the operating system for each word. A value of 62208 or more is rejected and taken again. The index of the word is the value modulo 7776. 62208 is 8 times 7776, so each word has the same chance.
- `RecoveryPhrase::parse(text)` ignores case and white space. The text must hold exactly 7 words of the list. `Error::PhraseLength` holds the number of words, and `Error::PhraseWord` holds the position of the first word that is not in the list. No error holds the text.
- `canonical()` returns the 7 words in lowercase with one space between them, in a `Zeroizing<String>`. It is the one way to read the words. The phrase has no `Display` and no `Clone`, its `Debug` prints `RecoveryPhrase(..)`, and its memory is erased on drop.
- The module `recovery` derives keys from a phrase, as [ADR 0008](adr/0008-recovery.md) decides under the name `recovery v1`. The salt is SHA-256 with the tag `thenet/recovery-salt/v1` over the canonical bytes of the current root public key and then the number of the rotation as a u32 in big-endian. Argon2id (version `0x13`, 512 MiB, 8 passes, 1 lane) takes the canonical phrase and the salt and gives a seed of 32 bytes. The Ed25519 seed is SHA-256 with the tag `thenet/recovery-ed25519/v1` over the seed, and the ML-DSA-65 seed uses the tag `thenet/recovery-ml-dsa/v1`. The two seeds make a hybrid root key.
- `RecoveryPhrase::next_key(current, seq)` returns that key. `seq` is the number of the rotation that reveals the key: 1 at the creation of an identity, and `root_seq()` plus 1 for a rotation.
- `RecoveryPhrase::check(log)` tells if the phrase gives the next key that a `KeyLog` commits to. It derives with `log.current()` and `log.root_seq()` plus 1 and compares with `KeyLog::commits_to`. It tries each version of the derivation that the code knows. Only version 1 exists.
- Both calls are slow on purpose: about 2 seconds and 512 MiB of memory. Async code must run them with `spawn_blocking`. If Argon2id fails, the calls return `Error::RecoveryDerivation`. The seed, the two key seeds and the phrase are erased from memory on drop, and no error or `Debug` output holds them.
- One internal struct holds the settings and the tags of a version, so the tests derive with small settings. One test runs the real settings. It is ignored by default: `cargo test -p net-core --release -- --ignored version_1`.
- The share of the phrase for quorum mode is SHA-256 with the tag `thenet/recovery-share/v1` over the seed and then the number of the set of shares as a u32 in big-endian.
- The module `shamir` splits a seed of 32 bytes into shares and combines them again ([ADR 0008](adr/0008-recovery.md)). It is internal to the core. We wrote it ourselves, because the known crates choose each share at random, and the share of the phrase has a value that is fixed before the split.
- The arithmetic is in the field GF(2^8) with the polynomial of AES, `0x11B`. A multiplication is 8 steps of shift and add with masks: it has no table and no branch on its data, so its time does not depend on a secret. The inverse of a value is its power 254.
- A share holds the number of its set (u32), the threshold (u8), its position `x` (u8, never 0) and its value `y` (32 bytes, erased on drop). The position 255 is for the share of the phrase, and new shares use 1 to 254. `Debug` of a share shows no `y`.
- `split_with(seed, threshold, xs, given, set, random)` makes one share for each position in `xs`. Each byte of the seed has its own polynomial of the degree threshold minus 1. Its points are the seed byte at the position 0, each share that is given, and a random value from the operating system for the first positions of `xs`, until there are as many points as the threshold. Lagrange interpolation gives each other share. The shares that were given are not returned.
- A split needs a threshold of 2 or more, fewer given shares than the threshold, positions that are different and not 0, no new share at 255, at most 254 shares with the given ones, and at least as many shares as the threshold. If not, it returns `Error::InvalidSplit` with a fixed reason. The function `check_split` makes these checks alone, so a caller can refuse bad parameters before it does slow work.
- `combine(shares)` returns the seed. All shares must have one set number and one threshold, and different positions, and there must be at least as many as the threshold. It interpolates through the first shares, as many as the threshold. Each further share must lie on the same polynomial: the code computes the value at its position and compares all bytes without an early exit. If not, it returns `Error::SharesDoNotCombine` with a fixed reason. No error holds a byte of a share.
- Fewer shares than the threshold say nothing about the seed. Shares that claim a threshold that is too low combine into a wrong seed, and nothing in a share shows this: the caller compares the key of the seed with the commitment in the key log.
- Quorum mode is in the module `recovery`, internal to the core. `create(phrase, current, seq, threshold, xs, set)` makes the next key of a quorum and the shares of the devices. It checks the parameters first, with `check_split`. Then it takes a seed of 32 random bytes from the operating system. The next key comes from that seed with the tags for Ed25519 and ML-DSA-65, as in phrase mode. The share of the phrase is the share that the Argon2id output of the phrase gives for `set`, at the position 255. `split_with` takes it as a given share, so it is not among the shares that `create` returns, and it is stored nowhere.
- `recover(phrase, shares, log)` gives the next key back. With a phrase it computes the share of the phrase from `log.current()`, `log.root_seq()` plus 1 and the set and the threshold of the first device share, puts it before the device shares and combines them. Without a phrase it combines the device shares alone. It tries each version of the derivation that the code knows.
- `recover` always derives the key from the seed and compares it with the commitment of the log, with `KeyLog::commits_to`. A key that the log does not commit to is `Error::RecoveryMismatch` and never a key. This catches a wrong phrase, shares with a changed threshold, shares of another set and shares of another rotation. An error names no share and holds no secret.
- A device gets and stores its share as the section on share delivery says. The section on quorum operations says how the root machine collects shares, rotates and makes a new set. The section on phrase mode says how an identity starts and rotates with the phrase alone. The section on recovery says how a new machine restores the identity. The section on the protection status says how the status and the check of the phrase work.
- A plain key file of an older version has the format `0x01` and still loads. It stays plain: nothing replaces a stored file.
- `RootKey::to_backup` writes one root key as a text string, and `RootKey::from_backup` reads it. `RootSlot` tells if the string holds the current key or the next key. The string starts with `tnk_` and ends with a 4-byte checksum, so a mistyped character is caught. The string of a hybrid key has 148 characters, and the string of an Ed25519 key has 83. Every version of the format computes the checksum in the same way. A new version that changes the checksum also changes the prefix.

The id of a person:

- `InceptionRecord` holds the current root public key and the hash of the next one. Its canonical bytes have a fixed layout. The record of a hybrid key is 2021 bytes.
- `PersonId` is the hash of the inception record. Its text form is `tnp_` followed by 52 lowercase base32 characters.

The certificate of a device:

- `DeviceCert` is the statement of a root key that a node is a device of a person. [ADR 0004](adr/0004-device-certificate.md) decides its format. Its canonical bytes are 3462 bytes for a hybrid root key and a name of 6 bytes.
- `DeviceCert::issue` signs a certificate with the current root key of a key log and writes the number of that key. It refuses a root key that is not the current key of the log. The caller gives the time of issue: the core never reads the clock.
- `DeviceCert::verify` checks a certificate against a `KeyLog`. The person must be the same and the root key number must be the number of rotations of the log. A higher number gives `UnknownRootSeq`. A lower number gives `OutdatedRootSeq`: the person rotated away from that key. The current root key of the log must have signed the fields. `RevocationList::verify` checks a list in the same way. It does not check that the node of the certificate is the node on the other end of a connection. The hello of a connection does that check.
- `DeviceCert::from_canonical_bytes` checks the layout only. It reads a root key number other than 0, and `verify` then refuses it.
- `DeviceRole` is `Full` or `Limited`. `Limited` holds a `DeviceActions` list, which is empty in this version.
- `DeviceName` is at most 64 bytes of UTF-8 without a control character. It can be empty.
- `DeviceProof` is what a device shows: the key log of the person and the certificate. Its canonical bytes are the version `0x02`, the inception record behind a u16 length, a u16 count of rotations, each rotation record behind a u16 length, then the certificate behind a u16 length. The parser verifies the log. It also reads the older version `0x01`, which holds the inception record in place of the log. It refuses more than 16 rotations and more than 128 KiB. `DeviceProof::verify` checks the certificate against the log of the same proof. The proof is public.
- The text form of a proof is `tnd_` followed by base64url without padding. A parser ignores ASCII white space. The prefix and the case are exact. The proof of a hybrid root key is 5490 bytes and 7324 characters.
- `DeviceProof::save` writes the canonical bytes to a new file and never replaces a file.
- `RevocationList` is the list of the devices that a person revoked, signed by the root key. [ADR 0006](adr/0006-revocation-list.md) decides the format. It has a version that starts at 1, and at most 1024 nodes. `verify(record)` checks the person, `root_seq` and the signature. `contains(node)` tells if a node is revoked. `is_newer_than(other)` is true only for a higher version of the same person.
- `RootStore::revoke(node, own, passphrase)` adds a node to the stored list, signs the list with the next version and replaces the file `revoked.list` in one step. `own` is the node of the machine that holds the store: it cannot revoke itself. A node that is already revoked is an error. On an error nothing is written. The temporary file `revoked.list.tmp` is a lock: if it exists, the call fails with `RevocationBusy`.
- `RootStore::revocation_list` returns the stored list after it verified it, or `None` if the file does not exist. A file that is damaged is an error.
- `RevocationList::load(path)` reads a list from a file that holds its canonical bytes. It checks the layout only: the caller verifies the list.
- `NodeConfig::revocation` gives a node the list of its person. `Node::bind` verifies the list with the record of the proof of the node. The node does not start with a list and no proof (`RevocationNeedsProof`), or with a list that names the node (`ThisDeviceIsRevoked`).
- `Node::revocation_list` returns the list that the node uses now.
- `Node::update_revocation_list(list)` verifies a list and takes it only if its version is higher than the version of the current list. For an equal or older list it returns `false` and changes nothing. A list only grows: a newer list that leaves out a device of the current list is refused with `RevocationDropsDevice`. A list from a peer or from the file is refused in the same way, with a `RevocationSyncFailed` event. After it took the list, the node closes its open connections to the devices that the list revokes.
- If the new list names the node itself, the node takes the list and stops: it closes all its connections, and it accepts and dials no more. The call returns `ThisDeviceIsRevoked`. The caller then calls `close`.
- The node keeps the current list and a table of its open connections behind one lock. A connection enters the table after a good hello, and leaves it when it closes. The check of a peer and its entry into the table are one step under the lock. A change of the list is also one step under the lock. So a hello and a change of the list never leave a revoked peer connected.
- `KeyLog` is the inception record of a person and the rotation records after it ([ADR 0007](adr/0007-rotation.md)). `KeyLog::new(inception, rotations)` verifies the records, so a `KeyLog` is always valid. `current()` is the root key that signs now, and `root_seq()` is the number of rotations. `is_longer_than` tells if a log is another log with more rotations. `conflicts_with` tells if two logs of one person have different records with one number.
- `RotationRecord` has canonical bytes and a strict parser. The core has a helper that makes the next rotation from the revealed next key. `RootStore::rotate` uses it.
- `RootStore::rotate(own, issued_at, passphrase)` moves the person to the next root key. It reads the next key from the store, makes a new hybrid next key and adds the rotation to the key log. Each device of the registry that is not revoked gets a new certificate with the same role and name. A device that is in the registry more than once gets one certificate, with its last name and role. The revocation list is signed again with the new key: the same devices, and a version that is one higher. The old current key is not read and is removed. The call returns a `RotationReport`: the new `root_seq`, the number of new certificates, and whether the device `own` got one.
- The passphrase opens the next key and encrypts both new key files. A store with plain keys gets encrypted keys. A store without `next.key` gives `NextNotOnDevice`, and a log with 16 rotations gives `KeyLogFull`.
- `RootStore::rotation_bundle` returns the `RotationBundle` of the last rotation: the new key log and the new certificates. `proof_for(node)` gives the new proof of one device. The file `rotation.bundle` holds the version `0x01`, the key log, a u16 count, then each certificate behind a u16 length. The parser verifies each certificate with the log.
- A rotation changes several files, so it writes them in two phases. It writes each new file to the directory `rotation.new`. Then it renames that directory to `rotation.ready`: this one step commits the rotation. Then it moves each file to its place, the key log last, and removes the directory. [Storage](storage.md) gives the rule that repairs a rotation after a crash.
- A rotation holds a lock of the operating system on `rotation.lock`, and it takes the temporary files that a revocation and an issue use as their locks. So a rotation never runs together with another rotation, a revocation or an issue. While the lock is held, each call that checks the store returns `RotationInProgress`.
- `RootStore::status` settles a rotation that was interrupted before it checks the store, and so does each method that calls it.
- `KeyLog::to_canonical_bytes` gives the version `0x01`, the inception record behind a u16 length, a u16 count, then each rotation record behind a u16 length. `KeyLog::from_canonical_bytes` verifies the log and refuses more than 16 rotations. An inception record converts to a log without rotations.
- `RootStore` keeps the log in `key.log`. `init` and `import` write it before the inception record. `RootStore::key_log` returns it. A store of an older version has no `key.log`: its log is the inception record alone, and no command creates the file. A `key.log` that is damaged, or that starts with another inception record than `inception.record`, is an error. `status`, `issue_device` and `revoke` check the keys against the log and sign with its current key.
- `RevocationList::store(path)` writes the list to a file and replaces a list that is there in one step. `net device revoke` uses it for the copy next to the node key of the root machine.
- `Identity::reset(key, proof, list)` resets a device. It writes a new key to a temporary file, removes the list, removes the proof, and then moves the new key over the old one. It returns a `DeviceReset` with the old and the new `NodeId`. The caller gives the three paths: the core does not know how the CLI names the files. A key file that does not exist is `KeyMissing`. A key file that holds no key is replaced, and the old `NodeId` is then `None`. The CLI asks the questions.
- `RootStore::issue_device` keeps a registry of the devices that it issued: the file `devices.list` with one `IssuedDevice` for each proof (`NodeId`, name, role, `issued_at`), in the order of issue. `RootStore::devices` returns them. The file has a version byte and a fixed layout, at most 4096 entries, and no signature. The temporary file `devices.list.tmp` is a lock, as for the revocation list: if it exists, the issue fails with `DevicesBusy`.
- `issue_device` refuses a `NodeId` that is on the revocation list with `DeviceIsRevoked`. It checks the list before it decrypts the root key, so it needs no passphrase to refuse. It checks the list again after it signed. Then it writes the registry, and only then it returns the proof. If the registry cannot be written, no proof is returned.
- A device that got its proof before the registry existed is not in it. `RootStore::revoke` takes a `NodeId`, so such a device can still be revoked. The CLI finds the `NodeId` for a name.
- A pairing uses two steps in place of `issue_device`. `RootStore::sign_device` makes the proof with the same checks and writes nothing. `RootStore::record_device(proof)` writes the device of a proof into the registry and reads no root key. It returns `false` if the registry already holds the device. It refuses a proof that does not hold the key log of the store or that the current root key did not sign, with `NotOfCurrentRoot`. It refuses a revoked device with `DeviceIsRevoked`.
- `NodeConfig::registry_dir` is the root directory of the machine, and `Locations::node_config` sets it. A node with it calls `record_device` for each own device that a hello admitted. So a device with a valid certificate that the registry does not hold comes into it, and the node emits `NetEvent::DeviceRecorded`. A device that the hello rejects is never recorded: a revoked device, or a device with a certificate of an older root key.
- `RootStore::after_revocation` returns what the person does after a revocation: `AfterRevocation::Rotate` in quorum mode, and `None` in the other modes. Its `Display` is the sentence that the app and the command line show.
- `NodeConfig::revocation_file` is the file of the list of the node. With it, the node stores each newer list that it takes, and takes a newer list that appears in the file. Without it, the node does neither. The section "Revocation sync" gives the rules.
- `RootStore::issue_device` issues a certificate for a node and returns the proof. It runs the checks of `status` first. Then it decrypts the current root key with the passphrase and checks the key against the key log. It verifies the proof before it returns it, and it writes nothing. `net device issue` calls it and gives the time of the system clock.

- `DeviceProof::load` reads a proof from a file of at most 128 KiB and verifies it.
- `DeviceProof::install` stores a proof on its device. It verifies the proof first and refuses a proof for another node. `net device install` calls it and `net device show` prints the stored proof.
- `DeviceProof::update` puts a proof in place of the stored one after a rotation. It takes only a proof for the same device and the same person whose key log is the stored log with more rotations. `net device install` calls it when a proof is already stored, and the root machine calls it for its own proof.
- `NodeConfig` has an optional `proof`. `Node::bind` verifies it and does not start with a proof that is not valid or that names another node. `net listen` and `net dial` pass the proof that lies next to the node key. [Storage](storage.md) lists the files.
- `node.proof()` returns the proof of the node by value, because the proof changes while the node runs: the node takes a newer proof when it catches up with a rotation. The section [Rotation spread](#rotation-spread) gives the rules.
- `NodeConfig::proof_file` is the file of the proof. With it, the node stores the newer proof that it takes from a device of its person, and takes a newer proof that appears in the file. Without it, a newer proof stays in memory only.
- `NodeConfig::share_file` is the file of the share of the node in the quorum. `NodeConfig::pending_shares` is the directory of the shares that wait for their devices, on the machine that made them.
- `NodeConfig::bundle` and `NodeConfig::bundle_file` are the rotation bundle of the node and its file. The node keeps a bundle only if its key log is the key log of the proof. `node.rotation_bundle()` returns the bundle that the node holds.
- `RotationBundle::load(path)` reads a bundle from a file and verifies each certificate. A file that does not exist gives `None`. `RotationBundle::store(path)` writes it and replaces a bundle that is there in one step. `root_seq()` is the version of the bundle: the number of the root key that signed its certificates.

Two nodes compare the heads of their key logs in the hello of a connection, and two nodes with the same head show each other their certificates. A node with a proof accepts only the devices of its person.

Pairing:

- `Invite` is the invitation for one new device to join a person. [ADR 0005](adr/0005-pairing.md) decides the exchange. An invite holds the `NodeId` of the machine that issues the certificate and a random secret of 18 bytes for one use. An invite of a node on own relays is of version 2: it also holds the hash of one relay key with one address of that relay, a local address of the machine, or both. `Invite::names_a_place` tells if it holds one of them, and `Invite::is_local_only` tells if it holds only the local address. `Invite::LOCAL_ONLY` is the sentence for the person in that case.
- `Invite::generate` makes an invite with a secret from the operating system. `Invite::to_text` writes it as `tni_` followed by 88 characters of base32 in groups of 4: 113 characters, or 92 without the `-`. An invite of version 2 has 128 to 196 characters, or 104 to 158 without the `-`. `Invite::parse` reads the text and ignores case, `-` and ASCII white space.
- The text ends with a 4-byte checksum, so a mistyped character is caught. The text is a plain secret. `Invite` has no `Display`, and its `Debug` shows the `NodeId` and the addresses, never the secret.
- `node.host_invite(role, admit, issuer, record)` makes an invite and returns a `Hosting`. `record` gets the proof of the new device after the device confirmed that it stored the proof: the caller writes the registry there, with `RootStore::record_device`. The node must have its own device proof. `admit` gets the `NodeId` of the device that proved the secret, before the person is asked. If it returns `Error::DeviceIsRevoked`, the node refuses the device as revoked, and no `PairRequest` comes. `issuer` makes the proof of the new device from its `NodeId`, the role and the name. The node drops `admit`, `issuer` and `record` when the invite ends.
- `hosting.invite()` is the invite to show. `hosting.request()` waits for the device that uses it and returns a `PairRequest`: the `NodeId` of the device, the name that it proposes and the 6 digits as a `PairCode`. `approve(name)` lets the device join. `reject()` turns it away, and a dropped request does the same.
- When the invite ends and no request can come, `hosting.request()` returns the reason as a `PairFailure`: `WrongSecret` when a device showed a wrong secret, `Expired` after 10 minutes, `NoInvite` when the node hosts the invite no more. So the caller does not need the events to learn why.
- `PairFailure` is the reason in `Error::PairRefused`, in `Error::PairFailed` and in the event `PairFailed`. Its text holds nothing that the peer sent.
- `node.join(invite, name, on_code)` runs on the new device, which must have no proof. It gives the 6 digits to `on_code` and returns the new `DeviceProof`. The node stores the proof in `NodeConfig::proof_file`, if the configuration has one, and then confirms it to the root machine. A proof that cannot be stored is an error, and the device sends no confirmation.
- The commands `net pair invite` and `net pair join` use this API. The section [Pairing](#pairing) describes them.

## Discovery

A node is dialed by key only. No public API and no command-line flag takes the
network address of a peer. `Discovery` decides how a key is turned into a way
to reach the node:

- `Discovery::Public { relay }` uses the n0 lookup servers and relays. `relay`
  replaces the public relays with your own, and the lookup servers stay.
- `Discovery::OwnRelays` uses the own relays of the person, as
  `NodeConfig::relays` gives them: no relay of another party, no lookup service
  and no port mapping. The node makes no DNS query. See "Own relays" below.
- `Discovery::Off` uses no server of another party: no relay, no lookup
  service and no port mapping. The node makes no connection and no DNS query
  to a server of n0. Such a node reaches no other device, also on the
  same local network, because it has no mDNS.
  `dial`, `join`, `recover`, `host_invite` and `host_recovery` return
  `Error::PublicServicesOff` at once.
- `Discovery::Local(LocalDirectory)` is a directory in memory. Nodes of one
  process that share it register themselves at start and find each other
  without relays and without the internet. The tests use it.

The `net` binary and the app ask for `Discovery::Public`, and
`Locations::node_config` decides. It reads the choice of the person for this
device from the file `node.services` next to the node key
(`Locations::services_file`). Only `public: on` keeps `Discovery::Public`. A
missing file and `public: off` give `Discovery::Off`. A file with any other
content is the error `ServicesFile`, and no node starts. `node_config` passes
`Discovery::Local` on and does not read the file, so the tests need no choice.

`PublicServices` is the choice: `On` or `Off`. `Locations::public_services`
returns it, or `None` when nobody asked the person yet, and
`Locations::set_public_services` stores it. `PublicServices::notice` returns a
`PublicServicesNotice`: who runs the servers, what they see, what they cannot
see, and what the device can do without them. `PublicServices::explain` gives
one sentence for each choice. The command line and the app show these texts
and add none of their own about the servers. A reset of the device keeps the
choice: it belongs to the machine.

On the command line, `net services` shows the choice and the notice.
`net services on` prints the notice and asks, and `net services off` turns the
choice off. Each command that needs another device checks the choice before it
asks for a passphrase or changes a file, and refuses with one line that names
`net services on`. `net devices` prints the local table and a note. In the app,
"Plant a new identity" starts with the question and "Join my devices" asks it
after the invite, unless the build or the invite names the shared relay, an
identity from an older version is asked one time at start, and the identity
screen has the state and a way to change it. The bridge stops the node and
starts it again after a change.

A device that holds a relay list and at least one address record runs on own
relays ([ADR 0011](adr/0011-own-relay.md)): `Locations::node_config` turns
`Discovery::Public` into `Discovery::OwnRelays`, whatever the choice for the
public services is. See "Own relays" below. Planned: lookup through the
Mainline DHT (phase 1b) and mDNS for nodes on the same LAN.

## Events

The core prints nothing. It emits `NetEvent` values, and the CLI turns them
into lines of text:

- `LocalMode`: the node runs with a local directory, and only nodes of that directory find it.
- `Online`, `RelayUnreachable`: if the node reached its relays. `Online` with no relay means online without a relay. It never means local mode.
- `PublicServicesOff`: the person did not turn the public relays and the public lookup service on, so the node uses no server of another party and reaches no other device. It is not `RelayUnreachable`: no relay was tried. It is not `LocalMode`: there is no directory.
- `OwnRelayOnline`, `OwnRelayUnreachable`: the node runs on own relays, and the set of the relays that answer changed. `OwnRelayOnline` names their keys. `node.own_relay_state()` gives the same fact at any time, and `OwnRelayState::explain` gives one sentence for the person.
- `NodePaused`, `NodeResumed`: another process on this machine started a node with the same key, or that process ended. `node.is_paused()` gives the same fact at any time, and `Node::PAUSED` and `Node::RESUMED` are the sentences for the person.
- `OwnRelaysUpdated`: the node took a newer relay list or a newer address record, from a peer or from its files. `OwnRelaySyncFailed`: a peer sent a list or a record that does not verify.
- `OpenDirectory::check(dir)` is not an event. It tells if the group or other users can write a directory of secrets, and gives the path and the mode. The CLI prints the warning.
- `Connected`, `Disconnected`: a connection with a peer opened or closed.
- `PeerIdentified`: the hello was good and this node admits the peer.
- `HelloFailed`: the hello failed and the connection closed.
- `PeerRejected`: the hello was good, but the access policy of this node does not admit the peer. The node closed the connection.
- `RejectedByPeer`: the access policy of the peer does not admit this node. The peer closed the connection.
- `KeyLogConflict`: the peer is a device of the person of this node, and the two key logs have different rotations with the same number. The connection closed and nothing was taken. `net listen` prints a loud line.
- `CaughtUp`: this node missed a rotation and took the new rotation records and its new certificate from the peer. `PeerCaughtUp`: the peer took them from this node. Both hold the new `root_seq`. The connection closed after the transfer.
- `NotReissued`: this node missed a rotation, and the peer has no new certificate for it. Nothing was stored.
- `ConnectionFailed`: an incoming connection failed before it was established. The key of the peer is not known then. The event holds the kind of the failure as a `ConnectionFailure` (`NoProtocol`, `TimedOut` or `Other`) and the full text of the error. `net listen` prints one short line from the kind.
- `StreamFailed`: one exchange with a connected peer failed. The connection stays open.
- `RouteOpened`, `RouteClosed`, `RouteSelected`, `RouteEventsMissed`: changes of
  the route to a peer.
- `RecoveryHelped`: the person approved, and this node gave a machine its kit for a recovery. A recovery that got no kit is `PairFailed`.
- `PairRequested`, `Paired`, `PairFailed`: a device asked to join through the invite that this node hosts, got its certificate, or did not get it. The node sends `Paired` and `PairFailed` after the device closed the connection, or 5 seconds after the answer. So the answer has reached the device when the event comes.
- `RevocationListUpdated`: the node took a newer revocation list. `from` is the peer that gave it, or `None` if the node read it from its file.
- `RevocationSyncFailed`: the node did not take a list from a peer or from its file, or it took the list and could not store it. The reason is a fixed text.
- `ThisDeviceRevoked`: the node took a list that names the node itself, and stopped. The list can come from the device that refused this node in a hello.
- `DeviceRecorded`: the node wrote an own device into the registry of the root machine after a hello, because the registry did not hold it.
- `ProofUpdated`: the node took a newer proof of its own from its proof file.
- `RotationBundleUpdated`: the node took a newer rotation bundle. `from` is the peer that gave it, or `None` if the node read it from its file.
- `RotationSyncFailed`: the node did not take a rotation bundle or a proof, from a peer or from a file, or could not store it. The reason is a fixed text.
- `ShareStored`: the node stored its share of the quorum. `ShareDelivered`: a device stored the share that this node kept for it, and the node removed its copy. Both hold the number of the root key and the number of the set.
- `ShareGiven`: the person approved a request, and the node gave its share to the machine that holds the root keys.
- `ShareSyncFailed`: a share did not reach its device, the node did not take a share, or a request for a share got none. The reason is a fixed text.
- `EventsMissed`: the reader was too slow and events were dropped.

Both sides of a connection get their events in a fixed order. `Connected` comes first. One of `PeerIdentified`, `HelloFailed`, `PeerRejected`, `RejectedByPeer`, `KeyLogConflict`, `CaughtUp`, `PeerCaughtUp` and `NotReissued` comes next. After `PeerIdentified`, one more event can come if a node rejects the peer later: `PeerRejected` on the node that rejects, and `RejectedByPeer` on the other node. This occurs when a node takes a revocation list that names a connected peer, and when a dialer rejects an acceptor that already admitted it. `Disconnected` comes last, one time for each `Connected`. Each of these events has a `Direction`: `Incoming` if the peer dialed this node, `Outgoing` if this node dialed the peer. A dial that finds no connection emits no event. `dial` returns its result as before: the events come in addition.

## Boundary with iroh

The Net owns identity, protocols and events. iroh owns QUIC, NAT traversal,
relays and the address lookup services. The Net configures iroh and never
reimplements it. iroh types are wrapped in newtypes and stay inside `net-core`.

## Connection

A connection between two nodes has the ALPN `thenet/0`. A pairing has its own, `thenet/pair/0`, and the control connection of a relay has `thenet/relay-control/0`. A connection starts with the hello. All other streams come after it.

The hello uses the first bidirectional stream of the connection. It has the version `0x02`. Each message has a fixed size or a length before it.

| Step | Sender | Message | Size |
|---|---|---|---|
| 1 | Dialer | Head: the version `0x02`, then `0x00` for a node without a proof, or `0x01`, the `PersonId` (32 bytes), `root_seq` (u32) and the tip (32 bytes) | 2 or 70 bytes |
| 2 | Acceptor | Its own head, in the same layout | 2 or 70 bytes |
| 3 | Dialer | Its certificate behind a u16 length | At most 8 KiB |
| 4 | Acceptor | Its certificate behind a u16 length | At most 8 KiB |

- The tip of a key log is the hash of its last record under the domain `thenet/rotation-prev/v1`. It is the hash that the next rotation record must name. For a log without rotations it is the hash of the inception record.
- The acceptor reads the head of the dialer and applies its access policy to the `PersonId` in it. It also looks for the key of the dialer on its revocation list. Only if both checks pass, it sends its own head. So a stranger and a revoked device get no head and no certificate.
- Both nodes now know both heads. Two nodes without a proof are done. A node without a proof that meets a node with one is rejected, and the node with the proof shows no certificate.
- Equal heads: the dialer sends its certificate, the acceptor checks it and admits the dialer, and then the acceptor sends its own certificate. The key log is not sent: each node checks the certificate of the peer against its own log, which is the same log.
- The same `root_seq` and another tip: a conflict. Each node closes the connection with the error code 3 and shows no certificate.
- Another `root_seq`: the node with the longer log leads a catch-up. The section [Rotation spread](#rotation-spread) describes it.

A node checks a certificate that it receives in three steps. The bytes parse. The `NodeId` of the certificate is the key of the TLS peer. The certificate verifies with the key log of this node: the same person, the current `root_seq` and a valid signature of the current root key. A peer that sends no certificate is known only by its `NodeId`.

- Each side has 5 seconds for the whole hello.
- If the hello fails, the node closes the connection with the error code 1. A hello fails if it is late, if it is not well formed or if a certificate is not valid. The code 0 is a normal close. The code 3 is a conflict of key logs, and the code 4 ends a catch-up.
- The acceptor answers pings only after it admits the dialer. `Node::dial` returns only after both nodes admit each other.
- `Node::probe(nodes, limit)` finds out which nodes are online. For each node it connects, does the hello, sends one ping and closes the connection. It returns a `Probe` for each node, in the order of `nodes`: `ProbeStatus::Online` with the route and the time of the ping, or `ProbeStatus::Offline` with a fixed reason (`no answer`, `rejected`, `hello failed`, `not checked in time`). `ProbeStatus::explain` gives one sentence for a person, for example "Online, direct, 12 ms." or "Did not answer.". A node that is paused gives `ProbeStatus::Paused` in place of `Offline`: it could not check.
- A probe checks at most 8 nodes at once. Each node has 5 seconds, and `limit` is the time for all nodes together. If the route is still a relay after the first ping, the probe waits up to 1 second for a direct route and sends a second ping.
- A probe emits no events and opens no stream of the revocation sync or of the rotation bundle. It does not spread the revocation list. `net devices` uses it.
- A hello of a probe can end in a catch-up, as in `Node::dial`. The probe then connects one more time. So `net devices` on the root machine brings each device that is online up to date. Two more reasons exist for a device that is not online: `key log conflict` and `not re-issued`.
- A failed hello is `NetEvent::HelloFailed` on the side that sees it. The dialer also gets `Error::HelloFailed` from `dial`. The reason is a fixed text that holds nothing that the peer sent.

The access policy follows the proof of the node:

- A node with a proof admits the devices of its person and the devices of its friends. The head of the peer must name the `PersonId` of the node or of a friend, and the peer must then show a valid certificate. [ADR 0012](adr/0012-friends.md) gives the rules of a friend.
- In the hello with a friend, each side says which key log number and which revocation list version of the other person it holds. The dialer then sends the key log record with that number, the records after it, its certificate and its newer revocation list. The acceptor holds only the hash of that record. It checks the record against the hash, each later record against the one before it, and the certificate and the list with the key of the last record. Only then it sends its own.
- A node accepts only a certificate of the current root key of its own key log. A device that missed a rotation has another head, so it does not reach this check: it catches up first.
- A node without a proof is open and admits every peer.
- A node applies the policy to the head first and checks the certificate second. A peer that names another person is rejected with the code 2 before it shows a certificate. The `PersonId` in the event `PeerRejected` is then the one that the peer named, and the node did not check it.
- A node with a revocation list also rejects a peer whose `NodeId` is on the list. It checks this after the person. So a device of another person gets the reason of another person, also when the list names it.
- A node that rejects a peer closes the connection with the error code 2. The reason is "the peer has no device proof", "the peer is a device of another person", "the peer is a revoked device", or "the peer has an older key log and the rotation bundle has no certificate for it; if it is your device, pair it again".
- The acceptor sends its head only to a peer that names its person or a friend, and its certificate only after it admits the dialer. So it never shows its `PersonId`, its `root_seq` or its device name to a peer that it rejects. The acceptor checks the revocation list and puts the connection into its table in one step, before it sends its certificate. So it never sends its certificate to a device that its list revokes at that moment.
- A node that rejects a revoked peer hands it the revocation list first, if the peer named the same head of the key log and showed a valid certificate of its own `NodeId`. The node sends `0xff 0xff` in the place of the length of its certificate, then the list behind a u32 length. It waits at most 3 seconds for the peer to read it and then closes with the code 2. A dialer that rejects sends the two bytes first and then reads the certificate of the acceptor. [ADR 0006](adr/0006-revocation-list.md) gives the reasons.
- A node that gets a list in this way applies it as a list from a peer: it checks the list against its key log, stores it, emits `ThisDeviceRevoked` and stops.
- The node that rejects emits `NetEvent::PeerRejected`. A dialer that rejects the acceptor also gets `Error::PeerRejected` from `dial`. A dialer that the acceptor rejected gets `Error::RejectedByPeer` from `dial` and emits `NetEvent::RejectedByPeer`.

## Pairing

A new device joins a person on a connection with its own ALPN, `thenet/pair/0`. [ADR 0005](adr/0005-pairing.md) gives the reasons. A node accepts this ALPN only while it hosts an invite. The exchange uses one bidirectional stream, which the new device opens. Each side sends one message and closes its side. A new device that got its proof then confirms it on a second stream.

The request of the new device is the version `0x01`, the type `0x01`, the 32 bytes of the proof of the secret, one byte with the length of the name, and the name. The name is UTF-8, has at most 64 bytes and holds no control character. A request has at most 99 bytes.

The answer of the root machine is one of two messages:

- Issued: the version `0x01`, the type `0x02`, then the device proof of the root machine and the new device proof. Each proof comes behind a u32 length in big-endian and has at most 128 KiB. When the invite was of version 2, the relay part follows: the version `0x01`, the type `0x07`, then the relay list and the address records in the layout of service `0x06`, at most 9963 bytes. The new device stores its proof, then the list and the records, and then it confirms. With an invite of version 1 nothing follows the proofs.
- Refused: the version `0x01`, the type `0x03` and one byte with the reason. `0x01`: the machine hosts no invite. `0x02`: the proof of the secret is wrong, and the invite is cancelled. `0x03`: the person rejected the device. `0x04`: the invite ended before the person answered. `0x05`: the request is not well formed. `0x06`: the machine could not issue the certificate. `0x07`: the device is revoked. A device with an older version reads `0x07` as a reason that it does not know.

Nothing follows a message. A message that is not well formed fails the exchange.

The confirmation of the new device is the version `0x01` and the type `0x06`, on a stream in one direction that the new device opens after it stored its proof. The root machine waits 5 seconds for it. Only then does it call `record`, and only then does it emit `Paired`. Without the confirmation the pairing fails with `PairFailure::NotConfirmed` on the root machine. If `record` fails, the reason is `PairFailure::NotRecorded`: the device holds a valid certificate, and its next hello records it.

- The proof of the secret is `hash("thenet/pair-proof/v1", 0x01 ‖ secret ‖ NodeId of the new device ‖ NodeId of the root machine)`. The root machine compares it in constant time.
- The 6 digits are the first 8 bytes of `hash("thenet/pair-code/v1", secret ‖ NodeId of the new device ‖ NodeId of the root machine)` as a big-endian integer, modulo 1 000 000. Each side computes them alone.
- An invite ends when the root machine reads a complete request, with a good proof or a bad one. It also ends after 10 minutes, and when the `Hosting` is dropped. A connection that sends no request or a request that is not well formed does not end it.
- The root machine checks the proof that `issuer` made before it sends it: the proof verifies and names the new device, the person of the root machine, the role and the name that were asked.
- The new device checks both proofs: they verify, the proof of the root machine names the TLS peer, the new proof names the new device, and both name one `PersonId`.
- The root machine waits 5 seconds for the request. It waits for the person until the invite ends. The new device waits 5 seconds to send the request and 10 minutes and 5 seconds for the answer. After the answer, the root machine waits 5 seconds for the new device to close the connection.
- A refusal by the root machine is `Error::PairRefused` for the new device. Every other failure is `Error::PairFailed`.
- A device that comes after the invite ended reaches the root machine, and the TLS handshake fails because the machine does not accept the ALPN. The device gets `Error::PairFailed(PairFailure::NotWaiting)`. A root machine that the device cannot reach gives `PairFailure::NoConnection`.

The commands:

- `net pair invite` runs on the machine with the root keys. It asks for the passphrase and checks it before it prints anything. A machine without a device proof gets one first: the full role, and the host name as the name. A machine with a proof of another person is refused.
- The command prints the invite on stdout and nothing else there. It keeps the passphrase in memory until the invite ends, because `issuer` needs it. The core drops `issuer`, and the passphrase is erased with it.
- When a device asks, the command shows the short id of the device, the name and the 6 digits, and reads one line from standard input. `y` or `yes` approves. An empty line, `n`, `no` and the end of the input reject. Any other text is a new name, and the command asks one more time before it approves with that name. A new name that is not valid rejects.
- On a terminal, the command discards the lines that the person typed before the question. So a line that was typed too early does not approve a device.
- A thread reads standard input, not a blocking task of the runtime. So the command can end when the invite ends while the person thinks.
- With `--qr`, `net pair invite` also draws the invite as a QR code on stderr. The code holds the text without `-`: 92 bytes, version 6, error correction level M. An invite of version 2 with a relay gives a code of version 8 or 9, and the drawing is then 57 or 61 columns wide. The `qrcode` crate makes the matrix, and the CLI draws it: two rows of modules in each line of text, with a quiet zone of 4 modules. So the drawing has 49 columns and 25 lines. It uses no escape codes.
- The drawing is for a terminal with a dark background: the blocks are the light modules. `--qr-invert` draws the dark modules as blocks, for a terminal with a light background.
- The certificate of the new device gets the time of the moment when the root machine issues it. If the clock is before 1970 at that moment, it gets the time when the command started.
- `net pair join <INVITE>` runs on the new device. It reads the invite from the argument, or from standard input with `-`. It checks the invite and that the device has no proof before it binds a node. The name is `--name`, or the host name. It builds the node with `Locations::node_config_for_join`: with an invite that names a place, the node runs on own relays as a guest and the command does not need the public services.
- The command prints the 6 digits on stderr as two groups of three. After the answer it stores the proof next to the node key and prints the person, the device, the role, the name and the file on stderr, as `net device install` does. Its stdout stays empty.
- The host name is the first that gives text: the file `/etc/hostname`, the output of the `hostname` command, the variable `COMPUTERNAME`, the variable `HOSTNAME`. The command removes control characters and cuts the name to 64 bytes. The fallback is `root machine` for `net pair invite` and `new device` for `net pair join`.

## Services

After the hello, each side of a connection can open bidirectional streams, and each side accepts them. The first byte of a stream names its service:

| Byte | Service |
|---|---|
| `0x01` | Ping |
| `0x02` | Revocation sync |
| `0x03` | Rotation bundle |
| `0x04` | Recovery share |
| `0x05` | Request for a recovery share |
| `0x06` | Relay list and address records |
| `0x08` | Report of the reach of a relay |
| `0x0B` | Friends list |
| `0x0C` | Call |

- A node resets a stream with a service byte that it does not know, with the error code 2. The connection stays open, and the node emits no event.
- A node without a device proof knows only the ping. The call is for a device of a friend, the ping is for each admitted node, and each other service is for the devices of the same person: `audience` in `service.rs` decides.
- Each service names who may use it. The ping is for each peer that the hello admitted. The call (`0x0C`) is for friends only. Each other service is for own devices only, also the later ones (`0x06`, `0x08`, `0x0B`). A friend that opens one of them gets the same reset as for an unknown byte.
- A node waits at most 5 seconds for the service byte.
- A node of a version before the service byte cannot ping a node of this version.

## Rotation spread

After `net root rotate`, each device of the person catches up by itself. [ADR 0007](adr/0007-rotation.md) decides the rules.

### Catch-up in the hello

Two nodes of one person whose heads have another `root_seq` do not show each other their certificates as in a normal hello. The node with the longer log leads, and the other node is behind. The dialer or the acceptor can be the one that is behind.

| Step | Sender | Message | Limit |
|---|---|---|---|
| 1 | Leading node | The rotation records that the other node misses: a u8 count, then each record behind a u16 length | 16 records of at most 8 KiB each |
| 2 | Node behind | Ready: the one byte `0x01` | 1 byte |
| 3 | Leading node | `0x01` and the new certificate of the node behind, behind a u16 length. Or `0x00`: not re-issued | 8 KiB |

- Before step 1 the leading node checks that the tip in the head of the other node is the tip of its own log at that `root_seq`. If it is not, the logs diverge: a conflict, and the node closes the connection with the code 3.
- The node behind adds the records to its own log and verifies the result. The new log must have the `root_seq` and the tip of the head of the leading node. If it does not, the hello fails and nothing is stored. Only after this check does the node send the byte that says that it is ready. It sends no certificate, so it shows nothing about itself: the leading node knows only its `NodeId`, from the connection.
- The leading node reads the one byte. Another byte, or more bytes, is a hello that is not well formed. The leading node does not see a certificate of the other node. It knows the `NodeId` from the connection, and it rejected a `NodeId` on its revocation list before it sent its head. It looks for that `NodeId` in its rotation bundle, if the bundle belongs to its current log. The new root key signed each certificate of the bundle, and the bundle holds no device that was revoked at the rotation.
- The node behind verifies the new certificate with the new log. Then it stores the new proof in `NodeConfig::proof_file` with `DeviceProof::update`, removes a revocation list file that the old root key signed, and uses the new proof from that moment. If the file cannot be written, the node keeps the old proof and the hello fails.
- The node behind then closes the connection with the code 4. The leading node waits for that close. The whole exchange has the 5 seconds of the hello.
- The leading node never sends its own certificate. In the catch-up no ping, no sync and no other service runs, and the application gets no connection.
- After `0x00` the node behind stores nothing: a log without a certificate is no proof. `Node::dial` returns `Error::NotReissued`. The leading node emits `PeerRejected`. Its reason does not call the peer a device of the person: the head is a claim, and a node of a stranger that names the public head gets the same answer. The `PersonId` in that event is the one that the peer named.
- After a catch-up on either side, `Node::dial` connects one more time and returns the normal connection. If that hello ends in a catch-up again, `dial` returns `Error::HelloFailed`.
- A conflict gives `Error::KeyLogConflict` from `dial` and the event `KeyLogConflict` on both nodes.
- The revocation list that the node behind holds in memory stays in use as a set of revoked devices. The node does not offer it to its peers any more, because the old root key signed it: in the revocation sync such a node names the version 0. It takes the new list from a peer in the normal way.

### Rotation bundle

A device that caught up also takes the rotation bundle, so that it can lead a catch-up for another device. A phone that was off can catch up from the laptop when the root machine is off. The bundle holds the name and the role of each device, so it does not travel in the catch-up: only two devices that admitted each other in a normal hello exchange it.

The exchange uses one stream with the service byte `0x03`. It works as the revocation sync does. Each node sends the `root_seq` of its bundle as a u64, and 0 if it has none. The node with the higher number sends the bytes of its bundle.

- The whole exchange has a limit of 30 seconds. A bundle has at most the size of the file `rotation.bundle`.
- A node takes a bundle only if its key log is the key log of the node itself, and it verifies each certificate. A bundle of an older log is passed over. A bundle of another log is refused.
- A node opens the stream at two moments: the dialer opens it after the hello and after the revocation sync, and a node that took a bundle opens it on each of its other open connections.
- A node stores a bundle from a peer in `NodeConfig::bundle_file`. If the file cannot be written, the node does not keep the bundle.
- A node drops its bundle when it takes a newer proof: the bundle belongs to the older log then.
- A failed exchange ends only its stream, and the node emits `RotationSyncFailed`.

### Files

A node with a proof watches three files with one loop: the proof, the bundle and the revocation list. Every 2 seconds it reads the modification time and the size of each file, and it reads a file that changed.

- A proof in the file is taken if it is a valid proof of this node and its key log is the log of the node with more rotations. This is the rule of `DeviceProof::update`. The node emits `ProofUpdated`. It does not write the file again and removes no file.
- After the node took a newer proof, it reads the bundle and the list again, also if those files did not change. A bundle or a list of the new root key that came before the proof is taken then.
- So a `net listen` on the root machine takes the new proof, the new bundle and the new list of `net root rotate` without a new start. Without this, the node would keep the old head and no device would learn of the rotation from it.
- An invite that `net pair invite` hosts keeps the proof that the node had when the invite was made.

## Share delivery

In quorum mode each device of the person holds one share of the seed of the next root key. [ADR 0008](adr/0008-recovery.md) decides the rules. The modules are `share` (the message and its files) and `sync::shares` (the exchange).

The message, all integers in big-endian:

| Field | Bytes |
|---|---|
| Version, `0x01` | 1 |
| `PersonId` | 32 |
| `root_seq`, the number of the current root key | 4 |
| Number of the set | 4 |
| Threshold | 1 |
| `x`, the position of the share, 1 to 254 | 1 |
| `NodeId` of the device | 32 |
| Sealed `y` | 80 |
| Length of the signature | 2 |
| Signature of the current root key | as the length says |

- The fields before the sealed `y` are the header. The signature covers the header and the sealed `y`, with the context `thenet/share/v1`.
- The sealed `y` is an ephemeral Ed25519 public key (32 bytes), then the ciphertext of `y` (32 bytes) and the tag (16 bytes).
- To seal, the sender makes an ephemeral Ed25519 key. Both keys become X25519 keys as in libsodium: the secret key gives its clamped scalar, and the public key gives its Montgomery point. `ed25519-dalek` does both. The shared secret is the X25519 product. A shared secret of zeros is refused.
- The cipher key is SHA-256 over `frame("thenet/share-seal/v1", bytes)`. The bytes are the shared secret, the ephemeral public key and the node key of the device. The nonce is the first 24 bytes of SHA-256 over `frame("thenet/share-nonce/v1", bytes)` with the two public keys. Each seal has a new ephemeral key, so a key and a nonce are used one time.
- The cipher is XChaCha20-Poly1305, and the header is the associated data. So a sealed `y` does not open under another header.
- The seal is classical and not post-quantum. The [threat model](threat-model.md) says what follows.

The root machine:

- `recovery::create` gives the next key and the shares of the devices. `share::seal_pending` seals each share to its device, signs it with the current root key and writes it to `NodeConfig::pending_shares`, one file for each device. It consumes the shares, and they are wiped. It refuses a signer that is not the current key of the log. The log must commit to the key that `create` returns, so the log is made between the two calls. `RootStore` calls them in its quorum operations.
- After a good hello, in each direction, a node that has a file for the peer opens a stream with the service byte `0x04`. It sends the length of the message as a u16 and the message.
- The device answers one byte. `0x01`: it stored the share. `0x02`: it holds this set or a newer one. `0x00`: it refuses.
- After `0x01` or `0x02` the node removes the file, if the file still holds the same message, and emits `ShareDelivered`. After `0x00`, an unknown byte, or no answer in 5 seconds, the file stays and the node emits `ShareSyncFailed`. The node sends the share again at the next hello.
- A device that is offline gets its share when it connects. `node.probe` delivers no share.

The device:

- It reads at most 8 KiB. It refuses a message of another person, a message whose `root_seq` is not the `root_seq` of its key log, a signature that the current root key of its log did not make, a `NodeId` that is not its own, an `x` of 0 or 255, a threshold below 2, and a sealed `y` that its node key does not open.
- So a share that an old root key signed is refused, and so is one that a node key signed. A device of the person cannot replace the share of another device.
- A set is newer if its `root_seq` is higher, or if the `root_seq` is equal and the number of the set is higher. A newer set replaces the stored one. An equal or an older set changes nothing, and the device answers `0x02`.
- The device stores the message as it came in `NodeConfig::share_file`, and emits `ShareStored`. A node without that file refuses each share. The check and the write run off the async runtime.
- To use the share, a later task reads the file, verifies the message with the key log again and opens it with the node key.

## Phrase mode

[ADR 0008](adr/0008-recovery.md) decides the rules. The module is `root_store::phrase`.

- `RootStore::mode()` returns a `RootMode`: `Stored`, `Phrase` or `Quorum`. It reads `phrase.state` and `quorum.state`. A store with neither file is `Stored`, also if `next.key` is missing.
- `phrase.state` has 6 bytes: the version `0x01`, the derivation (`0x01` real, `0xF1` test), and the number of the root key as a u32 in big-endian. The number must be the number of the key log.
- `RootStore::init_with_phrase(passphrase, phrase)` makes a random current key and derives the next key from the phrase, the current public key and the number 1. It writes `phrase.state`, `current.key`, `key.log` and the inception record, in this order. It writes no `next.key`. `RootStore::init` still makes an identity with a stored next key.
- `RootStore::phrase_rotate(own, issued_at, passphrase, phrase)` derives the key for the number of the log plus 1 and checks it with `KeyLog::commits_to`. A phrase that does not give that key is `RecoveryMismatch`, and nothing changes. The passphrase must open the current key. Then the rotation runs as `rotate` does, and the key after it comes from the same phrase, the new current key and the next number.
- `RootStore::phrase_start(own, issued_at, passphrase, phrase)` is one rotation of an identity with a stored next key. It reveals that key and commits to the key of the phrase. The staged files of the rotation hold `phrase.state` and no `next.key`, and the step that commits the rotation removes the old `next.key`.
- `RootStore::rotate` in phrase mode returns `NextNotOnDevice`, and so does `export` of the next key.
- The derivation is a `Recipe` inside the core. The real one has 512 MiB and 8 passes. A debug build has a second one with 64 KiB and 2 passes, behind `RootStore::with_small_recovery`, which is hidden from the documentation and does not exist in a release build. Each state file records the recipe that made it. `RootStore::status` returns `TestIdentity` if a store with the real recipe finds the mark of the small one, so each method that checks the store refuses the directory.

The CLI:

- `net root init` asks for the passphrase, makes a phrase, prints it one time on standard output and asks the person to type the whole phrase again. Then it calls `init_with_phrase`. With `NET_RECOVERY_PHRASE` it uses that phrase, prints none and asks nothing. Without that variable and without a terminal it stops before it writes a file.
- `net root rotate` reads the mode. In phrase mode it asks for the passphrase and the phrase. A wrong phrase gives `this phrase does not match. Nothing was changed.`
- `net root phrase start` asks for the word `phrase` and the passphrase, makes and confirms a phrase as `init` does, and calls `phrase_start`. `--yes` skips the word and not the second typing.
- `net root quorum start` on an identity in phrase mode asks for the phrase of the identity and shows no new one.
- `net root export --next` in phrase mode or quorum mode says that no file holds the next key and names the backup.
- In a debug build the CLI opens the store with the small recipe if `NET_TEST_SMALL_RECOVERY` is `1`. The tests of the CLI set it.

## Recovery on a new machine

[ADR 0008](adr/0008-recovery.md) decides the rules. The modules are `pair` (the connection and the invite), `recover` (the kit) and `root_store::recover` (the plan and the commit).

The exchange runs on the pairing ALPN, `thenet/pair/0`, with its own messages:

- The request of the new machine is the version `0x01`, the type `0x04` and the 32 bytes of the proof of the secret. The proof is `hash("thenet/pair-proof/v1", 0x03 ‖ secret ‖ NodeId of the new machine ‖ NodeId of the helper)`.
- The answer is the kit, with the version `0x01` and the type `0x05`, or a refusal as in pairing.
- An invite has a purpose. A recovery request to a pairing invite, or a pairing request to a recovery invite, ends the invite with the refusal `0x05`. A node hosts one invite at a time, of either kind.
- The 6 digits are the digits of pairing: the hash of the secret and both node keys.
- The kit is three parts, each behind a u32 length: the device proof of the helper, its revocation list (length 0 if it has none) and its rotation bundle (length 0 if it has none). Then one byte: `0` for no share, or `1` followed by the number of the set (u32), the threshold, the position and the 80 bytes of the sealed share.
- The share is sealed to the node key of the new machine, as in the share delivery. The associated data are `0x03`, the number of the root key, the set, the threshold, the position, the `NodeId` of the helper and the session. The session is `hash("thenet/recover-session/v1", secret ‖ NodeId of the new machine ‖ NodeId of the helper)`.
- The helper gives its share only if `node.share` verifies with its key log, so only a share of the current root key.

The API:

- `node.host_recovery()` needs a device proof and returns a `RecoveryHosting`: `invite()`, `root_seq()` and `request()`. A `RecoveryRequest` has `peer()`, `code()`, `approve()` and `reject()`. Dropping it rejects. The node builds the kit after the approval, on a blocking thread.
- `node.recover(invite, on_code)` needs a node without a proof. It returns a `RecoveryKit` that is already checked: the proof verifies and names the helper, the list verifies with the log, the bundle is a prefix of the log, and the share opens. `Debug` of a kit shows no share.
- `RootStore::recovery_plan(kits, own, phrase)` writes nothing. It takes the longest log and returns `InvalidRecovery` if two logs conflict or the kits are of two persons. With a share of the root key of that log it combines the phrase and the shares. Without a share it derives the key from the phrase. `KeyLog::commits_to` confirms the key in both cases. The errors are `TooFewShares`, `RecoveryMismatch`, and `RecoveryWithoutShare` when no share came and the phrase does not match.
- The plan also runs Argon2id for the key after the restored one, so the commit needs no phrase. A `RecoveryPlan` gives `person_id()`, `root_seq()`, `mode()` and `candidates()`. `Debug` shows no key.
- `RootStore::recover(plan, keep, name, issued_at, passphrase)` commits. `keep` must name candidates. Each other candidate goes on the new revocation list, with the devices of the lists of the helpers. The new list has the highest version of those lists plus 1.
- The commit builds every file in the directory `<root>.recovering` and renames it to the root directory. `RootStore::status` removes a `<root>.recovering` that a crash left.

The CLI:

- `net device help-recover` refuses a device without a proof before it binds a node. It prints the invite on stdout and nothing else there. On stderr it prints the number of the root key and the advice to use the device that was used most recently. It shows the short id of the machine and the 6 digits, and `y` approves.
- `net root recover <INVITE>...` first checks that the machine has no identity and no proof, and that the invites parse. It builds one node from all the invites with `Locations::node_config_for_join`, so it reaches each helper through the place of its invite. Then it asks each helper in turn and prints the 6 digits for each. It asks for the phrase, or reads `NET_RECOVERY_PHRASE`.
- It prints the candidates and asks for the devices to drop, by name or short id, and then for one confirmation. Without a terminal it stops before it contacts a helper, unless `--keep-all` is given.
- It asks for a new passphrase last, commits, and installs `node.proof`, `node.bundle` and `node.revoked` of the machine. Its stdout stays empty.

## Protection status

[ADR 0008](adr/0008-recovery.md) decides the rules. The module is `root_store::status`. Everything that a person must know is typed data in the core. The CLI only prints it, and the desktop app shows the same data.

Each `RecoveryWarning` has one neutral sentence, its `Display`. The sentence says what is wrong and names the devices and the numbers. It names no command. The CLI adds a hint with a command, and the app adds its own action text. A `NamedDevice` prints as its name with the short key, or as the short key alone.

- `RootStore::recovery_status(own, now)` returns a `RecoveryStatus`. It reads no secret and writes nothing. `own` is the node of the machine, which holds no share. `now` is the time in seconds: the core reads no clock.
- `mode()` is the `RootMode`. `restores()` is a `Restores`: `Phrase`, `Quorum { threshold }` or `StoredNextKey`. `set()` is the number of the set of shares. `rotations_left()` counts down from 16. `phrase_checked_at()` is the time of the last check.
- `holders()` lists the devices of `quorum.state` as `ShareHolder` values: the `NamedDevice` (key, and the name from the registry), `delivered()` and `revoked()`. A share is delivered when its file is gone from `pending-shares`: the device confirmed it.
- `warnings()` lists `RecoveryWarning` values, the most severe first. `severity()` gives `Critical`, `Warning` or `Info`.

The warnings and their rules:

| Warning | Severity | Rule |
|---|---|---|
| `NotRestorable { have, need }` | Critical | Quorum mode. Fewer delivered shares on devices that are not revoked than the threshold less one |
| `NoRotationsLeft` | Critical | The key log holds 16 rotations |
| `ShareNotDelivered { device }` | Warning | The share of a device that is not revoked still waits |
| `NoShare { device }` | Warning | A device of the registry that is not revoked and not `own` is not in the quorum |
| `TooFewDevices { have, need }` | Warning | Fewer devices can get a share than a new set needs: 2, or the threshold less one if that is more |
| `RevokedHoldsShare { device }` | Warning | A revoked device is in the quorum and no share waits for it |
| `FewRotationsLeft { left }` | Warning | 1 to 3 rotations are left |
| `NextKeyStored` | Warning | Stored mode and `next.key` is on the machine |
| `PhraseNeverChecked` | Warning | Phrase mode or quorum mode, and no `phrase.checked` |
| `PhraseNotChecked { days }` | Info | The last check is 90 days ago or more |
| `DevicesAloneRestore { threshold }` | Info | As many devices have a delivered share as the threshold |

The check of the phrase:

- `RootStore::check_phrase(phrase, now)` is for phrase mode. It derives the key and compares it with the commitment of the key log. It needs no passphrase and no network. Another mode is `NotPhraseMode`.
- `RootStore::quorum_check_phrase(phrase, collected, now)` is for quorum mode. `collected` comes from `node.collect_shares`, as for a rotation, and must hold the shares of as many devices as the threshold less one. The phrase and the shares restore the key in memory, and the log confirms it.
- Both return `true` or `false`. A wrong phrase is `false` and not an error.
- `RecoveryPhrase::typed_by_person()` marks a phrase that a person typed now. Only a marked phrase sets the date. The CLI marks a phrase from the terminal and never a phrase from `NET_RECOVERY_PHRASE`.
- `phrase.checked` is 9 bytes: the version `0x01` and the time as a u64 in big-endian. A match of a marked phrase writes it. So do `init_with_phrase`, each rotation with a phrase, `quorum_renew` and `recover`, after they committed. These never fail because of the file: they replace it, and they ignore an error of the write.
- A damaged `phrase.checked` is `Error::InvalidCheckFile` for the status and for the two checks only.

The CLI:

- `net root status` does not create `node.key`. If the file is missing, it calls `recovery_status` with no node, and no device counts as this machine.
- `net root status` prints the status on stdout: the mode, what restores the key, each share, the rotations that are left, the date of the last check, and one line for each warning with its severity. The exit code is 0 also with warnings.
- `net root phrase check` prints `matches` and exits with 0, or prints `does not match` and exits with 1. In quorum mode it asks for the passphrase, shows the 6 digits and waits for the approval on a device.
- `net root show` prints the source of the next key by the mode: `on this device`, `not on this device`, `from the recovery phrase` or `in shares`.
- A machine with a root directory and without `node.proof` takes its proof from `root/rotation.bundle` when a command starts a node. This finishes a recovery that a crash stopped after the rename.

## Quorum operations

[ADR 0008](adr/0008-recovery.md) decides the rules. The modules are `quorum` (the state, the request and the answer), `sync::lend` (the exchange and the approval) and `root_store::quorum` (the operations).

The state is the file `quorum.state` in the root directory: version `0x01`, the number of the root key (u32), the number of the set (u32), the threshold, the count of devices (u16), and for each device its `NodeId` and its position. `RootStore::quorum()` returns it as a `QuorumState`. The devices are the devices of the registry that are not revoked, without the machine of the store. The positions are 1, 2, 3 and so on, in the order of the registry.

The request, all integers in big-endian:

| Field | Bytes |
|---|---|
| Version, `0x01` | 1 |
| `PersonId` | 32 |
| `root_seq` | 4 |
| Number of the set | 4 |
| Nonce, random | 32 |
| `NodeId` of the node that asks | 32 |
| Length of the signature | 2 |
| Signature of the current root key, context `thenet/share-request/v1` | as the length says |

- `RootStore::share_call(requester, passphrase)` makes the request with a new nonce, as a `ShareCall`. The digest of the request is SHA-256 over `frame("thenet/share-call/v1", request)`. `ShareCall::code()` gives 6 digits from the digest.
- `node.collect_shares(call, limit)` connects to each device of the call at the same time. On each connection it first sends the share that waits for that device, if one does. Then it opens a stream with the service byte `0x05` and sends the length of the request as a u16 and the request. It returns when as many devices as the threshold less one gave their share, and closes the other connections. With fewer, the error is `TooFewShares`.
- The device reads at most 8 KiB. It refuses a request of another person, of another `root_seq` than its key log, without the signature of the current root key of its log, or with another node in it than the node that sent it. It refuses if it holds no valid share. If it holds a share of another set, it answers `0x02` and the number of its set.
- Then the request goes to the person. `node.share_requests()` returns the stream of `ShareRequest` values, each with `peer()`, `code()`, `approve()` and `reject()`. Dropping a request rejects it. A node without a reader of that stream refuses at once. The node waits 2 minutes for the person. `approve()` returns `false` if the answer came after that time.
- At most one request waits for the person. The node refuses each other request in that time, with no question. After a rejection, a dropped request or an expired one, the node refuses each request of the same peer for 60 seconds, with no question. An approval starts no such time.
- After the approval the device answers `0x01`, the number of the set, the threshold, the position and the sealed `y`. The seal is the seal of the share delivery, to the node key of the node that asks. The associated data is `0x02`, the set, the threshold, the position, the `NodeId` of the device and the digest of the request. The device emits `ShareGiven`. Each other answer is `0x00`, and the device emits `ShareSyncFailed`.
- The node that asks opens the answer with its node key and with its own request. It checks the set, the threshold and the position against the call. So an answer for another request, from another device or for another position does not open.
- The shares come back as a `CollectedShares`. Its `Debug` shows only the devices. The shares are wiped when it is dropped.

The operations of `RootStore`:

- `quorum_start(own, issued_at, passphrase, phrase, threshold)` is one rotation. It reveals the stored next key. `recovery::create` makes the key after it from a random seed, with set 1 for the devices. The new log commits to that key. The staged files of the rotation hold `quorum.state` and the directory `pending-shares` with the sealed shares, and no `next.key`. The step that commits the rotation removes the old `next.key` and replaces `pending-shares`.
- `quorum_rotate(own, issued_at, passphrase, phrase, collected)` restores the next key from the phrase and the collected shares. `recover` checks it against the key log. The rest is the same rotation: a new seed, set 1, new certificates, the revocation list signed again.
- `share_call_without_phrase(requester, passphrase)` makes the request for a rotation without the phrase. Its `need` is the threshold, one more than for `share_call`. It counts the devices of the set that are not revoked and confirmed their share. With fewer than the threshold it returns `TooFewShares`, and no device is asked. The request on the wire is the same as for `share_call`.
- `quorum_rotate_lost_phrase(own, issued_at, passphrase, phrase, collected)` restores the next key from as many device shares as the threshold, without a share of a phrase. With fewer shares it returns `TooFewShares`. `recover` checks the key against the key log. The rest is the rotation of `quorum_rotate`, and `phrase` is the new phrase: it gives one share of the new set. The old phrase gives a share that fits no set of the new seed. In another mode it returns `NotQuorumMode`.
- `quorum_renew(own, passphrase, phrase, collected)` restores the seed in the same way and splits it again with the next number of the set, with the share of the phrase for that set as a given share. The current root key signs the new sealed shares. `quorum.state` and `pending-shares` are replaced in one step under the lock of a rotation. Nothing else changes.
- Each of the three needs at least two devices, and at least as many as the threshold less one. Otherwise the error is `TooFewDevices` and nothing changes.
- The collected shares must be of the set and of the root key of the store. A wrong phrase gives `RecoveryMismatch` or `SharesDoNotCombine`, and nothing changes.
- `RootStore::rotate` in quorum mode returns `NextNotOnDevice`, as before.
- `RootStore::revoke` removes the sealed share that waits for the revoked device.
- The derivation of the share of the phrase is slow: one Argon2id run for each operation. A caller in async code uses `spawn_blocking`.
- `quorum_start` on an identity in phrase mode takes the phrase of the identity. It reveals the key that the phrase gives, and the phrase stays the phrase of the quorum. The step that commits the rotation removes `phrase.state`.

The CLI:

- `net root quorum start [--threshold N]` checks the devices, asks for the word `quorum` and the passphrase, makes a phrase, prints it one time on standard output and asks the person to type it again. Then it calls `quorum_start`. `--yes` skips the word `quorum`. It does not skip the second typing of the phrase: that is the only check that the person wrote the phrase down. With `NET_RECOVERY_PHRASE`, the command uses that phrase, prints no phrase and asks for no second typing.
- `net root rotate` in quorum mode and `net root quorum renew` ask for the passphrase and the phrase, start a node, print the 6 digits and collect the shares. Then they call `quorum_rotate` or `quorum_renew`. The phrase comes from the terminal without echo, or from `NET_RECOVERY_PHRASE`.
- `net root rotate --lost-phrase` asks for the passphrase and calls `share_call_without_phrase` before it starts a node, so a wrong passphrase or too few delivered shares stop it before the network. Then it collects the shares, makes a new phrase as `net root quorum start` does, and calls `quorum_rotate_lost_phrase`. In phrase mode it prints that a lost phrase cannot be replaced, and changes nothing.
- After the change, each of the three starts a node again and dials each device of the set, for at most 30 seconds. It counts the `ShareDelivered` events. With fewer devices than the threshold less one, it prints a warning in capital letters that names the devices without a share, and it exits with the code 1. The change stays. The other devices get their shares from a `net listen` on the machine.
- `net listen` reads the requests. On a terminal it prints the node that asks and the 6 digits, and it gives the share only for `y` or `yes`. If the answer comes after the request expired, it prints `Too late: the request expired, nothing was given.` Without a terminal it rejects each request. `net dial` and `net devices` never give a share.
- `net device revoke` in quorum mode tells the person to run `net root rotate`.

## Ping

After the hello, a node can ping its peer:

- Each ping opens one bidirectional stream.
- The node sends the service byte `0x01` and 4 bytes, and closes its side of the stream.
- The other node sends the same bytes back.
- A request longer than 64 bytes is rejected.
- Each side waits at most 5 seconds for the other.

## Own relays

A person can run relays of their own. Two signed records say which relays belong to the person and where they are. A device that holds both runs on those relays and on nothing else.

- `RelayKey` is the public Ed25519 key of one relay. `RelaySecret` is the secret key, which stays on the relay machine. Neither is a node key or a root key. The text form of a relay key starts with `tnr_`.
- `RelayList` holds the relay keys of a person and a version. The current root key signs it with the tag `thenet/relay-list/v1`. It holds at most 8 keys, sorted. `verify(log)` checks a list from outside: the current root key of the log must have signed it. `verify_stored(log)` checks a list that the device already holds: a root key of the log signed it, also an older one.
- `AddressRecord` holds the addresses of one relay and a sequence number. The relay key signs it with the tag `thenet/relay-address/v1`. It holds 1 to 4 addresses. An address is an IP address with a port.
- The order of two lists is the number of the root key, then the version. A rotation signs the list again with the new root key and the same version.
- `OwnRelays` is what a device knows: the list and the newest record of each relay of the list. `take_list` and `take_record` are the only ways in, and they do the checks. A list that leaves a key out drops the record of that key. `is_usable` tells if the device holds a list and at least one record.
- `RelaySecret::load_or_create(path)` reads the relay key of a machine from `Locations::relay_key_file`, and makes the key and the file on first use. The file has mode `0600` and no passphrase. `RelaySecret::load` only reads.
- `RootStore::set_relays(keys, passphrase)` signs a new list with the next version, and `RootStore::relay_list` reads it. `RootStore::add_relay` and `RootStore::remove_relay` change the list by one key. A key that is already in the list is `Error::RelayAlreadyListed`, and a key that is not in it is `Error::RelayNotListed`. A rotation of the root key and a recovery on a new machine sign the list again.
- `Locations::relays_file` and `addresses_file` name the two files of a device. `own_relays` reads them, `import_relays` takes a list and records from files, and `seed_relays` copies the list of the root directory to the root machine. `catch_up` calls it and reports it in `CaughtUp::relays_replaced`.
- `Locations::keep_records` stores address records next to the node key. A recovery uses it: `RecoveryPlan::address_records` gives the records of the helpers.
- The layout of the bytes and the limits are in [ADR 0011](adr/0011-own-relay.md), point 3.

A node on own relays (`relay/net.rs`, `relay/tls.rs`, `sync/relays.rs`):

- The endpoint has an empty relay map, no lookup service and no port mapping. A relay URL is `https://` with an IP address and a port, so the node asks no name server.
- The TLS check pins the keys of the relay list. It takes the Ed25519 key from the certificate, ignores the name, refuses TLS 1.2, and lets rustls verify the TLS 1.3 handshake signature. It never accepts on a key match alone.
- For each relay key the node probes all addresses of the record at the same time, with a TLS handshake and no request. The first that answers is the active URL of that relay. The node probes again every 30 seconds, when its network changes and when the list or the records change.
- Each dial uses the node key of the peer with the active URLs of the dialling node: one URL for each relay key. A hook of iroh refuses a dial with any other relay URL. With no active URL a dial returns `Error::OwnRelayUnreachable`.
- When the node leaves a relay URL, it closes the connections that go through it. A new dial then uses the new URL.
- Service byte `0x06` carries the list and the records between two devices of one person, after the hello. A node that takes something new stores it in its files and offers it to its other connections. A running node also reads its files every 2 seconds.
- `node.own_relays()` gives what the node knows now.

A new device and a node on own relays (`invite.rs`, `pair.rs`, `relay/net.rs`):

- `host_invite` and `host_recovery` of a node on own relays give an invite of version 2. The relay part names the relay that the node is connected to, with the address that the node uses. The local part is the private IPv4 address of the interface that holds the default route, with the port of the node. `node.own_relay_ready()` waits for the first look at the relays, at most 15 seconds, and the command line and the app call it before they make an invite.
- With no relay that answers, the invite holds only the local address. With no private address too, the two calls return `Error::OwnRelayUnreachable`.
- `Locations::node_config_for_join(identity, discovery, invites)` builds the node of the new device. If an invite names a place, the node runs on own relays with `NodeConfig::places` and with no list of its own. `InvitePlaces` is opaque, and its `Debug` shows no secret.
- The node trusts the relay of an invite by the hash of its key, with the same TLS check. It sends the guest token of the invite to that relay: the hex text of `hash("thenet/relay-admit/v1", secret)`.
- `join` and `recover` dial the node key of the invite with the relay URL and the local address in one address. With a local address the node waits at most 3 seconds for the relay.
- If the new device holds no relay list with an address record after the answer, `join` still returns the proof, and the node emits `NetEvent::RelayListNotTaken` before `join` returns. `OwnRelays::NOT_TAKEN` is the sentence for the person. `net pair join` prints it with the command that brings the list. The app shows it in the state line until the app closes.
- `net relay key` prints the relay key of the machine. `net relay add <KEY>` and `net relay remove <KEY>` change the relay list on the root machine and copy it next to the node key.
- [ADR 0011](adr/0011-own-relay.md), point 3, has the layout of the invite and the limits.

The relay of a person (`relay/server.rs`, `relay/guests.rs`), behind the Cargo feature `relay`:

- `RelayServer::spawn(config)` starts `iroh-relay` in this process. `RelayServerConfig` holds the relay key, the address and the port to listen on, the root directory and the base name of the guest files. The default port is 7842, for TCP and for UDP.
- The TCP port serves TLS 1.3 with a self-signed certificate on the relay key. The UDP port serves QUIC address discovery. The plain HTTP listener of `iroh-relay` is bound to the loopback address, and there is no metrics port. The relay makes no connection of its own and no DNS query.
- The access check admits a node key of the registry that the revocation list does not hold. A task reads both every 2 seconds and disconnects each client that lost its place.
- `RelayServer::admit_guest(invite)` lets the device that holds the invite in for the life of the invite. Another process on the machine uses `Node::announce_invite(invite)`: it writes a file next to the node key and returns when the relay took it, or with `Error::RelayNotRunning` after 5 seconds. It writes the file under a staging name and renames it, so the relay never reads a file that is not complete. The relay does not take a staging file, and it removes one that is older than the life of an invite. `NodeConfig::own_relay` holds the key of the relay of the machine and the base name of these files, and `Locations::node_config` fills it when the machine has a relay key.
- `Locations::sign_relay_record(secret, addresses, now)` signs a new address record of the relay of the machine and stores it next to the node key.
- A node on own relays asks the relay for its outside UDP address, on the port of the address record.
- `net relay serve` runs the relay and the node of the machine. A build of `net` without the feature has no such command.

Two processes with one node key (`running.rs`):

- `NodeConfig::running_file` is the base name of the marker of a running node, and `Locations::running_file` gives it. A node writes `node.running.<process id>.<start time>` and holds a lock of the operating system on it.
- Every 2 seconds the node reads the markers. A marker that it can lock belongs to no process, and the node removes it. While another process holds a marker with a later start, the node is paused. A paused node on own relays leaves its relays.
- [ADR 0011](adr/0011-own-relay.md) says why, and names the later fix: one process for each machine.

The addresses and the reach of a relay (`relay/reach.rs`, `relay/publish.rs`, `sync/reach.rs`):

- `RelayServerConfig::locations` gives the relay the paths of its machine. `RelayServerConfig::addresses` holds the addresses of the person, and `RelayServerConfig::mapping` is a `PortMapping`: `Router` or `Off`.
- Every second the relay finds its addresses, signs a new address record through `Locations::sign_relay_record` when they changed, and writes its `RelayStatus`. `RelayServer::status` gives the status and `RelayServer::status_after` waits for the next one. `Locations::relay_status` reads the file in another process.
- `RelayReach` is the state: `NotReachable`, `NotTested` with its `AddressSource`, or `Confirmed`. `RelayReach::explain` gives the sentence.
- A device reports that it reached the relay from outside over the service byte `0x08`. `NodeConfig::own_relay` tells the node of the relay machine which reports to take. `RelayServer::ask_devices` dials the devices so that they report.
- `RelayServerConfig::admission` says how the relay learns its node keys. `Admission::Registry` reads the registry and the revocation list of the root directory. `Admission::Lists` reads the files that `Locations::import_relay_pack` stored: `RelayLists` gives the node keys of the `AdmittedList` that the revocation list does not hold. `RelayServerConfig::relay_only` builds the second kind. `Admission::Open` is the shared relay: it admits each node key up to `MAX_CLIENTS`, reads no list, and `RelayServerConfig::shared` builds it. [ADR 0011](adr/0011-own-relay.md) point 7a has its rules.
- `RootStore::relay_pack` makes the `RelayPack` for a relay machine, and `RootStore::admitted_list` gives the list that the store keeps. `relay/admitted.rs` holds the list and the pack, `relay/lists.rs` the files of the relay machine and the check of the key log.
- `relay/names.rs` gives an IPv6 relay address a name under `.invalid` for the URL that iroh gets, and the resolver that answers it from memory. It exists because of a defect of iroh-relay 1.5.0, and only for IPv6.
- `relay/reach.rs` finds the IPv6 address of the machine (`own_v6`, `stable_v6`) and adds the notes of a status (`RelayNote`) in `find_with`. `RelayServer::spawn` picks the listen address and checks which families the system serves.
- A confirmation ends after `RelayReach::CONFIRMED_FOR`. The publisher keeps the time of the report and takes no report that is older than its own start.
- A relay with `Admission::Lists` opens a control endpoint on the relay key (`relay/control.rs`). It also takes the reach report of a device (`Syncer::report_reach` in `sync/reach.rs`). A device tells it the guest of an invite through `Node::announce_invite`, and a node on the root machine brings it the pack of the root directory (`sync/packs.rs`). `RelayLists::take` is the one check of a pack, for the network and for a file, and it moves no list backward.
- A relay with `Admission::Lists` runs with no node. `RelayStatus::lists` holds its numbers, `RelayStatus::explain_reach` gives the sentence of its reach, and `RelayStatus::LISTS_LAG` says that the lists come from the machine with the root keys while it is online, or from a file.
- A test never uses `PortMapping::Router`. The tests of the core use a fake router, and each test process of the command line sets `NET_TEST_NO_PORT_MAPPING`.

## Revocation sync

Two devices of one person compare their revocation lists, and the device with the newer list gives it to the other. Only a node with a device proof takes part, so both nodes belong to the same person.

The exchange uses one stream with the service byte `0x02`. "Version" is the version of the list of the node as a u64, and 0 if the node has no list.

1. The node that opens the stream sends the service byte and its version.
2. The other node reads them and sends its version.
3. Each node now knows both versions. A node with the strictly higher version sends the canonical bytes of its list. Then each node closes its side of the stream.
4. Each node reads to the end of the stream. A node with the lower version expects a list of at most 41009 bytes, the largest list of [ADR 0006](adr/0006-revocation-list.md). The other node expects nothing.

Each node sends its version before it waits for anything, and the list depends only on the two versions. So the nodes never wait for each other. A node never sends its list to a peer with the same version or a higher one.

- The whole exchange has a limit of 5 seconds.
- A node opens the stream at two moments: the dialer opens it right after the hello, and a node that took a newer list opens it on each of its open connections, except the connection that the list came from.
- The node that receives a list handles it as in `Node::update_revocation_list`: it verifies the list with the key log of its own proof, takes it only if it is newer, closes its connections to the devices that the list revokes, and stops if the list names the node itself.
- A list that the node took is stored in `NodeConfig::revocation_file`, if the configuration has one, with `RevocationList::store`. This holds for a list from a peer and for a list from `update_revocation_list`. If the file cannot be written, the list stays in use and the node emits `RevocationSyncFailed`.
- A failed exchange ends only its stream. The node emits `RevocationSyncFailed` with one of these reasons: the peer did not answer in time, the peer closed the stream, the peer sent no list, the peer sent a list that the node did not ask for, the list is too large, not well formed, not valid, of another person, or not newer.
- An honest peer never sends a list that names the receiver: it rejects that device in the hello.

The node also watches the file of its list:

- Every 2 seconds the node reads the modification time and the size of the file. If they changed, it reads the file. The first look always reads the file.
- A valid list with a higher version is taken like a list from a peer, and the node emits `RevocationListUpdated` with `from: None`. The node does not write the file again.
- A list with the same version changes nothing and gives no event. The node writes this file itself after it took a list from a peer.
- A list with a lower version, a list that does not verify and a file that holds no list are ignored. The node emits one `RevocationSyncFailed` for each change of the file.
- If the file is missing, the node keeps the list that it has.
