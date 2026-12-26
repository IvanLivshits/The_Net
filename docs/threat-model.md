# Threat model, version 0

This page says what The Net protects today, what it does not protect, and what we plan. It describes the code on `main`. Each planned item names its task.

## What we protect

- The node that you dial owns the key that you dialed. You address a node only by its key. The TLS handshake of iroh fails if the other side does not hold that key.
- The two nodes encrypt the content of a connection. A relay forwards the content and cannot read it.
- The root keys control the identity of a person. The id of the person is the hash of the inception record, so other root keys give another id.
- A passphrase encrypts the root key files (Argon2id, then XChaCha20-Poly1305). Someone who reads `~/.thenet/root` cannot use the keys without the passphrase.

## Who we assume is hostile

- The network path between two nodes.
- The relays and the n0 lookup servers.
- A stranger who knows a `NodeId` or a `PersonId`.
- A thief who has the device.

## Known gaps today

Keys on the device:

- The passphrase is the only protection of the root key files. Someone who copies `~/.thenet/root` can guess passphrases offline. Argon2id with 64 MiB makes each guess slow, but it does not save a weak passphrase.
- Someone who has the device in their hands can reset it with `net device reset`. This is intended: the device then has a new key and no proof, and the certificate and the grants of the old key do not match it. The reset does not touch the root keys.
- `net device reset` removes the old node key, but it cannot wipe it. The old key can stay readable on the disk until the disk overwrites it. Someone who reads it there can act as the old device until the person revokes the old `NodeId`. So revoke the old key after a reset: the command prints the line to run.
- A node that runs during a reset keeps the old key until it stops.
- A machine that is given away with its root directory gives the root keys away. `net pair join --reset` refuses to run on such a machine. `net device reset` runs and prints a warning. Nothing stops a person who hands the machine over without either command.
- A root directory from an older version stays plain until you import its keys into a new directory or rotate the root key: `net root rotate` encrypts both new keys. `net root show` prints `encrypted: no` for it.
- `net root show` needs no passphrase. It reads the public key that an encrypted file names, and nothing protects that name until the key is decrypted. So `show` finds files that were mixed up, not files that were forged.
- The code uses the passphrase byte for byte, without Unicode normalization. Letters with diacritics, including й and ё, can arrive in two forms, so the same passphrase can fail on another system.
- `NET_ROOT_PASSPHRASE` gives the passphrase to scripts and tests. Other processes of the same user can read the environment.
- `node.key` is not encrypted. A thief who has the device can act as this node.
- A user who can write the directory of a key file can replace the file. The Net warns about such a directory at each start and does not refuse it.
- Only Unix limits the key files to their owner (modes `0600` and `0700`). On Windows the files keep the permissions of their directory. The CI runs the tests of the core, of the sound and of the command line on Windows; nothing limits the key files there.
- An identity from an older version has `next.key` next to `current.key`, and the same passphrase opens both. There a rotation does not protect against the theft of the device: the thief has both keys. `net root phrase start` or `net root quorum start` takes `next.key` off the machine ([ADR 0008](adr/0008-recovery.md)).
- In phrase mode the machine holds no next key. A thief of the machine with the passphrase has the current root key and cannot rotate. The person rotates with the phrase on that machine or on a copy of the root directory, and the thief is locked out. Without the root directory, `net root recover` restores the identity on a new machine with the phrase and a device.
- In phrase mode the phrase alone gives the next key to someone who has the key log, and the log is public. Whoever reads the phrase can rotate first.
- `net root init` and `net root phrase start` print the new phrase on standard output one time. A terminal that keeps a log, or a redirect to a file, keeps the phrase.
- A debug build with `NET_TEST_SMALL_RECOVERY=1` derives keys with weak parameters, for tests. A release build has no such code and refuses an identity that a test build made.
- `net root rotate` removes the old current key but does not wipe it. The key can stay readable on the disk until the disk overwrites it.
- The 17th rotation is not possible: the key log holds at most 16 ([ADR 0007](adr/0007-rotation.md)).
- A person who loses the device or forgets the passphrase, and has no backup, loses the identity.

Recovery, as [ADR 0008](adr/0008-recovery.md) decides it:

- The key log is public and commits to the next root key. With a next key that comes from a phrase, someone who has the log can guess phrases offline, and no server limits the guesses. The protection is the phrase itself and the cost of a guess: 7 generated words from 7776 are 90.5 bits, and each guess is one Argon2id run with 512 MiB and 8 passes, about 1.65 seconds of one desktop core. A phrase that a person chose would not have these bits, so the software never accepts one.
- The phrase is as strong as a root key. Someone who has the phrase and the key log controls the identity. A leaked phrase is changed only by a rotation, and its holder can rotate first: that is a conflict of key logs.
- In phrase mode the next key is not stored, so a person who loses the phrase cannot rotate and cannot recover.
- A person who lost all devices and has no backup that holds the key log cannot recover, also with the phrase: the phrase needs the current root public key and the number of the rotation from the log. Part 2 lifts this limit with a pointer in the DHT.
- In quorum mode, as many approved devices as the threshold control the identity without the phrase. This is a command: `net root rotate --lost-phrase` on the root machine collects that many shares, rotates and makes a new phrase. Whoever has the root machine with its passphrase and gets that many approvals replaces your phrase and locks you out. The phrase does not protect against this. Only your look at the 6 digits on each device does.
- In quorum mode with the threshold 2, two devices together restore the next key without the phrase. A thief of both gets the identity. Someone who has all shares but one can guess the phrase offline, at the cost above.
- A full set of older shares restores the next key until a rotation changes it. So a lost or revoked device that holds a share needs a rotation.

Theft of the root machine in quorum mode:

- The machine holds the current root key, encrypted with the passphrase, and no `next.key`. It holds no share of its own. So the thief does not have the next key, and a rotation by the person locks the thief out.
- The thief who also has the passphrase can sign requests for shares. A device gives its share only after the person approves on that device, with the 6 digits of the request on both screens. A person who approves a request that they did not start gives the thief a share. With the threshold 2, one such approval and the phrase, or two such approvals on two devices without the phrase, give the thief the next key. A device shows one question at a time, and after a rejection or an expired request it shows no question from the same node for 60 seconds. This slows a thief who repeats requests. It does not stop a person who approves without a look at the code.
- The phrase is required by honest software only. Software that the thief changed can combine the shares of devices at the threshold without the phrase. Only the approvals on the devices, with the code, stop it.
- The thief with the current root key can issue certificates and revoke devices until the person rotates. This is as before.
- After a rotation or a new set, the new shares exist only as encrypted messages on the root machine until the devices take them. The command delivers them at once, and it fails loudly if fewer devices than the threshold less one confirmed. If the machine is lost in that window, the identity cannot rotate or recover: the devices hold shares of an older key or of an older set. After the delivery, the phrase and those devices restore the key without the machine.
- A lost root machine is replaced with `net root recover` on a new machine. The section below gives its limits.
- `NET_RECOVERY_PHRASE` gives the phrase to scripts. Other processes of the same user can read the environment.

Recovery on a new machine (`net device help-recover` and `net root recover`):

- Someone who has the recovery phrase and one unlocked device of the person can recover the identity on a machine of their own. They run `net device help-recover` on the device and approve there. After the recovery they hold the root key, and they can revoke each device of the person. In quorum mode with the threshold 3 or more they need as many unlocked devices as the threshold less one.
- So the phrase and the devices do not belong in one place. A device with a screen lock and a phrase on paper in another place are two things to steal.
- Someone who has the phrase and no device can do nothing. No device admits their machine, and the helper gives the key log and its share only after an approval on the helper itself.
- Someone who has one unlocked device and no phrase gets the kit of that device: the key log, the names and roles of the devices, and one share. In quorum mode with the threshold 2 they can then guess the phrase offline, at the cost above. This is the same as the theft of a device with its share.
- The helper asks no passphrase, because a device has none. The screen lock of the device and the 6 digits are the protection. A person who approves a request that they did not start gives the kit away.
- The invite of a recovery is a secret for one use and 10 minutes. `net device help-recover` prints it on standard output. Someone who reads it and is faster than the person gets the question on the helper. The 6 digits then differ from the digits on the new machine of the person, and the person answers no.
- A recovery invite does not work as a pairing invite, and a pairing invite does not work for a recovery. A request of the wrong kind ends the invite.
- The share of the helper is encrypted to the node key of the new machine and bound to the invite. The encryption is classical, as in the delivery of shares.
- The old root machine, if a thief has it with the passphrase, still holds the old current key. After the recovery that key is old: a device that took its new certificate refuses each certificate and each list of the old key ([ADR 0007](adr/0007-rotation.md)). Until a device catches up, it still accepts the old key.
- The thief of the old machine can rotate first only with the phrase, or in quorum mode with approvals on the devices. If the thief and the person both rotate, the key logs conflict. The devices stop and report `KeyLogConflict`. This is the conflict case of ADR 0007, and it has no automatic answer.
- A helper that missed a rotation gives an old key log. A recovery from it makes a second branch, and the devices that know the later rotation refuse the new machine with a conflict. The software cannot see this from one helper. `net device help-recover` shows the number of the root key that the helper knows. Use the device that you used most recently. With several helpers the recovery uses the longest log and stops if two logs conflict.
- A helper that missed a revocation gives an old revocation list. The revoked device is then among the candidates. The recovery shows the candidates and asks which devices to drop, and each dropped device goes on the new list. With `--keep-all` nothing is asked, and such a device gets a new certificate. With several helpers the lists are joined.
- The rebuilt registry comes from the rotation bundles of the helpers. A device that joined after the last rotation is missing, unless it is a helper. It gets no certificate and pairs again.
- The machine that was lost is among the candidates. If the person does not drop it, it gets a new certificate in the bundle and can take it. Drop it.
- A recovery writes all files in a directory next to the root directory and commits them with one rename. A crash before the rename leaves no identity, and the phrase and the devices still restore it.
- An identity with a stored next key (`next.key`) is not recovered this way. It needs its two backup strings and `net root import`.

The status and the phrase check (`net root status` and `net root phrase check`):

- The status shows what the files of the root machine show. It reads no secret and needs no passphrase. Someone who can read the root directory learns from it nothing that the files do not already say: the mode, the names of the devices and the date of the last check.
- `root/phrase.checked` holds one time and nothing that depends on the phrase. An attacker who can write to the root directory can change the date or damage the file. A changed date hides or shows a reminder. A damaged file stops the status and the check with an error, and no other command.
- The date means that the person typed the phrase on that day. It does not mean that the person can still find it. A phrase from `NET_RECOVERY_PHRASE` sets no date.
- In quorum mode the check of the phrase gives the root machine the shares of devices for one operation, as a rotation does. Each device asks its person first. A person who approves a request that they did not start gives a share away.
- A share counts as delivered when its device confirmed it. The root machine cannot see if the device was reset, lost or restored from an old backup later. The warning "cannot be restored" then does not appear, and a recovery fails. Check the phrase in quorum mode from time to time: the check fails if the devices do not hold their shares.
- A revoked device counts as a holder of a share that works until the next rotation, also if it never took its share. The warning is then too strong and never too weak.
- The software cannot know where things are. You must judge this yourself: the phrase does not lie next to a device, as many devices as the threshold are not in one place, and the backup of a stored next key does not lie next to the machine.

Delivery of the shares to the devices:

- The root machine makes the shares in memory and encrypts each one to the node key of its device at once. It stores only the encrypted shares, in `root/pending-shares`, and removes each one when its device confirms that it stored the share. The root machine cannot open them with its own keys. So a thief of the root machine does not get the next key from these files today.
- The encryption is classical: the Ed25519 node key becomes an X25519 key, as in libsodium, and the share is encrypted with XChaCha20-Poly1305. It is not post-quantum, and the root key is.
- While shares wait, the root machine holds the encrypted shares of all devices, and together they reach the threshold. So someone who records or steals the waiting shares now, and breaks X25519 later, gets the next key. The same holds for someone who records all the shares on the network. The window ends with the confirmations: the root machine then removes the files. A rotation moves to a new key, and the old shares then restore only a key that is already revealed.
- A later seal that is hybrid, with ML-KEM next to X25519, closes this gap. It needs a new dependency and is future work ([ADR 0008](adr/0008-recovery.md)).
- A device stores its share in `node.share`, as the message came: encrypted to its own node key. The key lies in `node.key` on the same device. This protects against a leak of `node.share` alone, for example from a backup that leaves out the key. It does not protect against the theft of the device: the thief has both files and has the share. A share is one share, below the threshold.
- A device takes a share only if the current root key of its key log signed it for this device. So another device of the person, or a stranger, cannot replace the share of a device, and a share that an old root key signed is refused.
- A device that is stolen with its share, at the threshold 2, lets the thief guess the phrase offline at the cost above: the device share and a guessed phrase give a key that the public key log confirms or refutes.
- The backup string `tnk_` holds a key and not the key log. It exists only for an identity with a stored next key and no rotations. Every other identity has the backup file, which holds the log.
- The store needs hard links to save a root key, so `net root init` and `net root import` fail on FAT and exFAT.

Backup commands:

- A backup file (`net root export --out`) holds the current root key, and the next root key if the machine stores it. They are encrypted with the passphrase of the backup, with Argon2id and XChaCha20-Poly1305, as a key file is. A thief of the file must guess that passphrase, offline, at the cost of one Argon2id run for each guess. So the backup is as strong as its passphrase. A person who forgets the passphrase of the backup has no backup.
- The mode and the key log in a backup file are not encrypted. They are public data: they show the person id, the root public keys and the number of rotations. The encryption covers them, so a changed byte stops the import. The 32-byte check value only tells a damaged file from a wrong passphrase.
- In phrase mode the file holds no next key. Someone who opens it can sign with the current key until you rotate with the phrase.
- A backup file is not updated by a rotation. A file from before the last rotation restores a machine that is behind: it holds an older current key and the next key that the last rotation already revealed. A rotation on that machine signs a second record with a number that your key log already has. Your devices see two branches and report a key log conflict. `net root import --from` prints the number of the root key of the backup and asks you to confirm that no rotation came after it. The software cannot check this: the file does not know what happened later. Make a new backup after each rotation, and destroy the older ones.
- A backup file does not hold the registry of devices or the revocation list. After an import, a rotation gives no new certificate to the old devices, and the root machine no longer knows which devices were revoked. Pair the devices again.
- Quorum mode has no backup file: the file would give the identity without the approval of a device.
- `net root export` prints a secret in plain text, and a backup string has no passphrase. The process does not wipe its stdout and stdin buffers. A terminal shows the keys that you type into `net root import`, so use a pipe.

Network:

- A node without a device proof stays open. Any node that knows its `NodeId` can connect to it.
- A dialer shows its proof (`PersonId` and device name) to the node it dials, also when that node then rejects it.
- A node with a proof that rejects a peer shows that it has a proof. It does not show whose proof it is.
- While a node hosts an invite, any node that knows its `NodeId` can cancel the invite with one wrong request. The person then makes a new invite.
- The root machine writes a device into its registry after the device confirmed that it stored its proof. A device that takes the proof and does not confirm holds a valid certificate and is not in the registry. It comes into the registry at its next hello with the root machine. Before that, the person revokes it by its key.
- A person who approves a wrong device by mistake revokes it with `net device revoke` ([ADR 0006](adr/0006-revocation-list.md)). A node that has the list rejects the devices on it. The devices of the person pass the list on when they connect.
- A revoked device that still holds a valid certificate of the person gets the signed revocation list from a device that refuses it ([ADR 0006](adr/0006-revocation-list.md)). So it learns that it was revoked, and its person sees that on the device. The list shows it the node keys of all revoked devices of the person, the number of the root key and the version of the list. The list holds no names. Someone who holds a stolen device learns these keys, and learns that the person noticed the loss.
- No other peer gets the list in this way: a node hands it only after the peer showed a valid certificate of the same person and the same root key for its own key. A device that was revoked before a rotation of the root key gets a plain rejection. The node does not show its own certificate to a revoked device. The device still learned the proof of each device that it connected to before the revocation.
- The root machine does not look for a removed device. The desktop app dials it one time at the removal, and that dial shows the network address of the root machine to the removed device, as each earlier connection did.
- The file `<key name>.revoked` is public and signed. An attacker who can write to the directory of the node key can remove it or put an older list back. The node then accepts the devices that only the newer list revokes. A damaged list or a list of another person stops the node.
- The root machine issues no certificate to a revoked `NodeId`: `net device issue` refuses it, and an invite refuses it before the person is asked. The check of the list and the signature are two steps without a common lock. If a revocation and an issue run at the same time on the root machine, the issue checks the list again after it signed and before it returns the proof.
- The registry `root/devices.list` is local and not signed. An attacker who can write to the root directory can change the names in it, and the person then revokes a wrong device by its name. `net device revoke` with the full key does not use the registry. A damaged registry is an error and is never read as "no devices".
- The registry holds the name, the key, the role and the date of each device of the person. It never leaves the root machine.
- A revocation list only grows. A running node refuses a newer list that leaves out a device of its current list, also a list with a valid signature. So someone who has a root key of the person, for example an old one after a rotation, can revoke more devices but cannot bring a revoked device back on a running node. The person repairs a wrong revocation with a new pairing.
- `net root rotate` moves the person to the next root key ([ADR 0007](adr/0007-rotation.md)). After it, a device with a new proof accepts no certificate of the old key. So a thief of the old key can add no device there. Each other device catches up the next time it meets a device of the person that knows the rotation: it takes the new rotation records and its own new certificate. Until then, a device without its new proof still trusts the old key and accepts a device that the thief issues.
- In a catch-up the device that is behind shows nothing about itself beyond its `NodeId`. It sends its head and one byte, and no certificate, name or role.
- A node that knows the `PersonId` of a person can name it in a head. An acceptor of that person then answers with its head: the `root_seq` and the hash of the last record of the key log. Any node that names the `PersonId` and an older head gets the missing rotation records, which are public, and the refusal "the peer has an older key log and the rotation bundle has no certificate for it". It gets nothing else: no certificate, no name, no role and no rotation bundle. A thief of an old root key gets the same and no more. The device that refuses cannot tell such a node from a device of the person that has no new certificate, so `net listen` prints the same line for both.
- Two devices of a person whose key logs have different rotations with the same number stop: each closes the connection, takes nothing and reports `KeyLogConflict`. This means that somebody else holds a root key of the person. The devices cannot tell which branch is the right one. The person rotates again on their own branch, and resets and pairs again each device that took the other branch.
- Each device of a person holds the rotation bundle after it caught up, with the name and the role of each device. A device of the person could read these names before, when it connected to the other devices.
- A device that is not in the registry of the root machine gets no new certificate. The person pairs it again.
- The file `root/rotation.bundle` is public: it holds the key log and the certificates, with the name and the role of each device. An attacker who can write to the root directory can damage it. A damaged bundle is an error. The proofs in it are signed, so a changed proof does not verify.
- An attacker who can write to the root directory can hold the lock `root/rotation.lock` and so stop each command that opens the directory.
- A device that has not received the newest revocation list still accepts a revoked device. A device gets the list only when it connects to an own device that has it, or is connected to one at that moment. A device that is off, or that never meets such a device, does not know.
- A revoked device cannot stop the list: it is not admitted in the hello, and a list is taken only with a valid signature of the root key and a higher version. A device of the person that is not yet revoked can refuse to pass the list on. It cannot make another device take an older list.
- Each device of the person can make another device of the person read and verify one list of at most 41009 bytes for each stream that it opens.
- The file `root/revoked.list` is public and signed. An attacker who can write to the root directory can damage it or put an older list back. A damaged list is an error and is never read as "no device is revoked". An older list is not detected on the root machine itself.
- A node that has a direct connection to you sees your IP address.

The servers of n0 that a node uses today ([ADR 0011](adr/0011-own-relay.md)):

- A node uses these servers only after the person turned them on for that device: in the app, or with `net services on`. The choice is off at the start. The app and the command show a short form of this section before the person answers.
- With the choice off, a node has no relay, no lookup service and no port mapping. It sends nothing to a server of n0 and asks no name server for a node key. It also reaches no other device, on the internet or on the same local network, unless it runs on own relays. The rest of this section is about a node with the choice on.
- The choice is in the file `node.services`. It is not a secret. Someone who can write that file can turn the public servers on for the device, and that person can also read the node key next to it.
- Such a node uses the four public relays of n0 and the lookup service of n0 at `dns.iroh.link`. This is the default of iroh.
- A node keeps one connection to its home relay. That relay sees the IP address of the node, its `NodeId`, and the times when it is online. The node proves its key to the relay, so the relay knows that the `NodeId` is real.
- A relay sees the `NodeId` of the sender and of the receiver of each packet that it forwards, with the size and the time. So it sees which of your devices talk to each other, and when. It does not see the content, the `PersonId`, the name of a device or a certificate: these travel inside the encrypted connection.
- A node measures each of the four relays again and again, to pick the nearest one and to learn its own public address. So each of the four sees the public IP address and the UDP port of the node, also the relays that it does not use.
- After two nodes find a direct path, the content goes on that path. The path through the relay stays as a spare, and the connection of each node to its home relay stays.
- Each node publishes a record to the lookup service every 5 minutes: its `NodeId` and the address of its home relay, signed with the node key. The record holds no IP address. The service sees the IP address of the node that publishes.
- Anyone who knows a `NodeId` can ask the lookup service for that record. So anyone who knows your `NodeId` learns which relay your device uses.
- A node that dials a `NodeId` asks the lookup service for it, over HTTPS and over DNS. The service sees the IP address of the asker and the `NodeId` that it asks for. The DNS question goes through the resolver of your system and your provider, in plain text, so they see the `NodeId` too.
- The record names a relay that the other node chose, and your node connects to that relay. So a node that you dial by key can make your node show its IP address and its `NodeId` to a server of its choice.
- The flag `--relay` replaces only the relays. The node still publishes to the lookup service of n0 and asks it. So the flag works only while the choice is on.
- A relay or the lookup service can refuse to serve a node. Devices then do not find each other. They cannot read or change the content, and they cannot make a node accept a wrong key.
- An own relay with no lookup service removes these servers from the path. A device with a relay list and an address record runs this way, also when the choice is on. See "A node on own relays" below.

The records of own relays ([ADR 0011](adr/0011-own-relay.md)):

- A relay has an Ed25519 key of its own. It is never a node key and never a root key.
- The relay list says which relay keys belong to the person. The root key signs it, with the tag `thenet/relay-list/v1`. A device takes a list only with a valid signature of the current root key of its key log, and only if it replaces the stored list. So a thief of an old root key cannot give a device a list, and nobody can bring an old list back.
- The address record says where a relay is. The relay key signs it, with the tag `thenet/relay-address/v1`. A device takes a record only for a key of the relay list, and only with a higher sequence number. So nobody can point a device at an address with a key that the person did not list, and nobody can bring an old address back.
- A record holds IP addresses and no name. A device asks no name server for a relay.
- The relay key is on the relay machine without a passphrase, in the file `node.relay-key` with mode `0600`. Each program that runs as the same user can read it. A thief of that machine can sign a record with a false address and a high sequence number. The devices then try that address. The person removes the key with a new relay list. Each device that takes the list drops the record of the key and refuses each later record of it.
- A device that did not get the new list yet still holds the old one and the record of the removed key.
- A relay on a machine without the root keys, relay-only mode. The machine holds the relay key, the key log of the person, the relay list, the admitted list and the revocation list. It holds no root key, no node key and no device proof.
- A thief of that machine gains the relay key and the node keys of the admitted list. With the relay key the thief can sign a false address record, as said above, and can act as the relay: see who connects and when, see the size and the time of the traffic, drop it or delay it. The thief cannot read the traffic, which is encrypted between the devices. The node keys are public keys. Each relay that a device uses and each peer of a device already sees its key. New for the thief is the complete set: also the keys of devices that never used this relay. The list has no names and no roles. The registry, with the names, stays on the root machine.
- The thief cannot connect to a device of the person. A device accepts only a peer with a device proof of the same person, and the machine has none.
- A stale relay. The lists reach a relay-only machine from a node on the root machine, within seconds, or by a file. While no node runs on the root machine, the relay serves a revoked device until that machine is online again or the person imports a pack. The other devices refuse the revoked device themselves. The revoked device keeps its place on the relay: it can stay connected, and it can use the traffic limit of one client. The status of the relay shows the version and the date of each list.
- The control endpoint of such a relay. It uses the relay key and accepts only a node key of the admitted list that is not revoked. It takes three things: the hash of a guest token, a pack, and a report that the relay is reachable from outside.
- Each admitted device can send a false report of reach. The status of the relay then says "confirmed" for at most 24 hours. Nothing else follows from that state: no device trusts it, and no key or list depends on it.
- The name of an IPv6 relay address. A node gives iroh a name under `.invalid` for an IPv6 address of a relay, and answers that name itself, from memory. No DNS query leaves the machine for it. The resolver of the node answers no other name. The TLS check pins the relay key and does not use the name.
- Each admitted device can announce a guest, not only the root machine. Roles are not enforced yet. The damage is at most a denial of service on the 16 guest places of the relay for 10 minutes: an honest invite is then refused. A guest that such a device lets in gains a path through the relay and nothing more. It cannot pass the hello of a device without a proof. It cannot join the person: that needs the secret of an invite, and only the root machine that made the invite holds it.
- Each admitted device can send a pack, also an old one with a valid signature. The relay never moves a list backward, so an old pack cannot bring a revoked device back and cannot remove a device. A pack that the root key did not sign is refused.
- A thief of the relay machine sees, in addition, the hashes of the guest tokens. A hash is tagged and lives 10 minutes, and the token cannot be found from it.
- Someone who can write files on the relay machine cannot make it serve another person: a pack must continue the stored key log. Before the first import the machine trusts no one, and the first pack decides. So the first pack must come from the person.
- An old pack is refused, so a thief of an old copy cannot bring a revoked device back.
- The shared relay of the project ([ADR 0011](adr/0011-own-relay.md), point 7a). A build of the app can name one relay that serves the devices of each person. The person who runs that relay is another party for everyone else.
- That relay sees the IP address and the `NodeId` of each device that uses it, and the times when the device is online. It sees the `NodeId` of the sender and of the receiver of each packet that it forwards, with the size and the time. So it sees which devices talk to each other, also the devices of two friends, and how long a call lasts.
- It cannot read or hear the content: the two nodes encrypt it. It holds no key log, no relay list and no revocation list, and it gets no pack and no report of reach.
- It does not learn from a connection which person a device belongs to. A device that pairs or talks to a peer does not show its proof to the relay.
- It admits each node key, so anyone can use it, also a program that is not The Net. The limits are 256 node keys at a time and 128 KiB each second for one key. No limit exists for each IP address: a stranger can make new keys and fill the 256 places, and then no new device connects. A firewall on the relay machine is the only defence today.
- It can refuse to serve, or go down. The devices that use only this relay then open no new connection, also to the own devices of the person. They contact no other server by themselves.
- A thief of the relay key can sign a false address record. A device takes a record of this key only when it comes with a newer sequence number from a device of its own person or from a build. With the key and a false address the thief can act as the relay, and sees what the relay sees.
- The three values of a build are public. A build with false values makes its devices use the relay of someone else. The installer is not signed today, so the source of the installer decides.
- The app says this in two sentences of the core, next to the state line and in the step of the public relays. There is no new consent: a person who plants with such a build uses the relay.
- The device mode, not built yet. If the relay machine is also a paired device, a thief gains its device proof and its node key in addition. Roles are not enforced yet, so each device of the person accepts that identity until the person revokes it. What it reaches today:

| Service | What the thief gets or can do |
| --- | --- |
| hello | The proof of each peer, with its name and role, and the key log |
| `0x01` ping | Whether a device is online |
| `0x02` revocation list | Reads the list. Cannot forge one: the root key signs it |
| `0x03` rotation bundle | Reads the certificates of the devices: names and roles |
| `0x04` delivery of a share | Can send a share. A device takes only a share that the root key signed |
| `0x05` request for a share | Needs a request that verifies against the key log, and the approval of the person on the device that holds the share. The proof alone gives nothing |
| `0x06` relay list and records | Reads the addresses of the relays. Can spread a false record only with a relay key, which a stolen relay machine also has |
| `0x08` report of reach | Can tell the node of a relay machine that the relay is confirmed. The false state ends after 24 hours |
| `0x0B` friends list | Reads the friends of the person. The section on friends says what a stolen device with the full role can do to the list |

- The same thief sees the network addresses of the devices when a direct path is made, and reaches each service that a later part adds. It cannot issue or revoke a device, rotate the root key or read a share. For a rented machine the recommendation is relay-only.
- The port mapping. The relay asks the router of its network to open one TCP port and one UDP port. The requests go only to that router. After that, anyone on the internet can connect to the relay port. The relay admits only the node keys of the person and the guest of a live invite, after the TLS handshake. Not limited: the rate of handshakes from strangers.
- A program on the local network can answer the UPnP search in place of the router and give a false outside address. The relay then signs a record with that address. The devices try it, the TLS check on the relay key fails there, and they use the other addresses of the record. The cost is a relay that devices outside cannot reach, and a state that says "not tested".
- The report that a device reached the relay from outside comes only from a device of the same person, after the hello. A device of the person that lies can make the status say "confirmed". It gains nothing else: the status opens no access. A stranger cannot send the report.
- The address record now holds the local address of the relay machine. A reader of `node.addresses` on any device of the person learns it.
- The relay list and the address records are not secret. They hold the id of the person, the relay keys and the addresses of the relays. Anyone who reads `node.relays` and `node.addresses` learns where the relays of the person are.

A node on own relays ([ADR 0011](adr/0011-own-relay.md)):

- The node connects only to the addresses of its address records. It uses no relay of n0, no lookup service and no port mapping, and it asks no name server.
- The node trusts a relay by its key and not by its name. The TLS check accepts only a certificate with an Ed25519 key of the relay list, only TLS 1.3, and only if the handshake signature verifies with that key. So the node refuses a host that shows the certificate of a relay and does not hold its secret key. It also refuses a host at a listed address with another key.
- No certificate authority has a part in this check. A false certificate of an authority does not help an attacker.
- An own relay sees what a public relay sees: the IP address and the `NodeId` of each device, which devices talk, when, and how much. It does not see the content. The relay is a machine of the person.
- A peer cannot make the node connect to a relay of its choice. The node builds each address that it dials from its own records, and a hook refuses each other relay address.
- The probe of an address is a TLS handshake with no request. A host at that address learns the IP address of the device and that it looks for a relay. It learns no node key.
- A device of the person can give another device a list or a record only if the root key or the relay key signed it. A device of the person that is stolen cannot add a relay.
- Anyone who can stop the traffic to the relay stops the devices from reaching each other. They cannot read or change the content. The relay also tells each device its outside UDP address, so two devices can find a direct path, and then the relay carries only the first packets.
- A thief of a relay key who also controls an address of the record can serve as that relay until the person removes the key from the list. The thief sees what a relay sees.

An invite of a node on own relays ([ADR 0011](adr/0011-own-relay.md)):

- Such an invite also holds the hash of one relay key, one address of that relay and one local address of the machine that made it. Someone who reads the invite learns these addresses. The invite stays a secret for one use and 10 minutes.
- The new device trusts the relay by the first 16 bytes of a tagged hash of its key, for one pairing. The TLS check is the same as for a listed key: the key of the certificate must give that hash, and rustls verifies the handshake signature. To pass, an attacker must find a second key with the same 128 bits.
- The new device sends a guest token to that relay: a tagged hash of the secret of the invite. It never sends the secret, and nobody can compute the secret from the token. The token goes inside TLS, to the pinned relay only. It appears in no log, no error and no `Debug` form.
- Someone who read the invite can compute the token and take the place of the guest on the relay. They get no certificate: the 6 digits and the approval of the person protect it, as before.
- A joining device that is not on the network of the root machine sends packets to the private address of the invite on its own network. The node key check makes them harmless. A host at that address is not the root machine, so it cannot finish the handshake. It learns only that a device tried to connect.
- The local address of the invite is the private IPv4 address of the interface that holds the default route. A public address never goes into the local part.
- The relay list and the address records that the root machine sends at the end of a pairing pass the same checks as in the sync. A root machine cannot make the new device take a list that the root key did not sign.
- The relay of a person admits a node key only if the registry of the root directory holds it and the revocation list does not. A stranger who finds the port gets a TLS handshake and a refusal, and the relay forwards nothing for them. The relay does not limit the rate of new connections, so a stranger can keep it busy with handshakes.
- The relay learns that a device is revoked when it next reads the list: within about 2 seconds. Until then the revoked device stays connected to the relay. It still cannot talk to a device that holds the new list.
- The relay admits one unknown key for each live invite that it knows. Someone who read the invite can take that place before the new device does: the new device is then refused, and the person sees that the pairing failed. The guest gets no certificate. A guest can stay until the last live invite of that relay ends, which is at most 10 minutes after its own invite ended, and it can send packets only to the devices that are connected to that relay. Each of them refuses a peer without a certificate.
- On the relay machine, a command gives the relay a hash of the guest token in a file next to the node key, for less than a second. A reader of that file cannot act as the guest. Someone who can write next to the node key can already replace the keys.
- The relay key lies on the relay machine with no passphrase. A thief of the machine can serve as that relay, as said above.
- Two processes that use one node key on one machine: the relay delivers to the one that connected last, and the other is deaf. A node therefore marks that it runs, and an earlier node pauses and says so. The pause starts within 2 seconds. In that time the earlier process can still report that a device did not answer. A network file system without file locks breaks the mark.
- A root machine that is damaged or hostile can leave the relay list out of the answer of a pairing. The new device then has its proof and no list. It does not hide this: it raises an event, and the person reads that the device cannot reach the other devices yet.
- The list has no time limit. A device that never gets a newer list uses its list without end.

Friends ([ADR 0012](adr/0012-friends.md)):

- A friend is another person whose devices my devices accept. A friend gets an answer to a ping and can call, and gets no other service. Each service names who may use it, and a service that names nobody is for own devices only.
- What a friend learns from a hello with one of my devices: my `PersonId`, the records of my key log from the number that it holds, the certificate of that device with its name, its role and its `NodeId`, and my revocation list, which holds the `NodeId` of each device that I revoked. A friend also learns the IP address of the device, as each peer of a connection does, and with a ping that the device is online at that moment.
- A friend does not learn my list of friends, my other devices that it never met, my relay list or my address records. It gets no share, no bundle and no list of the sync between own devices.
- A friend cannot add a device to my person, cannot sign for me and cannot change my list of friends. Each entry of my list needs the signature of one of my devices with the full role.
- A removed friend is refused at the hello, with the same words as a stranger. It learns nothing new. It keeps what it learned before: my `PersonId`, my key log, the certificates and the `NodeId`s that it saw. It can still see that a device of mine is online if it can reach the device, because the TLS handshake of iroh answers before the hello refuses. A removal on my side does not remove me from the list of the other person.
- A stranger who knows a `NodeId` of mine and nothing else gets a TLS handshake and a refusal. It learns that the device is online. The device sends it no head, so it does not learn my `PersonId`.
- A stranger who knows a `NodeId` of mine and the `PersonId` of one of my friends can name that friend in its head. My device then answers with its own head: my `PersonId`, the number of my root key and the hash of my key log. It also says which key log number and which revocation list version of that friend it holds. So the stranger learns whose device it is and that the two persons are friends. It gets no certificate, no key log and no revocation list: the acceptor checks the certificate of the dialer before it sends its own. The same holds today for a stranger who knows my `PersonId`: the device answers with its head.
- The device that dials sends its certificate first. It dials only a `NodeId` of a device of the friend that it holds, and TLS proves that key. If the friend revoked that device and my device has not yet learned it, my device shows its certificate to the revoked device one time.
- An invite for a friend is a secret for one use and 10 minutes, as an invite for a device is. Someone who reads it can start the ceremony in place of my friend. Both persons then see digits that do not match what the friend sees, and nobody is added if they compare the digits as the screen asks. Someone who knows the `NodeId` of the inviting device can cancel an invite while it is live.
- The 6 digits protect the ceremony as they protect a pairing: an attacker who has the invite and sits in the middle passes with one chance in a million for each invite, and only if both persons confirm.
- An entry of the list is signed with the key of a device, which is Ed25519 only. The root key is the hybrid of Ed25519 and ML-DSA-65, and it signs the certificate of that device. So the chain from the root key to an entry has one link with no protection against a quantum computer. An attacker with such a computer can compute the secret key of one of my devices from its `NodeId` and sign entries of my list. This is accepted for two reasons. The same attacker can already act as that device in every connection, because the device key and the TLS session of iroh are classical too. And an entry gives little: the right to a ping, or a removal. A device takes an entry only in the sync between own devices, so the attacker must also pass as an own device, which the same computer allows. A hybrid device key is the fix for all of this together, and it is not planned in this task.
- One stolen device with the full role can damage the list of friends for good, as long as it is not revoked and reaches one of my other devices. Three ways:
  - It signs a removal of a friend with the highest version that exists. Nothing wins over that entry, so this person can never be my friend again under the same `PersonId`.
  - It signs an addition with the highest version. I can still remove that friend, and that removal is then final too.
  - It fills the list with 4096 friends that it makes up, or with 8192 records. A record never goes away, so I can add no friend after that. Its entries now reach each device of mine that it met, or that such a device met, with no check by the root machine.
- What I can do: revoke the stolen device. From then on my devices refuse it, and it can deliver no new entry. What I cannot do: take back an entry that it delivered before. The entry stays valid when a device that is not revoked holds it and passes it on, because friends must stay when a device is revoked. No command clears the list. The way out today is a new identity for me, or for the friend whose removal is final. A limit on the version does not help: the thief then spends the limit. A reset of the list that the root key signs is the real fix, and it is not built.
- The same stolen device can add a friend of the thief, with the ceremony or with entries that it signs alone. That friend gets the ping until I remove it.
- A device of mine holds for each friend the hash of the newest record of the key log of that friend, and not the key log. A device that got a friend from another device of mine holds that hash on trust. It checks it at the first hello with a device of the friend: the device shows its key log from the first record, and the hash of that record is the `PersonId`. Before that check a device of the friend gets nothing, not even an answer to a ping.
- So one stolen device with the full role cannot make my other devices accept someone else as a friend that exists. A false hash does not pass the check: someone who holds the key behind it cannot show a key log that starts with the first record of the friend.
- The same stolen device can make my other devices refuse a real friend. It names a hash with a higher number of the root key than the friend has. The real device of the friend then shows a key log that ends before that number, and my device refuses it. My device does not take the shorter log, because a rotation exists for the case that an old root key is stolen: someone with the old key can show an honest log up to that key. The person sees one sentence in the row of the friend. Removing the friend and adding them again settles it: a ceremony marks the record as checked, whatever was held before. A device that checked a friend itself never takes a hash from another device.
- The same stolen device can give my other devices revoked `NodeId`s of a friend that the friend never revoked. A device of mine refuses a device that they name, until it meets a device of the friend that they do not name. Then it holds only what the signed list of the friend says. If the stolen device named each device of the friend, the way out is again to remove the friend and add them again.
- What my devices do not take on trust: the version of the revocation list of a friend. Each device holds the version that it checked itself, so a stolen device cannot keep a real list of the friend out of my other devices.
- A device of mine remembers the `NodeId`s of the own devices that it met, in a file with no signature, and dials them after a change of the friends. Someone who can write that file can make the device dial another node. The hello then refuses a node that is not a device of mine, and the device shows such a node nothing but the head that each dial shows. The file tells someone who reads the disk which devices of mine this one met.
- A stolen device of mine with the full role can name up to 64 false `NodeId`s to each of my devices that it talks to. My devices then dial them after a change of the friends and when they start, and show them their certificate first. This is accepted. The hello refuses a node that is not a device of mine, and such a node gets nothing more. The certificate holds the `PersonId` and the name of the device, and each node that my device dials sees it already. A false key goes one step and no further, because a device names only the devices that it met itself. It leaves the file at the first hello that refuses it. A key that never answers stays, and costs one dial that fails for each change. False keys never push out a device that my device met itself.
- A change of the friends now starts dials between my devices with no action of mine: after a change, and one time when a node starts. With the public services, the relays and the lookup servers of n0 see these dials, as they see each other dial.
- A device with the limited role cannot add or remove a friend, so a stolen limited device can do none of this. My devices take nothing about a friend from it: no hash of a key log, no device and no revoked `NodeId`.
- The list of friends lies on each device in files for the owner only, not encrypted. Someone who reads the disk of one device learns who my friends are, with the names that I gave them.
- On real networks a ping of a friend works while both persons are on the same shared relay, or while both use the public services and neither has a relay of their own. Two persons with a relay of their own each do not reach each other. The shared relay sees that devices of the two persons talk; with the public services, the relays and the lookup servers of n0 see it.

Calls ([ADR 0013](adr/0013-calls.md)):

- A friend can call me. What a friend learns from a call that it did not learn from a ping: nothing about my address and nothing about my being online. A ping already shows both, and it shows the address of a direct path before I answer anything. A call shows one thing more: which of my devices have the app open, because only those ring.
- A friend can make my devices ring. What bounds it: a device holds one call at a time; a call rings for 45 seconds; after a call that I did not take, the same person cannot make that device ring for 10 seconds; and I can remove the friend. There is no way to refuse the calls of one friend and keep the friend.
- A friend hears nothing before I accept. My device gives its app no frame and opens no microphone before the accept, and the device of the caller does the same. Frames that a changed app of the caller sends while my device rings are dropped.
- A friend in a call can send datagrams as fast as its line allows. My device keeps at most 50 frames that the app did not read and drops the rest. A frame is 1000 bytes at most.
- The sound is encrypted from device to device, as each connection is. A relay in the path and each network on the way see the size and the time of each packet. With a codec that changes its bitrate, that shows when someone speaks. The app uses a constant bitrate: each frame of sound has the same size, in speech and in silence.
- The friend can record the call. Nothing can prevent that.
- A device of a friend that the friend revoked during a call loses the call when my device learns of the revocation, at most one second later. My device learns of it only from a hello with another device of that friend.
- A stolen device of mine with the full role can take the calls of my friends and call them in my name, until I revoke it. This is the same as for the ping.
- On real networks a call works where the ping of a friend works: on the same shared relay, or with the public services on both sides. The shared relay, or the relays and the lookup servers of n0, then see that devices of the two persons talk, and for how long. On a path through a relay, the relay carries the encrypted sound.

Cryptography:

- A new root key is the hybrid of Ed25519 and ML-DSA-65 ([ADR 0003](adr/0003-person-identity.md)). The ML-DSA part comes from the `ml-dsa` crate, which has no independent audit. A flaw in it alone forges nothing while Ed25519 holds, but then the hybrid gives no protection against a quantum computer.
- An identity from an older version keeps its Ed25519 root keys. `net root show` prints `ed25519` for it. Each rotation makes a hybrid next key, so the second `net root rotate` makes the current key a hybrid.
- Device keys and the TLS session of iroh use classical cryptography. rustls with the `ring` provider has no ML-KEM key exchange. Someone who records the traffic today could decrypt it later with a quantum computer.

## Out of scope

- Malware that runs as the same user.
- A compromised operating system.
- Physical attacks on memory.
