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
- A root directory from an older version stays plain until you import its keys into a new directory. `net root show` prints `encrypted: no` for it.
- `net root show` needs no passphrase. It reads the public key that an encrypted file names, and nothing protects that name until the key is decrypted. So `show` finds files that were mixed up, not files that were forged.
- The code uses the passphrase byte for byte, without Unicode normalization. Letters with diacritics, including й and ё, can arrive in two forms, so the same passphrase can fail on another system.
- `NET_ROOT_PASSPHRASE` gives the passphrase to scripts and tests. Other processes of the same user can read the environment.
- `node.key` is not encrypted. A thief who has the device can act as this node.
- Only Unix limits the key files to their owner (modes `0600` and `0700`). On Windows the files keep the permissions of their directory. Windows: not tested.
- `next.key` lies next to `current.key` and the same passphrase opens both, so pre-rotation does not protect against the theft of the device yet. Planned: the next key comes from a phrase or from shares (1.4.x).
- There is no rotation. The person cannot replace a stolen root key. Planned: 1.9.x.
- A person who loses the device or forgets the passphrase, and has no backup, loses the identity.
- The store needs hard links to save a root key, so `net root init` and `net root import` fail on FAT and exFAT.

Backup commands:

- `net root export` prints a secret in plain text, and a backup string has no passphrase. The process does not wipe its stdout and stdin buffers. A terminal shows the keys that you type into `net root import`, so use a pipe.

Network:

- A node without a device proof stays open. Any node that knows its `NodeId` can connect to it.
- A dialer shows its proof (`PersonId` and device name) to the node it dials, also when that node then rejects it.
- A node with a proof that rejects a peer shows that it has a proof. It does not show whose proof it is.
- While a node hosts an invite, any node that knows its `NodeId` can cancel the invite with one wrong request. The person then makes a new invite.
- A person who approves a wrong device by mistake cannot take the certificate back with a command yet. The root machine can sign a revocation list ([ADR 0006](adr/0006-revocation-list.md)), and a node that has the list rejects the devices on it. But no command makes the list or sends it to the devices (1.7.3): the person copies the file by hand.
- A revoked device learns that the peer rejected it. It cannot tell if the reason is the revocation or another person. It still learned the proof of each device that it connected to before the revocation.
- The file `<key name>.revoked` is public and signed. An attacker who can write to the directory of the node key can remove it or put an older list back. The node then accepts the devices that only the newer list revokes. A damaged list or a list of another person stops the node.
- The root machine still issues a certificate to a revoked `NodeId`, through `net device issue` and through pairing. The device stays revoked, because the list names the `NodeId`. Planned: both refuse a revoked `NodeId` (1.7.3).
- A device that has not received the newest revocation list still accepts a revoked device. Planned: the devices of a person pass the list on (1.7.3).
- The file `root/revoked.list` is public and signed. An attacker who can write to the root directory can damage it or put an older list back. A damaged list is an error and is never read as "no device is revoked". An older list is not detected on the root machine itself.
- The relays and the n0 lookup servers see which `NodeId` connects to which, when, and from which IP address. They do not see the content. A node that has a direct connection to you sees your IP address.

Cryptography:

- A new root key is the hybrid of Ed25519 and ML-DSA-65 ([ADR 0003](adr/0003-person-identity.md)). The ML-DSA part comes from the `ml-dsa` crate, which has no independent audit. A flaw in it alone forges nothing while Ed25519 holds, but then the hybrid gives no protection against a quantum computer.
- An identity from an older version keeps its Ed25519 root keys. `net root show` prints `ed25519` for it. Planned: rotation moves it to the hybrid (1.9.x).
- Device keys and the TLS session of iroh use classical cryptography. rustls with the `ring` provider has no ML-KEM key exchange. Someone who records the traffic today could decrypt it later with a quantum computer.

## Out of scope

- Malware that runs as the same user.
- A compromised operating system.
- Physical attacks on memory.
