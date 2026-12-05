# Threat model, version 0

This page says what The Net protects today, what it does not protect, and what we plan. It describes the code on `main`. Each planned item names its task.

## What we protect

- The node that you dial owns the key that you dialed. You address a node only by its key. The TLS handshake of iroh fails if the other side does not hold that key.
- The two nodes encrypt the content of a connection. A relay forwards the content and cannot read it.
- The root keys control the identity of a person. The id of the person is the hash of the inception record, so other root keys give another id.

## Who we assume is hostile

- The network path between two nodes.
- The relays and the n0 lookup servers.
- A stranger who knows a `NodeId` or a `PersonId`.
- A thief who has the device.

## Known gaps today

Keys on the device:

- The root key files are not encrypted. Anyone who can read `~/.thenet/root` controls the identity. Planned: encryption with a passphrase (1.2.11).
- `node.key` is not encrypted. A thief who has the device can act as this node.
- Only Unix limits the key files to their owner (modes `0600` and `0700`). On Windows the files keep the permissions of their directory. Windows: not tested.
- `next.key` lies next to `current.key`, so pre-rotation does not protect against the theft of the device yet. Planned: the next key comes from a phrase or from shares (1.4.x).
- There is no rotation. The person cannot replace a stolen root key. Planned: 1.9.x.
- A person who loses the device and has no backup loses the identity.
- The store needs hard links to save a root key, so `net root init` and `net root import` fail on FAT and exFAT.

Backup commands:

- `net root export` prints a secret in plain text. The process does not wipe its stdout and stdin buffers. A terminal shows the keys that you type into `net root import`, so use a pipe.
- `net root export` checks the store and then reads the key file again. A local process that replaces the file between the two reads can make the command export a key that was not checked.

Network:

- A `PersonId` is not bound to nodes. A root key proves nothing on the network yet. Planned: device certificates (1.3.x).
- Any node that knows your `NodeId` can connect to you. Planned: a node accepts only the devices of its person (1.5.2).
- The relays and the n0 lookup servers see which `NodeId` connects to which, when, and from which IP address. They do not see the content. A node that has a direct connection to you sees your IP address.

Cryptography:

- A root key is an Ed25519 key only. Planned: the hybrid of Ed25519 and ML-DSA-65 (1.2.12, [ADR 0003](adr/0003-person-identity.md)).
- Device keys and the TLS session of iroh use classical cryptography. rustls with the `ring` provider has no ML-KEM key exchange. Someone who records the traffic today could decrypt it later with a quantum computer.

## Out of scope

- Malware that runs as the same user.
- A compromised operating system.
- Physical attacks on memory.
