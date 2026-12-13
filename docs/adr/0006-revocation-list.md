# 0006: revocation list

## Context

A device certificate has no expiry ([ADR 0004](0004-device-certificate.md)), so a person needs another way to remove a device: a lost phone, or a device that the person approved by mistake. This record decides the statement that removes a device. Task 1.7.1 adds the type and its storage on the root machine. Task 1.7.2 checks it in the hello of a connection. Task 1.7.3 adds the commands and sends the list to the devices of the person.

## Decision

- A revocation list is a statement that a root key signs: these nodes are no longer devices of this person.
- One list holds all the revoked nodes of a person. It has a version, which starts at 1. Each revoked device gives a new list with the next version.
- A list replaces another list only if both name one person, its version is higher, and it holds every node of the other list. So an old list cannot bring a revoked device back, and a newer list cannot leave one out.
- A node refuses a newer list that leaves out a node of its current list, and the root machine never writes such a list. The reason is the rotation ([ADR 0007](0007-rotation.md)): a thief of an old root key could sign a list with a higher version and without a revoked device, for the devices that did not see the rotation yet. With this rule the thief can only add nodes. The person repairs that with a new pairing.
- The signed fields, in this order: format version (`0x01`), `PersonId` (32 bytes), `root_seq` (u32), list version (u64), a u16 count, then that many `NodeId` values of 32 bytes each. The signature comes after them, behind a u16 length.
- The `NodeId` values are sorted by their bytes, and no value comes twice. So one set of nodes has one encoding.
- `root_seq` tells which root key of the person signed the list, as in a certificate.
- The root key signs `frame("thenet/revocation/v1", bytes)`. The bytes are the canonical bytes of the list without the signature.
- The encoding has a fixed layout: big-endian integers, no serde format. Parsing is strict: a parser rejects an unknown format version, the list version 0, a count above the limit, nodes that are not sorted and unique, a wrong length and trailing bytes.
- A list holds at most 1024 nodes. A full list is about 36 KB, and a node never has to read more than that from a peer. A later format version can raise the limit.
- The verifier checks three things against the key log of the person: the `PersonId` of the list is the `PersonId` of the log, `root_seq` is `log.root_seq()`, and the signature verifies with `log.current()`. A higher `root_seq` is an unknown key, and a lower one is an outdated key.
- The list has no time. The core never reads the clock, and the version alone gives the order.
- The root machine keeps the list in `root/revoked.list`. It is the first file that changes after it was created.
- The root machine replaces the file in one step: it writes the new list to `revoked.list.tmp`, syncs it, and renames it over the old file. A crash leaves the old list or the new one.
- The temporary file is also a lock. It is created only if it does not exist, and the root machine reads the stored list after it created the file. So two revocations at one time cannot both write the same version and lose a device.
- If the temporary file exists, the revocation fails and changes nothing. Then another revocation runs, or an earlier one was interrupted. If none runs, the person removes the file by hand.
- A stored list that is damaged or does not verify is an error. It is never read as "no device is revoked", and it is never replaced.
- The root machine does not revoke itself. A person who wants that resets the machine (a later task).
- The root machine keeps no record of the certificates that it issued. So it revokes every `NodeId` that it is given, also one that never had a certificate.
- A node that refuses a revoked device of its own person hands it the signed list before it closes the connection (task 6.1.4). The device checks the list against its key log, stores it and stops, as with any list that names it. So a removed device can tell its person what happened.
- The node hands the list only inside the hello and only after the peer showed a valid certificate of the same key log for its own `NodeId`. A peer that names another head of the key log, shows no certificate or shows a wrong one gets a plain rejection, as before. The node does not show its own certificate to a revoked device.
- In the hello the node sends the two bytes `0xff 0xff` in the place of the length of its certificate, then the length of the list as a u32 and the list. A node that dials a revoked device sends the two bytes first, and the device answers with its certificate.
- Only the hello hands the list to a revoked device. No node looks for revoked devices to tell them. The one exception is the desktop app of the root machine: it dials the device one time when the person removes it ([ADR 0009](0009-desktop-app.md)).

## Consequences

- With a hybrid root key, a list with one node has 3455 bytes: 79 bytes of signed fields, 2 bytes of length and a signature of 3374 bytes. Each more node adds 32 bytes.
- The handed list shows a revoked device the `NodeId` of each revoked device of the person, the number of the root key and the version of the list. It holds no names and no roles. Only a holder of a certificate of the same person, for the current root key, gets it. Such a device knew its person and the devices that it met. It did not know the keys of the other revoked devices.
- After a rotation of the root key a revoked device has no certificate for the new key, so it gets a plain rejection and no list.
- A node checks the list in the hello, after the proof and the person of the peer. A node that takes a newer list closes its open connections to the devices that the list revokes. A node that its own list names stops.
- A device that has not received the newest list still accepts a revoked device. The devices of a person pass the list on: when two of them connect, the one with the higher version gives its list to the other, and a device that takes a newer list offers it on its open connections. Until a device meets a device that has the newest list, it does not know.
- Revocation does not end. A list only grows, and a node cannot leave it. A device that comes back gets a new key and a new certificate.
- A person can revoke at most 1024 devices with this format version.
- To revoke a device by its name, the root machine must remember what it issued. Task 1.7.3 adds that record: the file `root/devices.list`. It is local and not signed, because only the root machine reads it.
- A revoked `NodeId` gets no certificate again. The root machine refuses it when it issues a certificate and when the device uses an invite.
- After rotation, `root_seq` names the new root key, and the new key signs the list again (1.9.3). A node accepts only a list with the current `root_seq` of its own log ([ADR 0007](0007-rotation.md)).
- A quantum attacker cannot forge a list or remove a node from it, because the root key is hybrid.
