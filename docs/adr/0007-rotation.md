# 0007: rotation of the root key

## Context

A person has a current root key and a commitment to the next one ([ADR 0003](0003-person-identity.md)). This record decides how the person moves to the next key. Task 1.9.1 adds the types `RotationRecord` and `KeyLog`. Task 1.9.2 puts the key log in place of the inception record in every check. Task 1.9.3 is the rotation on the root machine. Task 1.9.4 is the exchange of logs in the hello. The rule for all of it: daily use does not get harder. The cost falls on the rare events, rotation and recovery.

## Decision

- The key log of a person is the inception record and then the rotation records in order. The current root key is the key that the last rotation revealed, or the key of the inception record. `root_seq` is the number of rotations. The `PersonId` is the hash of the inception record and never changes.
- A rotation record holds, in this order: format version (`0x01`), `PersonId` (32 bytes), `seq` (u32, starts at 1), the hash of the record before it (32 bytes), the revealed key behind a u16 length, the digest id (`0x01`) and the commitment to the new next key (32 bytes). The signature comes after them, behind a u16 length.
- The revealed key signs `frame("thenet/rotation/v1", bytes)`. The bytes are the record without the signature. The old current key does not sign: a rotation is how a person leaves a key that is stolen or lost.
- The hash of the record before is SHA-256 with the tag `thenet/rotation-prev/v1` over all canonical bytes of that record. For `seq` 1 that record is the inception record. The commitment to the next key is the same hash as in the inception record.
- A log is valid if each record names the person of the log, has the `seq` that follows, names the hash of the record before it, reveals the key that the record before it committed to, commits to another key than the one it reveals, and has a valid signature of the revealed key. Parsing is strict, and a `KeyLog` exists only verified.
- The revealed key has the algorithm that was committed to. The new next key can have another one. So an identity with Ed25519 keys has a hybrid current key after two rotations.
- After a rotation, a node accepts only certificates and revocation lists with the current `root_seq` of its own log. A stolen old root key could go on issuing devices if old numbers stayed valid.
- The root machine issues new certificates for each device in its registry that is not revoked, with the same role and name, and signs the revocation list again with the new key (1.9.3). A device that got its proof before the registry existed (before 1.7.3) gets no new certificate. The person pairs it again.
- The longer valid log wins, as a newer revocation list does. It travels with a bundle of the new certificates, and each device takes its own (1.9.4).
- The hello starts with the heads of the logs. A head is the `PersonId`, `root_seq` and the hash of the last record. The dialer sends its head first. The acceptor compares the `PersonId`. For another person it refuses and sends no head: an acceptor never shows its `PersonId` or its `root_seq` to a stranger. Only for its own person does the acceptor answer with its head.
- Equal heads: the hello goes on as today. Two devices that both missed a rotation have equal heads, so they still see each other.
- One log is longer: the device with the longer log sends the log and not its certificate. The other device checks that the log continues its own, and then sends its old certificate. That certificate must verify with the key of its own `root_seq` in the log, and the device must not be revoked. The connection is then in the catch-up state.
- In the catch-up state the device that is behind can get two things: the log, and its own new certificate if the bundle has one. It gets no ping, no revocation sync and no other service, and the application does not see it as a connected peer. The connection closes after the transfer or after 5 seconds. The device never gets the certificate, the name or the role of the other device. A thief of an old root key can issue an old certificate for a node of their own. That node gets the log, which is public, and nothing more.
- Two valid records with one `seq` are a conflict: the next key leaked. A node that sees a conflict keeps its own log, takes neither record, closes the connection and reports the conflict loudly.
- The two branches of a conflict cannot be told apart, because one key signed both. The person rotates again at once on their own branch: the attacker does not know the next key of that branch. The devices on that branch take the longer log. The person resets each device that took the other branch and pairs it again.
- Recovery is a rotation on a new machine, with the next key from a backup, a phrase or shares (1.4.x). It needs the key log: from a device of the person, or from a backup, which therefore holds the log.

## Consequences

- A hybrid rotation record has 5465 bytes: 2089 bytes of signed fields, 2 bytes of length and a signature of 3374 bytes. With Ed25519 keys it has 204 bytes.
- The hello gets one more message in each direction. The person does nothing more than today.
- The proof of a device holds the key log in place of the inception record ([ADR 0004](0004-device-certificate.md)). Each rotation adds 5467 bytes to it: the record and its length. Until task 1.9.4 the hello carries the full log.
- The encoded form of a log holds at most 16 rotations, and a proof has at most 128 KiB. A proof with a full hybrid log has about 93 KB. The 17th rotation needs a new format. One way for later: a checkpoint that the current key signs replaces the older part of the log.
- A device that missed a rotation still trusts the old key. A thief of that key can sign a revocation list with a higher version for such a device. A list only grows ([ADR 0006](0006-revocation-list.md)), so the thief can revoke more devices there but can bring none back. The person repairs it when the device takes the new log, or pairs it again.
- A device that is off for a long time catches up from any device of the person that has the newer log.
- The key log holds no secrets. Requirement for 2.1.x: recovery with only the phrase and the `PersonId` works when no device of the person is left. So the log must be reachable from outside. Part 2 decides the mechanism, for example a small blinded pointer in the DHT and the log itself on the relay of the person or on devices of friends, encrypted with a key that comes from the `PersonId`. A value in the Mainline DHT is too small for the log.
- While `next.key` lies next to `current.key`, a rotation protects against a lost key only, and not against a stolen device: the thief has both keys. See the [threat model](../threat-model.md).
