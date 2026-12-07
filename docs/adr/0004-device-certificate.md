# 0004: device certificate

## Context

A `PersonId` is not bound to nodes, so a root key proves nothing on the network yet. A person needs a way to say that a device is theirs. This record decides the format of that statement. The code comes in tasks 1.3.2 to 1.3.5. The protocol that sends a certificate is task 1.5.1.

## Decision

- A device certificate is a statement that a root key signs: this node is a device of this person.
- The signed fields, in this order: version (`0x01`), `PersonId` (32 bytes), `root_seq` (u32), the `NodeId` of the device (32 bytes, the Ed25519 key that iroh uses), role, name, `issued_at` (u64). The signature comes after them, behind a u16 length.
- `root_seq` tells which root key of the person signed the certificate. 0 is the key in the inception record, and version 1 accepts only 0. After rotation the verifier holds a chain of root keys, and this field names the key without a change of format.
- The certificate holds the `PersonId`, not the root key. The verifier also gets the inception record. It checks that `record.person_id()` is the `PersonId` of the certificate. Then it verifies the signature with `record.current()`. So the proof that a device shows is the inception record and the certificate.
- The proof travels as a `DeviceProof`: a version (`0x01`), then the inception record and the certificate, each behind a u16 length. Its text form is `tnd_` followed by base64url without padding.
- The verifier checks that the `NodeId` of the certificate is the key of the TLS peer.
- The verifier trusts a `PersonId` it already knows (its own, from its own certificate). It never learns which `PersonId` to trust from the connection itself.
- The role is a tag: `0x01` is full and `0x02` is limited. A u16 count of allowed actions follows `0x02`. Version 1 defines no actions, so the count must be 0.
- Only the root key issues certificates. A full device does not issue them in this version.
- The name is UTF-8 and has at most 64 bytes. It can be empty. It is shown to people only and is never used for a decision. A parser rejects a name that has a control character (Unicode category Cc), so every reader of a certificate is safe from terminal escape sequences.
- `issued_at` is the time in seconds since the Unix epoch. It is for ordering and display.
- Version 1 has no expiry. Devices have unreliable clocks, and an expired certificate would lock out a car or a server with a dead clock. Revocation removes a device: see [ADR 0006](0006-revocation-list.md).
- The root key signs `frame("thenet/device-cert/v1", bytes)`. The bytes are the canonical bytes of the certificate without the signature. The certificate stores the signature as the canonical bytes of a `RootSignature`, which carry the algorithm id.
- The encoding has a fixed layout, like `InceptionRecord`: big-endian integers and a u16 length before each variable field. Parsing is strict: a parser rejects an unknown version, an unknown tag, a wrong length and trailing bytes. It does not use a serde format.

## Consequences

- A hybrid root key gives a signature of about 3.4 KB, and its inception record is about 2 KB. A device sends the proof one time for each connection, so the size is fine.
- After rotation a key log replaces the inception record in the proof ([ADR 0007](0007-rotation.md)). A verifier then accepts only a certificate with the current `root_seq` of its own log. The root machine issues the certificates of the registry again with the new key (1.9.3). The code accepts only `root_seq` 0 until then.
- A person withdraws a certificate with a revocation list ([ADR 0006](0006-revocation-list.md)). Nodes check the list from task 1.7.2 on.
- The device key and the TLS session stay classical. A certificate is public, so a quantum attacker who breaks the Ed25519 key of a device can act as that device. The attacker cannot add a device to the person and cannot issue a certificate for a key of their own, because the root key is hybrid. The fix is a post-quantum device key or TLS. See the [threat model](../threat-model.md).
