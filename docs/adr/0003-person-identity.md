# 0003: person identity

## Context

Today a key identifies one device. A person has more than one device and must stay the same person when a device is lost or a key is replaced. The identity must also survive a quantum computer that breaks Ed25519. This record is the plan for phase 1.2. None of it is in the code yet.

## Decision

- A person has a root key that is separate from the device keys. The root key never goes into iroh and never touches the network. Device keys stay as they are: Ed25519 keys that iroh uses.
- The root key is hybrid: Ed25519 and ML-DSA-65 (FIPS 204). A root signature is valid only if both parts verify. This protects the person if a quantum computer breaks Ed25519, and also if a flaw is found in ML-DSA, which is young.
- Root keys are pre-rotated. At creation the person gets a current root key and a next root key. Only the hash of the next key is published. A rotation reveals the next key, and anyone can check it against the published hash. The hash also gives a way out if a quantum computer breaks the current key.
- The inception record holds a version, an algorithm id, the current root public keys and the hash of the next root public keys.
- `PersonId` is the SHA-256 hash of the framed domain tag and record bytes: the length of the tag `thenet/person/v1` as a big-endian u16, the tag, then the canonical bytes of the inception record. It does not change when the root key rotates.
- The text form of a `PersonId` is `tnp_` followed by lowercase base32 without padding.
- Every key and every signature carries an algorithm id. Every signed record carries a version. A change of algorithm is a new version, not a new design.
- Signed data has a fixed binary layout: version, algorithm id, then fields with a length prefix. It does not use a serde format, so the bytes are the same on every machine.
- Every signature uses a context string, for example `thenet/device-cert/v1`.
- The crates are `ed25519-dalek`, `sha2`, `data-encoding` and `zeroize`. All four are already in `Cargo.lock` through iroh. A separate task chooses the ML-DSA crate. It must be maintained, audited or formally verified, written in pure Rust, and it must build for WASM.

## Consequences

- A root signature is about 3.4 KB because of ML-DSA. This is fine for rare signatures such as device certificates and rotations. It is too large to sign every packet.
- Until root keys are encrypted at rest (task 1.2.11), a stolen laptop means a stolen current root key. The next key must be stored apart from it.
- Device keys and the TLS of iroh stay classical for now. A separate task checks if the TLS of iroh uses a hybrid ML-KEM key exchange.
