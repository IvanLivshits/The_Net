# 0005: pairing

## Context

Today a person adds a device in four steps: read the key of the device, issue a proof on the root machine, copy the proof, install it. Pairing replaces them with two commands and one look at two screens. The rule for every decision below: pairing is as simple as possible for the person, even when that is harder for the code. This record decides the exchange. Task 1.6.1 adds the invite. Tasks 1.6.2 to 1.6.5 add the protocol, the commands and the QR code.

## Decision

- The machine that holds the root keys runs `net pair invite` and shows an invite. The new device runs `net pair join <invite>` and dials that machine. The root keys never leave their machine.
- An invite holds a version (`0x01`), the `NodeId` of the root machine (32 bytes), a random secret for one use (18 bytes, 144 bits) and a checksum (4 bytes). That is 55 bytes. It holds no end date and no role.
- The text form is `tni_` followed by 88 characters of lowercase base32 without padding, in groups of 4 with `-` between them: 113 characters. A parser ignores case, `-` and ASCII white space. The checksum is the first 4 bytes of `hash("thenet/invite/v1", bytes before the checksum)`, so a mistyped character is caught.
- The root machine keeps the secret in memory only. It forgets the secret after one use or after 10 minutes on its own clock. The clock of the new device does not matter.
- A pairing connection uses its own ALPN, `thenet/pair/0`, and carries only this exchange. The TLS key of the dialer is the `NodeId` that gets the certificate.
- The `NodeId` in the invite protects the new device: TLS proves that it talks to the machine that made the invite. The root machine also sends its own device proof. The new device accepts the new proof only if both proofs name one `PersonId`, the proof of the root machine names the TLS peer, and the new proof names the new device.
- The secret protects the root machine: only a device that saw the invite can ask for a certificate. The new device does not send the secret. It sends `hash("thenet/pair-proof/v1", role ‖ secret ‖ NodeId of the new device ‖ NodeId of the issuer)`. The role is one byte: `0x01` for the device that gets the certificate, `0x02` for the issuer. So a proof of one side is never a proof of the other side. The input has a fixed length, so HMAC is not necessary. The root machine compares the proof in constant time with the `subtle` crate, which task 1.6.2 adds as a direct dependency.
- A wrong proof cancels the invite: the root machine forgets the secret after the first attempt, good or bad. Nobody can guess a secret online. The cost: anyone who knows the `NodeId` of the root machine can cancel an invite while it is active. The person then makes a new invite.
- Both machines show 6 digits and the root machine asks the person to approve. The digits are the first 8 bytes of `hash("thenet/pair-code/v1", secret ‖ NodeId of the new device ‖ NodeId of the issuer)` as a big-endian integer, modulo 1 000 000. Each side computes them alone. If another person uses an intercepted invite, the root machine shows a wrong name and wrong digits, and the person says no.
- The new device proposes its name. The root machine shows the name, and the person can change it.
- The role, the actions and an end date are chosen on the root machine, as flags of `net pair invite` or at the approval. They stay in memory with the secret and go into the certificate. Today the role is full or limited and the list of actions is empty. A limited guest device with actions and an end date changes the certificate, not the invite. An end date needs version 2 of the certificate, because version 1 has no expiry ([ADR 0004](0004-device-certificate.md)).
- A device that already has a proof does not join. A second use of a secret, a wrong proof, a timeout and a "no" from the person end the exchange, and the root machine issues nothing. The root machine accepts the pairing ALPN only while it hosts an invite, so a device that comes after the invite ended gets no connection. Each wait for the peer has a timeout. The new device waits for the decision of the person until the invite ends.
- Reverse flow, for a device without a keyboard (a TV, a car, the tablet of a guest): the new device makes the secret and shows an invite with its own `NodeId`. A device of the owner reads the invite and dials the new device. TLS proves to the owner that the `NodeId` is the one in the invite, and the certificate is issued for it. The owner's device sends the proof of the secret with the role `0x02`. Both show the 6 digits, and the owner approves on their own device. The format of the invite is the same. The command sets the direction, and the role byte refuses an invite that is given to the wrong command.
- QR code (task 1.6.5): the code holds the text without `-`, 92 ASCII characters. Every scanner returns ASCII letters, digits and `_` unchanged, and the parser ignores case. The scanner returns lowercase letters and `_` only in byte mode, so the code holds 92 bytes. At error correction level M, version 5 holds 84 bytes and version 6 holds 106. The code is version 6: 41 modules on each side. A test checks this.

## Consequences

- An invite is a secret that the person must see. `Invite` has no `Display`, and its `Debug` shows only the `NodeId`. The rule "a secret is never printed" gets a second exception when `net pair invite` appears.
- The person approves on the root machine, so that machine needs a screen and a keyboard while it pairs. The reverse flow moves the approval to a device of the owner.
- The root machine needs its own device proof before it can invite, because the new device checks it.
- Until revocation exists (1.7.x), a device that the person approved by mistake stays a device of the person.
