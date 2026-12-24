# 0012: friends

## Context

Until now a node talks only to the devices of its own person. Task 5.1.1 lets two persons add each other as friends. The devices of the two persons then accept each other, and a friend can ping. This record decides the entry of a friend, how the list reaches each device of a person, the ceremony, and what a friend gets.

The shared relay of two persons (task 4.2.1) is not done. A friend with a relay of their own is not in this record.

## Decision

### Who is a friend

- A friend is a person: a `PersonId`, with a name that I give. Each device of that person with a valid certificate is accepted. A second device of a friend needs no new ceremony.
- A friend has a level of access, one byte. This version has one level, the guest (`0x01`). A guest gets an answer to a ping and nothing more.
- A person has at most 1024 friends. A removed friend keeps its place in the count, because its removal is an entry. A place never becomes free.

### The rule of access

- A peer is an own device, a friend or unknown. `access::admit` decides this at the hello, from the two `PersonId`s and the list of friends.
- Each service says who may use it, in `service::audience`. The answer is "own devices only" or "everyone that the hello admitted". Only the ping (`0x01`) has the second answer. A new service is for own devices only until its line says something else.
- A friend that opens another service gets a reset of that stream with the code of an unknown service. A friend gets none of the sync between own devices.

### The entry

- An entry says: this person has this friend, or this person removed this friend. An entry is at most 240 bytes. Its bytes are, in this order:
  - the version of the format, `0x01`
  - the owner (32 bytes) and the friend (32)
  - the version of the entry (4, big-endian)
  - the state (`0x00` removed, `0x01` added) and the level (1)
  - the length of the name (1) and the name (at most 64 bytes of UTF-8, empty in a removal)
  - the time of the signature (8)
  - the `NodeId` of the signer (32) and the signature (64)
- The device that makes the entry signs it with its node key (Ed25519), over the bytes before the signature with the tag `thenet/friend-entry/v1`.
- A device takes an entry only if three things are true. The owner is its own person. The signer shows a certificate of that person with the full role. The signature is good. The device checks the certificate against the key log at the root key number that the certificate names. So an entry stays valid after a rotation of the root key.
- A device with the limited role adds no friend and removes no friend. It takes the entries of the other devices, and it can ping.
- The entry with the higher version wins. At one version a removal wins. Two entries of one version and one state: the smaller bytes win, so each device keeps the same one.
- An addition uses the version after the one that the device holds. There is no upper limit below the largest number of 4 bytes. At that number a removal is still possible, and it is final.
- The revocation of the signer is not checked. Friends stay when a device is revoked, also the friends that this device added. A revoked device is refused at the hello, so it can deliver no new entry.

### What a device stores for a friend

- One file for each friend, in a directory next to the node key (`node.friends/<person id>.friend`). The file holds the entry and the certificate of its signer. For a friend that is not removed it also holds the state: the key log of the friend, at most 8 certificates of devices of the friend, and the newest revocation list of the friend that the device knows. Each certificate has the time when the device last saw it.
- When a ninth certificate comes, the device keeps the 8 that connected last. A certificate that the friend revoked, or that is not valid under the key log of the friend, is dropped first, before the count.
- A record with hybrid root keys and one device is about 9.3 kB. With 8 devices it is about 34 kB. With 16 rotations, 8 devices and a revocation list of 1024 devices it is about 158 kB. The format allows 246,144 bytes.

### The sync between own devices

- Service `0x0B`, for own devices only. Each side sends one hash over its whole list (the tag is `thenet/friend-digest/v1`). When the two are equal, the exchange ends: 34 bytes one way and 33 the other, also with 1024 friends.
- When they differ, each side sends one digest of 65 bytes for each friend. A digest holds the friend, a hash of the entry, its version and state, the number of the key log, the version of the revocation list and a hash of the certificates. That is 66,562 bytes for 1024 friends. Then each side sends only the records that the other side lacks or holds older.
- A device takes each record alone, with the same checks as above. A change goes on to the other own devices that are connected. A device that learns of a removal closes its connections to the devices of that person.
- The exchange starts after each hello of a dial between own devices, and after each probe of an own device. The app connects own devices only with the probe of the device list, on the root machine. So a change reaches another device of the person when the root machine next checks its devices: when its main screen opens, or with "Check again". Nothing pushes a change to a device that is not connected.

### The hello with a friend

- The two heads go first, as between own devices. The acceptor sends its head only if the dialer named its own person or a friend.
- Then each side says which key log number and which revocation list version of the other person it holds.
- The dialer then sends the records of its key log that the acceptor lacks, its certificate and its revocation list if the acceptor holds an older one. The acceptor checks them: the log must continue the log that it holds, the certificate must name the TLS peer and be valid, and the list must not name that device. Only then the acceptor sends the same three things of its own.
- A device that a friend revoked is refused when the list is known. A device of a friend learns the list from each device of the friend that it meets.

### The ceremony

- Adding is mutual. One person makes an invite, the other pastes it, both see the same 6 digits, and both confirm. It runs on the pairing protocol ([ADR 0005](0005-pairing.md)), with the same ALPN, the same invite text and the same rule that a wrong proof cancels the invite.
- The request has its own type (`0x08`) and its own proof role (`0x04`). It carries the device proof of the guest. The host answers with its own device proof (`0x09`). Each side then sends its verdict on a stream of its own: agreed (`0x0A`) or declined (`0x0B`).
- The digits come from `hash("thenet/friend-code/v1", secret ‖ NodeId of the guest ‖ NodeId of the host ‖ PersonId of the guest ‖ PersonId of the host)`. So an attacker in the middle with another person or another device gives other digits.
- A device stores the friend only after both verdicts say "agreed". Each side gives its own name to the other person.
- An invite for a friend cannot pair a device: a device request on it is refused and cancels it. An invite for a device makes nobody a friend: the request for a friend is larger than a device invite reads, so it is refused unread, and the device invite stays usable.
- Refused: an invite of an own device, a device with the limited role on either side, a device with no proof.

### Removal

- A removal is one-sided. My devices refuse the devices of that person from then on. I stay in the list of that person until they remove me. Their ping gets no answer: the hello refuses them, with the same words as for a stranger.

### The ping and the app

- `node.ping_friend` dials the devices of the friend that the node knows and gives the fastest answer, or "no answer".
- Nothing keeps a status up to date. The app pings when the person chooses "Ping", and it keeps the last result of each friend in memory with its time. No timer and no screen pings.
- The app shows a friend invite as text only, with no QR code.
- The command line has no command for friends.

## Consequences

- On real networks a ping of a friend works only while both persons use the public services and neither has a relay of their own. A node on own relays dials only its own relays, and a friend is on none of them. Task 4.2.1 changes this.
- An entry is signed with a node key, which is Ed25519 only. The root key is a hybrid. The [threat model](../threat-model.md) says what follows.
- The version of an entry has no limit that a stolen device cannot reach, and the count of 1024 has no way back. The threat model says what one stolen device with the full role can do with them.
- A person who lost every device and recovers on a new machine gets the list of friends back only from a device that still holds it. The recovery kit does not carry it.
- The tests of the screens need a document to click in. `jsdom` is a new development dependency of `app/ui`. It is not in the app that a person installs.
