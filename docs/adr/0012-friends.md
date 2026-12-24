# 0012: friends

## Context

Until now a node talks only to the devices of its own person. Task 5.1.1 lets two persons add each other as friends. The devices of the two persons then accept each other, and a friend can ping. This record decides the entry of a friend, how the list reaches each device of a person, the ceremony, and what a friend gets.

The shared relay of two persons (task 4.2.1) is not done. A friend with a relay of their own is not in this record.

## Decision

### Who is a friend

- A friend is a person: a `PersonId`, with a name that I give. Each device of that person with a valid certificate is accepted. A second device of a friend needs no new ceremony.
- A friend has a level of access, one byte. This version has one level, the guest (`0x01`). A guest gets an answer to a ping and nothing more.
- A person has at most 4096 friends. A removal is an entry too, and it does not count toward the 4096. A device holds at most 8192 records, friends and removals together, and it takes at most 4096 removals of persons that it does not hold. A removal of a friend that the device holds is always taken. A record never goes away.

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
- A device takes an entry only if three things are true. The owner is its own person. The device holds a certificate of the signer, of that person and with the full role. The signature is good. The device checks the certificate one time, when it first gets it, against the key log at the root key number that the certificate names. So an entry stays valid after a rotation of the root key.
- A device with the limited role adds no friend and removes no friend. It takes the entries of the other devices, and it can ping.
- The entry with the higher version wins. At one version a removal wins. Two entries of one version and one state: the smaller bytes win, so each device keeps the same one.
- An addition uses the version after the one that the device holds. There is no upper limit below the largest number of 4 bytes. At that number a removal is still possible, and it is final.
- The revocation of the signer is not checked. Friends stay when a device is revoked, also the friends that this device added. A revoked device is refused at the hello, so it can deliver no new entry.

### What a device stores for a friend

A device holds only what a device of the friend cannot show again. The device of a friend shows its key log record, its certificate and its revocation list at each hello.

- One file for each friend, in a directory next to the node key (`node.friends/<person id>.friend`). Its bytes are, in this order:
  - the version of the format, `0x01`
  - the length of the entry (2) and the entry
  - `0x00` for a removal, and the file ends here. `0x01` for a friend.
  - the number of the root key of the friend (4) and the hash of the newest record of its key log (32)
  - the count of devices (1, at most 8), and for each the `NodeId` (32) and the time when a device of mine last saw it (8)
  - the version of the revocation list that this device checked itself (8)
  - the count of revoked `NodeId`s (2, at most 1024) and the `NodeId`s (32 each), sorted, each one time
- The device holds no key log, no certificate and no signed revocation list of the friend.
- The certificate of the signer of an entry is a certificate of an own device. The device holds each such certificate one time, in `node.friends/<node id>.signer`, and the entry names it by the `NodeId` of the signer. A file of a friend whose signer has no such file is refused when the node starts.
- When a ninth device comes, the device keeps the 8 that connected last. A device that the friend revoked is dropped first, before the count.
- A friend with one device takes 270 bytes with the name "Bob", and at most 331 with the longest name. With 8 devices it takes 550 bytes. A removal takes 180 bytes. Each revoked device of the friend adds 32 bytes, so the largest record is 33,379 bytes. A certificate of a signer with hybrid root keys is about 3.5 kB, one time for each own device that signed.

### The sync between own devices

- Service `0x0B`, for own devices only. Each side sends one hash over its whole list (the tag is `thenet/friend-digest/v1`). When the two are equal, the exchange ends: 34 bytes one way and 33 the other, with any number of friends.
- When they differ, each side sends one digest of 65 bytes for each record. A digest holds the friend, a hash of the entry, its version and state, the number of the root key of the friend, a hash of the revoked `NodeId`s and a hash of the `NodeId`s of the devices. That is 532,482 bytes for 8192 records. Then each side sends the certificates of the signers of the records that it is about to send, each one time, and then only the records that the other side lacks or holds older.
- A device takes each certificate and each record alone. A certificate must be valid under its own key log and have the full role. An entry is checked as above.
- Nothing in a record proves what it says about the friend: the hash of the key log, the devices and the revoked `NodeId`s have no signature of the friend. So a device takes these only from an own device with the full role. From a device with the limited role it takes a removal, and a newer entry of a friend that it holds already. It takes no new friend from such a device.
- What a device takes about a friend from an own device:
  - A higher number of the root key with its hash replaces the held one, and the revoked `NodeId`s start again. A lower number changes nothing. The same number with another hash changes nothing.
  - The revoked `NodeId`s of the same number of the root key are added to the held ones. A revoked `NodeId` is never taken away, except when the root key of the friend changes: a certificate of an older root key is not valid then.
  - The devices are joined, each with its latest time.
  - The version of the revocation list is not taken. Each device holds the version that it checked itself by the signature, so a wrong version from another device cannot keep the real list out.
- A change goes on to the other own devices that are connected. A device that learns of a removal closes its connections to the devices of that person.
- The exchange starts after each hello of a dial between own devices, and after each probe of an own device. The app connects own devices only with the probe of the device list, on the root machine. So a change reaches another device of the person when the root machine next checks its devices: when its main screen opens, or with "Check again". Nothing pushes a change to a device that is not connected.
- One exchange has 120 seconds. A device that starts with nothing gets at most 8192 digests and 4096 friends: about 0.5 MB of digests and 1.2 MB of records with one device each.

### The hello with a friend

- The two heads go first, as between own devices. The acceptor sends its head only if the dialer named its own person or a friend.
- Then each side says which number of the root key and which revocation list version of the other person it holds. A side that sees in the head that the friend rotated says version 0, because its revoked `NodeId`s start again.
- The dialer then sends four things. The record of its key log with the number that the acceptor holds: the inception record for number 0, a rotation record for a later number. The records after it, if it rotated. Its certificate. Its revocation list, if the acceptor holds an older version.
- The acceptor checks them in this order. The first record must have the hash that the acceptor holds. Each later record must follow the one before it: the next number, the hash of the record before it, the key that the record before it committed to, and the signature of that key. The last record must have the hash that the head named. The certificate must name the TLS peer and the person, and the key of the last record must have signed it. The list must have the signature of the same key. Only then the acceptor holds the new hash and the revoked `NodeId`s, and sends the same four things of its own.
- A device whose key log is older than the held number is refused. A device with another record at the held number is refused. Nothing that a refused hello showed is stored.
- A device that a friend revoked is refused when its `NodeId` is among the held ones. A device of a friend brings the list at each hello where the other side holds an older version.
- With hybrid root keys one side shows 5,493 bytes when the friend never rotated: 2,024 more than with a full key log on the other side. It shows 8,937 bytes after a rotation that the other side knows, and 10,960 with one rotation that the other side does not know.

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
- The version of an entry has no limit that a stolen device cannot reach, and the count of records has no way back. The threat model says what one stolen device with the full role can do with them.
- A device takes the hash of the key log of a friend from another own device with the full role and does not check it. The threat model says what a stolen device with the full role can do with that, and what closes it.
- The peer of a connection to a friend has no device proof: `Peer::proof` gives nothing for it, and `Peer::person` gives the person.
- A person who lost every device and recovers on a new machine gets the list of friends back only from a device that still holds it. The recovery kit does not carry it.
- The tests of the screens need a document to click in. `jsdom` is a new development dependency of `app/ui`. It is not in the app that a person installs.
