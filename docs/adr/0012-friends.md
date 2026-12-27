# 0012: friends

## Context

Until now a node talks only to the devices of its own person. Task 5.1.1 lets two persons add each other as friends. The devices of the two persons then accept each other, and a friend can ping. This record decides the entry of a friend, how the list reaches each device of a person, the ceremony, and what a friend gets.

The shared relay of two persons is in [ADR 0011](0011-own-relay.md), point 7a. A friend with a relay of their own is not in this record.

## Decision

### Who is a friend

- A friend is a person: a `PersonId`, with a name that I give. Each device of that person with a valid certificate is accepted. A second device of a friend needs no new ceremony.
- A friend has a level of access, one byte. This version has one level, the guest (`0x01`). A guest gets an answer to a ping and to a call ([ADR 0013](0013-calls.md)), and nothing more.
- A person has at most 4096 friends. A removal is an entry too, and it does not count toward the 4096. A device holds at most 8192 records, friends and removals together, and it takes at most 4096 removals of persons that it does not hold. A removal of a friend that the device holds is always taken. A record never goes away.

### The rule of access

- A peer is an own device, a friend or unknown. `access::admit` decides this at the hello, from the two `PersonId`s and the list of friends.
- Each service says who may use it, in `service::audience`. The answer is "own devices only", "friends only" or "everyone that the hello admitted". Only the ping (`0x01`) has the last answer, and only the call (`0x0C`, [ADR 0013](0013-calls.md)) has the second. A new service is for own devices only until its line says something else.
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
  - the version of the format, `0x02`
  - the length of the entry (2) and the entry
  - `0x00` for a removal, and the file ends here. `0x01` for a friend.
  - the mark (1): `0x00` checked, `0x01` on trust, `0x02` corrected, `0x03` on trust and a device showed an older key
  - the number of the root key of the friend (4) and the hash of the newest record of its key log (32)
  - the count of devices (1, at most 8), and for each the `NodeId` (32) and the time when a device of mine last saw it (8)
  - the version of the revocation list that this device checked itself (8)
  - the count of revoked `NodeId`s from lists that this device checked (2, at most 1024) and the `NodeId`s (32 each), sorted, each one time
  - `0x00` when this device no longer takes revoked `NodeId`s from another device. `0x01` when it does, then their count (2, at most 1024) and the `NodeId`s on trust.
- The device holds no key log, no certificate and no signed revocation list of the friend.
- The certificate of the signer of an entry is a certificate of an own device. The device holds each such certificate one time, in `node.friends/<node id>.signer`, and the entry names it by the `NodeId` of the signer.
- A node skips a file of the directory that it cannot use: a file that cannot be read, a file with another version, a file that does not verify, a file of a friend whose signer has no file. The node starts without it, the file stays where it is, and the event `FriendFileSkipped` names it. No build reads the layout of version `0x01`. So a person whose devices all held friends in that layout adds those friends again.
- A reset of a device removes the directory.
- When a ninth device comes, the device keeps the 8 that connected last. A device that the friend revoked is dropped first, before the count.
- A friend with one device takes 274 bytes with the name "Bob", and 272 after the first meeting. With 8 devices it takes 554 bytes. A removal takes 180 bytes. Each revoked device of the friend adds 32 bytes. A certificate of a signer with hybrid root keys is about 3.5 kB, one time for each own device that signed.

### Checked, and on trust

- Nothing in a record proves what it says about the friend. A device checked a friend when it saw the key log itself: in the ceremony, or at a hello from the first record of the log. The mark says which.
- A record that this device made after the ceremony is checked at once. A new ceremony with a friend marks the record checked, whatever the device held before.
- A record that came from another own device is on trust. The friend shows in the list, and the person can send a ping. A device of that friend gets nothing before the check: each hello with it is the check.
- The check. In the hello this device names number 0 for the root key that it holds. So the device of the friend sends the first record of its key log and each rotation. This device checks that the hash of the first record is the `PersonId` of the friend, and each record against the one before it. Then:
  - The checked log reaches the number on trust, and has the hash on trust at that number: the record is checked.
  - The checked log reaches the number on trust or goes past it, and has another hash at that number: the checked log wins, and the mark is "corrected".
  - The checked log ends before the number on trust: this device refuses the device and keeps nothing but the mark. A rotation exists for the case that an old root key is stolen. Someone with the old key can show an honest log up to the old key, with a certificate that the old key signed.
  - The log does not start with the first record of that person: this device refuses the device, and the record stays on trust.
- A tip that this device checked is never replaced by a tip from another own device. A tip on trust takes a higher number from an own device with the full role.
- The revoked `NodeId`s from another own device are on trust too. This device refuses a device that they name. The first checked hello with a device that they do not name ends that: this device then holds only the `NodeId`s of the signed list that the device showed, or none, and it takes no more from another own device. Until then it names version 0 of the list in the hello, so the device of the friend shows the list that it has.
- `Friend::trust` gives the mark, and `FriendTrust::explain` gives one sentence for the row of the friend, or none for a friend that is checked.

### The sync between own devices

- Service `0x0B`, for own devices only. Each side sends one hash over its whole list (the tag is `thenet/friend-digest/v1`), and then the devices that it names (see below). When the two hashes are equal, the exchange ends: 36 bytes one way and 35 the other with any number of friends, and 32 more for each device that a side names.
- When they differ, each side sends one digest of 53 bytes for each record. A digest holds the friend, a hash of the entry, its version and state, and a hash of the `NodeId`s of the devices. That is 434,178 bytes for 8192 records. Then each side sends the certificates of the signers of the records that it is about to send, each one time, and then only the records that the other side lacks or holds older.
- The digest holds nothing that only one device knows: no mark, no number of the root key, no revoked `NodeId`. A device learns these from the devices of the friend. So two devices can be in step and hold different marks.
- A device takes each certificate and each record alone. A certificate must be valid under its own key log and have the full role. An entry is checked as above.
- What a record says about the friend is taken only from an own device with the full role, and on trust. From a device with the limited role this device takes a removal, and a newer entry of a friend that it holds already. It takes no new friend from such a device.
- What a device takes about a friend from an own device with the full role: a higher number of the root key with its hash, only while its own tip is on trust. The revoked `NodeId`s of the same number, only until its first checked hello. The devices, each with its latest time. Never the mark and never the version of the revocation list.
- A change goes on to the other own devices that are connected. A device that learns of a removal closes its connections to the devices of that person.
- One exchange has 120 seconds.

### How a change reaches the other own devices

- A device remembers the own devices that it met in a hello, in the file `node.devices` next to its key: `0x01`, the count (2), then for each device the `NodeId` (32) and the time of the last hello (8), sorted by `NodeId`. At most 64. The file has no signature: it only says whom to dial, and the hello checks each device. A file that is not well formed counts as empty.
- A device also holds the devices that another own device named. Such a key is hearsay: it has the time 0 in the file. A hello with it makes it a met key. When the file is full, hearsay leaves first, and then the device that was met the longest time ago. Hearsay never takes the place of a key that the file holds: when the file is full, a named key is not taken.
- In each exchange of `0x0B` two devices with the full role name their devices to each other, right after the hash of the list: the count (2), then each `NodeId` (32), sorted, each one time, at most 64. A frame that is not so ends the exchange. A device names only the devices that it met itself, so hearsay goes no further. It names no device of its revocation list, and it takes no such device and not itself. A device with the limited role sends an empty frame and gets one, and what it receives is not used.
- So two devices that only met the root machine learn of each other at their next exchange with it. The device that was paired first learns of the second one only then, not at the pairing of the second.
- A device leaves the file when the revocation list of the person names it, and when a hello refuses it. A reset of the device removes the file.
- After a device adds or removes a friend, it dials each remembered device that it has no connection to, one time. It offers `0x0B` and closes. The root machine also dials each device of its registry.
- A device that took news in an exchange does the same, to each remembered device but the one that sent the news. News is a new entry, a removal or a higher version. An exchange that brought no news starts no dial, so a change stops when each device has it. So a change also reaches a device that never met its maker, through a device that met both.
- A node does one such round when it starts. So a device that was off takes what it missed. A node on own relays does the round when the first own relay answered, after the event `OwnRelayOnline`. If no relay answers, it does no round.
- A device that does not answer gets no second dial, and nothing runs on a timer. It takes the change at its next hello with a device that holds it. No connection stays open. A node that is paused, or that has no way to reach another device, dials nobody.
- The exchange also starts after each hello of a dial between own devices, and after each probe of an own device, as before.

### The hello with a friend

- The two heads go first, as between own devices. The acceptor sends its head only if the dialer named its own person or a friend.
- Then each side says which number of the root key and which revocation list version of the other person it holds. A side whose tip is on trust says number 0. A side that sees in the head that the friend rotated, or that holds revoked `NodeId`s on trust, says version 0.
- The dialer then sends four things. The record of its key log with the number that the acceptor named: the inception record for number 0, a rotation record for a later number. The records after it. Its certificate. Its revocation list, if the acceptor named an older version.
- The acceptor checks them in this order. The first record must have the hash that the acceptor holds, or be the first record of the person when the tip is on trust. Each later record must follow the one before it: the next number, the hash of the record before it, the key that the record before it committed to, and the signature of that key. The last record must have the hash that the head named. The certificate must name the TLS peer and the person, and the key of the last record must have signed it. The list must have the signature of the same key. Only then the acceptor holds the new hash and the revoked `NodeId`s, and sends the same four things of its own.
- A device whose key log is older than the held number is refused. A device with another record at the held number is refused, when this device checked that number.
- A device that a friend revoked is refused when its `NodeId` is among the held ones. A device of a friend brings the list at each hello where the other side names an older version.
- With hybrid root keys one side shows 5,493 bytes when the friend never rotated: 2,024 more than with a full key log on the other side. It shows 8,937 bytes after a rotation that the other side knows, and 10,960 with one rotation that the other side does not know. The first hello with a friend on trust shows the whole log: 5,493 bytes with no rotation, 10,960 with one, 92,965 with 16.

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

- On real networks a ping of a friend works while both persons are on the same shared relay, or while both use the public services and neither has a relay of their own. A node on own relays dials only its own relays, so two persons with a relay of their own each do not reach each other.
- An entry is signed with a node key, which is Ed25519 only. The root key is a hybrid. The [threat model](../threat-model.md) says what follows.
- The version of an entry has no limit that a stolen device cannot reach, and the count of records has no way back. The threat model says what one stolen device with the full role can do with them.
- A device takes the hash of the key log of a friend from another own device with the full role on trust, and checks it at the first hello with a device of that friend. The threat model says what a stolen device with the full role can still do: it can make my other devices refuse a real friend, and it cannot make them accept someone else.
- The device that was paired first does not know the device that was paired second until the root machine was opened one time after the second pairing. Until then a friend that is added on the first device does not reach the second one. Opening the root machine once brings them in step: it checks its devices, and the exchange of that check names the second device to the first.
- Two devices that no third device met both, after both existed, do not reach each other. A list of own devices that the root key signs closes this, and it is not built.
- A device that does not answer when a change is made gets no second dial. It takes the change when it starts, or at its next hello with a device that holds it.
- The peer of a connection to a friend has no device proof: `Peer::proof` gives nothing for it, and `Peer::person` gives the person.
- A person who lost every device and recovers on a new machine gets the list of friends back only from a device that still holds it. The recovery kit does not carry it.
- The tests of the screens need a document to click in. `jsdom` is a new development dependency of `app/ui`. It is not in the app that a person installs.
