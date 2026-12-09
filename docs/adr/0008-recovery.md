# 0008: recovery modes

## Context

A person recovers an identity with a rotation on a new machine ([ADR 0003](0003-person-identity.md), [ADR 0007](0007-rotation.md)). That rotation needs the next root key and the key log. Today the next key is random and lies in `root/next.key`, next to the current key. A person who loses the machine and has no copy of that file loses the identity.

We do not trust the servers of other parties. A corporate cloud does not hold the next key, and paper is not the only copy of anything. This record decides where the next key comes from. It is the plan for the tasks 1.4.x and changes no code.

## Decision

### Two modes

- Phrase mode is for a person with one or two devices and no other people. The next root key of each rotation is derived from a phrase.
- Quorum mode is for a person with three or more shares. The seed of the next key is split into Shamir shares, and the threshold is at least 2. The phrase gives one share, and that share is never stored.
- An identity is in one mode at a time. A rotation can change the mode.

### The phrase

- The phrase has 7 words from a list of 7776 words. The software generates it with randomness from the operating system. The person never chooses the words.
- The list is the EFF Large Wordlist for passphrases (`eff_large_wordlist.txt`, 2016). The Electronic Frontier Foundation publishes it under the Creative Commons Attribution 3.0 United States licence.
- We bundle the list as a file in the repository, with the attribution, and compile it into the binary. We add no crate for it.
- The canonical form of a phrase is the 7 words in lowercase ASCII with one space between them. The software ignores case and extra white space in a phrase that a person types.
- A phrase is a secret like a root key. It is never printed after the moment of creation, and it never reaches logs or errors.

### Derivation of the next key

The derivation has the version `recovery v1`. Its inputs are the phrase, the current root public key and the number of a rotation.

1. The salt is 32 bytes: SHA-256 over `frame("thenet/recovery-salt/v1", bytes)`. The bytes are the canonical bytes of the current root public key, then the number of the rotation that reveals the derived key, as a u32 in big-endian.
2. Argon2id (version 1.3) takes the canonical phrase and the salt and gives 32 bytes: the seed. The settings are 512 MiB of memory, 8 passes and 1 lane.
3. The Ed25519 seed is SHA-256 over `frame("thenet/recovery-ed25519/v1", seed)`. The ML-DSA-65 seed is SHA-256 over `frame("thenet/recovery-ml-dsa/v1", seed)`. The two seeds make a hybrid root key, as in ADR 0003.

- The canonical bytes of a root public key are those of `RootPublicKey::to_canonical_bytes` in `root.rs`: the algorithm id and then the key or the two keys. The current root public key is `KeyLog::current()` in `rotation.rs`: the key of the inception record, or the key that the last rotation revealed.
- The number is `KeyLog::root_seq()` plus 1 at the moment of the derivation. It is the `seq` of the rotation record that will reveal the derived key.
- The salt does not use the `PersonId`. The `PersonId` is the hash of the inception record, and the inception record commits to the next key. A next key that depends on the `PersonId` would depend on itself. The current root public key exists before the next key, so there is no cycle.
- At the creation of an identity the current key is random. The first next key comes from the phrase, that current key and the number 1. Only then do the inception record and the `PersonId` exist.
- The same phrase, key and number give the same key. Another number gives another salt and so another key. Another current key does the same.
- The settings belong to the version in the tags. A later version, `v2`, can raise them. A derived key does not say which version made it, so the software tries each version that it knows and compares the result with the commitment in the key log.
- A derived next key is always a hybrid. An identity with Ed25519 keys becomes a hybrid as ADR 0003 says.
- In phrase mode the next key is not stored. `net root rotate` asks for the phrase, derives the key and checks it against the commitment of the key log. So a thief of the machine gets the current key and not the next one.
- One phrase serves each rotation. After a rotation, the same phrase gives the new next key, because the current key and the number changed.

### Offline guessing

- The commitment to the next key is public in the key log. Someone who has the log can guess phrases and test each guess: derive the key, hash its public part and compare. No server limits the guesses.
- A phrase has 7776^7 values. That is 90.5 bits. An attacker needs 2^89.5 guesses on average.
- Each guess costs one Argon2id run with 512 MiB and 8 passes. We measured 1.65 seconds for one run on one core of an AMD Ryzen 7 9800X3D, with the `argon2` crate 0.6.0 in a release build. A run fills 512 MiB eight times, which is about 2^22 calls of its compression function.
- So the search costs about 2^89.5 runs: about 4.6 × 10^19 years of one such core. Each guess that runs at the same time needs its own 512 MiB. A billion cores need about 4.6 × 10^10 years.
- An illustration of why Argon2id is necessary: the Bitcoin network computes in the order of 2^94 SHA-256 hashes each year. A SHA-256 hash and an Argon2id guess are not the same unit, and that hardware cannot run Argon2id. But the number shows that 90 bits behind a fast hash alone would be too few against the largest attackers. The memory and the time of each guess carry the margin.
- This is enough for a phrase that the software generated. It is not enough for words that a person chose, so the software never accepts a chosen phrase.
- A quantum computer with Grover's algorithm would need about 2^45 Argon2id runs, one after the other. Each run is a quantum circuit with the memory of Argon2id. We do not treat this as practical. A later version of the derivation can add words.
- In quorum mode a guess cannot be tested without the other shares: see below.

### Moving an identity to phrase mode

- An identity that exists has a random next key, and the key log already commits to it. No phrase can give that key.
- So the phrase takes over at the next rotation. That rotation reveals the random key from `next.key`, as today, and commits to the key that the new phrase gives. After it, `next.key` is removed and not written again.
- The person runs one command on the machine that holds the root keys, `net root phrase start`, writes the 7 words down and types the whole phrase again to confirm. Seven words are short, and each command that shows a new phrase asks in the same way.
- Until that rotation, the person recovers with the backup of the next key, as today.
- The move costs one of the 16 rotations of the key log.
- A new identity starts in phrase mode: `net root init` shows the phrase and writes no `next.key`.
- The mode is written down and never guessed. The file `phrase.state` in the root directory says that the identity is in phrase mode, and `quorum.state` says that it is in quorum mode. A directory with neither file has a stored next key. A missing `next.key` alone says nothing: the file can be lost.
- An identity in phrase mode moves to quorum mode with the same phrase. The rotation reveals the key that the phrase gives, and the phrase then gives one share. So a person has one phrase. The share of the phrase and the keys of phrase mode use other tags, so one does not reveal the other.

### Small parameters for tests

- One Argon2id run with 512 MiB is too slow and too large for the tests of the command line, which run many commands at the same time.
- A debug build has a second set of parameters, with 64 KiB and 2 passes. The command line uses it only if `NET_TEST_SMALL_RECOVERY` is `1`. A release build does not contain that code, so no variable turns it on there.
- An identity that the small parameters made is marked: `phrase.state` and `quorum.state` record it. A store with the real parameters refuses such a directory with the error "this identity was made by a test build and cannot be used". That is each release build, and a debug build without the variable.

### Where recovery gets the key log

- Recovery needs the key log: it gives the current root public key and the number for the salt, and the new rotation record continues it.
- Each device of the person holds the log in its device proof. So any own device gives it, also a device with the limited role.
- A backup file gives it too. `net root export --out` writes the key log, the mode and the root keys that the machine stores. `net root import --from` restores them, and the next rotation in phrase mode asks for the phrase.
- Quorum mode has no backup file. A file with the current root key next to the devices would be a second way to the identity that needs no approval.
- If all devices are lost and no backup holds the log, recovery is not possible. The phrase and the `PersonId` alone are not enough. Part 2 lifts this limit with a pointer in the DHT (ADR 0007).

### Quorum shares

- The seed of the next key is 32 random bytes. The two key seeds come from it as in step 3 of the derivation.
- The seed is split with Shamir's scheme. Any shares at the threshold or above restore the seed. Fewer shares tell nothing about it.
- The phrase gives one share. No device stores it.
- The share of the phrase is SHA-256 over `frame("thenet/recovery-share/v1", bytes)`. The bytes are the seed, then the number of the set of shares as a u32 in big-endian. The seed is the Argon2id output of steps 1 and 2 of the derivation above. So one Argon2id run serves both modes.
- The share of the phrase never equals a key seed of phrase mode, because those use other tags. So a share that leaks never reveals a key of phrase mode, also when an identity changes its mode.
- The other shares are on the own devices of the person, one on each. Shares at other people come with grants (part 5), and not before.
- The root machine never stores a share that it can read. It makes the shares in memory and encrypts each one to the node key of its device at once: the Ed25519 node key becomes an X25519 key, as in libsodium, an ephemeral key gives a shared secret, and XChaCha20-Poly1305 encrypts the share. The current root key signs the message. The machine keeps the message until the device confirms that it stored the share.
- This seal is classical and not post-quantum. While shares wait, the encrypted shares of all devices lie on the root machine and reach the threshold together. Someone who gets them, or records them on the network, and breaks X25519 later, gets the next key. The window ends when the devices confirm and the machine removes the messages. A hybrid seal with ML-KEM is future work.
- A device stores the message as it came, in a file next to its node key, and verifies it at each read. The share stays encrypted to the node key. A key on the same device protects against a leak of the file alone, and not against the theft of the device.
- A device takes a share only for the root key that its key log has as current, and only with the signature of that key. It replaces its share only with a newer set. Sets are ordered by the number of the root key and then by the number of the set.
- The numbers of the sets can start again after each rotation. This is safe. The share of the phrase depends on the salt, and the salt holds the current root public key and the number of the rotation. So sets of two rotations never combine, also with the same number. And a device takes only a share of its current root key, so an old set with a high number never replaces a set of a later rotation.
- The smallest quorum is two devices and the phrase: 3 shares with the threshold 2. The software offers quorum mode from 3 shares. With one or two devices, phrase mode is the default.
- With the threshold 2, the shares of two devices together give the key without the phrase. A thief of both devices gets the identity. The status says that as many devices as the threshold restore the key without the phrase. It cannot know if these devices are in one place: the person judges that.
- Someone who has only the phrase cannot guess the seed and cannot test a guess: each seed fits the share of the phrase. Someone who has enough device shares to lack only one can guess the phrase offline, at the cost above.
- A set of shares has a number. Each new set uses a new polynomial, and the share of the phrase depends on the number of the set. So shares of different sets never combine, and the software refuses to mix them.
- A new device gets a share in a new set of the same seed. This needs no rotation.
- A full set that is older still restores the same seed until the seed changes. So a lost or revoked device needs a new set and a rotation. The rotation moves to a new seed, and the old shares then restore only a key that is already revealed.
- Revocations of devices that hold shares now spend rotations. The key log holds 16, so the checkpoint of ADR 0007 becomes necessary later.

### Collecting shares

- A rotation in quorum mode and a new set of shares both need the seed of the next key. So the root machine collects shares: the person types the phrase there, and devices give their shares.
- The root machine holds no share of its own. A thief of the root machine then starts with no share. The quorum is the phrase and the other devices, and it needs at least two other devices.
- The root machine asks with a request. The request holds the `PersonId`, the number of the root key, the number of the set, 32 random bytes and the node key of the root machine. The current root key signs it.
- A device checks the request first: its person, the root key of its own key log, the signature, the set that it holds, and that the node that sent the request is the node in it. A request that fails goes to no person.
- A signature is not enough. A thief of the root machine has the current root key and can sign requests. If a device answered each signed request, the thief would collect the threshold from the devices without the phrase, take the next key, rotate and lock the person out.
- So a device gives its share only after the person approves on that device. The device shows 6 digits from the hash of the request, and the root machine shows the same digits. The person approves only an operation that they started themselves, with the same digits on both screens. No answer, a rejection, and 2 minutes without an answer all give nothing.
- A thief can repeat requests until the person approves one out of habit. So a device lets at most one request wait for the person, and refuses each other request in that time without a question. After a rejection, or after a request that expired, it refuses each request of the same node for 60 seconds without a question.
- The answer is the share, encrypted to the node key of the root machine as in the delivery. The hash of the request is part of the associated data. So an answer opens only for its request, and a recorded answer is useless for another request.
- The root machine keeps the collected shares in memory for one operation and wipes them. It writes no share that it can read.
- Honest software needs the phrase in each operation: the share of the phrase depends on the set and on the rotation, so no new set and no new quorum exists without it. This is a rule of the software and not a protection. Software that a thief changed can combine the shares of devices at the threshold without the phrase. Only the approvals on the devices stop it. One operation of honest software needs no phrase: the rotation for a lost phrase. It asks one device more, so it needs as many approvals as the threshold.
- A new device: the root machine collects the threshold, restores the seed, and the key log confirms it. It makes a new set of the same seed with the next number, for all devices of today. No rotation happens. The shares of the old set and of the new set do not combine.
- A lost or revoked device: the root machine collects, restores the next key, and rotates. The rotation reveals that key, as a rotation with `next.key` does. The key after it comes from a new random seed with a new set, number 1, for the devices that remain. An old set then restores only a key that is revealed.
- After the change, the new shares exist only as encrypted messages on the root machine until the devices take them. So the command delivers them at once and reports success only when devices at the threshold less one have their shares. With them and the phrase, the person can restore the key without the root machine.

### Recovery on a new machine

The machine that holds the root keys is lost. The person has the phrase and at least one device. The new machine has no proof, and the devices of the person admit only own devices. So recovery has its own entry.

- A device that the person holds is the helper. The person runs `net device help-recover` there. The helper makes an invite for one use and 10 minutes and shows the number of the root key that it knows.
- The new machine runs `net root recover <invite>`. The exchange uses the pairing connection and its rules: the new machine proves the secret of the invite, each request with a proof ends the invite, both machines show the same 6 digits, and the person approves on the helper.
- A recovery invite and a pairing invite do not replace each other. The proof of the secret holds the purpose, and a request of the other kind ends the invite and gets nothing.
- After the approval the helper gives a kit: its device proof with the key log, its revocation list, its bundle of the last rotation, and its share if it holds one of the current root key. A helper with the limited role can help.
- The share in the kit is encrypted to the node key of the new machine. The associated data hold a hash of the secret of the invite and of both node keys. So a recorded kit opens for no other machine and no other invite.
- The new machine checks each kit: the proof verifies and names the helper, the list and the bundle verify with the key log of the proof.
- With several helpers the new machine uses the longest key log. Two logs that conflict stop the recovery. All helpers must be devices of one person.
- The mode is not asked. If a helper gave a share of the current root key, the identity is in quorum mode: the phrase and the shares of as many devices as the threshold less one restore the next key. Each such device runs `net device help-recover`, and the new machine takes all the invites in one command. Without a share, the phrase alone must give the key.
- The restored key is always compared with the commitment of the key log before a file is written.
- A phrase that fails without a share has two possible causes, and the error names both: the phrase is wrong, or the identity is in quorum mode and the helper holds no share.
- An identity with a stored next key is not recovered this way. Its backup file restores it with `net root import --from`. Its two backup strings restore it only if it never rotated.
- The recovery has two steps. The first step checks everything and writes nothing: it gives the restored key, the longest log and the candidate devices. The candidates are the devices of the bundles and the helpers themselves, without the devices that a revocation list of a helper names. With several helpers the lists are joined.
- A helper can miss a revocation that came after it was last online. So the person sees the candidates, with name, role and short key, and names the devices to drop. The machine that was lost is a candidate too: the person drops it. Without a terminal the command needs `--keep-all`.
- The second step rotates. The restored key becomes the current key. In phrase mode the key after it comes from the same phrase. In quorum mode it comes from a new seed with a new set, number 1, for the devices that stay. If fewer than two other devices stay, the identity becomes phrase mode with the same phrase, and the command says so.
- Each device that stays gets a new certificate. The new machine becomes a device with the full role. A new revocation list, signed by the new key, holds the devices of the joined lists and the devices that the person dropped. A new bundle holds the log and the certificates.
- The second step writes all files to a directory next to the root directory and commits them with one rename. A crash leaves no root directory. The next command removes what is left.
- The devices take the new certificates as after each rotation: when they meet the new machine or a device that already has them (ADR 0007). In quorum mode they take their new shares from the new machine.
- A device that was paired after the last rotation is in no bundle, unless it is the helper. It gets no certificate and pairs again.
- A helper that missed a rotation gives an old key log. The recovery then makes a branch from an old key, and the devices that know the later rotation refuse it as a conflict. So the helper shows its number of the root key, and the person uses the device that was used most recently. With several helpers the longest log wins.
- The old root machine, if somebody has it, still holds the old current key. After the recovery that key is old, and devices with the new certificates refuse it. If the holder rotates before the devices catch up, there are two branches: the conflict case of ADR 0007.

### What the person sees

- One phrase of 7 words, shown once. The person writes it down or keeps it in a password manager of their own.
- The software asks for the phrase at a rotation and at a recovery.
- The person can check the phrase at any time. The software derives the key and compares it with the commitment in the key log. In phrase mode the check runs offline and says only "matches" or "does not match". The status reminds the person 90 days after the last check.
- In quorum mode the check needs devices. The root machine holds no share, and it stores nothing that a guess of the phrase can be compared with. Such a value would let a thief of the machine guess the phrase offline without a device, as in phrase mode. So the root machine collects the shares of as many devices as the threshold less one, with an approval on each, as for a rotation. The phrase and the shares restore the next key in memory, and the key log confirms it. Nothing is written but the date of the check.
- The date of the last check is stored in `phrase.checked`, as a time and nothing else. It is set when the person typed the phrase and the key log confirmed it: at a check, at `net root init`, at a rotation, at a new set and at a recovery. A phrase from `NET_RECOVERY_PHRASE` sets no date: a variable does not show that the person still has the phrase.
- The status is data in the core (`RecoveryStatus`), so each program shows the same facts and the same warnings. Each warning has a severity that the core decides.
- The status reads only files of the root machine that hold no secret: the key log, the two state files, the registry, the revocation list, the names of the shares that wait, and the date of the last check. None of them depends on the phrase, so the status and its files give no help to a guess of the phrase.
- The software cannot measure where things are. It does not know if the phrase lies next to a device, if two devices are in one bag, or if a device lost its share after it confirmed it. The status says what the files show, and the documents say what the person must judge.
- In quorum mode the person sees which things restore the identity, for example "any 2 of: your phrase, laptop, phone".
- The person sees no technical terms: no seed, share, salt or key log.

## Consequences

- A stolen machine no longer holds the next key in phrase mode. A rotation then protects against the theft of the device, which it does not do today ([threat model](../threat-model.md)).
- The phrase is as strong as a root key. Someone who has the phrase and the key log controls the identity.
- A leaked phrase is changed only by a rotation, because the log already commits to the key that the old phrase gives. The holder of the leaked phrase can rotate first. That gives two branches, and ADR 0007 handles them as a conflict.
- In phrase mode a rotation needs the phrase. A person who loses the phrase keeps a machine that works and an identity that cannot rotate or recover. Quorum mode lifts this limit: the devices at the threshold hold the key without the phrase. `net root rotate --lost-phrase` collects as many shares as the threshold, each with an approval on its device, rotates, and gives a new phrase. The old phrase restores nothing after it.
- Each rotation and each recovery costs one Argon2id run: about 2 seconds on a desktop and more on a phone, with 512 MiB of memory.
- After a recovery, the new machine builds the registry of devices from the rotation bundles of the helpers. A device that joined after the last rotation is not in a bundle and pairs again.
- Someone who has the phrase and one unlocked device of the person can recover the identity on a machine of their own. In quorum mode with a threshold above 2 they need more unlocked devices. Someone with the phrase and no device can do nothing: no device gives them the key log and the entry.

## Future work in the code

- `RootStore::rotate` needs `next.key` on the machine and returns `NextNotOnDevice` without it. Quorum mode has `RootStore::quorum_rotate`, which gets the next key from the phrase and the collected shares. Phrase mode has `RootStore::phrase_rotate`, which derives it from the phrase.
- A rotation in quorum mode without the phrase is `RootStore::quorum_rotate_lost_phrase`. It takes as many device shares as the threshold and no share of a phrase. The key log confirms the restored key before a file is written. The key after it comes from a new random seed, with set 1 and with a new phrase. It needs as many devices as the threshold that are not revoked and confirmed their share, and the root machine with its passphrase. In phrase mode the command changes nothing: a lost phrase cannot be replaced there.
- A recovery without the phrase is task 1.4.11. A recovery with no device needs a backup file: `net root import --from`, and then a rotation.
- The key log holds at most 16 rotations (`MAX_ROTATIONS` in `rotation.rs`). The move to phrase mode and each revocation in quorum mode spend them.
- The backup string `tnk_` holds one key and not the key log. `RootStore::export` gives it only for an identity with a stored next key and no rotations. Every other identity gets the backup file, which holds the log. A hybrid log with 16 rotations is about 90 KB, so the backup with the log is a file and not a string.
- A backup file is as old as its last rotation. A file from before a rotation restores a machine that is behind, and a rotation on it makes a second branch of the key log: a conflict (ADR 0007). The import shows the number of the root key and asks the person to confirm.
- The root keys in a backup file are encrypted with a passphrase of the backup. The key log and the mode in it are public.
- The seal of a share is classical. A hybrid seal with ML-KEM next to X25519 needs a new dependency.
