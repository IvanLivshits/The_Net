# Storage

The Net keeps its files in `~/.thenet/`. This page lists each file. `--key-file` (`NET_KEY_FILE`) moves the node key, and `--root-dir` (`NET_ROOT_DIR`) moves the root directory.

| File | What it is | Secret | Mode on Unix | Written by |
|---|---|---|---|---|
| `node.key` | The secret key of this node: 32 bytes, not encrypted | Yes | `0600` | The first `net id`, `net listen`, `net dial` or `net device install`. `net device reset` replaces it with a new key |
| `node.proof` | The device proof: the key log of the person and the certificate of this node. A proof from an older version holds the inception record in place of the log and still loads | No | `0600` | `net device install` |
| `node.revoked` | The revocation list of the person, as this device knows it. Optional | No | `0600` | `net device revoke` and `net pair invite` on the machine that holds the root keys. On each device: a running node, when it takes a newer list from another device |
| `root/current.key` | The current root key of the person, encrypted with the passphrase | Yes | `0600` | `net root init`, `net root import` |
| `root/next.key` | The next root key, the recovery key, encrypted with the same passphrase | Yes | `0600` | `net root init`, `net root import` |
| `root/inception.record` | The inception record: the current root public key and the hash of the next one | No | `0600` | `net root init`, `net root import` |
| `root/key.log` | The key log: the inception record and the rotation records after it. A root directory from an older version has no such file and works without it | No | `0600` | `net root init`, `net root import` |
| `root/revoked.list` | The revocation list: the devices that the person revoked, signed by the root key | No | `0600` | `net device revoke` |
| `root/devices.list` | The registry: the key, the name, the role and the date of each device that this machine issued a proof for. Not signed | No | `0600` | `net device issue`, `net pair invite` |

## Rules

- The proof lies next to the node key. It has the name of the key file with the extension `.proof`: `node.key` gives `node.proof`, and `dev.key` gives `dev.proof`. So two keys in one directory do not share a proof.
- No command replaces a file that exists. To replace a file, remove it first. There are four exceptions, and each replaces its file in one step: `node.key` (`net device reset` puts a new key there), `root/revoked.list` (each revoked device gives a new list), `root/devices.list` (each issued proof adds a device) and `node.revoked` (`net device revoke` writes the new list there on the machine that holds the root keys, and a running node writes a newer list there when it takes one from another device).
- While a list is replaced, the file `root/revoked.list.tmp` exists. If it stays after a crash, the next revocation fails and names it. Remove it by hand if no revocation runs.
- The same rule holds for `root/devices.list.tmp` while a proof is issued, and for `node.revoked.tmp`.
- `root/devices.list` is local to the machine that holds the root keys. It is not signed: only this machine reads it. A device that got its proof before the registry existed is not in it. Revoke such a device by its full key.
- A registry that is damaged is an error. It is never read as "no devices", and it is never replaced. No proof is issued until the file is repaired or removed.
- `net device reset` removes `node.revoked` and `node.proof`, and then replaces `node.key` with a new key. It does not touch the root directory. It works in this order: it writes the new key to `node.key.tmp`, removes `node.revoked`, removes `node.proof`, and then moves `node.key.tmp` to `node.key`. A crash leaves the old key with its files, the old key with its proof and no list, the old key alone, or the new key alone. A `node.key.tmp` that stays after a crash holds a key that was never used. The next reset replaces it.
- `net pair join --reset` does the same reset before it joins, if `node.proof` exists. It changes nothing if the invite is not valid or if the machine has a root directory.
- A removed file is not wiped. The old node key can stay readable on the disk until the disk overwrites it.
- When `net pair invite` runs on a machine that has its own proof, it copies `root/revoked.list` to `node.revoked` if the copy is missing, older or damaged. So the node of the root machine knows each revoked device also after a reset and a new proof.
- `net device revoke` writes `node.revoked` only if the machine has its own `node.proof`. A node does not start with a list and no proof.
- `net listen` and `net dial` read `node.proof` if it is present. They do not start if the file is damaged or holds a proof for another node.
- The revocation list of a device lies next to the node key, with the extension `.revoked`: `node.key` gives `node.revoked`. It holds the same bytes as `root/revoked.list`.
- A running node looks at `node.revoked` every 2 seconds and takes a newer list from it. So a `net listen` on the machine that holds the root keys takes the list of `net device revoke` without a new start. An older list or a damaged file is ignored, and `net listen` prints one line.
- `net listen`, `net dial` and the pairing commands read `node.revoked` if it is present. They do not start if the file is damaged, if it is the list of another person, if the device has no proof, or if the list names the device itself.
- The Net creates `~/.thenet` and `root` with the mode `0700`. A directory that exists keeps its mode.
- Only Unix sets these modes. On Windows the files keep the permissions of their directory.
- A machine needs the `root` directory only to issue certificates and to export the root keys. A device that only connects needs `node.key` and `node.proof`.
- `net device issue --out <FILE>` writes a proof to a path that you choose. That file is a copy to carry to the device. It is not part of `~/.thenet/`.

The [threat model](threat-model.md) says what protects these files and what does not.
