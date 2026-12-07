# Storage

The Net keeps its files in `~/.thenet/`. This page lists each file. `--key-file` (`NET_KEY_FILE`) moves the node key, and `--root-dir` (`NET_ROOT_DIR`) moves the root directory.

| File | What it is | Secret | Mode on Unix | Written by |
|---|---|---|---|---|
| `node.key` | The secret key of this node: 32 bytes, not encrypted | Yes | `0600` | The first `net id`, `net listen`, `net dial` or `net device install` |
| `node.proof` | The device proof: the inception record of the person and the certificate of this node | No | `0600` | `net device install` |
| `node.revoked` | The revocation list of the person, as this device knows it. Optional | No | As copied | The person, by hand: a copy of `root/revoked.list`. The command comes in a later version |
| `root/current.key` | The current root key of the person, encrypted with the passphrase | Yes | `0600` | `net root init`, `net root import` |
| `root/next.key` | The next root key, the recovery key, encrypted with the same passphrase | Yes | `0600` | `net root init`, `net root import` |
| `root/inception.record` | The inception record: the current root public key and the hash of the next one | No | `0600` | `net root init`, `net root import` |
| `root/revoked.list` | The revocation list: the devices that the person revoked, signed by the root key | No | `0600` | The core, when a device is revoked. The command comes in a later version |

## Rules

- The proof lies next to the node key. It has the name of the key file with the extension `.proof`: `node.key` gives `node.proof`, and `dev.key` gives `dev.proof`. So two keys in one directory do not share a proof.
- No command replaces a file that exists. To replace a file, remove it first. The one exception is `root/revoked.list`: each revoked device gives a new list, and the new list replaces the old one in one step.
- While a list is replaced, the file `root/revoked.list.tmp` exists. If it stays after a crash, the next revocation fails and names it. Remove it by hand if no revocation runs.
- `net listen` and `net dial` read `node.proof` if it is present. They do not start if the file is damaged or holds a proof for another node.
- The revocation list of a device lies next to the node key, with the extension `.revoked`: `node.key` gives `node.revoked`. It holds the same bytes as `root/revoked.list`. No command writes it yet: copy `root/revoked.list` to the device under this name.
- `net listen`, `net dial` and the pairing commands read `node.revoked` if it is present. They do not start if the file is damaged, if it is the list of another person, if the device has no proof, or if the list names the device itself.
- The Net creates `~/.thenet` and `root` with the mode `0700`. A directory that exists keeps its mode.
- Only Unix sets these modes. On Windows the files keep the permissions of their directory.
- A machine needs the `root` directory only to issue certificates and to export the root keys. A device that only connects needs `node.key` and `node.proof`.
- `net device issue --out <FILE>` writes a proof to a path that you choose. That file is a copy to carry to the device. It is not part of `~/.thenet/`.

The [threat model](threat-model.md) says what protects these files and what does not.
