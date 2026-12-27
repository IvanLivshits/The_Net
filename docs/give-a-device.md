# Give a device to another person

A device belongs to a person because it has a proof for its node key. To give the device away, you reset it: it forgets the proof and gets a new key. The old proof then matches no key.

## First: a machine with your root keys

Do not give away a machine that holds your root keys. The root keys are your identity. Someone who has them can issue devices in your name.

Move the keys first:

1. On the machine, run `net root export --out <FILE>`. It writes the backup file of the identity and asks for a passphrase of the backup.
2. Bring the file to another device of yours and run `net root import --from <FILE>` there.
3. Remove the root directory (`~/.thenet/root`) from the machine.

An identity in quorum mode has no backup file: the command refuses and says so. `net root export --current` and `--next` print the short strings only for an identity that never rotated and has no recovery phrase.

`net pair join --reset` refuses to run while the machine has a root directory. `net device reset` runs, but it leaves the root keys where they are and tells you so.

## To a family member

The new owner runs `net pair invite` on the machine that holds their root keys.

On the device, run:

```
net pair join <their invite> --reset
```

The command asks you to type `reset`. Then the device forgets the old proof, gets a new key, and joins the new owner. The two machines show 6 digits, and the new owner compares them and answers `y`.

The command prints the old key of the device. The previous owner then runs this on the machine that holds their root keys:

```
net device revoke <old key>
```

If the invite is mistyped, the command stops and changes nothing. If the join fails after the reset, the device stays reset: it has a new key and no proof. Get a new invite and run `net pair join <new invite>`.

## You sell the device or give it away

Before you hand the device over, run:

```
net device reset
```

Stop each `net listen` on the device first. The command prints the old key. Then revoke the old key on the machine that holds your root keys:

```
net device revoke <old key>
```

The new owner pairs the device in the usual way, with `net pair join <their invite>`.

## The previous owner is gone, or lost the root keys

Reset the device and join the new owner:

```
net pair join <their invite> --reset
```

This is enough. The old proof is useless without the old key, and the device no longer uses that key. A revocation of the old key is only cleanup, and nobody needs to do it.

## What a reset does not do

A reset removes the old key file, but it does not wipe the disk. The old key can stay readable on the disk until the disk overwrites it. Someone who reads it there can act as the old device until the previous owner revokes the old key. So revoke the old key when you can. See the [threat model](threat-model.md).
