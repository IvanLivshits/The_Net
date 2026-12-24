# Manual tests

The tests of this list need real machines, real networks and people. No automatic test can do them. To run the list is task 1.10.1.

How to use it:

- Do each item on a release build of the same commit: `cargo build --release -p net-cli`.
- An item passes only if you see each sentence of "You must see", word for word.
- Write one line for each item in the table at the end, in the same change that reports the test.
- Never write a passphrase, a recovery phrase, an invite or a backup string in the table, in a log or in a message.
- On Windows the binary is `net.exe`. Run it as `.\net.exe` from its directory.

"Home" is the machine with the root keys. The examples use the port 7842.

## 1. A home router with port mapping

1. At home: `net relay serve`. Give no address.
2. In another terminal: `net relay status`.
3. On a phone or a laptop on another network, for example mobile data: pair with `net pair invite` at home and `net pair join <invite>` there. Then `net dial <id of home> --count 1` there.
4. At home: `net relay status` again.

You must see:

- After step 2: `A port is open on your router. This is not tested from outside.`
- After step 3, on the device: `connected in`.
- After step 4: `A device of yours reached this relay from outside your network.`

## 2. A home router without port mapping

1. At home: `net relay serve --no-port-mapping`.
2. In another terminal: `net relay status`.
3. On a device on the same network: `net dial <id of home> --count 1`.
4. On a device on another network: the same command.

You must see:

- After step 2: `This relay works only for devices on this network: no one outside your network can reach it.`
- After step 3: `connected in`.
- After step 4: `This device cannot reach your own relay. It cannot reach your other devices until it can.`

## 3. A relay on a rented server

1. At home: `scripts/two_machines.sh <user@host> <IP:7842>`. The script prints each step and stops at the first step that fails.
2. On a device of yours on another network: `net listen`. Then at home: `net devices`.
3. Run the script a second time.

You must see:

- After step 1: `All steps are done.` Above it, in the status of the relay: `A device of yours reached this relay from outside your network.` and `mode     : relay only: no root keys and no device proof on this machine`.
- After step 2: the line of the device has `yes` in the column `ONLINE`.
- After step 3: `No second relay was started.` and `All steps are done.`

## 4. The three systems

Do this one time on Linux, one time on macOS and one time on Windows. The machine of the test is a device. Home can be any system.

1. `net id`. On Windows: `.\net.exe id`.
2. Pair the machine: `net pair invite` at home, `net pair join <invite>` on the machine.
3. On the machine: `net device show`, then `net listen`.
4. At home: `net devices`, then `net dial <id of the machine> --count 1`.
5. Stop `net listen` with Ctrl-C.

You must see:

- After step 1: one line of 64 characters.
- After step 2, at home: `Do the 6 digits match the new device?` The digits are the same on both machines.
- After step 4: `yes` in the column `ONLINE` for the machine, and `connected in`.
- After step 5: the command ends, and the terminal takes the next command.

On Windows also: start `net relay serve --address <IP:7842>` one time and read `net relay status`. With an IPv6 address the status must say: `This system does not serve IPv4 and IPv6 on one port. The relay serves only IPv6 and publishes no IPv4 address.`

## 5. A second person on another network

The second person holds a device of yours for the time of the test. That person is on another network, in another home.

1. At home: `net relay serve`, or the relay of item 3. In another terminal: `net pair invite`.
2. Give the invite to the second person by a channel that you trust. That person runs `net pair join <invite> --name guest`.
3. Compare the 6 digits by voice, and answer `yes` at home.
4. The second person runs `net listen`. At home: `net devices`.

You must see:

- After step 3, on the device of the second person: the path of the stored proof, and no error.
- After step 4: the line `guest` has `yes` in the column `ONLINE`.

## 6. Revoke the device of the second person

Do this after item 5, while the second person still runs `net listen`.

1. At home: `net device revoke guest`.
2. At home: `net dial <id of guest> --count 1`.
3. At home: `net devices`.
4. The second person runs `net listen` again.
5. With the relay of item 3: keep `net listen` running at home, then `net relay status` on the relay machine.

You must see:

- After step 1: `guest is revoked (list version 1)`. The version is higher if you revoked a device before.
- After step 2, at home: `is a revoked device of your person`. On the device of the second person, `net listen` ends with: `this device is revoked: the revocation list of its person names it. It does not connect to the devices of the person any more.`
- After step 3: the line `guest` ends with `revoked`.
- After step 4: the same sentence as after step 2, and the command ends.
- After step 5: the line `revoked  :` shows the new version.

## 7. A rotation in quorum mode

No automatic test does this: a device asks for the approval of a share only in a terminal. You need home and two other devices of yours, and all three can reach one relay.

1. On the two devices: `net listen`. At home: `net root quorum start`. Write the phrase down and type it again.
2. At home: `net root rotate`. Type `rotate`, the passphrase and the phrase.
3. Home shows a code. One device asks a question with the same code. Answer `y` there.

You must see:

- After step 1: `The identity is in quorum mode: any 2 of your recovery phrase and 2 devices restore the next root key.` and `2 of 2 devices have their new share.`
- In step 3, at home: `Now approve the request on one of your devices`. On the device: `asks for the recovery share of this device. Code:` and, after the answer, `Approved.`
- At the end, at home: `Rotated to root key number 2. 3 devices got a new certificate.`

Then do step 2 one more time and answer `n` on the device. You must see `Rejected.` there, and at home a text with `Nothing was changed.`

## 8. A rotation with a lost phrase

No automatic test does this, for the same reason. Start from the end of item 7.

1. On the two devices: `net listen`.
2. At home: `net root rotate --lost-phrase`. Type `rotate` and the passphrase. Do not type the old phrase.
3. Answer `y` on both devices.
4. Home shows a new phrase. Write it down and type it again.
5. At home: `net root status`.

You must see:

- In step 3, on each device: the question with the code of home, then `Approved.`
- After step 4: `Your old phrase restores nothing after this rotation.` and `Rotated to root key number 3.`
- After step 5: the mode is quorum, and the status names both devices with their shares.

## Results

| Date | Item | System and network | Commit | Result | Notes |
| --- | --- | --- | --- | --- | --- |
| | | | | | |
