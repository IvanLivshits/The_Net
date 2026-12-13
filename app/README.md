# The Net: desktop app

The app is a window on top of `net-core`. It uses the same files as the `net` command, so both work on one identity. [ADR 0009](../docs/adr/0009-desktop-app.md) gives the reasons for the stack.

- `src-tauri` is the Rust side: the window and the bridge to `net-core`.
- `ui` is the front end: React with TypeScript, built with Vite.

The app is a Cargo workspace of its own, with its own `Cargo.lock`. The checks of the main workspace do not build it.

## What you need

- Rust, from [rustup](https://rustup.rs).
- Node.js 22.12 or later, with npm.
- The web view of your system:
  - Linux (Debian, Ubuntu): `sudo apt install libwebkit2gtk-4.1-dev librsvg2-dev build-essential`
  - macOS: the Xcode command line tools, `xcode-select --install`. The web view is part of the system.
  - Windows: the Microsoft C++ Build Tools. WebView2 is part of Windows 10 and 11.

## Build and run

Run all commands in `app/ui`. Install the packages one time, from the lock file:

```
npm ci
```

Start the app for development. The window reloads when you change a screen.

```
npm run app
```

Build the release binary. It is `app/target/release/the-net` (`the-net.exe` on Windows).

```
npm run app:build
```

Installers are not built yet.

To try the app on another identity, set `NET_KEY_FILE` and `NET_ROOT_DIR`, as for the `net` command.

## What the app does

- With no identity on the machine, "Plant a new identity" makes one. The steps are the passphrase, the name of this device, the recovery phrase, the repeat of the phrase and the planting. Nothing is written before the last step. Cancel writes nothing.
- The new identity is in phrase mode, and this machine is its first device. The `net` command works on it at once.
- With an identity, the window shows the person, the devices, the state of the node, the protection status and its warnings.
- "Add a device" on the machine with the root keys makes an invite: text, a copy button and a QR code. The invite works one time, for 10 minutes.
- "Join my devices" on a new machine takes the invite. Both machines show the same 6 digits, and the person approves on the machine with the root keys.
- On the machine with the root keys, the list of devices shows which devices answer: online or not, direct or through a relay, and the time of the answer. The check runs when the screen opens and on "Check again". On the roots, a filled dot is a device that answered.
- "Remove…" on another device asks for the name of that device and the passphrase. The device then loses access on each device that has the new list. This cannot be undone.
- A device without the root keys shows the person, itself and the state of the node.
- A device that was removed says so and offers "Reset this device". A healthy device without the root keys has the same action. A reset deletes the key and the certificate of the device, and the app shows the first run again. The machine with the root keys has no reset in the app.
- When the node starts, the app brings the files of the machine up to date. This is necessary after a rotation or a revocation that the `net` command made.
- "Grow from seed" has no action yet. It stays for recovery.

The node of the app starts when the machine is a device of an identity, and it stops when the window closes. It uses the default relays, so a pairing between two machines needs the internet. The tests do not: they use a directory in memory.

The recovery phrase shows one time, and the app cannot copy it. Write it down.

## Where the code is

- `src-tauri/src/bridge.rs` reads the identity, its devices and its protection status. `src-tauri/src/plant.rs` holds the draft of a new identity. `src-tauri/src/session.rs` holds the node, the stream of events, the invite, the join, the check of the devices, the removal and the reset. `src-tauri/src/qr.rs` draws the QR code. `src-tauri/src/main.rs` has the commands. Each command is also in `src-tauri/build.rs` and in `src-tauri/capabilities/main.json`, and a test compares the three lists.
- `ui/src/flow.ts` decides the next step. `ui/src/Steps.tsx` has the screens of the steps. `ui/src/Plant.tsx` joins them to the bridge. `ui/src/Pair.tsx` adds a device, and `ui/src/Join.tsx` joins one. `ui/src/Remove.tsx` removes a device and resets this one. `ui/src/Identity.tsx` is the screen of an identity.
- `ui/src/wording.ts` has every text of the app. A warning shows the sentence of the core, and this file adds the action.

## Checks

One command runs every check of the app. It runs the type check, the build and the tests of the front end. Then it runs `cargo fmt`, clippy and the tests of the Rust side.

```
npm run check
```

From the root of the repository the same command is `npm --prefix app/ui run check`.

The tests of the Rust side derive keys with small Argon2id parameters, so they are fast. They build the store with `RootStore::with_small_recovery`, which only a debug build has. One test uses the real cost: about 2 seconds and 512 MiB.

## Fonts

The fonts are files in `ui/src/fonts`, and the app loads them only from its own bundle. Their licences are in `ui/public/licenses` and go into every build.

| Font | Use | Licence |
|---|---|---|
| Marcellus | The mark "THE NET" | SIL Open Font License 1.1 |
| IBM Plex Sans | All other text | SIL Open Font License 1.1 |
| IBM Plex Mono | Keys and numbers | SIL Open Font License 1.1 |

## Root drawings

The root drawings are part of the project and are covered by its licence. They are the four files `roots-01.svg` to `roots-04.svg` in `ui/assets-src/roots`. Each file is one path in the colour of the page, and the app shows the files from its own bundle.

The script `trace.py` in the same directory produces the SVGs from source images. The maintainer keeps the source images outside the repository. Git ignores `*.jpg` and `*.png` in that directory.

The script needs Python 3 with OpenCV and NumPy:

```
pip install opencv-python-headless numpy
```

With the four source images in `ui/assets-src/roots`, run these commands there. The last number of the first command cuts 930 pixels from the top of the image.

```
python3 trace.py roots-01.jpg roots-01.svg 930
python3 trace.py roots-02.jpg roots-02.svg
python3 trace.py roots-03.jpg roots-03.svg
python3 trace.py roots-04.jpg roots-04.svg
```

The SVGs in the repository are the canonical drawings. With OpenCV 5.1.0 these commands give the same bytes as the four files in the repository.

`ui/src/roots/drawings.ts` stores two things for each drawing: the place of the trunk and the tip points for the dots of devices. A new drawing needs new values there, and the tests check that each tip point lies on its drawing.
