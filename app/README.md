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
- For the sound of a call: `cmake` on each system, and on Linux the headers of ALSA, `sudo apt install libasound2-dev cmake`.
- For the engine of a model: `cmake` and `libclang` on each system. Linux: `sudo apt install cmake libclang-dev`. macOS: `brew install cmake`, and the Xcode command line tools have `libclang`. Windows: `winget install Kitware.CMake LLVM.LLVM`.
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

Build the packages of your system: an AppImage and a `.deb` on Linux, a `.dmg` on macOS, an installer on Windows. They are in `app/target/release/bundle`. The bundler downloads its tools for this, and [ADR 0010](../docs/adr/0010-app-packages.md) lists them.

```
npm run app:bundle
```

To try the app on another identity, set `NET_KEY_FILE` and `NET_ROOT_DIR`, as for the `net` command.

Each of these commands first builds the program with the engine of a model, `the-net-engine`, and puts it in `src-tauri/binaries`. `npm run engine` does only that. The first build takes a few minutes, because it builds llama.cpp.

### On a Mac, from the source

Install three things: the Xcode command line tools (`xcode-select --install`), Rust from [rustup](https://rustup.rs), and Node.js 22.12 or later. Install `cmake` too: the codec of a call builds with it.

Set the three values of the shared relay in the shell of the build. They are public, and a maintainer of the repository gives them to you ("The shared relay of a build" below). Then run the one command in `app/ui`:

```
export NET_SHARED_RELAY_KEY=<the key of the relay>
export NET_SHARED_RELAY_ADDRESS=<IP:PORT>
export NET_SHARED_RELAY_RECORD=<the record in hexadecimal>
npm ci && npm run app:mac
```

The command builds `app/target/release/bundle/macos/The Net.app` for the processor of your Mac and opens it. Start the app as this bundle, not as the bare program `the-net`: only the bundle holds the sentence that macOS shows when it asks for the microphone, and macOS ends a program that opens the microphone without that sentence. macOS does not mark an app that your own machine built, so it starts with no warning.

## Install a package

The release page of the repository has the packages for macOS and Windows. The packages for Linux are not built for a release now: build them on your machine with `npm run app:bundle`. The lines for them below tell how to install such a file. No package is signed, so macOS refuses the app after a download and Windows warns at the first start. The app has no update check: a new version is a new download.

| System | File |
|---|---|
| Linux, Debian or Ubuntu | `the-net_<version>_linux_amd64.deb` |
| Linux, other | `the-net_<version>_linux_x86_64.AppImage` |
| macOS 10.15 or later, Apple silicon or Intel | `the-net_<version>_macos_universal.dmg` |
| Windows 10 or 11, 64-bit | `the-net_<version>_windows_x64-setup.exe` |

### Check the file

Each package has a file with the same name and `.sha256` at the end. Download both into one directory. The release page also shows the sums.

- Linux: `sha256sum -c the-net_<version>_linux_amd64.deb.sha256`
- macOS: `shasum -a 256 -c the-net_<version>_macos_universal.dmg.sha256`
- Windows, in PowerShell: `Get-FileHash the-net_<version>_windows_x64-setup.exe`. Compare the result with the sum in the `.sha256` file. PowerShell shows capital letters, and the file has small letters.

The check must say `OK`, or the two sums must be equal. If not, do not open the file.

### Linux

- `.deb`: `sudo apt install ./the-net_<version>_linux_amd64.deb`. Start "The Net" from the menu, or run `the-net`.
- AppImage: `chmod +x the-net_<version>_linux_x86_64.AppImage`, then start the file. It needs FUSE 2: on Ubuntu 24.04 that is `sudo apt install libfuse2t64`. Without FUSE, start it with `--appimage-extract-and-run`.

### macOS

Apple did not sign this package. macOS marks each file that a browser downloads, and it refuses to start a marked app that Apple did not check.

1. Open the `.dmg` and move "The Net" to Applications.
2. Run this command in Terminal, then start the app:

```
xattr -dr com.apple.quarantine "/Applications/The Net.app"
```

The command removes the mark of the download from the app, and it changes nothing else. It is necessary because the app has no signature of Apple, so macOS has nothing to check it with.

At the first call, and at the first visit of the Sound tab, macOS asks if The Net may use the microphone. Choose "Allow".

### Windows

1. Start the installer. Windows shows "Windows protected your PC". Choose "More info", then "Run anyway".
2. The installer needs no administrator. It installs for your user.
3. The app needs the WebView2 Runtime of Microsoft. Windows 11 has it, and almost every Windows 10 has it. If it is missing, the installer says so and stops. It downloads nothing. Install the "Evergreen Standalone Installer" of WebView2 from Microsoft, then start the installer again.

### Remove the app and its data

The identity is not in the app. It is in the directory `.thenet` of your home directory: the keys of this device, and the root keys on the root machine. Removing the app keeps that directory.

Before you delete `.thenet`, read this: on the root machine, the directory holds your root keys. Without the recovery phrase you cannot get the identity back.

| System | Remove the app | Remove the data |
|---|---|---|
| Linux, `.deb` | `sudo apt remove the-net` | `~/.thenet`, `~/.local/share/net.thenet.app`, `~/.cache/net.thenet.app` |
| Linux, AppImage | Delete the file | The same |
| macOS | Move "The Net" from Applications to the Trash | `~/.thenet`, `~/Library/WebKit/net.thenet.app`, `~/Library/Caches/net.thenet.app` |
| Windows | Settings, Apps, "The Net", Uninstall | `%USERPROFILE%\.thenet`, `%LOCALAPPDATA%\net.thenet.app` |

The directories other than `.thenet` belong to the web view. They hold no key.

## A test for a tester

You need two computers and the internet. The test takes about 10 minutes.

1. On the first computer, start the app and choose "Plant a new identity". The first step says that this device connects through the relay of The Net project, and what that server sees. Choose "Continue". Then give a passphrase and a name, write down the 7 words, and type them again. The app shows your identity with one device, and the line "This device is online through the relay of The Net project".
2. On the first computer, choose "Add a device" and give the passphrase. The app shows an invite. Choose the copy button and send the invite to the second computer. The invite works one time, for 10 minutes.
3. On the second computer, start the app and choose "Join my devices". Paste the invite, read the sentence about the relay, choose "Continue", and give a name. Both computers show 6 digits.
4. Compare the digits. If they are equal, choose "They match" on the first computer. The second computer shows the identity.
5. On the first computer, the list shows two devices. The second one says "Online", with "direct" or "through a relay" and a time. Its dot on the roots is filled.
6. Close the app on the second computer. On the first computer, choose "Check again". The second device says "Did not answer.", and its dot is empty.
7. Start the app on the second computer again, and choose "Check again" on the first one. The device is online again.
8. On the first computer, choose "Remove…" next to the second device. Type its name and the passphrase, and choose "Remove the device". The device leaves the list.
9. The second computer says "This device was removed from your identity". Choose "Reset this device" and confirm. The app shows the first screen again.

Tell the maintainer the system and its version, each step that did not do what this list says, and what the screen showed.

The list is for a package of the project, which names the shared relay. A build without the shared relay asks about the public relays in the place of the sentence about the relay: choose "Use the public relays" on both computers.

## A first call between two machines

Two persons, each on a computer with a microphone and the internet. On macOS and Windows each person installs the package ("Install a package" above). On Linux the app is a local release build from the repository, with the three variables of the shared relay set ("The shared relay of a build" below).

1. Each person starts the app.
2. Each person chooses "Plant a new identity", reads the sentence about the relay of the project and chooses "Continue", gives a passphrase and a name, and writes down the 7 words.
3. Both choose "Friends". The first person chooses "Add a friend", copies the invite and sends it to the second person. The invite works one time, for 10 minutes.
4. The second person chooses "I have an invite" and pastes it. Both screens show 6 digits. Compare them, give a name for the friend, and choose "They match" on both computers.
5. The first person chooses "Call" in the row of the friend. The second person chooses "Accept". The bar on top shows "Direct connection" or "Through a relay" and the delay.
6. "Mute" stops the microphone. "Hang up" ends the call.

The app uses the default microphone and the default speaker of the system. The app must be open on both computers. Use headphones: the app does not remove echo.

## What the app does

- With no identity on the machine, "Plant a new identity" makes one. The steps are the public relays or the sentence about the shared relay, the passphrase, the name of this device, the recovery phrase and the repeat of the phrase. Then the app plants the identity. Nothing is written before the last step. Cancel writes nothing.
- The new identity is in phrase mode, and this machine is its first device. The `net` command works on it at once.
- On a build without the shared relay, "Plant a new identity" starts with the step "Public relays", and "Join my devices" has it as its second step, after the invite. It says who runs the public relays and the lookup service, what they see and what they do not see. The texts come from `net-core`. "Use the public relays" turns them on for this device. "Not now" leaves them off. The app writes the answer before a node starts.
- With "Not now", the planting goes on, and the device then reaches no other device. A join cannot go on: the step says that this device must reach the device that holds the identity, and offers "Use the public relays" or "Close".
- An identity from a version before this step has no answer. The app asks one time when it starts.
- With an identity, the window shows the person, the devices, the state of the node, the protection status and its warnings.
- The state line says "Online through public relays" or "No relay: your devices cannot reach each other". On a device with a relay list it says that the device is online through its own relay or through the relay of The Net project, or that the relay does not answer. The link under it changes the choice, and the node starts again. With no relay, "Add a device" makes no invite and says why.
- While a `net` command uses this device, for example `net pair invite` or `net relay serve` that started after the app, the state line says "Another command of The Net is using this device. This one is paused until it ends". The app does not check the devices in that time and keeps what it knew. The earlier line comes back when the command ends. When the machine runs `net relay serve` and an invite of the app names that relay, the app shows the invite only after the relay took it.
- "Add a device" on the machine with the root keys makes an invite: text, a copy button and a QR code. The invite works one time, for 10 minutes.
- "Join my devices" on a new machine takes the invite first. Then comes the step "Public relays", or the sentence about the shared relay for an invite that names it, and then the name of the device. Both machines show the same 6 digits, and the person approves on the machine with the root keys.
- On the machine with the root keys, the list of devices shows which devices answer: online or not, direct or through a relay, and the time of the answer. The check runs when the screen opens and on "Check again". On the roots, a filled dot is a device that answered.
- "Remove…" on another device asks for the name of that device and the passphrase. The device then loses access on each device that has the new list. This cannot be undone.
- A device without the root keys shows the person, itself and the state of the node.
- A device that was removed says so and offers "Reset this device". A healthy device without the root keys has the same action. A reset deletes the key and the certificate of the device, and the app shows the first run again. The machine with the root keys has no reset in the app.
- When the node starts, the app brings the files of the machine up to date. This is necessary after a rotation or a revocation that the `net` command made.
- "Grow from seed" has no action yet. It stays for recovery.
- The Sound tab has the switch "Noise suppression" under the level bar, and it is on at the start. It takes steady noise out of the microphone before the sound goes to the friend and turns the room down while the person does not speak. The line under it says what it costs: about 10 ms of delay. The level bar shows the sound after it. A change takes effect at once, also in a call. The setting stays on this device.
- The tab "Assistant" has a field for a request in words, in English or in Russian: "ping Igor", "call Igor", "hang up". The app pings the friend and calls only if the friend answers. The name can be the start of the name of a friend, in Latin or in Cyrillic letters. The field works with no model on the machine, and the exchange is gone when the app closes. [ADR 0015](../docs/adr/0015-assistant.md) gives the rules.
- The tab "Assistant" runs a language model on this machine, with the processor only. It shows the memory and the cores of the machine and three models, with a mark on the one that fits. Before the first download it says where the file comes from and what the two hosts see, and it asks one time. A download shows its bytes, its percent and its speed, with "Pause" and "Cancel", and it goes on from its part after the app was closed. The app checks the file against the SHA-256 of its list and deletes a file that differs. A model that is there shows the path of its file, "Delete the model" and a trial: a request, an answer that comes piece by piece, and three numbers. The models lie in `~/.thenet-models`, or in the directory that `NET_MODELS_DIR` names. The engine is a program of its own that the app stops when you leave the tab. [ADR 0014](../docs/adr/0014-local-model.md) gives the rules. The assistant does nothing for the person yet.

### The shared relay of a build

A build of the app can name one relay that serves the devices of each person. Then a new identity needs no server of n0 and no relay of its own.

- The build reads three public values from the variables `NET_SHARED_RELAY_KEY`, `NET_SHARED_RELAY_ADDRESS` and `NET_SHARED_RELAY_RECORD`: the key of the relay (`tnr_…`), one `IP:PORT`, and the bytes of the file that `net relay record FILE` wrote on the relay machine, in hexadecimal.
- The values of the relay of the project are not in the repository. They are variables of the repository on GitHub with the same three names. The workflow of the packages gives them to the build and fails without them. The workflow of the checks gives them too, and it goes on without them, because a fork has none.
- A local build has no shared relay unless the three variables are set. For a relay of a test, the directory `app/shared-relay/` with the files `key`, `address` and `record` does the same: the file `record` is the file of `net relay record FILE` as it is. A variable replaces its file.
- A person on Linux builds the app with the relay of the project by hand. The three values are public: a maintainer of the repository reads them with `gh variable list` or on the page of the variables of the repository, and gives them to the person. The person sets the three variables in the shell of the build only, and builds from `app/ui`:

  ```
  export NET_SHARED_RELAY_KEY=<the key of the relay>
  export NET_SHARED_RELAY_ADDRESS=<IP:PORT>
  export NET_SHARED_RELAY_RECORD=<the record in hexadecimal>
  npm run app:build
  ```

  The program is `app/target/release/the-net`. A later build in a shell without the variables has no shared relay again.
- Without the three values the app behaves as before. With values that do not fit each other, the app writes one line to the standard error and behaves as before, and a test of the bridge fails.
- "Plant a new identity" and "Finish this device" add the relay to the relay list of the person and store its record. The node then runs on that relay, and it uses no public relay. A device that joins gets the list and the record in the pairing.
- The screen says: "This device connects through the relay of The Net project. That server sees the address of this device and which devices it talks to, and it cannot read or hear anything." On such a build, "Plant a new identity" has this sentence as its first step, in the place of the step "Public relays", and it writes no choice for the public relays. The app does not ask about them later.
- The choice for the public relays stays where it was: the link "Use the public relays…" under the state line. On a device that uses the shared relay, that screen says: "This device uses the relay of The Net project. It does not use the public relays, whatever the choice is."
- An identity from before does not move by itself. The screen then says: "This device is not on the relay of The Net project, so it does not reach friends who are." To move it, run two commands on the machine with the root keys, with the app closed, and start the app again:

```
net relay add <the key of the relay>
net relay import <the file of the address record>
```

- Each other device of that person gets the list and the record when it next connects to the machine with the root keys, through the relay that it used before.
- "Join my devices" asks for no public relay when the invite names the shared relay of the build. In the place of that question the person reads the sentence about the shared relay. After the join the device runs only on the shared relay.

The node of the app starts when the machine is a device of an identity, and it stops when the window closes. It uses the public relays only after the person turned them on. A pairing between two machines needs the internet and one of three things: the shared relay of the build, an own relay of the person, or the public relays. The tests do not: they use a directory in memory.

The recovery phrase shows one time, and the app cannot copy it. Write it down.

## Where the code is

- `src-tauri/src/bridge.rs` reads the identity, its devices and its protection status. `src-tauri/src/plant.rs` holds the draft of a new identity. `src-tauri/src/session.rs` holds the node, the stream of events, the choice for the public relays, the invite, the join, the check of the devices, the removal and the reset. Its parts are in `src-tauri/src/session/`: `state.rs` has the state of the node, `friends.rs` the friends, `calls.rs` the calls and their sound, and `shared.rs` the shared relay of the build. `src-tauri/src/qr.rs` draws the QR code. `src-tauri/src/main.rs` has the commands. Each command is also in `src-tauri/build.rs` and in `src-tauri/capabilities/main.json`, and a test compares the three lists.
- `ui/src/flow.ts` decides the next step. `ui/src/Steps.tsx` has the screens of the steps. `ui/src/Plant.tsx` joins them to the bridge. `ui/src/Pair.tsx` adds a device, and `ui/src/Join.tsx` joins one. `ui/src/Consent.tsx` has the screens of the choice for the public relays. `ui/src/Remove.tsx` removes a device and resets this one. `ui/src/Identity.tsx` is the screen of an identity, `ui/src/Roots.tsx` draws its roots, and `ui/src/Screen.tsx` is the frame of each screen. `ui/src/Friends.tsx` has the friends, and `ui/src/Call.tsx` the bar of a call.
- `src-tauri/tauri.conf.json` has the settings of the app and of its packages, and `src-tauri/tauri.dev.conf.json` has the settings that only `npm run app` uses. The version is in `Cargo.toml` of this directory and nowhere else. `src-tauri/windows/hooks.nsh` is the check for WebView2 in the Windows installer. `scripts` has the scripts of the package workflow.
- `ui/src/wording.ts` has every text of the app. A warning shows the sentence of the core, and this file adds the action.

## Checks

One command runs every check of the app. It runs the type check, the build and the tests of the front end. Then it builds the program with the engine of a model and runs `cargo fmt`, clippy and the tests of the Rust side.

```
npm run check
```

From the root of the repository the same command is `npm --prefix app/ui run check`.

After a release build, one more command reads the release binary and the built front end. It fails if they hold a test switch, the address of the development server, a source map or a test.

```
npm run check:release
```

On a pull request the CI runs the first command on Linux and Windows and builds nothing. On `main` it runs the first command on macOS too, and it makes the release build and runs the second command on macOS and Windows.

The tests of the Rust side derive keys with small Argon2id parameters, so they are fast. They build the store with `RootStore::with_small_recovery`, which only a debug build has. One test uses the real cost: about 2 seconds and 512 MiB.

## Fonts

The fonts are files in `ui/src/fonts`, and the app loads them only from its own bundle. Their licences are in `ui/public/licenses` and go into every build.

| Font | Use | Licence |
|---|---|---|
| Marcellus | The mark "THE NET" | SIL Open Font License 1.1 |
| IBM Plex Sans | All other text | SIL Open Font License 1.1 |
| IBM Plex Mono | Keys and numbers | SIL Open Font License 1.1 |

## Icon

The icons in `src-tauri/icons` come from a script. It needs only Python 3, and two runs give the same files.

```
python3 ui/assets-src/icon/icon.py
```

`--check` compares the result with the files in the repository.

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
