# 0009: desktop app

## Context

The Net has a core library, `net-core`, and a command line. The first live tests run on a desktop app for Linux, macOS and Windows. Two rules of the project decide most of this record:

- What a person needs to know lives in the core as typed data. A program only shows it.
- There are no servers of other parties. The app loads nothing from a CDN, sends no telemetry and has no update check that calls home.

This record decides the stack of the app and how the app uses the core. Task 6.1.1 adds the first window, which only reads. Tasks 6.1.2 to 6.1.5 add the rest.

## Decision

### The stack

- Tauri 2 gives the window and the bridge between the screens and Rust.
- The screens are React with TypeScript, built with Vite.
- All logic is `net-core`, in the process of the app.

We compared three stacks:

| | Tauri 2 | Electron | Native Rust GUI (egui, iced) |
|---|---|---|---|
| Use of `net-core` | In the process. The bridge is a list of Rust functions. | A second layer: a Node addon or a helper process with its own protocol. | In the process, with no bridge. |
| Where secrets pass | From the web view to Rust one time. Rust holds and clears them. | Through the web view and through Node, in memory that JavaScript manages. | Only in Rust. |
| Phones later | Tauri 2 builds for iOS and Android with the same screens. | No. | Partly. Text input and accessibility are weak on phones. |
| Size | About 13 MB for the release binary on Linux. The web view comes from the system. | About 100 MB or more: it carries Chromium and Node. | About 10 to 20 MB. |
| The three systems | Yes, with three different web views. | Yes, with one engine. | Yes. |
| The design below | Plain CSS and SVG. Fonts, themes and text selection work as on the web. | The same. | Hard: a custom serif mark, drawn roots and system themes need custom code. |

Electron fails on the first two rows. A native Rust GUI is best on those rows and fails on the last one, and on phones. Tauri keeps the secrets in Rust and lets us build the design with common tools.

The known risk of Tauri is the web view. It is WebView2 on Windows, WKWebView on macOS and WebKitGTK on Linux. They do not render alike, and WebKitGTK is the weakest: it is slower, and its version depends on the distribution. How we watch it:

- The screens use only plain CSS and SVG that the three engines have had for years. A new CSS feature may only improve a screen. It must not carry one.
- The developer opens the window at the end of each task of the app, and the report names the system. Before a release, a person opens the app on the three systems.
- The roots are SVG paths in the bundle, so their shape does not depend on the engine.
- If WebKitGTK blocks a task, the bridge stays as it is and only the window changes. A native GUI for Linux alone is the way out.

### How the app talks to the core

- The core runs in the process of the app. There is no local daemon in version 1.
- The app has one node. The node starts with the app when this machine is a device of an identity, and it runs until the window closes. A machine with no identity starts a node only when the person joins their devices. The start never blocks the window.
- The node used the default relays and the default address lookup when this record was written. Now `Locations::node_config` decides: the own relays or the shared relay of a device that holds a relay list, the public services only after the person turned them on, and no relay otherwise ([ADR 0011](0011-own-relay.md)).
- The app builds the node from `Locations::node_config`, which the command line also uses.
- The bridge is thin. It is a list of commands and one stream of events. A command calls the core and returns typed data.
- The stream is one Tauri channel that the window gives to the command `events`. So the window needs no permission of the event system. The stream carries the state of the node, which the bridge reads from `NetEvent` values (`LocalMode`, `Online`, `RelayUnreachable`), and the steps of a pairing. A window that opens the stream gets the current state at once. The bridge decides no fact and no severity. It copies no logic of the core: a rule that the app and the command line both need is a function of the core.
- The build names each command, and a capability file gives each window its commands. A window can call nothing else.
- A slow call of the core runs off the main thread, with `spawn_blocking`. The derivation of a key from the recovery phrase (Argon2id) takes about 2 seconds and 512 MiB.
- The future of an async command is small. Tauri builds it on the main thread of the window and, in a release build, moves it by value before a worker runs it. That thread has 1 MiB on Windows, and a future that held the start of a node overflowed it (task 6.3.1). So the bridge puts the future of `Node::bind` on the heap with `Box::pin`, and a command whose body would hold a large future does the same. A test sends the plant flow through the real handler of the commands from a thread of 1 MiB, and again from one of 512 KiB. For this test only, the test profile builds tauri without debug assertions, as a release does: with them tauri puts each future on the heap itself and hides the defect.
- The program for Windows asks for a stack of 8 MiB for its main thread, with a flag of the linker in `build.rs`. This is a margin, not the measure above.
- When the main window closes, the app quits and the node closes with it. The small window of a call closes with it, and a call ends as the node closes: no call goes on with only the small window. Version 1 has no tray icon. A tray icon does not show on GNOME without an extension, and it needs one more system library. A hidden process that holds keys is a surprise for the person.

### The front end

- React with TypeScript, built with Vite. There is no UI kit, no Tailwind and no component library. The style is plain CSS with custom properties for the palette, written for this design.
- The dependencies are few and their versions are exact. Both lock files are in the repository, and a build installs with `npm ci`.
- The web view has no network access. A strict content security policy lets it load only files of the app. It talks only to the bridge. A test reads the built front end and fails on an address of another machine.
- All assets and fonts are in the bundle. The fonts are Marcellus for the mark, IBM Plex Sans for text and IBM Plex Mono for keys and numbers. Each font file comes with its licence, the SIL Open Font License 1.1.
- The roots are four drawings, each one SVG path in the colour of the page. They are files of the project and go into the bundle. A hash of the `PersonId` chooses the drawing, so one person sees the same roots on every device. Each drawing has a list of tip points where the dots of devices sit. A tip point is the very end of a root. The first is this device. The roots are lighter in the dark theme (`#6B9094`), for a contrast of 3:1 or more.

### Planting an identity

- The flow has one step for each screen, in the frame of the first window. The steps are the public relays or the sentence about the shared relay, the passphrase, the name of this device, the recovery phrase, the repeat of the phrase, the planting and the identity.
- The bridge holds a draft in memory: the passphrase, the name and the phrase. The bridge writes nothing before the last step. Cancel drops the draft. A crash before the last step leaves no file.
- The commands are `plant_start`, `name_hint`, `plant_name`, `plant_phrase`, `plant_check`, `plant_finish` and `plant_cancel`. `plant_finish` refuses a draft whose phrase the person did not repeat.
- The core checks the passphrase (`Passphrase::check_new`) and the name (`DeviceName`). The core finds the first wrong word of the repeat (`RecoveryPhrase::first_difference`). The screen shows the position and never a word.
- The field of the name starts with `HOSTNAME`, the file `/proc/sys/kernel/hostname` or `COMPUTERNAME`, in that order, if one gives a name. The bridge reads them and starts no process. On macOS none of them exists, and the field starts empty. The person can change the name or leave it empty.
- The last step calls `RootStore::init_with_phrase`, makes the node key and calls `RootStore::own_device`. So this machine is a device of the person at once, with its certificate and its proof. The command line calls the same function of the core.
- The last step runs off the main thread. The roots grow in while it runs and when the identity shows. The animation is off when the system asks for reduced motion.
- The app has no way to copy the phrase, and the words are not selectable. Other programs read the clipboard. Clipboard managers keep a history, and some send it to other machines. The cost is real: a person who keeps the phrase in a password manager types 7 words by hand. The repeat step accepts a paste, because the person brings those words from their own store.
- "Grow from seed" has no action in the app yet. On the command line, `net root recover` restores an identity on a new machine.

### Pairing a device

- The first run has a third action, "Join my devices". "Grow from seed" stays for recovery.
- On the root machine, "Add a device" asks for the passphrase and the role. The passphrase is checked at once. Rust holds it for the life of the invite, as the command line does, because the certificate is signed when the person approves. Rust clears it on success, on cancel and when the invite expires.
- The invite shows as text with a copy button and as a QR code. The copy uses the clipboard of the web view and needs no permission. The invite is a secret for one use and 10 minutes, and the screen says so. This is different from the recovery phrase, which the app never copies.
- The bridge makes the QR code with `qrcode`, the library of the command line. It gives the window the size and one SVG path, and the window draws black modules on white in both themes. A test draws that path into a bitmap and reads the invite back.
- The new device proposes its name. The root machine shows it next to the 6 digits, and the person can change it there. This is the protocol of the core.
- Both machines show the same 6 digits. "They match" approves. "They don't", cancel and a closed window reject, and the invite is burned as the core does.
- The new device makes its node key when the join starts, as `net pair join` does. A refusal leaves that key and nothing else: no proof and no identity. After a join the app starts the node again with the proof.
- The root machine lists the devices of its registry that are not revoked: this device first, then the order of issue. Each has a dot on the roots, on the next tip of the drawing. Each drawing has seven tips, so a device after the seventh is in the list without a dot.
- A device without the root keys shows the person, its own name, role and key, and the state of the node. One sentence says that the root keys are on another device. It has no "Add a device" and no protection status. It has one dot, because it does not know the other devices.
- An identity without a proof of this machine can come from a crash between the two writes of the planting. The identity screen says so and offers "Finish this device", which asks for the passphrase and the name and calls `RootStore::own_device`.
- The planting flow shows the number of its step, and all steps of a flow have one left edge.
- The core stores the proof on the new device and tells the root machine ([ADR 0005](0005-pairing.md)). Only then does the root machine write the device into its list. After a join the app dials the root machine one time, for at most 5 seconds. That hello writes the device into the list if the confirmation was lost, and it gives the new device the revocation list.

### The devices of the person

- On the root machine, the list shows for each other device what the last check found: online or not, direct or through a relay, and the time of the answer. The sentence is `ProbeStatus::explain` of the core.
- The check is `Node::probe` with the limits of the core: 8 devices at one time, 5 seconds for one device and 15 seconds in all. It runs when the identity screen opens with a running node, when the list changes, and when the person chooses "Check again". It never runs in a loop. The list shows the time of the last check.
- On the roots, this device is the dot in the accent colour. A filled dot is a device that answered the last check. An empty dot is a device that did not answer or was not checked yet.
- "Remove…" on another device opens one screen. It names the device and says what happens: the device loses access on each device that has the new list, this cannot be undone, and a new pairing brings the device back. The person types the name of the device and the passphrase of the store. The bridge compares the name with the name in the registry and then calls `RootStore::revoke`.
- After a removal the bridge gives the new list to its node, and the node stores it next to its key. The root machine then dials the removed device one time, for at most 5 seconds. The hello gives that device the signed list ([ADR 0006](0006-revocation-list.md)). The root machine does not contact a removed device again: such a device is often lost or stolen. A device that still runs learns of the removal the next time it dials an own device that has the list.
- The dot of a removed device fades out, and then the dots of the later devices move up one tip.
- In quorum mode the removal screen shows the sentence of `RootStore::after_revocation`: a rotation of the root key is necessary. The app has no rotation yet, so the screen has no action for it. The protection status then shows the warning of the core.
- A device without the root keys has no registry and keeps its screen. When its node learns that the device is revoked, the core gives `NetEvent::ThisDeviceRevoked`. When the stored list already names the device at the start, the core gives `Error::ThisDeviceIsRevoked`. In both cases the screen says "This device was removed from your identity" and offers only "Reset this device".
- "Reset this device" is also on a healthy device without the root keys. One screen names what is deleted: the key, the certificate, and the lists and shares of the identity. Then the bridge calls `Locations::reset_device`, and the app shows the first run with a new key.
- The app offers no reset on the root machine, and the bridge refuses one there. A reset there would leave root keys without a device. `net device reset` still works on a root machine and keeps the root keys.
- When the node starts, the bridge calls `Locations::catch_up`, as the command line does. So the root machine takes its new proof, the rotation bundle and the revocation list after a rotation or a revocation that the `net` command made.

### Texts

- A refusal of the core shows with the error text of the core. A pairing that fails shows `PairFailure::explain` for the side of this machine: one or two sentences with no command.
- A warning of the protection status has one neutral sentence in the core: the `Display` of `RecoveryWarning`. The sentence says what is wrong and names the devices and the numbers. It names no command and no button.
- The command line prints that sentence and adds its own hint with a command. The app shows the same sentence and adds its own action text. All texts of the app are in one file, `app/ui/src/wording.ts`.

### Secrets

- The recovery phrase is made in Rust and held there. It crosses the bridge to the window one time for each showing, and one time back for the check. The passphrase crosses one time, from the fields to the command that starts the draft.
- The front end keeps a secret only in the state of the component of its step. It does not put a secret in a store, a log, a URL, local storage or an error message. It drops the secret when the step ends. After a wrong repeat the window asks Rust for the same phrase again.
- Rust holds the secrets in the types of the core (`Passphrase`, `RecoveryPhrase`), which clear their memory on drop. The bridge wraps each secret string that arrives in `Zeroizing`. Rust clears its copies when the flow ends or is cancelled.
- The clearing has a limit, and the app does not hide it. A JavaScript string cannot be cleared: the engine frees its memory at a time of its own. The message that carries a secret across the bridge is a copy in the web view and a copy in the IPC layer of Tauri. The app can clear neither. The window only drops its references. So a secret can stay in the memory of the process for some time after its step. It reaches no file, and it leaves the process only if the process memory is read or written to disk.
- The app follows the rule of the project: a secret key never reaches logs or error messages. A test of the bridge reads every error and every debug text of the flow for the passphrase and the words.

### Files

- The app uses the same files as the command line: `~/.thenet/node.key` and `~/.thenet/root`, or the paths in `NET_KEY_FILE` and `NET_ROOT_DIR`. So the two programs work on one identity.
- The rule for these paths is `Locations::from_env` in `net-core`. The command line and the app both call it.

### Dependencies

The app is a separate Cargo workspace in `app/` with its own `Cargo.lock`. `net-cli` gets nothing. `net-core` gets no dependency. It gets the functions that the app and the command line share: `Locations` with `node_config`, `catch_up` and `reset_device`, `Passphrase::check_new`, `RecoveryPhrase::first_difference`, `RootStore::own_device`, `RootStore::admits`, `RootStore::after_revocation`, the sentences of the warnings, `PairFailure::explain` and `ProbeStatus::explain`.

| Dependency | Version | Licence | Why |
|---|---|---|---|
| `tauri` | 2.13.0 | Apache-2.0 or MIT | The window and the bridge. |
| `tauri-build` | 2.8.0 | Apache-2.0 or MIT | The build step of Tauri. It also limits the commands of the window. |
| `serde` | 1.0.230 | MIT or Apache-2.0 | The types that cross the bridge. |
| `qrcode` | 0.15.0 | MIT or Apache-2.0 | The QR code of an invite. The command line uses the same version. |
| `tokio` | 1.54.1 | MIT | The tasks and timers of the node in the bridge. The core already uses this version. |
| `net-model` | of this repository | as the project | The download of a model, the look at the machine and the client of the program with the engine ([ADR 0014](0014-local-model.md)). It brings `sysinfo` 0.40.5 (MIT) for the memory, the cores and the free space, and it uses `reqwest`, `rustls` and `rustls-platform-verifier`, which iroh brings already. |
| `rqrr` | 0.11.0 | MIT or Apache-2.0, with ISC | Tests only: it reads the drawn QR code back. |
| `zeroize` | 1.9.2 | Apache-2.0 or MIT | The bridge clears each secret string that it receives. The core uses the same version. |
| `serde_json` | 1.0.157 | MIT or Apache-2.0 | Tests only: the form of the types that cross the bridge. |
| `net-voice` | path | this repository | The sound of a call. It brings `cpal` 0.18.2 (Apache-2.0), `opus` 0.4.0 (MIT or Apache-2.0) with `opusic-sys` and libopus 1.6.1 (BSD-3-Clause), `rtrb` 0.4.1 (MIT or Apache-2.0) and `rubato` 5.1.1 without its FFT feature (MIT or Apache-2.0, no C code). [ADR 0013](0013-calls.md) gives the reasons. |
| `react`, `react-dom` | 19.3.1 | MIT | The screens. |
| `@tauri-apps/api` | 2.13.0 | Apache-2.0 or MIT | The call of a command from a screen. |
| `@tauri-apps/cli` | 2.13.0 | Apache-2.0 or MIT | Build only: it builds and starts the app. |
| `vite` | 8.4.2 | MIT | Build only: it bundles the front end. |
| `@vitejs/plugin-react` | 6.3.1 | MIT | Build only: JSX for Vite. |
| `vitest` | 5.1.2 | MIT | Tests of the front end. |
| `typescript` | 7.0.2 | Apache-2.0 | The type check. |
| `@types/react`, `@types/react-dom`, `@types/node` | 19.3.3, 19.3.0, 26.6.12 | MIT | Types for the type check. |
| Marcellus | 400, Latin | SIL OFL 1.1 | The mark. |
| IBM Plex Sans | 400 and 500, Latin | SIL OFL 1.1 | All other text. |
| IBM Plex Mono | 400, Latin | SIL OFL 1.1 | Keys and numbers. |

The app uses no plugin of Tauri: no shell, no updater, no opener.

The app has a second window, small, for a call (task 6.4.2). A person whose main window is minimized or behind another app did not see that a friend calls, and had no Mute and no Hang up at hand.

- The bridge makes the small window at the start and keeps it hidden. It shows it only while a friend calls or a call goes on and the main window is not in focus. It hides it when the main window gets the focus or the call ends. A call that this device places and that still rings shows no small window: it has no view for it.
- The decision is one function of the bridge, of the state of the call and of the focus of the main window. It also gives the height: the window is 360 px wide, and it grows by the lines of each sentence that it shows. The bridge counts the lines from the length of the sentence, so the page asks for no size and needs no permission for it.
- The small window appears near the lower right corner of the work area of the screen that holds the main window. A person can drag it by each part that is not a button. Its place is not stored.
- The window is made with no frame, on top of other windows, with no entry in the task bar, and it cannot take the keyboard focus. So it takes the focus from no app when it appears. Its buttons work with the mouse; the same buttons of the call bar work from the keyboard.
- One state, two views. The view of a call in the bridge holds the name of the friend, the time when the talk started and the mute. The call bar and the small window both draw it, and neither holds a state of its own: a click on Mute changes the button only when the bridge says so.
- The small window has a stream of its own, the command `call_watch`, that carries only the view of a call. It does not get the stream of the main window, which carries the state of the node, the codes of a pairing and the requests of friends.
- With the numbers of a call on (task 6.4.3), the small window grows by a fixed height and shows there and back now, the last minute, a graph and three values. The numbers come on the stream `call_watch` as a second kind of message, so the list of the window stays at five commands. The graph is an SVG line with one sentence for a screen reader. The switch and the button that copies the text of the last call are on the Sound tab; the page puts the text on the clipboard as it does for an invite.
- It has a capability file of its own, `capabilities/call.json`: `call_answer` (accept and decline), `call_mute`, `call_hang_up`, `call_watch` and `main_show`, and the permission of Tauri to drag itself, `core:window:allow-start-dragging`. A test gives the small window each other command of the bridge, and the bridge refuses each. The main window does not get `call_watch` and `main_show`.

What the systems give. This table comes from the documentation of Tauri and of the systems. Nobody saw it on a build yet. The column of macOS comes from the documentation of Apple and from the code of `tao`, the window library of Tauri (task 6.5.1): no build for macOS was run by a person yet.

| | Windows | macOS | Linux, X11 | Linux, Wayland with GNOME |
| --- | --- | --- | --- | --- |
| On top of other windows | yes | yes, at the floating level; not over an app that fills the screen in a space of its own | yes | no: the compositor ignores the request, the window is an ordinary one |
| Place near the lower right corner | yes | yes: the work area leaves out the menu bar and the Dock | yes | no: a program does not set its place, the compositor does |
| No entry in the task bar | yes | yes: the Dock and the app switcher have one entry for the app and none for a window; the setting of Tauri does nothing there. Mission Control shows the window | yes | no: the overview shows it as a second window of the app |
| Does not take the focus when it appears | yes | partly: the app in front stays in front, because to show a window does not activate the app. Inside The Net the small window becomes the key window: Tauri shows a window with `makeKeyAndOrderFront` | yes | not guaranteed |
| No frame, drag, click on the name | yes | yes | yes | yes |

The app does not force X11 on a Wayland session.

The main window opens maximized: it fills the screen and keeps its title bar. A person who makes it smaller gets a window of 880 by 760. The small window of a call does not change.

The Sound tab has the part "Sounds of the app" in the right column, above "Connection" (task 6.4.4): a switch and a button "Listen" for each of the three sounds. "Listen" plays the sound one time, also when its switch is off, and it is not there during a call. The ring does not depend on the focus of the main window. The two commands `sounds_set` and `sounds_listen` are for the main window only.

The main screens have a row of tabs at the top: Devices, Friends, Sound and Assistant (task 6.4.1; task 7.1.1 added the fourth tab, see [ADR 0014](0014-local-model.md); task 7.1.2 added the field of the assistant at its top, see [ADR 0015](0015-assistant.md)). The open tab is marked with `aria-selected`, not by the line under it alone. The arrow keys, Home and End move between the tabs, and only the open tab is in the order of the Tab key. A step of a flow, as an invite or a removal, shows no tabs. The level bar of the Sound tab is the element `meter`: the policy of the page allows no style in an attribute.

## Consequences

- Other devices reach this one only while the window is open. Share requests, the catch-up after a rotation and the delivery of shares wait for the next start of the app. A person who needs a device that always answers runs `net listen` there.
- A tray icon or a local daemon needs its own record.
- A device that was off when the person removed it does not learn of the removal from the app of the root machine. It learns of it when it dials an own device that has the list. Until then it shows its normal screen, and each device that has the list refuses it.
- A device that stored its proof and lost the confirmation is not in the list before its next hello with the root machine. The app of that device dials the root machine after the join, so the time is short. Until then the person can remove that device only by its key, with `net device revoke`.
- The check tells what this machine reached. A device behind a network that blocks the connection shows as not answering, also when it runs.
- "Add a device" is above the list of devices, so it stays in view when the list grows. The window shows three devices without a scroll. With more devices the list goes below the edge, and the window scrolls.
- A build on Linux needs the development files of WebKitGTK 4.1. `app/README.md` lists the packages.
- The app has its own checks. The checks and the CI of the main workspace do not build it. [ADR 0010](0010-app-packages.md) gives the CI and the packages of the app.
- The lock file of the app starts as a copy of the main lock file, so the core builds with the same versions of its dependencies in both. A person who updates one lock file checks the other.
- There are four drawings, so many people share one. The drawing is not a way to check an identity.
- The default paths are public API of the core: `Locations`.
- The tests of the bridge derive keys with small Argon2id parameters, as the tests of the command line do. The functions of the bridge take a `RootStore`, and only the tests build it with `RootStore::with_small_recovery`, which a release build does not have. The app reads no test variable. One test plants an identity with the real cost.
- The window is 880 by 760 px, and not smaller than 720 by 720 px: the identity screen needs the height.
