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
- The app has one node. It binds the node when a task first needs the network. The first window needs no network: it reads the files of the identity.
- The bridge is thin. It is a list of commands and one stream of events. A command calls the core and returns typed data. The stream carries `NetEvent` values to the screens. The bridge decides no fact and no severity.
- The build names each command, and a capability file gives the window its commands. The window can call nothing else.
- A slow call of the core runs off the main thread, with `spawn_blocking`. The derivation of a key from the recovery phrase (Argon2id) takes about 2 seconds and 512 MiB.
- When the window closes, the app quits and the node closes with it. Version 1 has no tray icon. A tray icon does not show on GNOME without an extension, and it needs one more system library. A hidden process that holds keys is a surprise for the person.

### The front end

- React with TypeScript, built with Vite. There is no UI kit, no Tailwind and no component library. The style is plain CSS with custom properties for the palette, written for this design.
- The dependencies are few and their versions are exact. Both lock files are in the repository, and a build installs with `npm ci`.
- The web view has no network access. A strict content security policy lets it load only files of the app. It talks only to the bridge. A test reads the built front end and fails on an address of another machine.
- All assets and fonts are in the bundle. The fonts are Marcellus for the mark, IBM Plex Sans for text and IBM Plex Mono for keys and numbers. Each font file comes with its licence, the SIL Open Font License 1.1.
- The roots are four drawings, each one SVG path in the colour of the page. They are files of the project and go into the bundle. A hash of the `PersonId` chooses the drawing, so one person sees the same roots on every device. Each drawing has a list of tip points where the dots of devices sit. The first is this device.

### Secrets

- A passphrase and a recovery phrase cross the bridge one time, from the field where the person types to the Rust command that uses them.
- The front end does not keep them in its state after the call. It never writes them to storage and never logs them.
- Rust holds them in the types of the core (`Passphrase`, `RecoveryPhrase`), which clear their memory on drop.
- The app follows the rule of the project: a secret key never reaches logs or error messages.

### Files

- The app uses the same files as the command line: `~/.thenet/node.key` and `~/.thenet/root`, or the paths in `NET_KEY_FILE` and `NET_ROOT_DIR`. So the two programs work on one identity.
- The rule for these paths is `Locations::from_env` in `net-core`. The command line and the app both call it.

### Dependencies

The app is a separate Cargo workspace in `app/` with its own `Cargo.lock`. `net-cli` gets nothing. `net-core` gets no dependency, only `Locations`.

| Dependency | Version | Licence | Why |
|---|---|---|---|
| `tauri` | 2.13.0 | Apache-2.0 or MIT | The window and the bridge. |
| `tauri-build` | 2.8.0 | Apache-2.0 or MIT | The build step of Tauri. It also limits the commands of the window. |
| `serde` | 1.0.230 | MIT or Apache-2.0 | The types that cross the bridge. |
| `serde_json` | 1.0.157 | MIT or Apache-2.0 | Tests only: the form of the types that cross the bridge. |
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

## Consequences

- Other devices reach this one only while the window is open. Share requests, the catch-up after a rotation and the delivery of shares wait for the next start of the app. A person who needs a device that always answers runs `net listen` there.
- A tray icon or a local daemon needs its own record.
- A build on Linux needs the development files of WebKitGTK 4.1. `app/README.md` lists the packages.
- The app has its own checks. The checks and the CI of the main workspace do not build it. A CI job for the app comes with the installers (6.1.5).
- The lock file of the app starts as a copy of the main lock file, so the core builds with the same versions of its dependencies in both. One crate differs today: `serde` is 1.0.230 in the app and 1.0.229 in the main workspace, because its authors withdrew 1.0.229. A person who updates one lock file checks the other.
- There are four drawings, so many people share one. The drawing is not a way to check an identity.
- The default paths are public API of the core: `Locations`.
