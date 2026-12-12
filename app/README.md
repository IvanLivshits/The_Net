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

## Checks

One command runs every check of the app. It runs the type check, the build and the tests of the front end. Then it runs `cargo fmt`, clippy and the tests of the Rust side.

```
npm run check
```

From the root of the repository the same command is `npm --prefix app/ui run check`.

## Fonts

The fonts are files in `ui/src/fonts`, and the app loads them only from its own bundle. Their licences are in `ui/public/licenses` and go into every build.

| Font | Use | Licence |
|---|---|---|
| Marcellus | The mark "THE NET" | SIL Open Font License 1.1 |
| IBM Plex Sans | All other text | SIL Open Font License 1.1 |
| IBM Plex Mono | Keys and numbers | SIL Open Font License 1.1 |
