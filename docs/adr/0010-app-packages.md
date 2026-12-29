# 0010: packages of the app

## Context

The first live tests run on the desktop app ([ADR 0009](0009-desktop-app.md)) on Linux, macOS and Windows. The testers are friends, and they need a file to install. The rule of the project stays: no server of another party is in the path by default. The app and its installers download nothing silently, send no telemetry and have no update check.

Task 6.1.5 adds the packages and the CI of the app. It adds no code signing.

## Decision

### CI of the app

- The workflow `app.yml` runs on a pull request that changes `app/`. On `main` it runs for a change under `app/` or `crates/`. On a pull request it runs the one command of the app (`npm run check`) on Ubuntu and Windows, and it builds nothing. On `main` it runs that command on macOS too (task 6.5.1 put macOS back), and there the debug build, the release build and the check of the release run on macOS and Windows. On macOS it also builds the app bundle and runs `app/scripts/macos_package.sh` on it. The builds and macOS are on `main` only: a macOS job that waits 15 minutes for a runner is cancelled, and that made pull requests red. `workspace.yml` does the same: Windows on a pull request, the two Macs on `main`.
- The workflow `workspace.yml` runs the tests of the main workspace on Windows, on a pull request and on `main`, for a change under `app/` or `crates/`. The workflow `ci.yml` runs them on Ubuntu.
- The workflows of the app use only actions of GitHub (`actions/checkout`, `setup-node`, `cache`, `upload-artifact`, `download-artifact`). Each one is pinned to a commit hash. A tag can be moved to other code, and a hash cannot. A comment gives the version of each hash.
- The workflows need no secret. `app.yml` and `workspace.yml` can only read the repository.

### Packages

- A macOS job may fail in each of the three workflows (`continue-on-error`): GitHub does not always give a macOS runner, and a failure there does not make the workflow red. The job itself still shows its failure. When the macOS job of `packages.yml` fails, the draft release holds only the package for Windows.
- CI builds the packages for macOS and Windows. The packages for Linux are off in `packages.yml` since the first call between two machines, which did not need them: each run is shorter. The package for macOS was off for the same reason until task 6.5.1. The rules below for the AppImage and the `.deb` stay as the record of how those packages were built. To put them back, add Linux to the matrix of `packages.yml` again, with its bundles, the step that installs the web view and the step that runs `app/scripts/tools.py`. A build on the machine of a developer still makes the packages of that system.
- The workflow `packages.yml` starts from a tag `app-v<version>` or by hand. It builds with the bundler of Tauri and puts the files into a draft release. A person publishes the release by hand.
- The tag must name the version of the app: `app-v0.1.0`, or `app-v0.1.0-` and a text for a trial. Another tag fails the build.
- Only the last job can write to the repository. It makes the release with the `gh` command of the runner and the token of the run.
- Each package has a file with its SHA-256, in the form that `sha256sum -c` reads. The notes of the release list all the sums.
- Linux: an AppImage and a `.deb`, for x86-64. The build runs on Ubuntu 22.04, so the AppImage starts on systems with glibc 2.35 or later.
- The sound of a call uses the ALSA library of the system, `libasound.so.2`. The `.deb` names `libasound2` as a dependency. The AppImage does not hold the library: the bundler leaves it out, as it does for each library that must fit the sound system of the machine. So the AppImage needs it on the machine, and each desktop Linux with sound has it. The Windows program imports only libraries of Windows, with `mmdevapi.dll` for the sound. Opus is compiled into the program on each system. Task 3.2.2 built the packages in CI and read them: the `Depends` line of the `.deb`, the files of the AppImage, and the imports of the Windows program.
- macOS: one universal `.dmg` for Apple silicon and Intel. A tester does not have to know the processor of the machine. The cost is the size: the file holds the program two times.
- Windows: an NSIS installer. It installs for one user and needs no administrator. An `.msi` needs the WiX tools and installs for the machine.

### WebView2 on Windows

- The app needs the WebView2 Runtime of Microsoft. Windows 11 has it. Windows 10 has it on almost every machine, because Microsoft installs it with updates.
- The installer does not download WebView2 and does not hold it. The offline installer of WebView2 adds about 127 MB to each installer of the app.
- When WebView2 is missing, the installer says so, says that it downloads nothing, names what to install, and stops. It installs nothing. The hook is `app/src-tauri/windows/hooks.nsh`.
- If a person removes WebView2 after the installation, the app does not start. The app shows no message of its own then.

### No code signing

- The packages are not signed and not notarised. The app says nothing about this, so `app/README.md` gives the steps.
- macOS marks a downloaded file. At the first start it refuses the app: it says that Apple could not verify it. `app/README.md` gives one command for this, `xattr -dr com.apple.quarantine`, which removes the mark from the app. The other way is "Open Anyway" in System Settings, Privacy & Security.
- The bundle has an ad-hoc signature (`signingIdentity: "-"`). It names no person and needs no certificate. Apple silicon does not run code without a signature, and without it macOS can say that the app is damaged.
- The bundle says why it needs the microphone (task 6.5.1). `src-tauri/Info.plist` holds the sentence that macOS shows in its question: "The Net uses the microphone only during a call and in the check on the Sound tab." `src-tauri/entitlements.plist` holds the entitlement `com.apple.security.device.audio-input`, which the hardened runtime needs for sound input. Without the sentence macOS ends the app when it opens the microphone. `app/scripts/macos_package.sh` reads both back from the built app, in `app.yml` from the app bundle and in `packages.yml` from the `.dmg`, and it fails without them. A bare program from `tauri build --no-bundle` holds neither, so `npm run app:mac` builds and opens the bundle.
- Windows shows "Windows protected your PC" from SmartScreen at the first start of the installer. The person chooses "More info" and "Run anyway". A browser can also warn about the download.
- Linux shows nothing.
- Signing needs these things later, and none of them is done:
  - macOS: a membership of the Apple Developer Program (99 USD each year), a "Developer ID Application" certificate, and notarisation. The secrets are the certificate with its password, and an API key of App Store Connect or an app password of the Apple account.
  - Windows: a code signing certificate (a few hundred USD each year), which is kept on a hardware token or in a cloud HSM, or a signing service such as Azure Trusted Signing with its monthly price. The secrets are the access to that key. SmartScreen can still warn until the certificate has a reputation.

### Tools that the bundler downloads

The bundler of Tauri (CLI 2.13.0, `tauri-bundler` 2.11.0) downloads tools while it builds. This happens on the runner of the CI, and on a machine of a developer who builds a package. It does not happen on the machine of a person who installs a package.

| Tool | For | From | Checked by a hash in the bundler | Pinned in the repository |
|---|---|---|---|---|
| NSIS 3.13 | Windows installer | `github.com/tauri-apps/binary-releases`, release `nsis-3.13` | Yes, SHA-1 | No |
| `nsis_tauri_utils` 0.6.1 | Windows installer | `github.com/tauri-apps/nsis-tauri-utils`, release of the version | Yes, SHA-256 of the archive and of each library | No |
| `linuxdeploy` | AppImage | `github.com/tauri-apps/binary-releases`, release `linuxdeploy-07333c6` | No | Yes |
| `AppRun` | AppImage | `github.com/tauri-apps/binary-releases`, release `apprun-old` | No | Yes |
| `linuxdeploy-plugin-appimage` | AppImage | `github.com/linuxdeploy/linuxdeploy-plugin-appimage`, release `continuous` | No | Yes |
| Runtime of the AppImage | AppImage | `github.com/AppImage/type2-runtime`, release `continuous` | No | Yes |
| `libgsttauriasset.so` 0.0.2 | `.deb` | `github.com/tauri-apps/tauri-gstreamer-plugin`, release of the version | Yes, SHA-256 | Yes |

- Most of these tools only build a package. Three parts go into a package and so reach the person: `AppRun` and the runtime of the AppImage are in the AppImage, the plugin `nsis_tauri_utils` is in the Windows installer, and `libgsttauriasset.so` is in the `.deb`.
- The bundler does not download the runtime of the AppImage. `appimagetool` does, from inside `linuxdeploy-plugin-appimage`, while it makes the AppImage. The runtime is not in the cache directory of the bundler. It is the start of each AppImage.
- `libgsttauriasset.so` is a GStreamer plugin that plays media from the app. The app plays no media. Task 6.1.6 read the source of `tauri-bundler` 2.11.0 for a way to leave the file out, and found none. The `.deb` code adds it with no condition. The setting `bundleMediaFramework` is only for the AppImage. So the file stays.
- The AppImage tools have no hash check in the bundler. The release `continuous` changes, and a file of a release with a fixed name can be replaced. So the repository pins them: `app/scripts/tools.sha256` holds the SHA-256 of each one.
- After the build, and before a package is collected or uploaded, the Linux job of `packages.yml` runs `app/scripts/tools.py`. It fails if a file in the cache directory of the bundler differs from its pin or has no pin, and if a pinned tool was not downloaded. It reads the runtime from the built AppImage. `appimagetool` writes into four sections of the runtime: the MD5 digest of the AppImage, the update information, the signature and its key. The script sets these sections to zero, as they are in the downloaded file, and compares the SHA-256 of the result with the pin. The message of a failure names the tool, both hashes and the file to edit.
- The tools of the Windows installer have no pin in the repository: the bundler checks each of them itself. The workflow prints the SHA-256 of each downloaded tool on Windows.
- To update a pin: a build fails and prints the new SHA-256. A person finds why the tool changed, at the release that the table names. For a tool that changed on purpose, the person puts the new SHA-256 into `app/scripts/tools.sha256` in a pull request.
- An old tag cannot be built again after a pin changed: the old tag holds the old pin, and the download gives the new tool. The packages of a release are kept in the release.
- The `.dmg` needs no download.

### What is in a package

- The version of the app is in one place: `[workspace.package]` of `app/Cargo.toml`. The configuration of Tauri and `package.json` have no version.
- The settings for development are in `tauri.dev.conf.json`: the address of the development server and its content security policy. Only `npm run app` reads that file. So the release binary does not hold the address.
- `npm run check:release` reads the release binary and the built front end. It fails if the binary holds `NET_TEST_SMALL_RECOVERY` or the address of the development server. It fails if the front end holds a source map, a test, a source file or a font licence less. The CI runs it on Windows, where it makes the release build.
- The licences of the fonts and of libopus are in the front end and also as files next to the app, in `licenses`. libopus has the BSD licence with 3 clauses, which asks for its text with each binary.
- A package holds the program with the engine of a model, `the-net-engine` (task 7.1.1, [ADR 0014](0014-local-model.md)). It is a sidecar of Tauri, `bundle.externalBin`. `app/scripts/engine.mjs` builds it in the main workspace before each build of the app and puts it in `app/src-tauri/binaries`, which is not in the repository. For the universal package of macOS the script builds it for both processors and joins the two with `lipo`. `packages.yml` checks that the dmg and the installer hold it. The MIT licence of llama.cpp is in `licenses`, and `npm run check:release` fails without it.
- The build of the engine needs `cmake` and `libclang` on the build machine. The runners of GitHub for macOS and Windows have both. The jobs on Ubuntu install `libclang-dev`.
- The app has no developer tools: the `devtools` feature of Tauri is off.

### The icon

- The script `app/ui/assets-src/icon/icon.py` draws the icon set from the drawing `roots-03.svg`: the roots under the ground line on the fog colour, with one dot in the accent colour. The icon has no text.
- The script needs only Python 3. It writes the PNG files, the `.ico` and the `.icns` itself. Two runs give the same bytes, and the CI checks this on Windows. On Linux the CI compares the result with the files in the repository.
- The icon of macOS has the round shape with a margin. The icons of Windows and Linux fill the square. Sizes up to 48 px show a larger part of the roots, because the whole drawing is not readable there.

### Differences between the systems

- Default directory: `.thenet` in the home directory. That is `HOME`, and `USERPROFILE` when `HOME` is not set, which is the usual case for an app on Windows.
- Permissions: on Linux and macOS the core makes its directories with mode 0700 and its files with 0600. On Windows the core sets no permission, and the files get the access rules of the profile directory of the user. The check of an open directory finds nothing on Windows: it gives no warning there, so it gives no false warning.
- Name hint: `HOSTNAME`, then the file `/proc/sys/kernel/hostname` on Linux, then `COMPUTERNAME`. The bridge starts no process. On macOS none of them exists, and the field starts empty.
- Paths in messages come from the path type of Rust, so they have the separator of the system.
- Errors of files: on Windows the system answers "not found" when a directory lies in the place of a file, or when a file lies in the place of a directory. So the core says there that the proof, the list or the identity does not exist, and it takes a directory in the place of a rotation bundle as no bundle. On Linux and macOS the core says that it cannot read the file. Four tests of the core accept both answers on Windows.
- The command line asks for a secret only when standard input is a terminal. If it is not, and no variable gives the secret, the command refuses at once on each system. The library that reads a secret opens the terminal of the process itself: `/dev/tty`, or the console on Windows. So the command line checks standard input first. The tests of the command line start `net` without a console on Windows. The three tests of this refusal start it with a console.
- The dark theme follows the system through `prefers-color-scheme`. The window has sizes in logical pixels, and the fonts are in the bundle.
- The copy of an invite uses the clipboard of the web view.

## Consequences

- The maintainer tests the app by hand on macOS and Windows. The CI builds and tests on both, but it opens no window and no microphone. On macOS only the maintainer sees a window, the question for the microphone and a call.
- A person who installs the app trusts the download, and can only compare the SHA-256 with the release page. A signature would tell more.
- The packages for Linux are for x86-64 only. The universal `.dmg` is about two times as large as a `.dmg` for one processor.
- A new version of the Tauri CLI can download other tools. A person who updates it reads the table above again and updates `app/scripts/tools.sha256`.
- A change of a pinned tool at its source stops the build of the packages until a person updates the pin.
- The repository has no licence file. The packages carry the licences of the fonts and of libopus.
