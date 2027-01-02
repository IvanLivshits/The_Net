# Contributing to The Net

These rules apply to everyone who changes this repository, people and AI assistants alike.

## The codebase map

Before changing the code, read [docs/codebase-map.md](docs/codebase-map.md): where modules live, the invariants that must not break, and the recipe for each common change. Keep it current: in the same change that makes a line there wrong, fix the line.

## Setup

Install [rustup](https://rustup.rs). The Rust version lives in `rust-toolchain.toml` at the root of the repository: rustup installs it at the first `cargo` command, in both workspaces, and each workflow installs it from the same file. A move to a newer version is its own commit, with the lints of that version fixed in it.

The sound of a call needs two things for a build. On Linux: the headers of ALSA (`libasound2-dev` on Debian and Ubuntu). On each system: `cmake` and a C compiler, because the crate of Opus builds the C library from its own copy of the source.

The engine of a model needs `cmake`, a C++ compiler and `libclang` for a build: the crate of llama.cpp builds the library from its own copy of the source and makes its bindings with `bindgen`. On Debian and Ubuntu: `libclang-dev`. On macOS the Xcode command line tools have it. On Windows: LLVM, for example `winget install LLVM.LLVM`.

Enable the git hook once per clone:

```
git config core.hooksPath .githooks
```

The hook runs on every commit that touches Rust code or a manifest. It formats the staged files with `cargo fmt` and runs clippy. To skip it for a single commit, use `git commit --no-verify`.

## Before you open a pull request

These must pass:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p net-cli --no-default-features -- -D warnings
scripts/no_iroh.sh
python3 scripts/comments.py
python3 scripts/file_size.py
cargo test --workspace
```

CI runs the same checks and audits the dependencies on every push to a pull request and on `main`. The binary of `net` is built only when a change lands on `main`, and only for Windows.

### When to run the checks

While the work goes on:

- Run only the tests of what you changed: `cargo test -p <crate> <module or test name>`. For the app: the one test file or the bridge test that you changed.
- Run `cargo check` or clippy for the crate that you changed, not for the workspace.
- Never run `cargo test --workspace` or `npm --prefix app/ui run check` in a loop.

Before the report or the pull request, one time:

- Run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. Run `npm --prefix app/ui run check` only if `app/` or the bridge changed.
- If the full run fails: fix the cause, run only the failed tests until they pass, then run the full set one more time. A task gets at most two full runs. If a third is necessary, say why.
- To count the places that a lint finds, run clippy on the whole workspace with all targets, with the feature `relay` on and with it off: `cargo clippy --workspace --all-targets` and `cargo clippy -p net-core --all-targets`. A count from one crate with its default features is not a count: it does not see the code behind the feature.

A test that fails only sometimes: do not repeat the whole workspace and do not repeat its module. Run that one test by its exact name, 20 times, and report the count:

```
cargo test -p <crate> <full test name> -- --exact --test-threads=2
```

## Language

Everything in the repository is in English: code, documentation, commit messages.

Documentation is written in plain English: short sentences, active voice, one idea per sentence. The `ste80-humanizer` skill helps with this. It is stored in `.agents/skills/ste80-humanizer`, so every agent that works in this repository can use it: ask the agent to simplify or humanize a text. The skill also has a checker that needs only Python:

```
python3 .agents/skills/ste80-humanizer/scripts/ste_check.py README.md
```

The skill is a copy of an outside project. `UPSTREAM.md` in its folder names the source and the commit. Update the copy by hand.

## Architecture

- The project is a Cargo workspace: `crates/net-core` is the library, `crates/net-cli` is the `net` binary, `crates/net-voice` is the sound of a call, `crates/net-model` is the download and the client of the engine of a model, `crates/net-engine` is the program with that engine.
- The engine of a model runs in a program of its own, `the-net-engine`, which the app starts. The program gets the path of the model file and nothing else: an empty environment, no path of the identity, no key, no setting. It talks with the app only over its standard input and output, and it opens no network. When it dies, the app goes on. It uses at most half of the processor cores, so a call keeps its sound. [ADR 0014](docs/adr/0014-local-model.md) gives the rules.
- The app loads only a model of its built-in list, and only a file that gave the SHA-256 of the list. No command takes a path or an address of a model. The models lie outside the directory of the identity. The only request to the outside is the download of a model file, and only after the person agreed. The core holds the list, the check, the consent and each sentence; `net-model` has no dependency on `net-core`, and `net-core` has no dependency on `net-model` and on the engine.
- The core carries the bytes of a call and knows nothing about sound. The microphone, the speaker, Opus and the jitter buffer are in `net-voice`, which has no dependency on `net-core`. Only the bridge of the app joins the two. The sound path is ready libraries and the glue between them: `cpal` for the devices, `opus` for the codec, `rtrb` for the ring buffers, `rubato` for a device that does not run at 48 kHz, `nnnoiseless` for the noise suppression of the microphone. The suppression runs in the worker, after the resampler and before the encoder, behind one trait: a frame in, a frame out, and the delay that it adds as a number. The callback of a sound device only copies samples to and from a ring buffer; the codec and the network run on a worker thread. The devices sit behind the trait `Devices`, and its implementation in memory exists only in a debug build, for tests.
- A shared relay, `net relay serve --shared`, holds only its relay key. It admits each node key up to a fixed count, takes no pack and no report, and stores nothing of a person. A node on it never calls it the own relay of the person: the core has a sentence of its own for it.
- A relay on a machine without the root keys holds no node key and no device proof. It runs no node. Its one endpoint uses the relay key, is reachable only through the relay itself, and accepts only a node key of the admitted list that is not revoked. It learns its devices only from a pack, by a file or from such a device. It takes a pack only if the key log of the pack continues the log that it holds and no list of the pack is older than the list that it holds.
- The relay server is behind the Cargo feature `relay` of `net-core`. `net` turns it on by default, and `cargo build -p net-cli --no-default-features` must still build. Code that only the server needs is behind the feature.
- A process that starts a node marks it next to the node key, and a node pauses while a later process uses its key. A command or a screen shows the pause with the sentence of the core, and it does not report a device as offline while it is paused.
- The desktop app is a separate Cargo workspace in `app/` with its own `Cargo.lock`: `app/src-tauri` is the bridge to `net-core`, `app/ui` is the front end. The checks above do not build it. `npm --prefix app/ui run check` runs its own checks, and they must pass when a change touches `app/`. A workflow of its own runs them on Linux and Windows on a pull request that touches `app/`. On `main`, for a change of the app or of the crates, it runs them on macOS too and builds the app on macOS and Windows: no pull request builds the app. CI builds the package of the app for macOS and Windows, and the program `net` only for Windows; the builds for Linux are off. Another workflow runs the tests of the main workspace on Windows on each pull request that touches the app or the crates, and on `main` also on macOS, on Apple silicon and on Intel. [ADR 0010](docs/adr/0010-app-packages.md) gives the rules of the packages. The app loads nothing from the network, and a slow call of the core runs off its main thread. [ADR 0009](docs/adr/0009-desktop-app.md) gives the rules of the app.
- iroh does not leak out of `net-core`. `net-cli` has no dependency on iroh, and the core exposes its own types (`NodeId`, `Node`, `NetEvent`).
- Nodes are addressed only by key. No public API and no command-line flag takes the network address of a peer. Address lookup is a pluggable service: production uses n0, tests use an in-memory directory that nodes register themselves in.
- Transport, NAT traversal, relays and address lookup come from iroh. The Net configures them and never reimplements them.
- No server of another party is in the path by default. A node uses the public relays and the public lookup service only after the person turned them on for that device. `Locations::node_config` enforces this for `Discovery::Public`, so the command line and the app build the configuration of a node only through it. A device that holds a relay list and an address record runs only on its own relays, whatever the choice is, and `Locations::node_config` decides this too. A command or a screen that needs another device checks the choice first and says so in one line.
- A new device reaches the machine of an invite only through the places that the invite names. The command line and the app build the node of a join and of a recovery through `Locations::node_config_for_join`.
- A node on own relays dials only an address that the core builds from its own records: the node key with the one relay address that the node itself uses for each relay. No code passes a relay address of a peer to iroh.
- A node on own relays makes no DNS query. An IPv6 address of a relay gets a name under `.invalid` in the URL that iroh needs, and the node answers that name itself, from memory. Its resolver answers no other name.
- The TLS check of an own relay never accepts on a key match alone. rustls verifies the handshake signature with the key of the certificate.
- The core prints nothing: no `println!` or `eprintln!` in `net-core`. Path changes, connects and disconnects leave the core as `NetEvent` values, and the CLI decides how to show them.
- Errors are typed in the library (`thiserror`) and use `anyhow` in the binary.
- The public API stays small: `Node::bind(config)`, `node.id()`, `node.dial(id)`, `node.events()`, `node.proof()`, `node.access()` with its `Access`, `node.close()`, the `Connection` that `dial` returns, the `Peer` of a connection, the `Direction` of a connection in its events, and the `ConnectionFailure` of an incoming connection that failed. The check of a directory of secrets adds `OpenDirectory`. The identity of a person adds `RootKey`, `RootPublicKey`, `RootSignature`, `RootAlgorithm`, `InceptionRecord`, `PersonId`, `RootStore`, `RootStatus`, `RootSlot` and `Passphrase`. The certificate of a device adds `DeviceCert`, `DeviceRole`, `DeviceActions`, `DeviceName` and `DeviceProof`. Revocation adds `RevocationList`, `RootStore::revoke`, `RootStore::revocation_list`, `NodeConfig::revocation`, `NodeConfig::revocation_file`, `node.revocation_list()` and `node.update_revocation_list(list)`. The registry of issued devices adds `IssuedDevice` and `RootStore::devices`. The reset of a device adds `Identity::reset` and `DeviceReset`. The key log adds `RotationRecord`, `KeyLog` and `RootStore::key_log`. The backup file adds `RootStore::export_backup`, `RootStore::import_backup` and `RootStore::backup_info` with its `BackupInfo`. The rotation adds `RootStore::rotate`, `RotationReport`, `RootStore::rotation_bundle`, `RotationBundle` with its `load` and `store`, and `DeviceProof::update`. The spread of a rotation adds `NodeConfig::proof_file`, `NodeConfig::bundle`, `NodeConfig::bundle_file` and `node.rotation_bundle()`. The probe of devices adds `node.probe(nodes, limit)`, `Probe` and `ProbeStatus`. The recovery phrase adds `RecoveryPhrase` with its `generate`, `parse`, `canonical`, `next_key` and `check`. The delivery of quorum shares adds `NodeConfig::share_file` and `NodeConfig::pending_shares`. Phrase mode adds `RootMode`, `RootStore::mode`, `RootStore::init_with_phrase`, `RootStore::phrase_start` and `RootStore::phrase_rotate`. The protection status adds `RootStore::recovery_status` with its `RecoveryStatus`, `Restores`, `ShareHolder`, `NamedDevice`, `RecoveryWarning` and `Severity`, `RootStore::check_phrase`, `RootStore::quorum_check_phrase`, `RootStatus::mode` and `RecoveryPhrase::typed_by_person`. Quorum mode adds `QuorumState`, `RootStore::quorum`, `RootStore::pending_shares`, `RootStore::share_call` with its `ShareCall`, `node.collect_shares(call, limit)` with its `CollectedShares`, `node.share_requests()` with its `ShareRequests` and `ShareRequest`, `RootStore::quorum_start`, `RootStore::quorum_rotate` and `RootStore::quorum_renew`. The rotation for a lost phrase adds `RootStore::share_call_without_phrase` and `RootStore::quorum_rotate_lost_phrase`. Recovery on a new machine adds `node.host_recovery()` with its `RecoveryHosting` and `RecoveryRequest`, `node.recover(invite, on_code)` with its `RecoveryKit`, `RootStore::recovery_plan` with its `RecoveryPlan`, and `RootStore::recover`. The default paths add `Locations` with its `from_env`: the command line and the desktop app both take the key file and the root directory from it. The planting of an identity in the app adds `Passphrase::check_new`, `RecoveryPhrase::first_difference`, `Locations::proof_file`, `RootStore::own_device` with the error `ProofOfAnotherPerson`, and the `Display` of `RecoveryWarning` and `NamedDevice`: one neutral sentence for each warning, with no command. The node of the app adds `Locations::node_config` with the errors `NodeFile` and `ListWithoutProof`, and `Locations::revocation_file`, `bundle_file`, `share_file` and `pending_shares`. Pairing in the app adds `PairSide`, `PairFailure::explain`, `RootStore::admits` and `Invite::LIFETIME`. Pairing adds `Invite`, `node.host_invite(role, admit, issuer, record)` with its `Hosting` and `PairRequest`, `node.join(invite, name, on_code)`, `PairCode` and `PairFailure`. The confirmation of a pairing adds `RootStore::sign_device`, `RootStore::record_device` with the error `NotOfCurrentRoot`, `NodeConfig::registry_dir` and `NetEvent::DeviceRecorded`. The devices in the app add `ProbeStatus::explain`, `RootStore::after_revocation` with its `AfterRevocation`, and `Locations::catch_up` with its `CaughtUp`, `refresh_proof`, `seed_bundle`, `seed_list`, `keep_list` and `reset_device`. The choice for the public services adds `PublicServices` with its `load`, `store`, `is_on`, `notice` and `explain`, `PublicServicesNotice`, `Locations::services_file`, `public_services` and `set_public_services`, `Discovery::Off`, `NetEvent::PublicServicesOff` and the errors `ServicesFile` and `PublicServicesOff`. The records of own relays add `RelayKey`, `RelaySecret` with its `generate` and `public`, `RelayList`, `AddressRecord` with its `sign`, `OwnRelays` with its `load`, `store`, `take_list` and `take_record`, `RootStore::relay_list`, `RootStore::set_relays`, `Locations::relays_file`, `addresses_file`, `own_relays`, `import_relays` and `seed_relays`, `CaughtUp::relays_replaced`, and the errors `InvalidRelayList`, `RelayListPersonMismatch`, `RelayListNotNewer`, `RelayListFull`, `RelayListBusy`, `InvalidRelayKey`, `InvalidRelayRecord`, `RelayNotListed`, `RelayRecordNotNewer` and `InvalidRelayFile`. The node on own relays adds `Discovery::OwnRelays`, `NodeConfig::relays`, `NodeConfig::relays_files`, `node.own_relays()`, `node.own_relay_state()` with its `OwnRelayState` and its `explain`, `NetEvent::OwnRelayOnline`, `OwnRelayUnreachable`, `OwnRelaysUpdated` and `OwnRelaySyncFailed`, `RecoveryPlan::address_records`, `Locations::keep_records` and the error `OwnRelayUnreachable`. The invite of a node on own relays adds `Invite::names_a_place`, `Invite::is_local_only`, `Invite::LOCAL_ONLY`, `Locations::node_config_for_join`, `NodeConfig::places` with its `InvitePlaces`, and `node.own_relay_ready()`. The key of a relay and the list on the root machine add `RelaySecret::load` and `load_or_create`, `Locations::relay_key_file`, `RootStore::add_relay` and `remove_relay`, `NetEvent::RelayListNotTaken`, `OwnRelays::NOT_TAKEN`, and the errors `InvalidRelayKeyFile` and `RelayAlreadyListed`. The pause of a node while another process uses its key adds `NodeConfig::running_file`, `Locations::running_file`, `node.is_paused()`, `Node::PAUSED`, `Node::RESUMED`, `NetEvent::NodePaused` and `NodeResumed`, and `ProbeStatus::Paused`. The relay of a person, behind the Cargo feature `relay`, adds `RelayServer` with its `spawn`, `key`, `port`, `quic_port`, `admit_guest` and `shutdown`, `RelayServerConfig` with its `new` and `DEFAULT_PORT`, `CLIENT_BYTES_PER_SECOND`, `CLIENT_BURST_BYTES` and `MAX_GUESTS`. The addresses and the reach of a relay add, behind the same feature, `PortMapping`, `RelayServerConfig::locations`, `addresses` and `mapping`, `RelayServer::status`, `status_after` and `ask_devices`. Without the feature they add `RelayStatus` with its `NO_DIRECT_HINT`, `NOT_RUNNING` and `NO_ADDRESS`, `RelayReach` with its `explain`, `AddressSource`, `Locations::relay_status` and the error `InvalidRelayStatus`. The relay on a machine without the root keys adds, behind the feature, `Admission` and `RelayServerConfig::admission` and `relay_only`. Without the feature it adds `AdmittedList`, `RelayPack` with its `load`, `store`, `verify`, `is_pack`, `to_bytes` and `from_bytes`, `RelayLists`, `RelayListsStatus`, `RelayStatus::lists`, `notes` and `LISTS_LAG`, `RelayNote` with its `explain`, `RelayReach::CONFIRMED_FOR`, `RelayLists::relays_version`, `NetEvent::RelayTookLists` and `RelayRefusedLists`, `RootStore::admitted_list`, `relay_pack` and `relay_pack_needs_key`, `Locations::import_relay_pack`, `relay_lists`, `own_relay_record`, `relay_trust_file`, `admitted_file` and `relay_revoked_file`, and the errors `InvalidAdmittedList`, `AdmittedListNotNewer`, `RevocationListNotNewer`, `InvalidRelayPack`, `RelayTrustMismatch`, `RelayNotInPack`, `NoRelayLists`, `NoRelayListed` and `RelayRefusedInvite`. Without the feature the core adds `NodeConfig::own_relay`, `node.announce_invite(invite)`, `Locations::guests_file` and `sign_relay_record`, and the errors `RelayStart` and `RelayNotRunning`. Friends add `FriendLevel`, `Peer::friend_level`, `Friend`, `FriendEntry`, `FriendName`, `FriendPing` with its `explain`, `node.friends()`, `node.host_friend_invite()` with its `FriendHosting` and `FriendRequest`, `node.join_friend(invite)`, `node.remove_friend(person)`, `node.ping_friend(person, limit)`, `NodeConfig::friends_dir`, `Locations::friends_dir`, `Friend::trust` with its `FriendTrust` and its `explain`, `NodeConfig::devices_file`, `Locations::devices_file`, `NetEvent::FriendsChanged`, `FriendSyncFailed` and `FriendFileSkipped`, `PairSide::Friend`, `PairFailure::SamePerson`, `LimitedRole` and `NotStored`, and the errors `InvalidFriendName`, `InvalidFriendEntry`, `InvalidFriendFile`, `FriendsNeedFullRole`, `FriendsNeedProof`, `NotAFriend` and `FriendNotTaken`. The shared relay adds, behind the feature, `RelayServerConfig::shared`, `Admission::Open`, `MAX_CLIENTS`, `SHARED_CLIENT_BYTES_PER_SECOND` and `SHARED_CLIENT_BURST_BYTES`. Without the feature it adds `SharedRelay` with its `from_build`, `key`, `record`, `is_used_by`, `line_for`, `NOTICE` and `NOT_USED`, `Locations::use_shared_relay`, `NodeConfig::shared_relay`, `OwnRelayState::SharedOnline` and `SharedUnreachable`, and the error `InvalidSharedRelay`. The tails of the shared relay add `SharedRelay::is_named_by`, `SharedStatus` with its `explain`, `SERVES` and `NOT_TESTED`, `RelayStatus::shared` and `explain_reach`, behind the feature `Locations::check_for_shared_relay`, and the error `SharedRelayNeedsOwnMachine`. The plant on a build with the shared relay adds `SharedRelay::NO_PUBLIC_RELAY`. Calls add `node.call(person)`, `node.calls()` with its `Calls`, `CallRequest` with its `accept`, `decline` and `withdrawn`, `Call` with its `sender`, `recv`, `end`, `route`, `rtt`, `hang_up` and `MAX_FRAME`, `CallSender` with its `send`, `CallEnd` with its `explain`, `MicrophoneNotice` with its `explain`, and the errors `InACall`, `CallEnded` and `CallFrameSize`. The choice of the sound devices adds `SoundChoice` with its `load` and `store`, `ChosenDevice` with its `NOT_THERE`, `SoundFallback` with its `of` and `explain`, `Locations::sound_file`, `sound_choice` and `set_sound_choice`, and the error `SoundFile`. The numbers of a call add `CallNumbers` with its `start`, `second`, `trouble`, `line`, `there_and_back`, `not_heard`, `shown`, `report` and its labels, `CallSecond`, `CallPath` with its `explain`, `CallTrouble` with its `explain`, `ShownNumbers` and `SoundChoice::call_numbers`. The sounds of the app add `AppSounds` and `SoundChoice::sounds`. The noise suppression of the microphone adds `NoiseSuppression` with its `LABEL`, `explain` and `instead`, and `SoundChoice::suppression`. The models of the app add `Model` with its `path`, `part`, `is_there`, `accept`, `delete`, `fetched`, `room`, `trial_request`, `size_line` and `TRIAL_REQUEST`, `ModelList` with its `built_in`, `models`, `find` and `fits`, `ModelFit` with its `explain`, `Machine` with its `line` and `engine_threads`, `ModelDownloads` with its `load`, `store` and `notice`, `ModelDownloadsNotice`, `ModelNote` with its `explain`, `ModelProgress` with its `percent`, `line` and `kept`, `TrialNumbers` with its `lines` and its labels, `Locations::models_dir`, `model_downloads_file`, `model_downloads` and `allow_model_downloads`, and the errors `ModelNotListed`, `ModelHashMismatch`, `ModelDownloadsNotAllowed`, `ModelDownloadsFile`, `ModelFile` and `ModelNoRoom`. `ModelList::of` exists only in a debug build, for tests. Everything else is `pub(crate)`.
- No traits "for any transport". Newtype wrappers are enough. An abstraction appears together with a second transport.
- Everything that a person needs to know lives in `net-core` as typed data: a status, a warning with its severity, the data to act on it. The CLI only prints it, and the desktop app shows the same thing. Neither decides a fact or a severity. A text that both need is in the core, and it names no command and no button.

## Coding standard

Each rule has a reason. A tool enforces the rule where a tool can. "By review" means that no tool can decide it.

The lints of clippy are set one time for each workspace, in `[workspace.lints.clippy]` of `Cargo.toml` and of `app/Cargo.toml`. Their settings are in `clippy.toml` and in `app/clippy.toml`. Each crate takes them with `[lints] workspace = true`, and a new crate must do the same.

| Rule | Reason | Enforced by |
| --- | --- | --- |
| No `unsafe`. | The code handles keys and bytes of other machines. | The compiler: `unsafe_code = "forbid"`. |
| The code is formatted with the default settings of rustfmt. | Nobody discusses the layout. | `cargo fmt --all --check`, in the hook and in CI. |
| No warning of the default lints of clippy. | They find real defects, for example a lock that is held across an `.await`. | Clippy with `-D warnings`, in the hook and in CI. |
| No panic outside tests, in each crate: no `unwrap()`, `expect()`, `panic!`, `unreachable!`, `todo!`, `unimplemented!` and no `dbg!`. A failure is returned as a `Result`. | A panic of a node or of a relay is a failure that another machine can cause. | Clippy: `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`, `unimplemented`, `dbg_macro`. |
| The core prints nothing. | The command line and the app decide what a person sees. | Clippy in `net-core`: `print_stdout`, `print_stderr`. |
| No index and no range in `[]` on a slice in `net-core` outside tests. A read of bytes is checked: `get`, `split_at_checked`, `split_first_chunk`. An index that cannot be out of range can stay, with an `#[expect]` whose reason names the bound. | An index past the end is a panic, and the bytes of a peer, of a relay or of a file can cause it. | Clippy in `net-core`: `indexing_slicing`. A test gives a decoder each proper prefix of a valid input, with the helper in `crates/net-core/src/short_input.rs`. |
| No `as` between integer types in `net-core` outside tests when the value can be cut. A widening uses `From`. A narrowing uses `try_from` and returns the error of its encoder or decoder. A cast that is exact by construction can stay, with an `#[expect]` on its statement whose reason names the bound. | A cast cuts a value with no sign of it, and then the bytes say something else than the data. | Clippy in `net-core`: `cast_possible_truncation`, `cast_sign_loss`, `cast_possible_wrap`. |
| An exception from a lint is `#[expect(..., reason = "...")]`, never `#[allow]`. The reason says why this place is different. | An `expect` fails when it is no longer necessary, and its reason stays next to the code. | Clippy: `allow_attributes`, `allow_attributes_without_reason`. |
| A function has at most 100 lines. | A longer function grows with no one noticing. A function that is longer for a good reason says the reason. | Clippy: `too_many_lines`, with the limit in `clippy.toml`. |
| A file has at most 800 lines of code, tests not counted. The two files that are longer today are listed in the script. | The same, for a file. | `scripts/file_size.py`, in CI. It also fails when a listed file is no longer over the limit. |
| A module with files of its own is `name.rs` and `name/`, never `name/mod.rs`. | One layout, so a file is found by its name. | Clippy: `mod_module_files`. |
| No comments in Rust code. Documentation is not a comment: `///` on the public API of `net-core` and `//!` on the crate. One comment is allowed: at a workaround for a defect of a dependency, it describes the defect and links its issue, so that the workaround is removed when the defect is fixed. | A comment goes out of date, and a name or a test does not. | `scripts/comments.py`, in CI. The compiler warns about a public item of `net-core` without documentation. |
| `net` builds without the feature `relay`. | The relay server is optional. | `cargo clippy -p net-cli --no-default-features -- -D warnings`, in CI. |
| `net-cli` has no dependency on iroh. | iroh does not leak out of `net-core`. | `scripts/no_iroh.sh`, in CI. |
| The name of a test is a sentence that says the behaviour, for example `a_closed_node_has_left_no_marker_when_its_close_returns`. | A failed test says what broke, with no need to read it. | By review. |
| Names follow the conventions of Rust. No other rule for names. | The default lints are enough. | The compiler and clippy. |
| No logic and no wording for a person in `net-cli` or in the bridge of the app. A decision, a severity and a sentence that both need are in `net-core`. | The command line and the app must say the same thing. | By review. |
| A secret is in `Zeroizing`. It is in no `Debug` form, no log, no error and no URL. | A secret that is printed or stays in memory is lost. | By review, and a test for each secret type. |
| A new signed or stored format has a golden test that pins its bytes. | A change of the bytes breaks each signature and each file that exists. | By review. The golden test then guards the format. |
| Every wait for a reply from a peer has a timeout. | A peer that is silent must not hold a node. | By review. |
| Do not add `.clone()` just to satisfy the borrow checker. Try borrowing first. | A clone hides who owns the data. | By review. |

Two notes on the exceptions:

- The settings of clippy allow `unwrap()`, `expect()`, `panic!` and `dbg!` in tests. They do not cover a helper outside a test function in a file under `tests/`, so each such file has one `#![expect]` at its top.
- When a function passes 100 lines, split it. Add an `#[expect]` only when a split makes the code worse, for example one `match` with an arm for each command.

## Testing

- Every function with logic has a unit test. Code that needs two live nodes is tested with nodes that share an in-memory directory. Code that cannot run without the internet is left uncovered.
- Tests do not use the internet. Everything run by `cargo test` works offline on localhost.
- A test of a node on own relays starts its relay on localhost, in the same process. The helpers are in `crates/net-core/src/relay/testing.rs`. A test of the relay of a person starts `RelayServer` the same way.
- A test of the command line may run nodes only on a relay that the same test starts on localhost with `net relay serve`. It stops each process that it started.
- No test fetches a model or anything else from the internet. A test of a download starts its host on 127.0.0.1, with `net_model::testing::Host`. A test of the engine starts the real program with `crates/net-engine/tests/stories260K.gguf`, a model of 1.2 MB. The tests of the bridge take the program from `app/src-tauri/binaries`, where `npm --prefix app/ui run engine` puts it; `npm run check` runs that first.
- A test of the noise suppression uses made-up sound: noise, a voice-like sound, clicks and hum that the test makes itself. No recording is in the repository. A test that sends a pure tone through a call turns the suppression off, because the suppression removes a tone.
- No test of `cargo test` opens a sound device. A test of the sound uses the devices in memory of `net-voice`, and the tests of the bridge do the same.
- A test of IPv6 uses `::1`. On a machine without `::1` it writes a line that starts with `SKIPPED` and gives the reason, straight to the standard error, and returns.
- No test asks a real router for a port. A test of the core uses the fake router or `PortMapping::Off`, never `PortMapping::Router`. Each process that a test of the command line starts gets `NET_TEST_NO_PORT_MAPPING=1`, which only a debug build reads.
- No test variable turns the public services on. A test of the command line that must pass the check of the choice writes the file of the choice in its temporary directory, and it must stop before a node starts. A test that needs a running node uses a local directory, which does not read the choice.
- A live check touches nothing of the system of the person: before its first run the bench gets its own D-Bus session, its own XDG state and config directories and no access to the real sound devices, and the devices, the defaults and the volumes of the person are written to a list. After each run the bench is compared with that list and the report gives the result; a run that cannot be isolated is not made, and the report says so.
- When a test fails, find and state the cause before changing the test.
- A test does not depend on an order of events that the network does not guarantee. It waits for the event or the state that it needs, never for a fixed time. One fixed wait is allowed: to show that nothing happened, because no event can say that. Such a wait is short, it has a fixed limit, and the name or the structure of the test says that the test waits for nothing to happen. It never assumes that a connection that was opened earlier is still open.
- A test that waits says in one line what it waits for.
- The tests of the command line derive keys with small Argon2id parameters: they set `NET_TEST_SMALL_RECOVERY=1`, which only a debug build reads. `RootStore::with_small_recovery` exists only in a debug build and is not part of the public API. The tests of the bridge of the app build their store with it, and the app itself reads no test variable. The integration tests of `net-core`, in `crates/net-core/tests`, build their store with it too. They run several nodes in one process, and each step of such a test uses what the step before it made. Nothing else may use it.
- A shortcut that only the tests need does not exist in a release build: it is behind `#[cfg(test)]` or `#[cfg(debug_assertions)]`.
- Tests are meaningful. A test that mocks a result and then asserts that same result is not a test.

## Reliability and security

- A secret key is never printed and never reaches logs, including debug logs and error messages. The one exception is `net root export`: it prints a backup string to stdout, on request, and nowhere else (not in logs, errors or `Debug`). An invite is a secret for one use and 10 minutes. The guest token that a new device shows to a relay is a hash of the secret of the invite, and it is a secret for the same time: it is in no log, no error and no `Debug` form. The relay and the file that brings an invite to it hold only a tagged hash of the token. `net pair invite` and `net device help-recover` print it to stdout, on request, and nowhere else. The key of a relay is stored without a passphrase, in a file for its owner only, and it is never printed. A recovery phrase is as strong as a root key. `net root init`, `net root phrase start`, `net root quorum start` and `net root rotate --lost-phrase` print a new phrase to stdout one time, and nowhere else.
- Every wait for a reply from a peer has a timeout. Waiting for new connections or events may be unbounded.
- Do not block the async runtime: no synchronous I/O or long computation inside `async` code without `spawn_blocking`.
- Do not hold a lock across an `.await`.
- A finding that another machine can cause is a panic, a wrong signed byte or a check that is skipped. When it is in code that is on `main`, it stops the task: report it before any fix. When it is in the code of the task itself, which is not merged, fix it and report it. In both cases it gets its own test, and that test fails before the fix.

## Dependencies

- A new dependency needs a stated reason in the pull request.
- Dependency versions are set once, in `[workspace.dependencies]` in the root `Cargo.toml`. The app does the same in `app/Cargo.toml`.
- An action in a workflow of the app, and in the workflow of the workspace on Windows, is pinned to a commit hash, with its version in a comment.
- The app pins exact versions in `app/Cargo.toml` and `app/ui/package.json`. Both lock files of the app are in the repository, and `npm ci` installs the packages.

## Workflow

- Agree on a plan before writing code when one of these is true:
  - The change touches the public API.
  - The change touches a wire format, a signed format or a stored format. Such a change then comes with golden bytes.
  - The change touches a consent of the person, or a server of another party.
  - The change touches more than three files of code. A change of documents only needs a plan when it changes the meaning of an existing rule.
  - The task says so.
- Do not delete or move a file that you did not create, tracked or not. If the working tree holds a file that you do not know, leave it and name it in the report.
- A report says plainly what was not run and what could not be checked.
