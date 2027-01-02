# Codebase map

For anyone, human or agent, who needs to find the right place for a change without
reading whole modules. It says where things live, the rules that must not break, and the
recipe for each common change. Keep it current: when a change makes a line here wrong,
fix the line in the same change.

For numbers (file sizes, churn, slow tests, refactor targets) see `docs/codebase-metrics.md`.
For the major decisions see `docs/adr/` (0003 pre-rotation, 0004 device certificate,
0005 pairing, 0006 revocation, 0007 rotation, 0008 recovery, 0009 desktop app, 0010 the
packages of the app, 0011 own relay, 0012 friends, 0013 calls). For the rules of contributing see `CONTRIBUTING.md`. For the form of a task for an
agent and of its report see `docs/task-template.md`.

## The one rule

Everything a person needs to know lives in `net-core` as typed data: a state, an event,
an error, a sentence. `net-cli` and the app only render it. A new feature is finished in
the core first; the command line and the app add no logic of their own, only a view and a
prompt. When you find yourself writing a decision or a sentence in `net-cli/src` or
`app/src-tauri/src`, it belongs in the core instead.

## The crates

```
crates/net-core   the whole brain: keys, devices, pairing, access, revocation,
                  rotation, recovery, the relay, sync, storage, the running node.
                  No command line, no UI. ~24k lines of code, ~32k of tests
                  (lines that are not empty, 26 December 2026).
crates/net-cli    the `net` binary: a thin shell over net-core. Parses arguments,
                  prints what the core reports. `main.rs` only dispatches; each
                  command domain has its own module (see "net-cli, by file"). For the
                  relay it holds only the `net relay` commands (`src/relay.rs`); its
                  `relay` Cargo feature, on by default, only forwards to
                  `net-core/relay`. The relay server itself is in net-core.
                  ~6k lines of code, ~11k of tests.
crates/net-voice  the sound of a call: the sound devices (`system.rs`, cpal), Opus and
                  the worker thread (`worker.rs`), the jitter buffer that follows the network (`jitter.rs`),
                  the change of rate for a device that does not run at 48 kHz
                  (`resample.rs`, rubato),
                  the noise suppression of the microphone (`suppress.rs`, nnnoiseless),
                  the level of the microphone outside a call and the test sound (`meter.rs`),
                  the counts of a call (`numbers.rs`),
                  the sounds of the app as tones, with their variants (`app_sound.rs`),
                  the devices in memory for tests (`memory.rs`, debug build only). It
                  does not depend on net-core: it takes a function that sends a frame
                  and gets the frames that arrived. ~550 lines of code.
crates/net-model  the model of the app outside the core: the download of its file with
                  a resume (`download.rs`, reqwest), the memory, the cores and the free
                  space of the machine (`machine.rs`, sysinfo), the client of the program
                  with the engine (`engine.rs`), and a host on 127.0.0.1 for tests
                  (`testing.rs`, debug build only). It does not depend on net-core.
crates/net-engine the program `the-net-engine`: llama.cpp through `llama-cpp-2`, one
                  file (`main.rs`). It gets the path of a model and talks over its
                  standard input and output. The app ships it as a sidecar.
app/src-tauri     the desktop app's Rust side (Tauri): a thin bridge of commands and an
                  event stream over net-core, one node per app. No logic of its own.
                  It joins a call of the core to the sound of net-voice. ~2k lines of
                  code (see "The app, by file").
app/ui            the desktop app's React + TypeScript screens. ~3.5k lines of code.
```

Dependency direction is one way: `net-cli` and `app/src-tauri` depend on `net-core`, and
only `app/src-tauri` depends on `net-voice` and on `net-model`. `net-core`, `net-voice`
and `net-model` depend on none of the crates of the project. `net-engine` is a program
of its own: nothing links it, and only its tests use `net-model`. `app/ui` talks to `app/src-tauri` only through named bridge
commands and an event stream. The app is a Cargo workspace of its own, in `app/`, with its
own `Cargo.lock`.

## net-core, by area

- **Keys and identity.** `root.rs` (the hybrid root key, Ed25519 + ML-DSA-65),
  `rotation.rs` (the key log and pre-rotation), `person.rs` / `id.rs` (`PersonId`, the
  `tnp_` identity), `identity.rs`, `passphrase.rs`, `sealed.rs` (Argon2id +
  XChaCha20-Poly1305 sealed key files), `phrase.rs` (the 7-word recovery phrase),
  `shamir.rs` (Shamir over GF(2^8)), `recovery.rs` (derive the next key from the phrase or
  the quorum), `backup.rs` (the `tnk_` string and the backup file).
- **Devices.** `device_cert.rs`, `device_proof.rs` (the `tnd_` proof), `registry.rs`
  (`devices.list`), `own.rs`, `issued.rs`.
- **The root store** (the root machine's on-disk identity and its operations).
  `root_store.rs` and `root_store/{rotate,phrase,quorum,recover,status,admitted}.rs`.
- **Storage.** `locations.rs` (every path and file name), `fs.rs` (atomic writes, modes
  0600 and 0700), `open_dir.rs`, `paths.rs`, `running.rs` (the pause marker of a node).
- **The running node and connections.** `node.rs` (the node, its events),
  `connection.rs`, `peer.rs`, `hello.rs` (the hello handshake and catch-up),
  `hello/friend.rs` (the hello with a device of a friend), `access.rs` (a peer is an own
  device, a friend or unknown), `service.rs` (the service-byte dispatch after hello, and
  who may use each service), `ping.rs`, `probe.rs` (which own devices are online),
  `call.rs` (a call with a friend: the signals, the one call of a device, the frames of
  sound in datagrams, the transport setting of each
  node with its short queue of datagrams) with `node/calls.rs`.
- **Friends.** `friend.rs` (the signed entry, the name, the result of a ping),
  `friend/record.rs` (what a device stores for a friend, and the digest of the sync),
  `friend/book.rs` (the list in memory and its files), `friend/signers.rs` (the
  certificates of the own devices that signed an entry, each held one time),
  `own_devices.rs` (the own devices that the node met or that another own device named,
  to dial after a change),
  `pair/friend.rs` (the ceremony),
  `sync/friends.rs` (the sync between own devices), `node/friends.rs` (the API of the
  node). [ADR 0012](adr/0012-friends.md) has the rules.
- **Pairing.** `invite.rs` (the `tni_` invite, versions 1 and 2), `pair.rs` (the pairing
  protocol and the 6-digit code).
- **Revocation.** `revocation.rs` (the append-only list).
- **Rotation.** `rotation.rs`, `bundle.rs` (the bundle of re-issued certificates).
- **Recovery and quorum.** `recovery.rs`, `quorum.rs`, `recover.rs`, `share.rs` (shares
  sealed to a device).
- **The relay.** `relay.rs` and `relay/{admitted,control,guests,lists,lone,net,publish,
  reach,server,shared,tls,names}.rs`. `relay/shared.rs` is the shared relay that a build
  of the app names (`SharedRelay`), and `relay/lone.rs` is the address record of a relay
  machine that holds only its key, which `net relay serve --shared` runs. The `relay` Cargo feature of net-core gates the server:
  `relay/server.rs`, `relay/publish.rs`, the serving half of `relay/control.rs`, and the
  optional dependencies `iroh-relay` (with its `server` feature), `portmapper` and
  `rcgen`. The rest (the signed lists, the pinned TLS check, the address records, the
  probe, the sending half of the control channel) is always built.
- **Sync.** `sync.rs` and `sync/{friends,lend,packs,reach,relays,shares}.rs` — what travels
  between own devices after hello.
- **Cross-cutting.** `config.rs` (`Discovery`: public / own-relay / local / off),
  `event.rs` (`NetEvent`, ~50 variants), `error.rs` (`Error`, the busiest file — every
  feature adds a variant), `domain.rs` (the signing tags and the `hash` helper),
  `services.rs` (consent for the public services of n0), `model.rs` with `model/` (the
  models of the app: the built-in list, the fit for a machine, the check of a file by its
  SHA-256, the consent for a download and each sentence of the Assistant tab; no network
  and no engine, see [ADR 0014](adr/0014-local-model.md)), `assistant.rs` with
  `assistant/` (what a person may ask the assistant for in words: the closed set
  `Intent`, the interface `Understand` with its first implementation `Rules`, and each
  sentence of the assistant, see [ADR 0015](adr/0015-assistant.md)), `short_input.rs` (the test
  helper that gives a decoder each proper prefix of a valid input).

## net-cli, by file

All in `crates/net-cli/src`.

- **Dispatch.** `main.rs` holds only `main`, `run` (the match over the commands) and two
  constants (`MAIN_STACK`, `LOG_FILTER`). It has no command logic and exports nothing.
  `cli.rs` holds the clap definitions of the arguments.
- **One module per command domain.** Each holds the command functions of its domain,
  `pub(crate)`, next to the texts of that domain: `devices.rs`, `pair.rs`, `quorum.rs`,
  `rotate.rs`, `recover.rs`, `phrase.rs`, `reset.rs`, `root.rs`, `relay.rs` (the
  `net relay` commands; `relay serve` and its helpers are behind the `relay` feature),
  `services.rs`, `net.rs` (`listen`, `dial`). A domain may call another domain. No module
  names its own items through its own name.
- **Shared plumbing.** `context.rs`: the paths, the identity and the node of a command
  (`NodeArgs`, `key_file`, `load_identity`, `bind`, `online`), the general refusals
  (`refuse`, `ask_failed`, `not_saved`) and the few helpers that span several domains
  (`own_files`, `made_phrase`, `after_rotation`). It calls no command. From a domain
  module it takes only text and data functions, and only for those helpers. A helper that
  needs exactly one domain lives in that domain, not here.
- **Support.** `output.rs` (the general texts shown to the person), `pair_output.rs` (the
  texts of pairing), `status.rs` (the texts of the status), `proof.rs` (the files beside
  the key and the configuration of a node), `passphrase.rs` and `input.rs` (what the
  person types or pipes in), `qr.rs`, `clock.rs`, `testing.rs` (helpers of the unit
  tests).

## The app, by file

- **The bridge**, in `app/src-tauri/src`. `main.rs` holds the commands of the window, one
  small function each, and the start of the app. `build.rs` lists the same commands, gives the three values of the shared relay to the build and sets the stack of the main thread on Windows, and
  `capabilities/main.json` gives the main window a permission for each and nothing else, and `capabilities/call.json` gives the small window of a call its five commands. `call_window.rs` makes the small window and shows, places and hides it.
  `session.rs` is the one node of the app and what the commands do with it, with
  `session/state.rs` (what the session holds and the events that it sends to the screens),
  `session/friends.rs`, `session/shared.rs` (the shared relay of the build: its sentences and the place of a join) and `session/calls.rs` (the one call: it opens the sound of
  `net-voice` after the accept and closes it at each end) `session/window.rs` (when the small window of a call shows, and its height), `session/tones.rs` (which sound of the app starts and stops at each change of a call, the switches and "Listen"), `session/numbers.rs` (the numbers of the call that goes on and of the last one, the switch and the text to copy) `session/sound.rs` (the Sound tab: the lists of the devices, the stored choice, the level of the microphone and the test sound), `session/model.rs` (the Assistant tab: the view of the models, the consent, the one download, the one running engine and the trial), `session/assistant.rs` (the assistant: the list of the actions that it may do, the check of an intent against that list and against the friends, the run of an action through the functions of the buttons, and the exchange in memory) and `session/event.rs` (the events that the session sends to the screens). `plant.rs` makes or restores an
  identity, `bridge.rs` holds the types that cross to the screens, `qr.rs` draws the QR
  code. The tests are in `tests.rs` and `tests/`.
- **The screens**, in `app/ui/src`. `App.tsx` chooses the screen and holds the call bar. The small window of a call is a page of its own: `call.html`, `small.tsx` and `CallWindow.tsx`, with `Graph.tsx` for the line of the last minute.
  `bridge.ts` is the only file that calls a command. `wording.ts` holds each text that the
  app writes itself, and `flow.ts` the reducers of the steps. One file for each screen:
  `Plant.tsx`, `Identity.tsx`, `Roots.tsx`, `Pair.tsx`, `Join.tsx`, `Screen.tsx` (the
  devices), `Remove.tsx`, `Consent.tsx`, `Friends.tsx`, `Call.tsx`, `Sound.tsx`, `Assistant.tsx` with `AssistantTalk.tsx` (the field and the exchange of the assistant). `Tabs.tsx` is the row of tabs (Devices, Friends, Sound, Assistant) at the top of the main screens. `Steps.tsx` holds the
  parts that the screens share.
- **The sound of a call** is not in the screens. The web part opens no microphone and
  plays nothing. The Sound tab gets one number for its level bar, never a sample.

## The wire

Two separate byte namespaces. Do not mix them.

**Hello-stream services** (`service.rs`), on a connection that the hello admitted. Each
service names its audience in `service::audience`. Only the ping is for everyone that the
hello admitted. The call is for friends only. So a friend gets the ping and the call and
nothing else. Each other service is for own devices only:

| Byte | Name | What it carries |
| --- | --- | --- |
| 0x01 | ping | a liveness check |
| 0x02 | sync | the revocation list |
| 0x03 | bundle | the rotation bundle (re-issued certificates) |
| 0x04 | share | delivery of a quorum share |
| 0x05 | share request | collecting a quorum share (needs approval on the holder) |
| 0x06 | relays | the relay list and the address records |
| 0x08 | reach | a device's report that it reached a relay from outside |
| 0x0B | friends | the list of friends: one hash first, then digests, then the certificates of the signers and only the records that the other side lacks. What a record says about the friend is taken only from a device with the full role, and on trust until a device of the friend shows its key log from the first record. A dial and a probe of an own device start it, and so does a node after a change of its friends and when it starts: it dials the own devices that it remembers |
| 0x0C | call | the signals of a call with a friend, one byte each: offer, ringing, accept, decline, busy, hang-up with a reason. The sound goes in datagrams of the same connection: `0x0C`, a sequence number of 4 bytes, the frame. [ADR 0013](adr/0013-calls.md). |

**The relay control channel** (`relay/control.rs`, ALPN `thenet/relay-control/0`), on an
endpoint keyed by the relay key, for a relay on a machine without the root keys. It
accepts only a node key of the admitted list that is not revoked. Each stream is one
request and one reply: the request is one byte and its payload, the reply is one byte.

Requests to the relay:

| Byte | Name | What it carries |
| --- | --- | --- |
| 0x08 | reach | a device's report that it uses an outside address of this relay from another network: the relay key, the number of the address record and the address. The relay takes it only if all three match its own current record and the address is not a private one. It then counts as confirmed from outside. Same bytes as hello-stream 0x08 |
| 0x09 | pack | the key log, relay list, admitted list and revocation list. The root machine sends it. The relay takes it only under the no-rollback rule |
| 0x0A | guest | the tagged hash of the guest token of one invite, with its end time. Never the token itself |

Replies from the relay:

| Byte | Name | Meaning |
| --- | --- | --- |
| 0x01 | taken | the relay took the request. A pack that it already holds also gets this reply |
| 0x02 | full | guest only: no free place for another guest |
| 0x03 | refused | the bytes are not valid, the pack is not accepted, the report does not match, or the request byte is unknown |

The pairing protocol (`pair.rs`, ALPN `thenet/pair/0`) has its own small message bytes,
separate from both tables above. The ceremony of two friends (`pair/friend.rs`) runs on
it with message types of its own (0x08 to 0x0B) and its own proof role (0x04), so an
invite for a friend pairs no device and an invite for a device makes nobody a friend.

The acceptor never reveals its proof or its `PersonId` to a stranger: on a tie the dialer
sends first. Hello is version 0x02. In the hello with a friend the acceptor checks the
certificate of the dialer before it sends its own certificate, key log record or revocation
list. A node holds no key log of a friend: it holds the hash of the newest record, and the
device of the friend shows that record and each later one (`rotation::Tip`).

## Storage

Files in the **root directory** (`root/`, the root machine only), named in
`root_store.rs`: `current.key`, `next.key`, `inception.record`, `key.log`,
`revoked.list`, `devices.list`, `rotation.bundle`, `quorum.state`, `pending-shares/`,
`phrase.state`, `relays.list`, `admitted.list`, `admitted.next`.

Files **next to the node key** (every device), named in `locations.rs`. Each shares the
node key's stem and has its own extension: `node.proof`, `node.revoked`, `node.bundle`,
`node.share`, `node.services`, `node.relays`, `node.addresses`, `node.relay-key`,
`node.relay-trust`, `node.relay-admitted`, `node.relay-revoked`, `node.relay-status`,
`node.running.<pid>`, `node.guest.<id>`, and the directory `node.friends/` with one file
`<person id>.friend` for each friend and one file `<node id>.signer` for each own device
that signed an entry, and `node.devices` with the own devices that the node met.

The **models** lie outside all of this, in `~/.thenet-models` or the directory of
`NET_MODELS_DIR` (`Locations::models_dir`, in `model.rs`): for each model its file, the
part of a download (`<file>.part`) and the note of the check (`<file>.checked`). The
answer for the download of a model is next to the node key: `node.models`.

Default locations come from `Locations` (`~/.thenet/node.key` and `~/.thenet/root`, with
`NET_KEY_FILE` and `NET_ROOT_DIR`). Both `net-cli` and the bridge read them from the core,
never their own copy.

## Signing tags

Every signature and keyed hash has its own domain tag in `domain.rs`
(`thenet/<name>/vN`). A tag is never reused for a second purpose: that is what stops a
signature of one kind from being accepted as another. A new signed thing gets a new tag.

## Invariants that must not break

- **Access.** A node admits only devices of the same person and devices of a friend
  (`access.rs`). A stranger learns nothing, not even the `PersonId`. A friend gets only
  the ping, whose audience is everyone, and the call, whose audience is friends. A new
  service is for own devices only until `service::audience` says something else.
- **Calls.** A device holds one call at a time. Nothing is heard before the accept: the
  core gives no frame before it, and the app opens the microphone only after it, on both
  sides, and closes it at each end of a call. The core carries the frames as bytes and
  knows nothing about sound.
- **Friends.** An entry of the list is signed by a device of the person with the full
  role. The higher version wins, and at one version a removal wins. The revocation of the
  signer is not checked, so friends stay when a device is revoked. A friend is stored only
  after both persons confirmed the 6 digits. A record holds no key log, no certificate and
  no signature of the friend: the hash of the newest key log record, the `NodeId`s of the
  devices and the revoked `NodeId`s. A person has at most 4096 friends, and a removal does
  not count toward them. A record from another own device is on trust: a device of that
  friend gets nothing before it showed its key log from the first record. A tip that the
  device checked is never replaced by a tip from another own device.
- **root_seq.** Every certificate and signed list is checked against the current root key
  number: a higher number is `UnknownRootSeq`, a lower one is `OutdatedRootSeq`.
- **Revocation is append-only.** A newer revocation list holds every NodeId of the older
  one. A shorter list is never accepted, by file or over the wire.
- **No rollback of relay lists.** A relay accepts a pack or a list only if it is
  newer-or-equal: the admitted list by `(root_seq, version)`, the revocation list by the
  append-only rule. An old but validly-signed pack never un-revokes a device.
- **Pre-rotation.** Each rotation record is signed by the revealed next key and linked to
  the previous record by hash (tag `thenet/rotation-prev/v1`). At most 16 rotations.
- **Canonical formats.** A signed or stored thing has `to_canonical_bytes` /
  `from_canonical_bytes` and a golden test that pins the bytes. A PR that adds or changes
  one prints the golden bytes so they can be verified independently.
- **Secrets.** Passphrases, the recovery phrase, seeds and shares are `Zeroizing`, never
  in `Debug`, a log, an error or a URL. A secret crosses the bridge to the UI once and is
  zeroized in Rust.
- **No third party by default.** A node contacts no service of n0 unless the person
  turned the public services on (`services.rs`, `Discovery`). In own-relay mode it makes
  no DNS query (proved by a counting resolver in the tests).
- **Relay trust.** The relay TLS check pins the relay key and ignores the certificate
  name, and it verifies the handshake signature through rustls — never a key match alone
  (`relay/tls.rs`). A relay-only machine holds no device proof; its trust anchor is the
  key log (`node.relay-trust`), and a new log must continue the stored one.
- **Files next to the key.** Mode 0600, written atomically (`fs.rs`). A damaged file is
  an error, never a silent default. `net device reset` removes them.
- **Test-only shortcuts never reach a release build.** `with_small_recovery`,
  `NET_TEST_NO_PORT_MAPPING` and the short test-time constants are behind
  `#[cfg(test)]` or `debug_assertions`; a release build refuses an identity made with
  them.
- **No `unsafe`. No comments in code**, except one at a workaround for a bug in a
  dependency, with a link to the upstream issue.

## Recipes

- **A new hello-stream service.** Add a `const` in `service.rs` with the next unused
  value (keep every existing one), give it a line in `service::audience` (own devices
  only, unless a friend must use it), handle it in the dispatch, write the sender, and
  keep the test that an unknown service resets only its own stream.
- **A new signed or stored format.** A `Body` with `to_canonical_bytes` /
  `from_canonical_bytes`, a new tag in `domain.rs`, signing and verifying by the root key
  (a list) or the relay key (an address record), explicit limits, and a golden test that
  prints the bytes. Verify against the key log and `root_seq`.
- **A new `NetEvent`.** A variant in `event.rs`, emitted from the node. `net-cli` prints
  it, the app bridge forwards it, the UI shows it. The person-facing sentence lives in the
  core, not in `net-cli` or the UI.
- **A new `Error`.** A variant in `error.rs` with a plain message and no secret. This file
  changes with almost every feature; keep variants grouped by area.
- **A new CLI command.** Argument in `cli.rs`. The command itself is a `pub(crate)`
  function in the module of its domain, never in `main.rs`; `run()` only dispatches to it
  as `<module>::<name>`. Its text goes to `output.rs` or next to the texts of its domain,
  shared helpers come from `context.rs`, and a test in `tests/cli.rs` runs it with real
  processes. A command that needs the
  network refuses with one clear line when the public services are off and no own relay is
  set.
- **A new bridge command.** Add it in `app/src-tauri/src/main.rs`, list it in `build.rs`
  and in `capabilities/main.json` (the window gets no other permission; a command of the small window of a call goes in `capabilities/call.json`, and the task says so), and add the file
  of its permission that the build writes to `permissions/autogenerated/`. The test of
  the command list in `tests.rs` holds their number. Call it from `bridge.ts`. A secret
  crosses once and is zeroized in Rust.
- **A change of the sound of a call.** It goes to `crates/net-voice`, never to the core
  and never to the screens. A test uses the devices in memory, `memory::Memory`. No test
  opens a sound device.
- **A change of the models of the app.** A new model is an entry in
  `crates/net-core/src/model/list.rs`: an address with a commit, the size and the SHA-256
  of the file, and the memory that you measured. The download and the client of the
  engine are in `crates/net-model`, the engine itself in `crates/net-engine`. No test
  fetches a model: a test of the download starts `net_model::testing::Host` on 127.0.0.1,
  and a test of the engine uses `crates/net-engine/tests/stories260K.gguf`.
- **A new screen of the app.** Its texts go to `app/ui/src/wording.ts`, its steps to a
  reducer in `flow.ts`. A click test renders the whole app in jsdom with the bridge
  replaced by a fake, as `Friends.test.tsx` does, and checks the screen after each click.
- **A new file next to the key.** A `Locations::*_file` (the key stem plus a new
  extension), mode 0600, atomic write. `net device reset` removes it. A damaged file is an
  error.

## Tests

- Unit tests are `#[cfg(test)]` inside the module. A large module keeps them in a file of
  their own, in one of two forms: `_tests.rs` beside the file (as `relay/net_tests.rs` and
  `recover_tests.rs`) or `tests.rs` in the directory of the module (as `pair/tests.rs`,
  `hello/tests.rs` and `root_store/tests.rs`).
- `crates/net-core/tests/`: `two_nodes.rs` (two real nodes over a local directory),
  `chains.rs` (several nodes in one process, each step uses what the step before it
  made), `public_services.rs` (the choice for the public services) and
  `own_relay_spike.rs` (endpoints of iroh on a relay of localhost).
- `crates/net-voice/src/tests/buffer.rs`: the jitter buffer with a given clock and made-up arrival times, and the concealment of a lost frame.
- `crates/net-voice/src/tests/suppress.rs`: the noise suppression on made-up sound: noise, a voice-like sound, clicks, hum, a change of the mode, and the delay.
- `crates/net-voice/src/tests/microphone.rs`: the own microphone that does not open, fails later or gives zeros, with a given clock.
- `crates/net-voice/src/tests/app_sound.rs`: each pattern of a sound of the app: its tones, its pauses, the ramps, the peak, and that it stops when told.
- `crates/net-voice/src/tests/numbers.rs`: the counts of a call on made-up arrivals, the own path, and the share that is not heard for random loss and for a mixed network.
- `crates/net-voice/src/tests/sound.rs`: the chosen devices, the fallback to the default, the level and the test sound.
- `crates/net-voice/src/tests/codec.rs`: a tone through the codec alone, with its start set by the test.
- `crates/net-voice/src/tests.rs`: a tone through the codec with
  the devices in memory, and the delay of a side at 44.1 kHz with a given clock.
- `crates/net-model/src/download/tests.rs`: a download against a host on 127.0.0.1 that
  the test starts: a cut connection, a pause, a resume, a refusal.
- `crates/net-engine/tests/engine.rs`: the real program with the engine and
  `tests/stories260K.gguf`, a model of 1.2 MB.
- `crates/net-cli/tests/cli.rs`: real `net` processes. These are the slow tests.
- `app/ui/src/*.test.ts(x)` and `app/src-tauri/src/tests/`: the app. `tests/calls.rs`
  sends a tone through a call of two nodes with the devices in memory. `tests/model.rs`
  starts the program with the engine from `app/src-tauri/binaries`, where
  `npm run engine` puts it.
- Network tests use a local directory or a relay on localhost — no internet, no n0
  service, no real router.
- When to run which check: `CONTRIBUTING.md`, "When to run the checks". In short: while
  you work, only the tests of what you touched; one full run before the report; a flaky
  test by its exact name, 20 times, with `--test-threads=2`.
