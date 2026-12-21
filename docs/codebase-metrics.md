# Codebase metrics

Task 8.1.1. This report gives numbers. It changes no code, no format and no test.

- Measured at commit `dcbae52` (`main`, 2026-12-21). The history has 173 commits, 106 of them not merges, from 2026-11-25.
- Machine: Linux, 16 hardware threads, debug builds for tests.
- Tools: `tokei` 15.0.0, `cargo-audit` 0.23.0, `cargo-license` 0.7.0, `git`, `/usr/bin/time`, and small scripts for what no tool gives.
- `cargo-nextest` was not used. The time of each test comes from `--report-time` of the test binaries of the stable toolchain, with `RUSTC_BOOTSTRAP=1`.
- `cargo-udeps` did not install: see part 6.

## 1. Size

How the lines are counted:

- A code line is a line that is not blank and not a comment. Documentation comments (`///`, `//!`) are comments.
- Test lines are whole test files (`*_tests.rs`, `tests.rs`, `testing.rs`, each file under a `tests/` folder, `*.test.ts`) and each item under `#[cfg(test)]` in another file.
- `tokei` counts 69,541 code lines for the same folders. The script counts 69,575. The difference is two files outside those folders and the handling of a few comment lines.

Totals:

| Part | Files | Code lines | Test lines | Test share |
| --- | ---: | ---: | ---: | ---: |
| `crates/net-core` | 83 | 16,972 | 28,202 | 62% |
| `crates/net-cli` | 21 | 5,917 | 10,941 | 64% |
| `app/src-tauri` | 10 | 1,412 | 1,823 | 56% |
| `app/ui` | 25 | 2,763 | 1,545 | 35% |
| All | 139 | 27,064 | 42,511 | 61% |

The 20 largest files by code lines, tests excluded:

| # | File | Code lines | Inline test lines | Commits |
| ---: | --- | ---: | ---: | ---: |
| 1 | `crates/net-cli/src/main.rs` | 2,155 | 2 | 45 |
| 2 | `crates/net-core/src/pair.rs` | 1,033 | 1,418 | 17 |
| 3 | `crates/net-core/src/root_store.rs` | 870 | 2,402 | 28 |
| 4 | `app/src-tauri/src/session.rs` | 776 | 0 | 7 |
| 5 | `crates/net-core/src/node.rs` | 733 | 124 | 33 |
| 6 | `crates/net-core/src/relay.rs` | 621 | 18 | 9 |
| 7 | `crates/net-core/src/relay/reach.rs` | 605 | 496 | 4 |
| 8 | `crates/net-core/src/relay/net.rs` | 583 | 18 | 8 |
| 9 | `crates/net-cli/src/output.rs` | 580 | 1,085 | 33 |
| 10 | `crates/net-core/src/hello.rs` | 544 | 1,739 | 15 |
| 11 | `crates/net-cli/src/cli.rs` | 535 | 529 | 34 |
| 12 | `crates/net-core/src/relay/server.rs` | 533 | 43 | 6 |
| 13 | `crates/net-core/src/root_store/rotate.rs` | 520 | 638 | 10 |
| 14 | `crates/net-core/src/sync.rs` | 511 | 661 | 13 |
| 15 | `crates/net-core/src/error.rs` | 504 | 19 | 52 |
| 16 | `crates/net-core/src/locations.rs` | 491 | 85 | 14 |
| 17 | `crates/net-core/src/root_store/status.rs` | 399 | 622 | 3 |
| 18 | `crates/net-core/src/quorum.rs` | 391 | 210 | 3 |
| 19 | `crates/net-core/src/root_store/recover.rs` | 377 | 4 | 5 |
| 20 | `crates/net-cli/src/devices.rs` | 357 | 470 | 6 |

The largest files that hold only tests: `crates/net-cli/tests/cli.rs` has 5,001 lines, and `crates/net-core/src/relay/server_tests.rs` has 1,316.

Files of `net-core` with more than 800 code lines. The last column is the `mod tests` block at the end of the file. It can move to a sibling `_tests.rs` file with no change of behaviour.

| File | Code lines | Code lines of the `mod tests` block | All lines of the file after the move |
| --- | ---: | ---: | ---: |
| `crates/net-core/src/pair.rs` | 1,033 | 1,418 | 1,214 |
| `crates/net-core/src/root_store.rs` | 870 | 2,380 | 1,170 |

`root_store.rs` keeps 22 test lines after the move: a field and two helpers under `#[cfg(test)]` that the code of the store uses.

Only these two files pass 800 code lines. Other files of `net-core` are large because of the tests in them. Files with a `mod tests` block of 400 lines or more:

| File | Code lines | Lines of the `mod tests` block |
| --- | ---: | ---: |
| `crates/net-core/src/hello.rs` | 544 | 1,723 |
| `crates/net-core/src/root_store/quorum.rs` | 176 | 707 |
| `crates/net-core/src/device_proof.rs` | 153 | 676 |
| `crates/net-core/src/sync.rs` | 511 | 653 |
| `crates/net-core/src/recovery.rs` | 240 | 653 |
| `crates/net-core/src/root_store/status.rs` | 399 | 622 |
| `crates/net-core/src/root.rs` | 323 | 617 |
| `crates/net-core/src/root_store/rotate.rs` | 520 | 614 |
| `crates/net-core/src/rotation.rs` | 326 | 611 |
| `crates/net-core/src/device_cert.rs` | 250 | 546 |
| `crates/net-core/src/registry.rs` | 128 | 519 |
| `crates/net-core/src/relay/reach.rs` | 605 | 496 |
| `crates/net-core/src/shamir.rs` | 216 | 442 |
| `crates/net-core/src/revocation.rs` | 215 | 426 |

With `pair.rs` and `root_store.rs` these blocks hold 13,103 lines. The whole list of files is in the appendix.

## 2. Churn

The number is the count of commits that touched the file, merges excluded, with renames followed.

The 15 files with the most commits:

| # | File | Commits | Code lines | Test lines |
| ---: | --- | ---: | ---: | ---: |
| 1 | `crates/net-core/src/error.rs` | 52 | 504 | 19 |
| 2 | `crates/net-core/src/lib.rs` | 51 | 94 | 4 |
| 3 | `crates/net-cli/tests/cli.rs` | 46 | 0 | 5,001 |
| 4 | `crates/net-cli/src/main.rs` | 45 | 2,155 | 2 |
| 5 | `crates/net-cli/src/cli.rs` | 34 | 535 | 529 |
| 6 | `crates/net-cli/src/output.rs` | 33 | 580 | 1,085 |
| 7 | `crates/net-core/src/node.rs` | 33 | 733 | 124 |
| 8 | `crates/net-core/src/root_store.rs` | 28 | 870 | 2,402 |
| 9 | `crates/net-core/src/event.rs` | 21 | 227 | 74 |
| 10 | `crates/net-core/tests/two_nodes.rs` | 19 | 0 | 875 |
| 11 | `crates/net-core/src/pair.rs` | 17 | 1,033 | 1,418 |
| 12 | `crates/net-cli/src/proof.rs` | 16 | 206 | 815 |
| 13 | `crates/net-core/src/config.rs` | 15 | 83 | 61 |
| 14 | `crates/net-core/src/hello.rs` | 15 | 544 | 1,739 |
| 15 | `crates/net-core/src/ping.rs` | 15 | 31 | 93 |

For comparison, the documents change as often: `CONTRIBUTING.md` and `docs/architecture.md` 63 commits each, `README.md` 41, `docs/threat-model.md` 40.

Size against churn. "Big" is 500 code lines or more. "Hot" is 15 commits or more, which is 1 commit in 7.

| File | Code lines | Commits | Big | Hot |
| --- | ---: | ---: | :-: | :-: |
| `crates/net-cli/src/main.rs` | 2,155 | 45 | yes | yes |
| `crates/net-core/src/pair.rs` | 1,033 | 17 | yes | yes |
| `crates/net-core/src/root_store.rs` | 870 | 28 | yes | yes |
| `crates/net-core/src/node.rs` | 733 | 33 | yes | yes |
| `crates/net-cli/src/output.rs` | 580 | 33 | yes | yes |
| `crates/net-core/src/hello.rs` | 544 | 15 | yes | yes |
| `crates/net-cli/src/cli.rs` | 535 | 34 | yes | yes |
| `crates/net-core/src/error.rs` | 504 | 52 | yes | yes |
| `app/src-tauri/src/session.rs` | 776 | 7 | yes |  |
| `crates/net-core/src/relay.rs` | 621 | 9 | yes |  |
| `crates/net-core/src/relay/reach.rs` | 605 | 4 | yes |  |
| `crates/net-core/src/relay/net.rs` | 583 | 8 | yes |  |
| `crates/net-core/src/relay/server.rs` | 533 | 6 | yes |  |
| `crates/net-core/src/root_store/rotate.rs` | 520 | 10 | yes |  |
| `crates/net-core/src/sync.rs` | 511 | 13 | yes |  |
| `crates/net-core/src/event.rs` | 227 | 21 |  | yes |
| `crates/net-cli/src/proof.rs` | 206 | 16 |  | yes |
| `crates/net-core/src/lib.rs` | 94 | 51 |  | yes |
| `crates/net-core/src/config.rs` | 83 | 15 |  | yes |
| `crates/net-core/src/ping.rs` | 31 | 15 |  | yes |
| `crates/net-cli/tests/cli.rs` | 0 | 46 |  | yes |
| `crates/net-core/tests/two_nodes.rs` | 0 | 19 |  | yes |

Big and hot, in the order of code lines times commits:

1. `crates/net-cli/src/main.rs`: 2,155 lines, 45 commits.
2. `crates/net-core/src/error.rs`: 504 lines, 52 commits.
3. `crates/net-core/src/root_store.rs`: 870 lines, 28 commits.
4. `crates/net-core/src/node.rs`: 733 lines, 33 commits.
5. `crates/net-cli/src/output.rs`: 580 lines, 33 commits.
6. `crates/net-cli/src/cli.rs`: 535 lines, 34 commits.
7. `crates/net-core/src/pair.rs`: 1,033 lines, 17 commits.
8. `crates/net-core/src/hello.rs`: 544 lines, 15 commits.

Two test files are hot and hold no code: `crates/net-cli/tests/cli.rs` (5,001 lines, 46 commits) and `crates/net-core/tests/two_nodes.rs` (875 lines, 19 commits). `crates/net-core/src/lib.rs` has 51 commits and 94 lines: each new public item adds a line to it.

## 3. Test time

One run of each test binary, alone on the machine, with the default number of threads. "Sum" is the sum of the times of the tests. "CPU" is the user time plus the system time of the process and its children.

| Tests | Count | Wall time | Sum of tests | CPU |
| --- | ---: | ---: | ---: | ---: |
| `net-core` lib | 1,040 (1 ignored) | 33.1 s | 421.9 s | 197.3 s |
| `net-cli` unit (`net` binary) | 300 | 3.1 s | 29.2 s | 11.7 s |
| `net-cli` `tests/cli.rs` | 132 | 71.1 s | 206.8 s | 96.6 s |
| `net-core` `tests/two_nodes.rs` | 15 | 2.0 s | 9.1 s | 7.3 s |
| `net-core` `tests/own_relay_spike.rs` | 7 | 8.0 s | 22.6 s | 0.2 s |
| `net-core` `tests/public_services.rs` | 1 | 4.0 s | 4.0 s | 0.0 s |
| App bridge (`app/src-tauri`) | 51 | 7.5 s | | 33.3 s |
| App front end (`npm test`: build and `vitest`) | 122 | 0.7 s | | 1.4 s |

The main workspace takes about 121 s of wall time for its tests, and `tests/cli.rs` is 59% of it.

How the tests spread:

| Tests | Under 0.1 s | 0.1 to 1 s | 1 to 5 s | 5 to 20 s | 20 s or more |
| --- | ---: | ---: | ---: | ---: | ---: |
| `net-core` lib | 709 | 248 | 62 | 18 | 2 |
| `net-cli` unit | 245 | 48 | 7 | 0 | 0 |
| `tests/cli.rs` | 41 | 55 | 33 | 1 | 2 |

In the `net-core` lib, 82 tests of 1 s or more take 336.8 s of the 421.9 s. The 20 slowest take 200.1 s. In `tests/cli.rs` the 10 slowest take 135.0 s of 206.8 s.

The time of the `net-core` lib by module, sum of tests:

| Module | Tests | Sum |
| --- | ---: | ---: |
| `relay::server_tests` | 21 | 68.9 s |
| `root_store::quorum` | 15 | 58.8 s |
| `relay::net_tests` | 18 | 39.5 s |
| `sync::lend_tests` | 9 | 32.7 s |
| `recover_tests` | 10 | 27.6 s |
| `relay::join_tests` | 15 | 25.4 s |
| `relay::store_tests` | 16 | 23.4 s |
| `root_store::rotate` | 20 | 19.0 s |
| `root_store::status` | 14 | 18.7 s |
| `hello` | 53 | 16.7 s |
| `root_store::backup_tests` | 13 | 15.1 s |
| `root_store::phrase` | 6 | 14.3 s |

The 20 slowest tests. "In the run" is the time in the full run of the binary. "Alone" is the wall time of the test when it runs alone, and "CPU" is its processor time then. Alone minus CPU is time that the test waits: for a sleep, for a timeout, for the network of the machine, or for the disk.

| # | Binary | Test | In the run | Alone | CPU |
| ---: | --- | --- | ---: | ---: | ---: |
| 1 | cli.rs | `a_relay_without_the_root_keys_serves_two_devices_that_were_paired_at_home` | 71.1 s | 68.6 s | 10.5 s |
| 2 | cli.rs | `a_relay_with_an_ipv6_address_serves_a_pairing_and_a_dial_over_ipv6` | 33.6 s | 32.6 s | 2.3 s |
| 3 | core lib | `relay::server_tests::the_relay_admits_the_devices_of_the_registry_and_refuses_each_other_key` | 21.7 s | 21.6 s | 0.9 s |
| 4 | core lib | `root_store::quorum::tests::a_crash_at_any_step_of_a_rotation_without_the_phrase_leaves_one_phrase_in_force` | 20.4 s | 16.3 s | 9.9 s |
| 5 | core lib | `root_store::quorum::tests::a_crash_at_any_step_of_a_start_from_phrase_mode_leaves_one_mode` | 17.5 s | 13.4 s | 8.5 s |
| 6 | core lib | `relay::store_tests::a_crash_at_any_step_of_a_rotation_leaves_a_list_of_the_current_root_key` | 13.2 s | 9.6 s | 6.5 s |
| 7 | core lib | `root_store::backup_tests::a_backup_restores_an_identity_with_0_1_and_16_rotations` | 12.5 s | 10.2 s | 8.3 s |
| 8 | core lib | `root_store::status::tests::few_rotations_are_a_warning_and_none_is_critical` | 11.8 s | 9.8 s | 8.6 s |
| 9 | core lib | `root_store::phrase::tests::a_crash_at_any_step_of_a_start_leaves_the_old_store_or_phrase_mode` | 11.6 s | 6.9 s | 2.5 s |
| 10 | core lib | `root_store::rotate::tests::a_crash_after_any_step_leaves_the_old_state_or_the_new_one` | 11.4 s | 7.0 s | 2.7 s |
| 11 | core lib | `root_store::quorum::tests::a_crash_at_any_step_leaves_the_old_store_or_the_whole_quorum` | 10.4 s | 6.2 s | 2.1 s |
| 12 | own_relay_spike | `a_node_does_not_use_a_relay_with_the_certificate_of_another_relay` | 8.0 s | 8.0 s | 0.0 s |
| 13 | own_relay_spike | `a_node_does_not_use_a_relay_whose_certificate_it_does_not_trust` | 8.0 s | 8.0 s | 0.0 s |
| 14 | core lib | `relay::join_tests::a_node_is_paused_while_a_later_process_with_its_key_runs_and_says_so` | 7.9 s | 7.8 s | 0.5 s |
| 15 | core lib | `sync::lend_tests::one_request_waits_at_a_time_and_a_refusal_closes_the_door_for_a_while` | 7.9 s | 7.3 s | 2.3 s |
| 16 | core lib | `relay::server_tests::a_device_uses_the_local_address_and_its_report_from_outside_confirms_the_relay` | 7.3 s | 7.2 s | 1.9 s |
| 17 | core lib | `relay::net_tests::a_node_on_own_relays_makes_no_dns_query` | 7.1 s | 7.0 s | 0.5 s |
| 18 | cli.rs | `relay_serve_runs_the_relay_and_a_new_device_pairs_through_it_and_talks` | 6.7 s | 6.1 s | 1.9 s |
| 19 | core lib | `relay::net_tests::a_relay_that_leaves_the_list_is_dropped_by_each_running_device` | 6.5 s | 6.4 s | 0.9 s |
| 20 | core lib | `recover_tests::a_recovered_machine_runs_on_the_relay_that_the_helper_gave` | 5.9 s | 5.4 s | 3.6 s |

Fixed waits against work:

- The 24 slowest tests take 286.8 s when each runs alone, and 79.6 s of that is processor time. So 72% of their time is waiting.
- The two slowest tests are in `tests/cli.rs`. They take 68.6 s and 32.6 s alone and use 10.5 s and 2.3 s of processor time. The wall time of `tests/cli.rs` is the time of its slowest test, so the number of threads does not shorten it.
- The tests of the command line run real processes, and a real process uses the constants of production. `net-core` has 18 time constants with a second, shorter value under `#[cfg(test)]`, for example 100 ms in place of 5 s in `sync/packs.rs`. Only the unit tests of the core get the short values.
- Six tests of a crash at each step, the backup test and the status test are work more than waits. Alone they take 6 s to 16 s with 2 s to 10 s of processor time. The rest was not traced; these tests write and sync many files. They are 8 of the 20 slowest tests.
- Several tests wait for one fixed limit and use almost no processor time: `the_relay_admits_the_devices_of_the_registry_and_refuses_each_other_key` (21.6 s, 0.9 s CPU), the two tests of `own_relay_spike` at 8.0 s with 0.0 s CPU, `a_node_on_own_relays_makes_no_dns_query` (7.0 s, 0.5 s CPU), and one `hello` test (5.1 s, 0.1 s CPU). Which constant each of them waits for was not traced.
- The Rust source has 64 calls of `sleep`. 38 of them are in files that hold only tests: `relay/net_tests.rs` 8, `sync/lend_tests.rs` 7, `tests/cli.rs` 5.

What the numbers say about the fast-loop rule: the rule is enough for the unit tests of the command line (3 s) and for a single module of the core (the slowest module takes 69 s as a sum and far less on 16 threads). It does not help `tests/cli.rs`, where two tests decide the wall time and wait on production constants.

## 4. Duplication between `net-cli` and the app bridge

Found by reading `app/src-tauri/src` (1,412 code lines) next to `crates/net-cli/src`. This list is rough.

| What | In `net-cli` | In the bridge | The shared part |
| --- | --- | --- | --- |
| QR code of an invite | `qr.rs` (`Qr::of`) | `qr.rs` (`of_invite`) | Both drop the dashes, encode at level M and add a quiet zone of 4 modules. Only the drawing differs: text against an SVG path. Both crates depend on `qrcode`. |
| First name for a new device | `pair.rs` (reads `/etc/hostname`, the `hostname` command, `HOSTNAME`) | `main.rs` (`name_hint`: `HOSTNAME`, the kernel host name, `COMPUTERNAME`) | The same question with two lists of sources. The check of the name is already in the core (`DeviceName`). |
| Host of an invite | `pair.rs`, `main.rs` | `session.rs` (`invite_start`) | The same three closures for `node.host_invite`: `store.admits`, `store.sign_device` with the passphrase, `store.record_device`. Then `own_relay_ready`, `announce_invite` and the note for `is_local_only`. |
| Join of a new device | `proof.rs`, `pair.rs`, `main.rs` | `session.rs` (`join`) | The same order: no identity yet, `node_config_for_join`, stop if `Discovery::Off`, refuse with `PairFailure::HasProof`, `node.join`, look for `RelayListNotTaken`, then a dial to the root machine so that it records the device. |
| Devices to probe | `devices.rs`, `main.rs` | `session.rs` (`devices_probe`), `bridge.rs` (`devices`) | Both read `store.devices()` and `store.revocation_list()`, drop the own device and the revoked ones, and call `node.probe`. |
| Removal of a device | `main.rs`, `devices.rs`, `proof.rs` | `session.rs` (`device_remove`), `bridge.rs` | Both find the device in `store.devices()`, call `store.revoke`, keep the list next to the node key with `keep_list`, and show `after_revocation`. The bridge also refuses the own device and updates its running node. The checks of the command line before the call were not compared line by line. |
| Reset of this device | `reset.rs`, `main.rs`, `proof.rs` | `session.rs` (`device_reset`) | Both call `Locations::reset_device`. The steps around the call were not compared. |
| Start of a node | `proof.rs` | `session.rs` | Both call `Locations::catch_up` and then `Locations::node_config`. The core already holds most of this. |

Not duplicated: the planting of an identity exists only in the app (`plant.rs`), and rotation, quorum, recovery and the relay commands exist only in `net-cli`.

## 5. Public API of `net-core`

Counted from the source, without the test code. The count of functions is an upper estimate: it takes each `pub fn`, also on a type that is not exported, and it includes the items behind the feature `relay`.

| Item | Count |
| --- | ---: |
| Names that `lib.rs` exports with `pub use` | 92 |
| `pub fn` | 368 |
| `pub struct` | 65 |
| `pub enum` | 25 |
| `pub const` | 14 |
| Variants of `Error` (`error.rs`, 940 lines) | 143 |
| Variants of `NetEvent` (`event.rs`, 497 lines) | 45 |

Growth, at ten points of the first-parent history:

| Date | Commit | Exported names | `pub fn` | `Error` variants | `NetEvent` variants | Source files |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 2026-11-25 | `cdcb5ef` | 0 | 0 | 0 | 0 | 0 |
| 2026-12-05 | `ef3a6aa` | 16 | 25 | 17 | 11 | 11 |
| 2026-12-05 | `c3f2e12` | 21 | 48 | 37 | 11 | 16 |
| 2026-12-06 | `6a9d7b3` | 28 | 78 | 50 | 13 | 22 |
| 2026-12-07 | `3aebf84` | 37 | 108 | 67 | 18 | 27 |
| 2026-12-07 | `ee63548` | 43 | 139 | 83 | 21 | 32 |
| 2026-12-09 | `11750b0` | 46 | 157 | 95 | 31 | 40 |
| 2026-12-13 | `5c6c48e` | 66 | 242 | 115 | 34 | 49 |
| 2026-12-15 | `39de60c` | 77 | 307 | 129 | 40 | 54 |
| 2026-12-21 | `dcbae52` | 92 | 368 | 143 | 45 | 66 |

Since 2026-12-05 the API grows by about 5 exported names, 21 functions and 8 error variants each day.

## 6. Dead or waiting code

Attributes for dead code. There are two, and no `#[allow(dead_code)]`:

| Place | Item | Why it is there |
| --- | --- | --- |
| `crates/net-core/src/recovery.rs:262` | `pub(crate) fn recover` under `#[cfg_attr(not(test), expect(dead_code))]` | Only tests call this short form. The code of the store calls the method of the format version directly. |
| `crates/net-core/src/pair.rs:279` | `Role::Issuer = 0x02` under the same attribute | The byte is part of the wire format and of the golden tests. No code outside tests builds a proof for this role. |

Other exceptions for a lint:

- `#[allow(clippy::too_many_arguments)]` 4 times: `recover_here` in `crates/net-cli/src/main.rs`, `create` and `renew` in `crates/net-core/src/recovery.rs`, `ask` in `crates/net-core/src/pair.rs`.
- `#[expect(clippy::large_enum_variant)]` 1 time, in `crates/net-core/src/root.rs`, with its reason in the attribute.

Unused dependencies: skipped. `cargo-udeps` 0.1.61 did not install, because its build needs the development files of OpenSSL, which this machine does not have. The nightly toolchain that was installed for it was removed again.

## 7. Dependencies

The tree of `net` (`cargo tree -p net-cli -e normal`):

| Measure | Value |
| --- | ---: |
| Direct dependencies of `net-core` | 15 |
| Direct dependencies of `net-cli` | 8 |
| Packages in the tree of `net`, with the relay | 313 |
| Packages in the tree of `net`, without the relay | 273 |
| Greatest depth | 14 |
| Packages in `Cargo.lock` | 434 |
| Names with more than one version in `Cargo.lock` | 32 |
| Packages in `app/Cargo.lock` | 588 |
| Names with more than one version in `app/Cargo.lock` | 41 |

`cargo audit`, with 1,667 advisories loaded:

- Main workspace: no vulnerability. One warning: `chrono` 0.4.45 is unmaintained (RUSTSEC-2026-0543), with no fixed version. It comes through `netwatch`, through iroh, and only for some target systems.
- App workspace: no vulnerability, and the same warning.

`cargo license`:

- Main workspace: each package has a permissive licence or offers one. `r-efi` offers LGPL-2.1-or-later next to MIT and Apache-2.0. Three packages have only the Unlicense (`async_io_stream`, `pharos`, `ws_stream_wasm`), which is permissive. `net-core` and `net-cli` declare no licence in their manifests.
- App workspace: five packages have MPL-2.0, a weak copyleft licence for each file: `cssparser`, `cssparser-macros`, `dtoa-short`, `option-ext`, `selectors`. They come with Tauri. `net-app` declares no licence.

The release binary of `net` on Linux x86-64, with the profile of the repository:

| Build | Size | After `strip` |
| --- | ---: | ---: |
| With the relay (default) | 33,055,032 bytes (31.5 MiB) | 23,484,576 bytes (22.4 MiB) |
| Without the relay (`--no-default-features`) | 29,140,392 bytes (27.8 MiB) | 20,792,160 bytes (19.8 MiB) |

The relay adds 3.9 MB, which is 13%.

## Refactor targets, ranked

1. `crates/net-cli/src/main.rs`. It is the largest file by a factor of two (2,155 code lines), the fourth in churn (45 commits), and it has no tests of its own. It also holds a part of the command-line half of five of the eight duplications of part 4.
2. `crates/net-core/src/root_store.rs`. 870 code lines and 28 commits. The move of its `mod tests` block takes the file from 3,945 lines to 1,170 with no change of behaviour.
3. `crates/net-core/src/pair.rs`. The only other core file over 800 code lines (1,033), with 17 commits. The move of its tests takes it from 2,777 lines to 1,214.
4. `crates/net-core/src/node.rs`. 733 code lines and 33 commits: big and hot, with few tests inside to move.
5. `crates/net-cli/src/output.rs` and `crates/net-cli/src/cli.rs`. 580 and 535 code lines, 33 and 34 commits.
6. `crates/net-core/src/hello.rs`. 544 code lines and 15 commits. Its tests are three times its code (1,723 lines), so the move alone changes the file most.
7. `crates/net-core/src/error.rs`. The most-churned file (52 commits) with 143 variants. It is hot because each feature adds variants, so the question is its shape, not its size.
8. `crates/net-cli/tests/cli.rs`. 5,001 lines in one file, 46 commits, and 59% of the test time of the workspace. Two of its tests take 68.6 s and 32.6 s and wait for most of that time.
9. The shared logic of part 4, in the order of its size: the host of an invite, the join, the removal of a device, the list of devices to probe, the QR code, the first name of a device.
10. `app/src-tauri/src/session.rs`. 776 code lines, the fourth largest file, but only 7 commits: big and not hot.

The 14 other core files of part 1 need only the move of their tests. They are not hot.

## Appendix: all files

| File | Code lines | Test lines | All lines | Commits |
| --- | ---: | ---: | ---: | ---: |
| `app/src-tauri/src/session.rs` | 776 | 0 | 831 | 7 |
| `app/src-tauri/src/tests.rs` | 0 | 655 | 725 | 7 |
| `app/src-tauri/src/tests/pairing.rs` | 0 | 649 | 721 | 6 |
| `app/src-tauri/src/tests/services.rs` | 0 | 265 | 296 | 3 |
| `app/src-tauri/src/tests/devices.rs` | 0 | 248 | 276 | 3 |
| `app/src-tauri/src/bridge.rs` | 231 | 0 | 248 | 5 |
| `app/src-tauri/src/main.rs` | 178 | 2 | 207 | 6 |
| `app/src-tauri/src/plant.rs` | 160 | 4 | 184 | 2 |
| `app/src-tauri/src/qr.rs` | 41 | 0 | 46 | 1 |
| `app/src-tauri/build.rs` | 26 | 0 | 26 | 5 |
| `app/ui/src/Screen.test.tsx` | 0 | 721 | 841 | 9 |
| `app/ui/src/flow.test.ts` | 0 | 355 | 405 | 7 |
| `app/ui/src/Steps.tsx` | 291 | 0 | 307 | 2 |
| `app/ui/src/Pair.tsx` | 282 | 0 | 294 | 2 |
| `app/ui/src/flow.ts` | 258 | 0 | 283 | 6 |
| `app/ui/src/Identity.tsx` | 257 | 0 | 271 | 5 |
| `app/ui/src/Join.tsx` | 244 | 0 | 254 | 2 |
| `app/ui/src/Consent.tsx` | 231 | 0 | 245 | 1 |
| `app/ui/src/wording.ts` | 221 | 0 | 237 | 7 |
| `app/ui/src/roots/drawings.test.ts` | 0 | 218 | 254 | 2 |
| `app/ui/src/Plant.tsx` | 211 | 0 | 220 | 3 |
| `app/ui/src/App.tsx` | 203 | 0 | 216 | 6 |
| `app/ui/src/Remove.tsx` | 146 | 0 | 154 | 1 |
| `app/ui/src/wording.test.ts` | 0 | 128 | 146 | 7 |
| `app/ui/src/Screen.tsx` | 123 | 0 | 130 | 6 |
| `app/ui/src/bridge.ts` | 122 | 0 | 146 | 8 |
| `app/ui/src/roots/drawings.ts` | 82 | 0 | 91 | 2 |
| `app/ui/src/Roots.tsx` | 61 | 0 | 68 | 5 |
| `app/ui/tests/dist.test.ts` | 0 | 55 | 66 | 1 |
| `app/ui/tests/release.test.ts` | 0 | 37 | 44 | 1 |
| `app/ui/src/person.test.ts` | 0 | 16 | 20 | 2 |
| `app/ui/tests/remote.ts` | 0 | 15 | 17 | 1 |
| `app/ui/src/main.tsx` | 12 | 0 | 14 | 1 |
| `app/ui/src/person.ts` | 10 | 0 | 11 | 2 |
| `app/ui/vite.config.ts` | 9 | 0 | 10 | 1 |
| `crates/net-cli/tests/cli.rs` | 0 | 5,001 | 5,545 | 46 |
| `crates/net-cli/src/main.rs` | 2,155 | 2 | 2,309 | 45 |
| `crates/net-cli/src/output.rs` | 580 | 1,085 | 1,814 | 33 |
| `crates/net-cli/src/cli.rs` | 535 | 529 | 1,170 | 34 |
| `crates/net-cli/src/proof.rs` | 206 | 815 | 1,181 | 16 |
| `crates/net-cli/src/pair.rs` | 281 | 684 | 1,088 | 14 |
| `crates/net-cli/src/devices.rs` | 357 | 470 | 906 | 6 |
| `crates/net-cli/src/reset.rs` | 197 | 484 | 770 | 7 |
| `crates/net-cli/src/relay.rs` | 276 | 250 | 569 | 8 |
| `crates/net-cli/src/rotate.rs` | 202 | 311 | 564 | 5 |
| `crates/net-cli/src/quorum.rs` | 246 | 186 | 483 | 5 |
| `crates/net-cli/src/recover.rs` | 245 | 133 | 411 | 1 |
| `crates/net-cli/src/pair_output.rs` | 123 | 249 | 409 | 5 |
| `crates/net-cli/src/phrase.rs` | 98 | 171 | 297 | 2 |
| `crates/net-cli/src/passphrase.rs` | 83 | 120 | 250 | 2 |
| `crates/net-cli/src/input.rs` | 81 | 111 | 234 | 1 |
| `crates/net-cli/src/qr.rs` | 53 | 134 | 214 | 2 |
| `crates/net-cli/src/status.rs` | 125 | 38 | 179 | 2 |
| `crates/net-cli/src/services.rs` | 65 | 69 | 156 | 1 |
| `crates/net-cli/src/testing.rs` | 0 | 69 | 81 | 3 |
| `crates/net-cli/src/clock.rs` | 9 | 30 | 49 | 2 |
| `crates/net-core/src/root_store.rs` | 870 | 2,402 | 3,945 | 28 |
| `crates/net-core/src/pair.rs` | 1,033 | 1,418 | 2,777 | 17 |
| `crates/net-core/src/hello.rs` | 544 | 1,739 | 2,535 | 15 |
| `crates/net-core/src/relay/server_tests.rs` | 0 | 1,316 | 1,442 | 7 |
| `crates/net-core/src/sync.rs` | 511 | 661 | 1,299 | 13 |
| `crates/net-core/src/root_store/rotate.rs` | 520 | 638 | 1,299 | 10 |
| `crates/net-core/src/relay/reach.rs` | 605 | 496 | 1,246 | 4 |
| `crates/net-core/src/root_store/status.rs` | 399 | 622 | 1,215 | 3 |
| `crates/net-core/src/root.rs` | 323 | 625 | 1,177 | 7 |
| `crates/net-core/src/recovery.rs` | 240 | 704 | 1,068 | 6 |
| `crates/net-core/src/rotation.rs` | 326 | 611 | 1,125 | 4 |
| `crates/net-core/src/device_proof.rs` | 153 | 747 | 1,104 | 7 |
| `crates/net-core/src/relay/net_tests.rs` | 0 | 883 | 976 | 4 |
| `crates/net-core/src/root_store/quorum.rs` | 176 | 707 | 1,030 | 5 |
| `crates/net-core/tests/two_nodes.rs` | 0 | 875 | 949 | 19 |
| `crates/net-core/src/node.rs` | 733 | 124 | 1,107 | 33 |
| `crates/net-core/src/recover_tests.rs` | 0 | 830 | 906 | 7 |
| `crates/net-core/src/device_cert.rs` | 250 | 546 | 984 | 4 |
| `crates/net-core/src/share.rs` | 356 | 374 | 814 | 2 |
| `crates/net-core/src/relay/tests.rs` | 0 | 697 | 788 | 1 |
| `crates/net-core/src/shamir.rs` | 216 | 442 | 739 | 3 |
| `crates/net-core/src/registry.rs` | 128 | 523 | 732 | 10 |
| `crates/net-core/src/revocation.rs` | 215 | 434 | 798 | 6 |
| `crates/net-core/src/sync/lend_tests.rs` | 0 | 642 | 717 | 8 |
| `crates/net-core/src/relay.rs` | 621 | 18 | 824 | 9 |
| `crates/net-core/src/relay/join_tests.rs` | 0 | 619 | 689 | 3 |
| `crates/net-core/src/quorum.rs` | 391 | 210 | 688 | 3 |
| `crates/net-core/src/relay/net.rs` | 583 | 18 | 662 | 8 |
| `crates/net-core/src/probe.rs` | 209 | 391 | 678 | 10 |
| `crates/net-core/src/invite.rs` | 229 | 367 | 718 | 5 |
| `crates/net-core/src/backup.rs` | 274 | 319 | 720 | 5 |
| `crates/net-core/src/sealed.rs` | 263 | 325 | 678 | 3 |
| `crates/net-core/src/locations.rs` | 491 | 85 | 803 | 14 |
| `crates/net-core/src/relay/server.rs` | 533 | 43 | 707 | 6 |
| `crates/net-core/src/relay/admitted_tests.rs` | 0 | 542 | 598 | 2 |
| `crates/net-core/src/sync/spread_tests.rs` | 0 | 540 | 593 | 7 |
| `crates/net-core/src/relay/store_tests.rs` | 0 | 529 | 604 | 2 |
| `crates/net-core/src/error.rs` | 504 | 19 | 940 | 52 |
| `crates/net-core/src/fs.rs` | 189 | 325 | 638 | 7 |
| `crates/net-core/src/root_store/backup_tests.rs` | 0 | 495 | 551 | 2 |
| `crates/net-core/src/root_store/phrase.rs` | 123 | 312 | 522 | 3 |
| `crates/net-core/src/relay/publish.rs` | 354 | 77 | 464 | 4 |
| `crates/net-core/src/sync/share_tests.rs` | 0 | 431 | 472 | 5 |
| `crates/net-core/src/own.rs` | 169 | 250 | 484 | 3 |
| `crates/net-core/src/identity.rs` | 116 | 283 | 505 | 7 |
| `crates/net-core/src/root_store/recover.rs` | 377 | 4 | 461 | 5 |
| `crates/net-core/src/phrase.rs` | 100 | 280 | 452 | 3 |
| `crates/net-core/src/recover.rs` | 232 | 134 | 415 | 3 |
| `crates/net-core/src/sync/lend.rs` | 355 | 4 | 413 | 3 |
| `crates/net-core/src/person.rs` | 108 | 243 | 462 | 4 |
| `crates/net-core/src/relay/admitted.rs` | 307 | 0 | 396 | 1 |
| `crates/net-core/src/event.rs` | 227 | 74 | 497 | 21 |
| `crates/net-core/src/bundle.rs` | 109 | 187 | 357 | 3 |
| `crates/net-core/tests/own_relay_spike.rs` | 0 | 291 | 330 | 1 |
| `crates/net-core/src/relay/testing.rs` | 0 | 275 | 314 | 2 |
| `crates/net-core/src/sync/reach.rs` | 202 | 48 | 267 | 2 |
| `crates/net-core/src/relay/guests.rs` | 119 | 123 | 272 | 2 |
| `crates/net-core/src/services.rs` | 94 | 116 | 263 | 1 |
| `crates/net-core/src/issued.rs` | 107 | 101 | 244 | 1 |
| `crates/net-core/src/relay/tls/tests.rs` | 0 | 207 | 238 | 2 |
| `crates/net-core/src/relay/control.rs` | 202 | 2 | 220 | 3 |
| `crates/net-core/src/relay/lists.rs` | 195 | 0 | 231 | 4 |
| `crates/net-core/src/sync/shares.rs` | 194 | 0 | 209 | 1 |
| `crates/net-core/src/sync/relays.rs` | 192 | 0 | 206 | 1 |
| `crates/net-core/src/running.rs` | 105 | 83 | 216 | 1 |
| `crates/net-core/src/off_tests.rs` | 0 | 187 | 226 | 3 |
| `crates/net-core/src/relay/names.rs` | 83 | 93 | 211 | 1 |
| `crates/net-core/src/root_store/admitted.rs` | 172 | 0 | 204 | 2 |
| `crates/net-core/src/relay/tls.rs` | 154 | 6 | 178 | 2 |
| `crates/net-core/src/config.rs` | 83 | 61 | 239 | 15 |
| `crates/net-core/src/domain.rs` | 54 | 88 | 173 | 12 |
| `crates/net-core/src/ping.rs` | 31 | 93 | 143 | 15 |
| `crates/net-core/src/lib.rs` | 94 | 4 | 102 | 51 |
| `crates/net-core/src/service.rs` | 81 | 0 | 87 | 7 |
| `crates/net-core/src/sync/packs.rs` | 76 | 4 | 86 | 1 |
| `crates/net-core/src/id.rs` | 35 | 44 | 107 | 2 |
| `crates/net-core/src/passphrase.rs` | 26 | 51 | 109 | 2 |
| `crates/net-core/src/open_dir.rs` | 73 | 0 | 97 | 1 |
| `crates/net-core/tests/public_services.rs` | 0 | 69 | 81 | 1 |
| `crates/net-core/src/access.rs` | 34 | 34 | 86 | 3 |
| `crates/net-core/src/paths.rs` | 49 | 18 | 79 | 5 |
| `crates/net-core/src/peer.rs` | 20 | 24 | 64 | 2 |
| `crates/net-core/src/connection.rs` | 35 | 0 | 48 | 3 |
