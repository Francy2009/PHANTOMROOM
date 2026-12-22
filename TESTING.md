# Testing PHANTOMROOM

What is checked, against which attacks, and how to run it on your own machine.

Author: Francy2009 ([ORCID 0009-0009-9561-725X](https://orcid.org/0009-0009-9561-725X))

## What runs, and when

`.github/workflows/ci.yml` runs on every push to any branch, every Monday and
by hand. The jobs run in parallel; the last one, **CI**, is green only if all
the others are.

The weekly checks can also be asked for: from the Actions page, once the
workflow is on the default branch, or with `[complete]` in the message of the
last commit pushed. Pull requests are not checked a second time, because in a
private repository their branch already is; add `pull_request:` to the triggers
if the repository becomes public.

| Job | On every push | Once a week | What it proves |
| --- | --- | --- | --- |
| Advisories, format, lints, source rules | yes | yes | No known vulnerability in the three lockfiles; `unsafe` only in `phantom-mem`; no disk writes; every action pinned to a commit; keys, words and shares equal to those of the Python reference |
| Tests | yes | yes | The whole workspace, and the sandbox as it is in the release binary |
| Fuzzing | saved inputs + 30 s per target | saved inputs + 10 min per target | Nothing that arrives from outside crashes the application or breaks a rule |
| Memory errors | yes | yes | The `unsafe` code under AddressSanitizer and Valgrind |
| Private Tor network | no | yes | Real conversations over Tor circuits, with relays killed and frozen |
| Coverage and complete vectors | no | yes | A report of the lines run by the tests; also the 64 MiB Argon2id computed in Python |

Tags go through `reproducible-release.yml`, which repeats the checks on the
commit that gets signed.

## Attack → test

| What an attacker does | What must happen | Checked by |
| --- | --- | --- |
| Sits in the middle without the code | The handshake fails on both sides | `mitm_with_different_pake_secret_fails_closed`, fuzz `handshake` |
| Sits in the middle **with** the code | The words shown to the two people differ, and cannot be searched for offline | `only_the_committed_nonce_opens_the_handshake`, `commitment_and_nonce_are_covered_by_the_macs`, fuzz `handshake` |
| Sends an X25519 point of small order, or a malformed ML-KEM key | Refused | `points_of_small_order_are_refused`, `malformed_encapsulation_keys_are_refused` |
| Alters an ML-KEM ciphertext | A different secret, with no sign of it | `altered_ciphertexts_are_rejected_implicitly` |
| Alters, repeats, reorders or drops cells | No false message, no repeated message, the conversation goes on | `bounded_reordering_recovers_missing_cells_once`, `invalid_cells_are_dropped_without_closing_the_tunnel`, `invalid_rekey_does_not_commit_receive_state`, fuzz `ratchet` |
| Watches sizes and times | Always 4096 bytes, at a fixed rhythm | `traffic_is_always_4096_and_never_stops`, `noise_and_session_have_the_same_volume` (Tor) |
| Controls one of the three circuits | Reads nothing, blocks nothing, is reported | `one_share_is_uniform_whatever_the_cell_is`, `an_altered_path_is_closed_and_reported`, fuzz `paths` |
| Wants the session to use one circuit only | An error, never a silent fallback | `no_silent_fallback_to_one_path`, `an_altered_offer_is_refused` |
| Connects to the address without knowing the code | Cannot become a path, cannot block the opening | `strangers_cannot_become_a_path`, `a_flood_of_strangers_ends_the_opening`, fuzz `strangers` |
| Freezes or kills relays | The conversation goes on or the app says that it stopped | `a_relay_dies_…`, `a_relay_freezes_…`, `a_guard_that_freezes_…` (Tor), `silence_is_reported_until_it_ends` |
| Stops the whole network for a while | The conversation, its paths and the files on their way are still there afterwards | `a_stop_of_the_whole_network_ends_no_conversation` (Tor), `a_stop_of_the_whole_network_costs_no_path`, `a_file_survives_a_stop_of_the_network` |
| Never answers a renewal of the keys | The conversation ends: old keys are not used forever | `a_rekey_never_answered_expires_while_cells_flow` |
| Sends a hostile picture or document | Rebuilt from its pixels inside the sandbox, within limits, or refused | `cdr_bomb_is_stopped_within_budget`, `a_long_decoding_does_not_consume_the_stack`, `png_exif_metadata_is_removed_and_pixels_survive`, fuzz `images`, fuzz `files` |
| Hides commands or reversed text in a message or in a file name | Removed before anything is shown | `chat_sanitizer_strips_ansi_and_bidi`, `a_received_name_shows_what_it_is`, fuzz `text`, fuzz `files` |
| Reads the memory of the process, or a core dump | Secrets are left out of dumps; guard pages stop reads that run over | `secrets_are_left_out_of_core_dumps`, `guard_pages_stop_reads_outside_the_secret`, AddressSanitizer, Valgrind |
| Takes over the process, then tries 29 ways out: other files, programs, local services, the terminal, other processes | The kernel refuses each one | `a_compromised_program_finds_every_way_out_closed`, `connections_only_reach_the_listed_ports`, source rules |
| Looks for hidden files among those that can be sent | They are not there | `hidden_files_and_whole_disks_are_never_offered`, `the_personal_folder_is_offered_entry_by_entry` |
| Looks in RAM after the program has ended | No trace of Tor | `the_claimed_directory_is_wiped_while_somebody_writes_to_it`, `a_closed_terminal_ends_the_program_in_order`, `a_conversation_inside_the_kernel_cage` (Tor) |
| Confirms messages that were never sent, twice, or going back | Nothing changes: a tick only for what left | `a_receipt_confirms_what_was_sent_and_nothing_else`, `a_receipt_is_exactly_one_number` |
| Makes a message disappear | An alarm, and nothing after it is confirmed | `nothing_is_confirmed_after_a_missing_message`, `a_missing_message_raises_an_alarm` |
| Stops the network while somebody writes | The message has one tick until it is on the other screen | `a_message_is_delivered_when_it_is_shown_not_when_it_arrives`, `a_guard_that_freezes_…` (Tor) |
| Forces somebody to confirm the words | The other person is warned, the screen looks the same | `hidden_duress_key_confirms_like_a_normal_key`, `duress_flag_reaches_only_the_other_peer` |

What the tests do **not** prove is in the threat model of the README. In
particular they say nothing about someone who watches the whole Tor network,
and the formal model in `formal/` has no proven lemma yet.

## Running the checks

The compiler of the releases is Rust 1.99.1.

```bash
cargo test --locked --workspace --all-targets
cargo test --locked --release -p phantom-wasm-cdr
cargo clippy --locked --workspace --all-targets -- -D warnings
.github/scripts/source-audit.sh
.github/scripts/binary-audit.sh target/debug/phantom   # libraries it needs
```

The cage must also let the application work: `the_cage_leaves_what_the_application_needs`
checks each permission, and `a_conversation_inside_the_kernel_cage` a whole
conversation over the private Tor network.

As root one test of `phantom-mem` fails: root may lock any amount of memory,
and the test needs the system to refuse.

### Vectors

`crates/phantom-crypto/testdata/reference.py` computes room secrets, verification
words, handshake keys, ratchet keys, path keys and shares **without our code and
without libraries**. Its primitives (`primitives.py`) are first checked against
the examples of their specifications (RFC 7748, 8032, 8439, 9106, BLAKE3).
The Rust tests named `…matches_the_independent_reference` compare our results
with `vectors.txt`.

```bash
python3 crates/phantom-crypto/testdata/reference.py --check
python3 crates/phantom-crypto/testdata/reference.py --check --full
```

`--full` also repeats the Argon2id stretching in plain Python (about a minute
and a half). If the protocol changes on purpose, change `reference.py` by hand,
from the description and not from the Rust code, then:

```bash
python3 crates/phantom-crypto/testdata/reference.py --emit --full
```

### Fuzzing

`fuzz/` is a crate of its own, with its own lockfile. It needs a nightly
compiler and `cargo install cargo-fuzz --version 0.13.2 --locked`. The first
build takes about ten minutes.

```bash
rustup toolchain install nightly-2026-12-15 -c rust-src -t wasm32-unknown-unknown
RUSTUP_TOOLCHAIN=nightly-2026-12-15 .github/scripts/fuzz.sh build
RUSTUP_TOOLCHAIN=nightly-2026-12-15 .github/scripts/fuzz.sh 60
```

| Target | What it plays |
| --- | --- |
| `text` | Chat lines, codes, bridge lines, output of a pluggable transport, `/proc` of other programs |
| `handshake` | Somebody in the middle who changes messages, with or without the code |
| `ratchet` | Cells altered, repeated, reordered and lost, with key changes in between |
| `paths` | Messages and shares of the three circuits |
| `strangers` | Whoever connects without being invited |
| `files` | An authenticated but malicious person who sends a file |
| `images` | The PNG, JPEG, WebP and text decoders; one input in 32 goes through the sandbox too, which must agree |

When an input breaks something, CI prints it as base64. To try it again:

```bash
base64 -d > input
```

```bash
fuzz/target/x86_64-unknown-linux-gnu/release/TARGET input
```

After the fix, add the input to `fuzz/corpus/TARGET/`: CI replays it forever.
The versions of the image decoders in `fuzz/Cargo.lock` must be those of
`wasm-guests/cdr-guest/Cargo.lock`, or the fuzzing would look at other code than
the one that is released; `source-audit.sh` compares them.

### Memory

```bash
RUSTUP_TOOLCHAIN=nightly-2026-12-15 .github/scripts/memory.sh asan
.github/scripts/memory.sh valgrind
```

Miri cannot be used on `phantom-mem`: the crate is made of system calls
(`memfd_secret`, `mlock`, `mprotect`, `madvise`) that Miri does not know.

### Private Tor network

Fifteen Tor processes on this machine; nothing touches the public network. It
needs the packages `tor` and `iproute2`.

```bash
scripts/tor-testnet.sh start /tmp/tor-net
```

```bash
PHANTOM_TESTNET=/tmp/tor-net cargo test --release -p phantom-app \
  --features test-network --test tor_network -- --test-threads=1 --nocapture
```

```bash
scripts/tor-testnet.sh stop /tmp/tor-net
```

### Coverage

```bash
cargo llvm-cov --locked --workspace --summary-only
```

It is a report, not a threshold: a number to reach invites tests that run code
without checking it.
