# Testing PHANTOMROOM

What is checked, against which attacks, and how to run it on your own machine.

None of this is an audit by a professional, and there has never been one. The
tests, the fuzzing and the reviews behind them were made by the author with the
help of an artificial intelligence: they find mistakes, they do not prove that
none are left.

Author: Francy2009 ([ORCID 0009-0009-9561-725X](https://orcid.org/0009-0009-9561-725X))

## What runs, and when

`.github/workflows/ci.yml` runs on every push to any branch, every Monday and
Thursday, before every release and by hand. First come the rules about the
source, in less than a minute, then the other jobs in parallel; the last one,
**CI**, is green only if all the others are. Where a branch changes only texts
and pictures of the README, the jobs that compile are skipped.

A complete run can also be asked for: from the Actions page, or with
`[complete]` in the message of the last commit pushed. The pull requests from a branch of this repository are not
checked a second time, because the push already was. Those from a fork go through
`forks.yml`, which runs the same jobs without secrets and without permission to
write.

| Job | On every push | In a complete run | What it proves |
| --- | --- | --- | --- |
| Source rules, README, vectors | yes, always | yes | `unsafe` only in `phantom-mem`; no disk writes; every action pinned to a commit; the badges of the README, and the tag of a release, equal to the version in `Cargo.toml`; keys, words and shares equal to those of the Python reference |
| Advisories, format, lints, licences | yes | yes | No known vulnerability in the three lockfiles; no unchecked addition on the numbers written in a picture or document; every library under a licence that goes together with the AGPL, and listed in `NOTICES.txt` |
| Tests | yes | yes | The whole workspace; the sandbox, the cryptography and the wiping of the memory also with the optimisations of the releases |
| Fuzzing | saved inputs + 30 s per target | saved inputs + 30 min per target | Nothing that arrives from outside crashes the application or breaks a rule |
| Memory errors | yes | yes | The `unsafe` code under AddressSanitizer and Valgrind |
| Private Tor network | no | yes | Real conversations over Tor circuits, with relays killed and frozen, and through an obfs4 bridge; keys and messages that do not stay in memory, with optimisations too |
| Coverage and complete vectors | no | yes | A report of the lines run by the tests; also the 64 MiB Argon2id computed in Python |

Tags go through `reproducible-release.yml`. Nothing is published before a
complete run on the commit that gets released, and before the finished program
has been tried: `try-program.py` opens it in a terminal, has a practice
conversation, reads a file that arrives, makes two pictures, a PDF and a DOCX
ready to leave, and presses `F12`. Nobody accepts files in a practice
conversation: that they arrive is checked over the private Tor network.
The program is also built by a second computer, in another folder, and the two
files are compared. If they differ there is a warning, which does not stop the
release.

## Attack → test

| What an attacker does | What must happen | Checked by |
| --- | --- | --- |
| Sits in the middle without the code | The handshake fails on both sides | `mitm_with_different_pake_secret_fails_closed`, `opening_messages_are_authenticated_and_cannot_be_reflected`, fuzz `handshake` |
| Sits in the middle **with** the code | The words shown to the two people differ, and cannot be searched for offline | `only_the_committed_nonce_opens_the_handshake`, `commitment_and_nonce_are_covered_by_the_macs`, fuzz `handshake` |
| Stole the keys of one person, and wants both to read the same words during the conversation | Every attempt costs an Argon2id with 64 MiB, and the keys change in the meantime | `diverged_roots_give_different_checkpoints`, `any_tampering_changes_the_fingerprint`, `words_depend_on_every_byte_and_are_in_the_list` |
| Has half of the code | Too much is still missing, and each attempt costs an Argon2id | `halves_rejoin_and_neither_gives_the_other_away`, `stretch_matches_reference_argon2id` |
| Sends an X25519 point of small order, or a malformed ML-KEM key | Refused | `points_of_small_order_are_refused`, `malformed_encapsulation_keys_are_refused` |
| Alters an ML-KEM ciphertext | A different secret, with no sign of it | `altered_ciphertexts_are_rejected_implicitly` |
| Alters, repeats, reorders or drops cells | No false message, no repeated message, the conversation goes on | `bounded_reordering_recovers_missing_cells_once`, `invalid_cells_are_dropped_without_closing_the_tunnel`, `invalid_rekey_does_not_commit_receive_state`, fuzz `ratchet` |
| Records the connection to the first relay, for the day of the quantum computers | It was agreed on with X25519MLKEM768 | `the_first_relay_is_offered_post_quantum_keys` |
| Watches sizes and times | Always 4096 bytes, at a fixed rhythm | `traffic_is_always_4096_and_never_stops`, `noise_and_session_have_the_same_volume` (Tor) |
| Watches when the noise of `--rumore` stops | It does not: a conversation goes through the same Tor client, and the noise fills what it leaves empty | `a_session_waits_for_the_tor_client_of_the_noise`, `a_conversation_uses_the_tor_client_of_the_noise` (Tor) |
| Looks at who connects to Tor, or blocks it | With `--ponti` the program reaches nothing but the client of the bridge, and does not start without it | `a_conversation_through_a_bridge` (Tor), `connections_only_reach_the_listed_ports`, `a_failing_or_silent_transport_is_refused` |
| Controls one of the three circuits | Reads nothing, blocks nothing, is reported | `one_share_is_uniform_whatever_the_cell_is`, `an_altered_path_is_closed_and_reported`, fuzz `paths` |
| Wants the session to use one circuit only | An error, never a silent fallback | `no_silent_fallback_to_one_path`, `an_altered_offer_is_refused` |
| Connects to the address without knowing the code | Cannot become a path, cannot block the opening | `strangers_cannot_become_a_path`, `a_flood_of_strangers_ends_the_opening`, fuzz `strangers` |
| Freezes or kills relays | The conversation goes on or the app says that it stopped | `a_relay_dies_…`, `a_relay_freezes_…`, `a_guard_that_freezes_…` (Tor), `silence_is_reported_until_it_ends` |
| Stops the whole network for a while | The conversation, its paths and the files on their way are still there afterwards | `a_stop_of_the_whole_network_ends_no_conversation` (Tor), `a_stop_of_the_whole_network_costs_no_path`, `a_file_survives_a_stop_of_the_network` |
| Offers a file and never finishes sending it, or never answers whoever sends one, to keep both from exchanging others | After 30 seconds a file has to arrive at a quarter of the slowest rhythm at least, or it is given up | `a_file_that_only_seems_to_arrive_is_given_up`, `a_file_at_the_slowest_speed_is_received`, `answers_about_other_files_do_not_make_the_wait_longer` |
| Never answers a renewal of the keys | The conversation ends: old keys are not used forever | `a_rekey_never_answered_expires_while_cells_flow` |
| Sends a hostile picture or document | Rebuilt from its pixels inside the sandbox, within limits, or refused | `cdr_bomb_is_stopped_within_budget`, `a_picture_that_stops_the_decoder_is_refused`, `a_long_decoding_does_not_consume_the_stack`, `png_exif_metadata_is_removed_and_pixels_survive`, fuzz `images`, fuzz `files` |
| Sends or is given a hostile PDF or DOCX | The other side does not know documents. On this side their text is taken out in the sandbox, within limits, or they are refused | `documents_are_not_among_the_files_that_are_received`, `an_archive_that_unpacks_without_end_is_refused`, `entities_that_multiply_are_never_expanded`, `a_pdf_that_multiplies_ends`, fuzz `documents` |
| Receives the text of a document and looks for what the page does not show | Author, comments, deleted text and what is marked as hidden were left out. The comments drawn on the page of a PDF, such as text boxes and stamps, leave with it | `only_the_text_of_a_document_leaves`, `only_the_comments_drawn_on_the_page_of_a_pdf_leave`, `what_a_docx_does_not_show_does_not_leave`, `what_is_outside_the_page_does_not_leave` |
| Counts on a document sent by mistake: a key pressed by chance, `Enter`, somebody who is writing, a window left open | Its text is shown first, and leaves only with a deliberate `S`. Refused, or at the end of the conversation, it is wiped | `a_document_leaves_only_with_a_deliberate_yes`, `the_text_of_a_document_is_shown_before_it_leaves`, `the_question_about_a_document_does_not_interrupt`, `a_document_can_be_refused`, `a_document_does_not_outlive_the_conversation` |
| Trusts the numbers in the text of a document | An exponent or a fraction does not become another number | `numbers_do_not_become_other_numbers` |
| Receives a photo and looks for where it was taken | Position, date, camera and previews were left out before sending | `a_photo_leaves_without_saying_where_it_was_taken`, `only_the_picture_is_sent`, `what_is_not_clear_is_not_sent` |
| Receives a picture and looks for what somebody hid in the file and not in its pixels | A PNG is made again from its pixels: nothing else of the old file is left. In a JPEG or WebP it can remain, and the README says so | `a_png_is_made_again_from_what_is_seen` |
| Hides commands or reversed text in a message or in a file name | Removed before anything is shown | `chat_sanitizer_strips_ansi_and_bidi`, `a_received_name_shows_what_it_is`, `commands_for_the_terminal_disappear`, fuzz `text`, fuzz `files` |
| Writes a message or a name that looks like something else on the screen | It cannot be confused with another message, with the program or with the words to compare | `a_message_cannot_look_like_another`, `names_cannot_hide_or_imitate_the_words_to_compare`, `a_name_cannot_change_what_is_said_of_a_file` |
| Reads the memory of the process, or a core dump | Secrets are left out of dumps; guard pages stop reads that run over; the most protected memory of the system is used where there is one | `secrets_are_left_out_of_core_dumps`, `guard_pages_stop_reads_outside_the_secret`, `the_strongest_memory_is_used_where_there_is_one`, AddressSanitizer, Valgrind |
| Looks in RAM during a conversation for what is no longer needed: old keys, the code, messages already shown and gone | Not there | `keys_and_messages_do_not_stay_in_memory`, `the_code_is_forgotten_once_used`, `what_is_freed_is_wiped_also_when_it_grows` |
| Looks in RAM for messages that have left the screen, while they can still be scrolled back to, and in a process where the system refuses the protected memory | Only in the protected memory; without it the home page says so | `what_left_the_screen_is_only_in_secret_memory`, `weaker_memory_is_said_and_works` |
| Looks in RAM for the text taken out of a PDF or DOCX that is being sent, then after reading it here and closing it, or after deciding not to send it | Only in the protected memory, then no readable copy | `the_text_of_a_document_is_only_in_secret_memory` |
| Looks in RAM after the program has ended, in whatever way it ended by itself | Nothing of it, and no trace of Tor | `nothing_stays_in_ram_after_the_end`, `the_emergency_key_ends_the_program_quietly`, `an_internal_error_shows_and_leaves_nothing`, `the_claimed_directory_is_wiped_while_somebody_writes_to_it`, `a_closed_terminal_ends_the_program_in_order`, `a_conversation_inside_the_kernel_cage` (Tor) |
| Looks on the disk for what the system copied there from the RAM | The app says that it can happen, or refuses to start | `memory_that_may_reach_the_disk_is_reported`, `a_group_around_the_program_may_forbid_swap`, `everything_is_locked_unless_a_limit_counts` |
| Takes over the process, then tries 37 ways out (other files and their dates, programs, local services, the terminal, other processes) and every system call newer than those the app needs | The kernel refuses each one | `a_compromised_program_finds_every_way_out_closed`, `connections_only_reach_the_listed_ports`, `what_the_parent_left_open_is_closed`, source rules |
| Looks for the hidden files of the personal folder, such as `.ssh`, after taking over the program | The kernel refuses them. It does not refuse those inside the other folders, in `/tmp` and on connected disks | `hidden_files_and_whole_disks_are_never_offered`, `the_personal_folder_is_offered_entry_by_entry` |
| Counts on somebody who sends a hidden file by mistake, also through a link | `/file` refuses it, wherever it is | `hidden_files_never_leave`, `hidden_files_are_not_completed` |
| Puts a hidden file in the place of the one that was chosen, while it is being opened | What counts is the file that was opened: it is refused | `a_file_swapped_before_it_is_opened_does_not_leave` |
| Plugs in or removes a USB device | The conversation is wiped and the program closes; without a bus to watch it does not even start | `insertion_fires_trigger`, `removal_fires_trigger`, `the_first_device_plugged_in_is_noticed`, `without_a_usb_baseline_no_session_starts` |
| Confirms messages that were never sent, twice, or going back | Nothing changes: a tick only for what left | `a_receipt_confirms_what_was_sent_and_nothing_else`, `a_receipt_is_exactly_one_number` |
| Makes a message disappear | An alarm, and nothing after it is confirmed | `nothing_is_confirmed_after_a_missing_message`, `a_missing_message_raises_an_alarm` |
| Stops the network while somebody writes | The message has one tick until it is on the other screen | `a_message_is_delivered_when_it_is_shown_not_when_it_arrives`, `a_guard_that_freezes_…` (Tor) |
| Counts on somebody who presses Enter without reading | Enter never answers an important question | `enter_never_answers_an_important_question` |
| Forces somebody to confirm the words | The other person is warned, the screen looks the same | `hidden_duress_key_confirms_like_a_normal_key`, `duress_flag_reaches_only_the_other_peer` |

What the tests do **not** prove is in the threat model of the README. In
particular they say nothing about someone who watches the whole Tor network,
and the formal model in `formal/` has no proven lemma yet.

## Running the checks

The compiler of the releases is Rust 1.99.1.

```bash
cargo test --locked --workspace --all-targets
cargo test --locked --release -p phantom-wasm-cdr -p phantom-mem -p phantom-crypto
cargo clippy --locked --workspace --all-targets -- -D warnings
.github/scripts/source-audit.sh
.github/scripts/binary-audit.sh target/debug/phantomroom   # libraries it needs
.github/scripts/try-program.py target/release/phantomroom  # uses it; needs python3-pyte
python3 scripts/notices.py --check                     # their licences
```

`scripts/build-release.sh` builds the program as it is released, and fails if it
contains the name of a folder of the computer. The workflow `reproducible-release`,
started by hand on GitHub, rehearses a release: it does everything up to the finished
program, and publishes nothing.

The cage must also let the application work: `the_cage_leaves_what_the_application_needs`
checks each permission, and `a_conversation_inside_the_kernel_cage` a whole
conversation over the private Tor network.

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
| `images` | The PNG, JPEG, WebP and text decoders; one in 32 of the quick inputs goes through the sandbox too, which must agree |
| `documents` | The readers of PDF and DOCX, with what a person might be given to send. A panic inside a library is not reported: in the sandbox it only refuses the document |

What a run discovers is kept in `fuzz/grown`, which is not in the repository, and
the next one starts from there. In the CI the complete runs hand it on to each
other; GitHub deletes it after seven days without use, and then it starts again
from `fuzz/corpus`.

When an input breaks something, CI prints it as base64. To try it again:

```bash
base64 -d > input
```

```bash
fuzz/target/x86_64-unknown-linux-gnu/release/TARGET input
```

After the fix, add the input to `fuzz/corpus/TARGET/`: CI replays it forever.
The versions of the decoders in `fuzz/Cargo.lock` must be those of
`wasm-guests/cdr-guest/Cargo.lock`, or the fuzzing would look at other code than
the one that is released; `source-audit.sh` compares them.

### Memory

```bash
RUSTUP_TOOLCHAIN=nightly-2026-12-15 .github/scripts/memory.sh asan
.github/scripts/memory.sh valgrind
```

The script says which tests each tool cannot run, and why. Miri cannot be used on
`phantom-mem`: the crate is made of system calls (`memfd_secret`, `mlock`,
`mprotect`, `madvise`) that Miri does not know.

### Private Tor network

Fifteen Tor relays and a bridge on this machine; nothing touches the public
network. It needs the packages `tor`, `obfs4proxy` and `iproute2`.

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
