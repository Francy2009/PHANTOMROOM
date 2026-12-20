# PHANTOMROOM 3.1.0 — security, cryptography and protocol audit

- **Date:** 2026-12-19
- **Baseline:** 3.0.5 (commit `2734bc5`)
- **Scope:** every crate of the workspace (`phantom-mem`, `phantom-crypto`,
  `phantom-net`, `phantom-wasm-cdr`, `phantom-tripwire`, `phantom-app`,
  `phantom-mailboxd`), the CDR guest, CI and release workflow, documentation.
- **Method:** manual review of all ~16k lines of Rust (cryptographic
  constructions, state machines, `unsafe` code, syscall confinement, parsers of
  attacker-controlled input), followed by fixes, new regression tests,
  `cargo test --workspace`, `cargo clippy -D warnings`, `cargo audit`, and
  end-to-end runs of the new terminal binary (host + joiner over loopback,
  decoy room, Ctrl+C panic).

Severity reflects the impact on the project's own threat model (README),
not a generic CVSS score.

## Summary

| ID | Severity | Area | Finding | Status |
| --- | --- | --- | --- | --- |
| F-01 | High | Tor / crypto | Joiner derived the onion client-auth key from the wrong secret | Fixed |
| F-02 | High | Tor / protocol | Host published the join bundle only after a rendezvous that needs the joiner | Fixed |
| F-03 | Medium | Ratchet | Cells deleted by an active attacker went unnoticed | Fixed |
| F-04 | Medium | Ratchet | Previous receive chain kept after re-key (forward secrecy) | Fixed |
| F-05 | Medium | CLI | Room code / bundle passed in `argv` (process table, shell history) | Fixed |
| F-06 | Medium | CLI | Unknown arguments silently ignored (mistyped safety flags) | Fixed |
| F-07 | Medium | Privacy | Sender's original file (EXIF/GPS) sent to the peer | Fixed |
| F-08 | Low | Terminal | `\r` and some Unicode format characters survived chat sanitising | Fixed |
| F-09 | Low | Session | Over-long chat messages dropped silently | Fixed |
| F-10 | Low | Crypto | GF(256) multiply branched on secret bits | Fixed |
| F-11 | Low | Confinement | Seccomp denylist gaps; aarch64 build broken | Fixed |
| F-12 | Low | Confinement | `/dev/shm` writable in every mode | Fixed |
| F-13 | Low | Files | Delivered file reported as failed on colliding offers | Fixed |
| F-14 | Info | Crypto | Checksum bound overflowed on 32-bit targets | Fixed |
| F-15 | Info | Tests | mlock-fallback test failed under `CAP_IPC_LOCK` | Fixed |
| F-16 | Info | Attack surface | GUI stack (~150 crates, window/clipboard events) | Removed |
| F-17 | Medium | Dependencies | Known advisories in `serde_json` and `curve25519-dalek`, yanked `serde`/`pin-project-lite` | Updated / documented |

## Findings

### F-01 — Tor joiner used the wrong client-auth key (High)

`tor_host_task` launches the tunnel onion service in restricted-discovery mode
with `derive_tor_client_auth(code.pake_secret())`. The joiner, however,
installed `RendezvousResult::client_auth`, which `quorum_rv.rs` derived from
the **SPAKE2 output** `k_pake`. The two keys never match, so the joiner could
not decrypt the onion descriptor and no Tor session could ever be established.
Users were left with the non-anonymous TCP mode.

*Fix:* `RendezvousResult::client_auth` is derived from the code's PAKE secret
on both sides (`crates/phantom-net/src/quorum_rv.rs`), the same input the host
authorises before the rendezvous.

### F-02 — Tor host deadlock (High)

The host emitted `TorHostReady` (the only way to learn the room code) *after*
`QuorumRendezvous::host`, which waits for the joiner's PAKE message. The
joiner cannot send it without the code. In addition `QuorumConfig::default()`
polls 8 times at 10 ms, so the host gave up after roughly 80 ms, and the joiner
gave up on shares before the host finished its proof-of-work.

*Fix:* the bundle is emitted before the rendezvous
(`crates/phantom-app/src/session.rs`) and real sessions use
`QuorumConfig::live_session()` — 50 polls every 2 s, about 100 s, inside the
120 s slot TTL.

### F-03 — Silent deletion of cells (Medium)

The ratchet accepted cells up to 32 positions ahead and kept the skipped keys
indefinitely. An active network attacker (trivial in local TCP mode, e.g. a
LAN proxy) could drop chosen 4096-byte cells — a chat message, a file chunk,
a `PANIC_WIPE` — and the receiver would never notice. TCP and Tor streams are
reliable and ordered, so the only legitimate reordering is the one- or
two-cell displacement caused by the local scheduler (re-key response or urgent
cell overtaking an already encrypted cell).

*Fix (`crates/phantom-crypto/src/pq_ratchet.rs`):* skipped keys carry their
chain index; a key still unused after `REORDER_GRACE_CELLS = 8` newer cells,
a skipped key on a retired chain, or a gap that cannot be tracked marks the
stream as broken. `RatchetError::CellLossDetected` is sticky and fatal: the
tunnel raises a security alert and closes (`isochronous.rs`). Regression test
`a_deleted_cell_is_detected_after_the_reorder_grace`.

### F-04 — Previous receive chain retained (Medium)

After a re-key the old receive chain (and its skipped keys) stayed in memory
until the *next* re-key, up to 256 cells or 60 s, weakening forward secrecy
for cells of the previous generation.

*Fix:* the previous chain is dropped as soon as the new chain has received
eight cells. Test `previous_chain_is_retired_after_the_reorder_grace`.

### F-05 — Secrets on the command line (Medium)

The README instructed `--code "1234-word-…"` and `--join 'PHANTOM1|…'`.
Arguments are world-readable through `/proc/<pid>/cmdline` (`ps`) and end up
in shell history files — on disk, contradicting the zero-disk goal. Whoever
reads the code can join the room or decrypt the rendezvous.

*Fix:* `join` and `tor-join` read the secret from stdin with terminal echo
disabled (`phantom_mem::EchoGuard`, the only place doing `tcsetattr`). The
flags still exist for scripting and print a warning.

### F-06 — Unknown arguments ignored (Medium)

`CliOptions::parse` dropped unknown arguments. A typo such as
`--require-locked-secret` silently ran with secrets in swappable memory.

*Fix:* strict parser (`crates/phantom-app/src/cli.rs`): unknown arguments,
missing values, conflicting modes and options that do not apply to the chosen
mode are errors (exit code 2).

### F-07 — Sender metadata reached the peer (Medium)

The GUI sanitised a file locally only for the preview and sent the **original
bytes**; only the receiver ran the CDR. EXIF GPS coordinates, camera serial
numbers, XMP history, etc. reached the peer's process (and any compromise of
it) unfiltered.

*Fix:* `/send` runs the sandboxed CDR before sending. Text is sent as the
sanitised UTF-8; images are re-encoded from the sanitised pixels as a
metadata-free PNG (pure-Rust encoder on trusted pixels). Test
`outgoing_images_are_reencoded_without_metadata` checks that a `tEXt` GPS
chunk does not survive. Trade-off: large photos can exceed the 8 MiB transfer
limit after re-encoding; the user gets an explicit error.

### F-08 — Terminal line spoofing (Low)

`sanitize_chat_text` kept `\r`, which on a terminal moves the cursor to
column 0, so a peer could overwrite the visible prefix of its line and imitate
local status output; U+2028/2029, U+2060–206F, U+180E, soft hyphen, Hangul
fillers, variation selectors and tag characters were not removed.

*Fix:* those characters are stripped, and the terminal prints every peer line
(chat, notices, file names, text files) with a fixed prefix so embedded
newlines cannot start a line that looks local. Tests
`chat_sanitizer_preserves_plain_text_and_newlines`,
`peer_text_cannot_forge_local_lines_or_escape`.

### F-09 — Silent chat loss (Low)

`handle_control_command` ignored the error of `RatchetCell::new` for messages
above 4049 bytes. The CLI now refuses them up front and the session reports
the error as a notice.

### F-10 — Timing leak in GF(256) (Low)

`gf_mul` branched on bits of both operands (share bytes and random slopes).
It now uses mask arithmetic in eight fixed rounds.

### F-11 — Seccomp denylist gaps (Low)

Not denied before: `userfaultfd` (classic race-widening primitive in kernel
exploits), the new mount API (`fsopen`, `fsconfig`, `fsmount`, `fspick`,
`move_mount`, `open_tree`, `mount_setattr`), `pidfd_getfd`,
`process_madvise`, `kcmp`, `migrate_pages`, `move_pages`,
`name_to_handle_at`, module loading, `reboot`, `swapon`/`swapoff`, `acct`,
`quotactl`, `chroot`, `sethostname`/`setdomainname`, `syslog`, and on x86_64
`iopl`/`ioperm`. `SYS_fork`/`SYS_vfork` were referenced unconditionally, which
does not compile on aarch64. All added, the x86_64-only numbers moved to
`DENIED_ARCH_SYSCALL_NUMBERS`; the cage test now also checks `userfaultfd`.

### F-12 — Writable `/dev/shm` in every mode (Low)

The GUI needed `/dev/shm` writable for Wayland shared memory, so Landlock
allowed it in all modes. The CLI engages the cage with **no** writable path
for local TCP and decoy sessions; only Tor mode keeps `/dev/shm` for Arti.

### F-13 — Colliding file offers (Low)

If the peer offered a file while the sender waited for its completion
acknowledgement, the sender rejected the offer *and* returned
`TransferBusy`, although its file had been delivered. It now rejects the offer
and keeps waiting (`file_transfer.rs`).

### F-14 / F-15 — Portability and tests (Info)

`(u32::MAX as usize + 1)` overflows on 32-bit `usize` and panics with
`overflow-checks = true`; the bound is now computed in `u64`. The mlock
downgrade test skips when the process holds `CAP_IPC_LOCK`, which ignores
`RLIMIT_MEMLOCK` (root containers).

### F-16 — GUI attack surface (Info)

Removing `iced` dropped 153 crates from `Cargo.lock` (691 → 538): window
system bindings (Wayland, X11, xkbcommon), font parsing (`ttf-parser`,
flagged unmaintained), a software renderer, clipboard and input-method code.
No window events, drag-and-drop paths or clipboard remain. CI no longer
installs windowing libraries and now fails if a GUI toolkit re-enters the
lockfile.

### F-17 — Dependency advisories (Medium)

`cargo audit` against the current RustSec database failed on the 3.0.5
lockfile with five unlisted vulnerabilities:

- `serde_json` 1.0.154: RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659 — updated to 1.0.157.
- `curve25519-dalek` 5.0.0: RUSTSEC-2026-0620 (wrong scalar multiplication
  in the AVX-512 IFMA backend) — updated to the patched 5.1.0.
- `curve25519-dalek` 4.1.3 (same advisory), pulled in only by `spake2` 0.4.0,
  for which no stable release on 5.x exists. In 4.1.3 the vector backend is
  compiled only when its build script detects a nightly rustc
  (`cfg(all(curve25519_dalek_backend = "simd", nightly))`); PHANTOMROOM is
  built with the pinned stable toolchain, so only the portable serial backend
  exists in the binary. The advisory is listed in `.cargo/audit.toml` and in
  the `SECURITY.md` table with this justification, to be removed when `spake2`
  moves to 5.x.

The yanked `serde`/`serde_core`/`serde_derive` 1.0.229 were updated to
1.0.230 and `pin-project-lite` 0.2.17 to 0.2.19. The remaining
"unmaintained" warnings (`bincode`, `chrono`, `humantime`, `paste`) are
transitive dependencies of arti and stay visible in every CI run.

## Verified, no change needed

- Handshake: init/response MACs cover the complete transcript with length
  prefixes and are compared in constant time; the root key binds `K_pake`,
  X25519, ML-KEM-768 and the transcript hash; all-zero X25519 outputs are
  rejected; frame lengths are bounded before allocation.
- SAS: unbiased rejection sampling, six distinct emoji from 16 plus six digits
  (~42 bits), derived from the root key; chat/files gated on both
  confirmations at protocol level.
- Ratchet: per-cell message keys from a BLAKE3 chain, XChaCha20-Poly1305 with
  random 192-bit nonces under single-use keys, transactional commit, replayed
  cells rejected, re-key transcript bound to both wire cells.
- Room codes: ~129.6 bits from the OS CSPRNG, unbiased checksum word,
  redacted `Debug`, domain-separated slot tag and PAKE secret.
- Shamir: uniform coefficients including zero (RUSTSEC-2024-0398 fixed),
  shares wrapped in AEAD so a Byzantine mailbox is detected.
- Mailbox: PoW bound to operation, tag, endpoint and payload; no overwrite;
  bounded connections, requests and payload sizes; no logging.
- Join bundles: only loopback IPs and syntactically valid v3 onions are
  accepted, so a crafted bundle cannot trigger DNS or clear-text connections.
- Memory: `memfd_secret` → guarded `mlock` → guarded heap, volatile wipe before
  unmap, `MADV_DONTDUMP`, non-dumpable process, `RLIMIT_CORE = 0`; RAM vault
  with per-blob DEKs and 30 s master-key rotation; `RamDir` uses exclusive
  creation, mode 0700 and a tmpfs check.
- CDR: zero-import guest, no JIT, fuel and memory caps, fresh instance per
  file, guest memory wiped on every exit path.
- Release: read-only validation job, privileged job only verifies and signs.

## 3.2.0 follow-up (2026-12-20)

| Item | Status |
| --- | --- |
| Residual risk 4 — stdin buffer not zeroized | **Fixed.** Secrets are read with raw `read(2)` into a 16 KiB locked `SecretVec` (`SecretLineReader`); only an exact-size zeroizing string leaves it. The kernel's tty line buffer remains out of reach. |
| Residual risk 8 — Seccomp denylist, no Landlock network rules | **Fixed.** Seccomp allowlist with argument filters for `prctl`/`ioctl`, denylist kept underneath; Landlock TCP bind/connect rules per mode (ABI ≥ 4) and IPC scoping (ABI ≥ 6). Verified with `strace` across every mode (glibc and musl builds): the only refused call is glibc's `clone3`, deliberately answered with `ENOSYS` so libc falls back to `clone`. |
| wasmi stack overflow in debug builds | **Fixed** (`auto-dispatch`), regression test with a 256×256 PNG. |
| Formal verification | ProVerif model in `formal/`: secrecy, injective agreement, forward secrecy, hybrid PQ security and resistance to offline guessing all hold in the symbolic model. |
| New finding: slot tag is an offline guessing oracle (Info) | The public mailbox slot tag is `BLAKE3-KDF(code)`, so a mailbox operator can test guesses offline (`formal/guessing_slot_tag.pv`). Not exploitable with 129.6-bit codes; documented as residual risk 10 so the code is never shortened on the assumption that SPAKE2 protects it. |
| Fuzzing and property tests | 12 libFuzzer targets ran 60 s each with AddressSanitizer (≈ 90 M executions) and the CDR target 120 s without sanitizer: no crash, no assertion failure. Six ratchet properties pass. |
| Live Tor | Chutney end-to-end test added to CI; it could not be run inside the audit container (no access to the Chutney repository), so its first real run is the CI one. |

## Residual risks (documented, not fixed)

1. **Mailbox availability.** The global request budget (4096/min) and the
   10 000-slot capacity can be exhausted by an attacker (writes cost a 20-bit
   PoW, cheap on a GPU). The rendezvous fails closed and must be retried.
2. **No SAS commitment.** A man in the middle who already knows the room code
   could try to grind a colliding 42-bit SAS; the 30-second handshake timeout
   makes this impractical, and without the code the MITM cannot complete the
   transcript MACs at all.
3. **Trial-decryption cost.** An injected invalid cell costs up to ~130 AEAD
   trial decryptions; sustained floods are cut after 64 consecutive invalid
   cells.
4. **Terminal buffers.** *(stdin buffer fixed in 3.2.0)* The terminal
   emulator, multiplexer or SSH client may keep scrollback or logs, and the
   kernel tty line buffer is outside the process. `/clear` and the panic wipe
   only ask the terminal to drop its scrollback.
5. **Copies of the room code.** `RoomCode` is `Copy` and its string form is
   allocated on demand; copies are not all zeroized.
6. **Receive buffer.** The file being received is held in a zeroizing `Vec`
   (not an `mlock`ed `SecretVec`) until the CDR finishes.
7. **Remote abort.** A peer can always force the local panic wipe; this is the
   intended dead-man behaviour.
8. ~~**Seccomp is a denylist** and Landlock network rules are not used.~~
   Fixed in 3.2.0. Landlock network rules need Linux 6.7+; on older kernels
   the file-system cage still applies and `phantomroom doctor` says so.
9. **Local TCP mode is not anonymous** (peer IP, system resolver).
10. **Slot tag allows offline guessing.** See the 3.2.0 follow-up: the code's
    strength rests on its 129.6-bit entropy, not on SPAKE2.

## Verification

- `cargo test --workspace --no-fail-fast`: all suites pass (the live Tor test
  stays `#[ignore]`d: it needs network access).
- `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean.
- `cargo audit` (RustSec database of 2026-12-19, 1663 advisories) on both
  lockfiles: 0 vulnerabilities after F-17; the workspace lockfile reports four
  "unmaintained" warnings (arti transitive deps), the CDR guest lockfile none.
- End-to-end: host and joiner over loopback with the release CLI — identical
  SAS, chat in both directions, sanitised text and PNG transfer, ANSI escapes
  removed from a received text file, Ctrl+C panic wipe in a decoy room.
