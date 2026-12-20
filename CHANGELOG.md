# Changelog

All notable changes to PHANTOMROOM are documented here.

## [3.2.0] — 2026-12-20

Hardening and assurance release. Wire-compatible with 3.1.0: the handshake,
ratchet and rendezvous formats are unchanged.

### Added
- `phantomroom doctor`: checks in a throw-away child process what this
  machine can really enforce (Landlock file and network rules, Seccomp
  allowlist, `memfd_secret`/`mlock`, swap, RAM-backed `/dev/shm`,
  `ptrace_scope`, USB bus, terminal multiplexers and SSH) and explains each
  result; exit code 0 only when the machine is ready.
- Static `x86_64-linux-musl` and `aarch64-linux` release binaries next to
  the x86_64 glibc one, all Cosign-signed. SQLite (Arti's directory cache)
  is now compiled in, so no build needs a system `libsqlite3`.
- Formal model of the handshake in ProVerif (`formal/`, checked in CI):
  root-key secrecy and injective agreement under forward secrecy (room code
  leaked afterwards) and with either X25519 or ML-KEM-768 broken; no
  offline guessing oracle in the handshake.
- Twelve cargo-fuzz targets (`fuzz/`) for every parser that reads peer or
  user input, run weekly in CI, and six `proptest` properties for the PQ
  ratchet.
- End-to-end Tor test over a private Chutney network (`tests/chutney/`,
  weekly in CI) behind the test-only `test-network` feature, which is absent
  from release builds.
- Italian README (`README.it.md`).

### Security
- Seccomp is now an allowlist (about 140 syscalls on x86_64; others fail
  with `ENOSYS`), with `prctl` and `ioctl` restricted by argument
  (`TIOCSTI`/`TIOCLINUX` refused). The 3.1.0 denylist stays on top so
  dangerous calls fail with `EPERM` even if the allowlist is widened, and
  the allowlist refuses `seccomp(2)` so no later filter can be stacked.
- Landlock network rules (Linux 6.7+): local host may only listen on its
  port, joiner may only connect to the host's port, decoy may do neither,
  Tor mode may only connect out. Landlock scoping (Linux 6.12+) blocks
  abstract Unix sockets and signals to other processes.
- Room codes and `PHANTOM1` bundles are read from standard input straight
  into locked (`memfd_secret`/`mlock`) memory with a raw `read(2)` loop,
  instead of through the 8 KiB Std/Tokio stdin buffer that was never wiped.

### Fixed
- `/send` of a modest image (64×48 PNG) overflowed the stack in debug
  builds: wasmi's tail-call dispatch needs optimisations, so the
  `auto-dispatch` feature is enabled.
- The musl build failed in `phantom-mem`'s tmpfs check (`statfs.f_type`
  is unsigned on musl).

## [3.1.0] — 2026-12-19

Terminal-only release plus a full security, cryptography and protocol audit
(see [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md)). Both peers must run this
version: the ratchet now rejects streams with deleted cells and the Tor
rendezvous derives the client-auth key differently.

### Breaking changes
- The `iced` GUI is removed. `phantomroom` is a command-line program with the
  subcommands `host`, `join`, `tor-host`, `tor-join` and `decoy`; the old
  `--listen`/`--connect`/`--tor-host`/`--tor-join` flags still work.
- Unknown arguments are rejected instead of ignored.
- Without a USB bus the session refuses to start unless `--no-usb-guard` is
  passed explicitly.

### Security fixes
- Tor mode works end to end again: the joiner installed a client-auth key
  derived from the SPAKE2 output while the host's restricted-discovery service
  authorised the code-derived key, and the host published the join bundle only
  after a rendezvous that needed the joiner (deadlock, 80 ms wait window).
- The PQ ratchet detects cells silently deleted by an active attacker (reorder
  grace of 8 cells, sticky `CellLossDetected`, tunnel closed) and retires the
  previous receive chain after a re-key instead of keeping its keys.
- Room codes and `PHANTOM1` bundles are read from stdin with echo disabled
  rather than from `argv` (process table, shell history).
- Outgoing images are sanitised by the sandboxed CDR and re-encoded as
  metadata-free PNG before sending, so the sender's EXIF/GPS no longer reaches
  the peer.
- Peer text is stripped of carriage returns and more Unicode format controls
  and printed with a fixed per-line prefix, preventing terminal line spoofing.
- Over-long chat messages are reported instead of silently dropped.
- GF(256) multiplication in the Shamir dealer is constant time.
- Seccomp additionally denies `userfaultfd`, the new mount API, `pidfd_getfd`,
  `process_madvise`, `kcmp`, module loading, `iopl`/`ioperm`, `chroot`,
  `reboot`, `swapon` and related calls; local and decoy sessions run with no
  writable path at all (only Tor keeps `/dev/shm`).
- Ctrl+C, SIGTERM and SIGHUP trigger the panic wipe, which also clears the
  terminal scrollback.
- Dependency advisories: `serde_json` 1.0.157 (RUSTSEC-2026-0649/0650/0659),
  `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620), yanked `serde` and
  `pin-project-lite` updated. The 4.1.3 copy under `spake2` is documented as
  unreachable (its AVX-512 backend is compiled only on nightly rustc).

### Other changes
- A file whose transfer collides with a peer offer is no longer reported as
  failed after it was delivered.
- The room-code checksum no longer overflows on 32-bit targets; the Seccomp
  denylist builds on non-x86_64 Linux.
- About 150 GUI crates left the lockfile (`iced`, `winit`, Wayland/X11,
  font stack, `ttf-parser`); CI no longer installs windowing libraries and
  rejects GUI toolkits as forbidden dependencies.

## [3.0.5] — 2026-11-25

Follow-up security audit and hardening release. Both peers must run this version
for the authenticated handshake and ratchet changes; re-create existing rooms
when upgrading from an older release.

### Security fixes
- Room codes use full-entropy generation with redacted debug output, and tunnel
  authentication is bound to the SPAKE2 transcript and confirmed SAS.
- The post-quantum ratchet enforces message ordering and key consumption,
  preventing replay and preserving forward secrecy after out-of-order delivery.
- Mailbox writes bind proof-of-work to the complete authorized operation, and
  request budgets plus slot limits prevent remote resource exhaustion.
- Session teardown, file offers, chunk acknowledgement, timeouts and panic paths
  now fail closed without leaving senders or vault entries stalled.
- CDR execution has bounded host/guest working sets and wipes accessible guest
  memory plus sensitive host buffers on every exit path.
- USB tripwire activation is mandatory before sessions, enumeration failures
  fire the panic trigger directly, and clipboard scrub generations prevent an
  old timer from clearing a newer copy.

### Platform and supply-chain hardening
- Linux secret directories are atomically created as private tmpfs directories;
  Seccomp preserves thread creation while denying process creation.
- Windows Error Reporting excludes plaintext secret mappings without consuming
  its finite registry on vault ciphertext allocations.
- Dependency advisories, host and guest lockfiles, forbidden GPU/WebView/JIT
  dependencies, unsafe confinement and runtime disk writes are audited in CI.
- Release validation is read-only; the privileged job only verifies, signs and
  publishes the prebuilt artifact with Cosign.

## [3.0.4] — 2026-11-21

Security release from an external audit plus a UI rewrite. Protocol changes:
Shamir shares now use an in-crate GF(256) dealer, and a mailbox refuses to
overwrite a published slot. Rooms created by 3.0.3 must be re-created.

### Security fixes
- **High** — the tunnel held the ratchet mutex across a channel send, so a full
  inbound queue froze the sender and the urgent PANIC_WIPE never reached the
  peer. The lock now covers only the decrypt call.
- **High** — Arti's state directory was a predictable `/dev/shm/phantomroom-arti-<pid>`
  path, recreated with `remove_dir_all` on every start, with `chmod` failures
  ignored. It is now a random 0700 directory created atomically, verified to be
  tmpfs, and removed on drop.
- **Medium** — `TcpTransportProvider` resolved arbitrary hostnames through the
  system resolver and spoke cleartext; it now refuses anything but loopback.
- **Medium** — no Tor stream isolation: rendezvous mailboxes and the peer tunnel
  shared circuits. Each endpoint now gets its own `IsolationToken`.
- **Medium** — the metronome used `MissedTickBehavior::Burst`, turning the
  constant-rate cover into a burst after any stall. Missed ticks are skipped.
- **Medium** — an unlocked (swappable) secret tier was accepted silently. The
  tier is now probed with the real vault quota, reported loudly, and
  `--require-locked-secrets` makes it fatal.
- **Medium** — the decoy code never started anything: plausible deniability was
  a label. `SessionHandle::decoy` now runs the real flow against a local peer.
- **Low** — replaced `sharks` (RUSTSEC-2024-0398, biased coefficients) with an
  in-crate 2-of-3 GF(256) dealer using uniform coefficients.
- **Low** — quorum replies are compared in constant time.
- **Low** — mailboxes no longer overwrite a published share.

### UI
- Linear flow with one primary action per screen: Boot → Home → Room → Verify →
  Chat. The scrambled keypad, word picker, role selector and the manual
  "continue to verification" step are gone, which also removes the
  "SAS is not available" dead end.
- A single join field accepts a room code or a `PHANTOM1` bundle; Tor,
  addresses and the decoy room live under "Advanced options".
- Creating or joining a room starts the session immediately, so the code on
  screen always belongs to a live room.
- Closing a session returns Home with the reason instead of stranding the user.

## [3.0.3] — 2026-11-20

Classic UI refresh (no protocol or CLI changes; rooms and join bundles keep working):
- numbered sections, one primary action per screen, status lines and help texts;
- internal DRY refactor of the view layer (`primary_button`/`fixed_button`/
  `push_indexed_rows`/`button_row` helpers) with zero behaviour change.

## [3.0.2] — 2026-11-15

Hardening release: 16 fixes across the kernel cage, Tor rendezvous, tunnel and
GUI. No protocol or CLI changes; join bundles and existing rooms keep working.

### Security

- Kernel cage is now process-wide and **fail-closed**: Landlock/Seccomp are
  engaged at the start of `main()` so every worker thread inherits them, partial
  enforcement is fatal, and peer sessions refuse to start unless fully confined.
  The Seccomp denylist now covers namespaces, mount, bpf, io_uring, keyring,
  `perf_event_open` and process-creating `clone()`.
- Tor rendezvous now uses **restricted-discovery** onion services with a
  client-auth key derived from the room code; the joiner installs the matching
  key before connecting. The host accept loop is bounded with a 30s handshake
  timeout.
- Join strings only accept loopback hosts or valid Tor v3 onion addresses;
  arbitrary hostnames no longer route through cleartext TCP or trigger DNS.
- Arti state moved to a per-PID `/dev/shm/phantomroom-arti-<pid>` with `0700`
  permissions, so local users cannot read it or disturb a concurrent instance.
- Key derivation and application state are zeroized: `RoomCode`/`SasCode`
  `Debug` is redacted, code/chat/join inputs, file names and the keypad buffer
  are wiped on exit and on panic, and the vault is sealed.
- Peer chat text is sanitised (ANSI/OSC escapes, bidi controls, non-printable
  control characters) and capped at 4096 characters before rendering.
- Peer data is gated behind a protocol-level SAS gate: chat is withheld, file
  offers are rejected and local sends are blocked until both sides confirm.
- File offers are capped at 32 per session to bound CDR amplification, and
  oversized drops are rejected on metadata before being read.

### Fixed

- `PANIC_WIPE` is transmitted immediately, bypassing the metronome, and the
  abort is delayed 500 ms so the cell reaches the peer.
- Images now transfer correctly: the sender transmits the original bytes rather
  than its sanitised RGBA output tagged as PNG/JPEG/WebP.
- A single replayed, corrupted or unauthenticated cell no longer tears down the
  tunnel; invalid cells are dropped with a bound of 64 consecutive failures.
- `phantom-mailboxd` caps concurrent connections at 1024 and applies 15s I/O
  deadlines plus a 5-minute maximum connection lifetime.

### Hardening

- Metronome send heap capped at 256 cells with a dedicated capacity-1 urgent
  lane; the deferred file-transfer queue is capped at 64 entries and transfer
  operations now have accept/chunk/offer timeouts.
- `RENDEZVOUS_TIMEOUT_SECS` is enforced on mailbox requests, onion connect, PoW
  generation and each quorum GET.

## [3.0.1] — 2026-11-15

### Fixed

- Install the rustls `CryptoProvider` before Arti bootstrap. Without this the
  GUI panicked on first network use (`Could not automatically determine the
  process-level CryptoProvider`).

### Added

- Portable **AppImage** (`PhantomRoom-3.0.1-x86_64.AppImage`) bundling the GUI,
  `phantom-mailboxd`, X11/Wayland and font libraries, plus a desktop entry and
  icon. Run `./PhantomRoom-3.0.1-x86_64.AppImage --mailboxd` to start the relay
  from the same bundle.

## [3.0.0] — 2026-11-15

### Added

- **Real peer sessions**
  - Phase A: TCP loopback session with the real X25519 + ML-KEM-768 handshake,
    six-emoji/six-digit SAS, bidirectional encrypted chat, file transfer and
    `PANIC_WIPE` over the isochronous 4096-byte tunnel.
  - Phase B: Arti onion service for the tunnel, quorum rendezvous over three
    blind mailboxes, `TcpTransportProvider`/`RoutingTransportProvider`, and a
    compact `PHANTOM1|...` join bundle.
- **GUI**
  - CPU-only `iced`/`tiny-skia` UI, scrambled keypad and word picker, blocking
    SAS gate, focus-locked preview, panic button/shortcut, CBR gear controls.
  - USB tripwire now spawns `UsbGuard` and triggers the wipe/abort path.
  - `--help` usage text and CLI modes for local and Tor sessions.
- **Security**
  - Zero-disk application code, Landlock/Seccomp cage, `RamVault` and
    `SecretVec` zeroization, CDR sanitisation in `wasmi`, EXIF/ANSI/bidi
    stripping, BLAKE3 file verification, AGPL-3.0 license and legal notice.

### Changed

- CDR guest build is isolated from the host `cargo clippy` wrapper and no
  longer inherits `RUSTFLAGS`/`CARGO_TARGET_DIR`.
- CI release build targets `phantom-app`; artifact upload is tag-only and
  best-effort so storage quota cannot fail the security gate.

### Known limitations

- Live Tor is not exercised by CI; the ignored `tor_onion_service_roundtrip`
  test requires Linux, `/dev/shm` and network access.
- On Windows/macOS the real Arti provider fails closed because there is no
  guaranteed RAM-backed `/dev/shm`; local Phase A sessions still work.
- The USB tripwire depends on `nusb` permissions; unavailable buses are
  reported in the UI instead of silently failing.
- This is security research software, not a replacement for a hardened OS.
