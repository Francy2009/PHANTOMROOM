# 🧅 PHANTOMROOM (APEX v3.1)

**Zero-disk · terminal-only · zero-JIT · no GUI ephemeral communication bunker.**

PHANTOMROOM is a Rust workspace for ephemeral, post-quantum rendezvous and
communication. It is designed for a hostile endpoint: no history on disk, no
window system, no GPU, no WebView, no JIT, strict CDR for received files, and
a kernel cage that removes file-write and process-creation primitives before
the session starts. Since 3.1.0 the only interface is a line-oriented
command-line program: it runs over SSH, inside `tmux`-free consoles, on
headless machines and in minimal VMs.

> **Status:** Steps 0–7 plus real peer sessions (Phase A: local TCP, Phase B:
> Tor onion service + quorum rendezvous). Tests and Clippy are green.
> This is a security research artifact, not a replacement for a hardened OS.
> See [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) for the 3.1.0 audit.

---

## Architecture

```text
+------------------------------- phantom-app (terminal CLI) --------------------------------+
|  host | join | tor-host | tor-join | decoy  ->  blocking SAS  ->  chat / files / panic     |
|  secrets read from stdin (no argv) | peer text escape-stripped | Ctrl+C = panic wipe       |
+---------------------------------------------+----------------------------------------------+
                                              |
+---------------------------------------------v----------------------------------------------+
| phantom-net: Arti (RAM) | Quorum Rendezvous 2-of-3 | Isochronous 4096B CBR | Decoy Loop   |
+------+------------------+----------------------+----------------------+-------------------+
       |                  |                      |                      |
 phantom-crypto     phantom-mailboxd      phantom-wasm-cdr       phantom-tripwire
 SPAKE2 / PoW       RAM relay             wasmi CDR guest        USB diff / panic
 Shamir 2-of-3      10k slots / 2KB       PNG/JPEG/WebP          dead-man switch
 ML-KEM-768         TTL 120s              text ANSI/bidi
 PQ Double Ratchet  PoW-gated writes      fuel + 64MB cap
       |                  |                      |                      |
+------v------------------v----------------------v----------------------v-------------------+
| phantom-mem: SecretVec (memfd_secret/mlock/guard pages) | RamVault | Landlock | Seccomp   |
+--------------------------------------------------------------------------------------------+
```

### Wire cell (exactly 4096 bytes)

```text
| nonce 24B | ciphertext 4056B | Poly1305 tag 16B |
                       |
                       +-- cell_type 1B | payload_len 2B LE | stream_id 4B LE | data/pad 4049B
```

Cell types: `0x00 CHAFF`, `0x01 SAS_CONFIRM`, `0x02 CHAT_MSG`,
`0x03 RATCHET_KEM_INIT`, `0x04 RATCHET_KEM_RESP`, `0x10 FILE_OFFER`,
`0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`, `0x13 FILE_CHUNK`,
`0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

---

## Security invariants

- `#![forbid(unsafe_code)]` in every crate except `phantom-mem`.
- `phantom-mem` is the only crate allowed to issue OS syscalls and is the only
  crate containing `unsafe`.
- No GUI toolkit, window system or renderer: no `iced`, `winit`, `wgpu`, `wry`,
  `tauri`, `webkit2gtk`, `cranelift` or `wasmtime` (enforced in CI).
- Room codes and `PHANTOM1` bundles are read from stdin with echo disabled,
  never taken from `argv` unless explicitly forced (with a warning).
- Every byte the peer controls (chat, notices, file names, text files) is
  stripped of ANSI/OSC/CSI escapes, C0/C1 controls, carriage returns and
  bidi/zero-width format characters before reaching the terminal, and every
  peer line carries a fixed prefix.
- Received files are parsed only inside a fresh `wasmi` interpreter instance
  (no JIT, no executable Wasm pages, 500M fuel). The guest is linked with a fixed
  initial and maximum 64 MiB linear memory; a separate 128 MiB per-run logical-byte CDR buffer
  working set covers host/guest wire copies and the output payload. Neither
  number is a process RSS limit. All accessible guest linear memory is wiped
  before instance teardown.
- Outgoing files go through the same sandboxed CDR before they are sent;
  images are re-encoded as metadata-free PNG, so the sender's EXIF/GPS/XMP
  never leaves the machine.
- No application writes to disk: no temp files, logs, SQLite or Tor cache on
  disk. Local TCP and decoy sessions run with **no** writable path; Tor
  sessions can only write below `/dev/shm` (Arti state, ephemeral keystore).
- Every secret is zeroized; received files live only in the encrypted
  `RamVault`, whose master key rotates every 30 seconds.

---

## Build

Requires Rust 1.92 or newer. No system GUI libraries are needed.

```bash
# Toolchain
rustup target add wasm32-unknown-unknown
rustup component add clippy rustfmt

# Workspace
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# CDR guest (embedded by the host build script)
cargo build --locked \
  --config wasm-guests/cdr-guest/.cargo/config.toml \
  --manifest-path wasm-guests/cdr-guest/Cargo.toml \
  --target wasm32-unknown-unknown --release

# Terminal binary and mailbox relay
cargo build --release -p phantom-app -p phantom-mailboxd
# target/release/phantomroom
# target/release/phantom-mailboxd
```

The CDR host build script (`crates/phantom-wasm-cdr/build.rs`) compiles and
embeds `wasm-guests/cdr-guest` automatically. The guest module has **zero Wasm
imports** (no WASI, filesystem, network, clock or environment access).

---

## Usage

```text
phantomroom host     [--listen ADDR]     local TCP host (not anonymous)
phantomroom join     [--connect ADDR]    local TCP joiner; code read from stdin
phantomroom tor-host --mailbox H:P --mailbox H:P --mailbox H:P
phantomroom tor-join                     Tor joiner; PHANTOM1 bundle read from stdin
phantomroom decoy                        decoy room, local peer, nothing leaves the host

--gear stealth|balanced|burst  constant-rate tunnel speed (default balanced)
--require-locked-secrets       refuse to run unless secrets are mlocked
--no-usb-guard                 run without the USB dead-man tripwire (NOT recommended)
--code CODE / --join BUNDLE    secret as argument (INSECURE: visible in ps/history)
```

Inside a room:

| Input | Effect |
| --- | --- |
| `text` | chat message (only after both SAS confirmations) |
| `//text` | chat message starting with `/` |
| `/confirm` / `/reject` | the SAS matches / does not match (leave immediately) |
| `/send PATH` | sanitise in the sandbox and send a text/PNG/JPEG/WebP file |
| `/files`, `/show ID`, `/drop ID` | list, print (text only) or destroy vault files |
| `/gear NAME` | `stealth`, `balanced` or `burst` |
| `/status`, `/clear`, `/help` | status, wipe screen + scrollback, help |
| `/panic` or **Ctrl+C** | wipe vault, send `PANIC_WIPE`, clear terminal, abort |
| `/quit` or Ctrl+D | leave the room |

SIGTERM and SIGHUP (terminal closed, SSH dropped) also trigger the panic wipe.
Images are never rendered in the terminal; their pixels stay in the vault.

### Phase A — local TCP (no Tor)

```bash
# Host: prints the room code and listens
phantomroom host --listen 127.0.0.1:9000

# Joiner: asks for the code on stdin (input hidden)
phantomroom join --connect 127.0.0.1:9000
```

Both peers perform the real X25519 + ML-KEM-768 handshake and print the same
six-emoji/six-digit SAS (with the emoji names for terminals without emoji).
Chat and files are refused until both sides typed `/confirm`. Chat, file
transfer (CDR + BLAKE3 + `RamVault`), gear changes and `PANIC_WIPE` travel over
the isochronous 4096-byte tunnel. Local TCP mode is **not anonymous**.

### Phase B — real Tor tunnel

The tunnel is a real Arti onion service in restricted-discovery mode; the
quorum rendezvous uses three `phantom-mailboxd` instances (loopback or
`.onion`, routed through Arti).

```bash
# Three RAM-only blind mailboxes
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7001 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7002 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7003 phantom-mailboxd &

# Host: launches the onion service and prints a PHANTOM1 join bundle
phantomroom tor-host --mailbox 127.0.0.1:7001 --mailbox 127.0.0.1:7002 --mailbox 127.0.0.1:7003

# Joiner: asks for the PHANTOM1 bundle on stdin (input hidden)
phantomroom tor-join
```

The bundle contains the room code and the three distinct mailbox endpoints.
The host prints it as soon as its onion service is up and then waits about
100 seconds (inside the 120-second mailbox TTL) for the joiner. The joiner
reconstructs the descriptor from at least two mailbox shares and connects to
the onion service. Handshake, SAS, chat, files and panic are identical to
Phase A.

The mailbox uses wire protocol v2. Writes require proof-of-work bound to the
operation, slot tag, advertised endpoint and complete payload. Slots cannot be
overwritten or remotely deleted, and active slots are never evicted to make
room. A non-loopback listener must set `PHANTOM_MAILBOX_POW_ENDPOINT` to the
exact `HOST:PORT` (or `[IPv6]:PORT`) clients use; loopback listeners derive it
from the bound socket automatically. Requests are limited globally and per
connection, and oversized responses are rejected by clients before allocation.

**Platform note:** the real Arti provider needs Linux `/dev/shm` for its
RAM-backed state/cache. On Windows and macOS it fails closed instead of
writing Tor state to disk; local Phase A mode still works. Live Tor is not
exercised by CI; `cargo test -p phantom-net --test step9 -- --ignored` runs the
onion-service round-trip manually on a Linux host with network access.

---

## Tests

```text
phantom-mem        14 unit          secret tiers, vault rotation/quota, Landlock/Seccomp,
                                    terminal echo guard
phantom-crypto     22 unit + 3 integration   SPAKE2, Shamir, ML-KEM handshake, SAS,
                                             ratchet reordering, deleted-cell detection,
                                             previous-chain retirement
phantom-wasm-cdr   4 unit + 5 + 3 integration   memory wiping, host limits,
                                                PNG EXIF removal, ANSI/bidi text,
                                                CDR bomb <200ms
phantom-mailboxd   8 unit           PoW binding, TTL, request budget, wire protocol v2
phantom-net        14 unit + 3 + 3 + 1 integration   quorum chaos, CBR 4096B invariance,
                                                   file CDR+vault, decoy session,
                                                   TCP transport (onion test ignored)
phantom-tripwire   17 unit          fail-closed USB baseline, direct panic event,
                                    clipboard scrub generations
phantom-app        16 unit + 2 + 3 integration   strict CLI parsing, terminal escape
                                                 stripping, SAS rendering, PNG metadata
                                                 stripping on send, real TCP session
```

---

## Threat model (honest scope)

### What it protects against

- **Disk forensics after shutdown:** the app creates no files, logs, history,
  SQLite databases or Tor cache on disk. The panic wipe also clears the
  terminal scrollback (`ESC[3J`), but see the limits below.
- **Casual RAM inspection:** vault blobs are XChaCha20-Poly1305 encrypted;
  plaintext exists only in short-lived checkout buffers.
- **Metadata leaks in files:** received PNG/JPEG/WebP are reconstructed from
  pixels and EXIF/GPS/XMP/ICC/comments are discarded; outgoing images are
  re-encoded the same way before they leave.
- **Terminal/text injection:** ANSI/OSC/CSI, C0/C1 controls, carriage returns
  and Unicode bidi/format overrides are removed from everything the peer sends.
- **Secret leakage through the process table:** codes and bundles are read
  from stdin, not from `argv`.
- **MITM pairing:** SPAKE2 + ML-KEM-768 + X25519 with a blocking
  six-emoji/six-digit SAS that both people must compare out of band.
- **Quantum harvest-now-decrypt-later:** hybrid X25519 + ML-KEM-768 and a
  continuous PQ double ratchet with periodic re-encapsulation.
- **Silent traffic deletion:** the ratchet tolerates the one- or two-cell
  reordering of the local scheduler, but a cell removed from the ordered stream
  is detected within eight cells and closes the tunnel.
- **Traffic analysis of message timing/size:** isochronous 4096-byte CBR cells
  with CHAFF during silence, three metronome gears, skipped (never burst)
  missed ticks, and a decoy room whose peer is local.
- **Single mailbox failure:** quorum rendezvous over three blind mailboxes;
  Shamir 2-of-3 tolerates one dead or Byzantine share.
- **USB exfiltration / dead-man token removal:** every session captures a
  non-empty USB baseline before it starts. The bus is polled every 15 ms, and
  insertion, removal or enumeration failure raises the panic wipe directly.
  On Linux every sysfs device entry is read strictly, so a device that cannot
  be probed is an enumeration failure rather than an unchanged bus. Sessions
  are refused when no baseline can be captured unless `--no-usb-guard` is
  given explicitly.

### What it does **not** protect against

- A compromised firmware, bootloader, kernel, hypervisor or rootkit.
- OS hibernation/swap files, crash dumps outside the process, or physical RAM
  freezing / DMA attacks.
- **The terminal itself:** your terminal emulator, `tmux`/`screen`, an SSH
  client or a session recorder may keep the conversation in their own
  scrollback or logs. `/clear` and the panic wipe ask the terminal to drop its
  scrollback; they cannot erase what another program already copied. Std/Tokio
  stdin buffers (8 KiB) are not zeroized.
- A malicious peripheral present **before** the USB baseline is captured, or
  any USB event when `--no-usb-guard` is used.
- On non-Linux platforms the USB guard uses `nusb`'s native enumeration and
  cannot prove per-device completeness; strict fail-closed sysfs validation is
  currently Linux-only.
- A compromised build toolchain, dependency supply chain, or signed release
  key.
- Tor-level attacks (global adversary, traffic confirmation, malicious relays).
- Mailbox availability attacks: an attacker can exhaust a mailbox's global
  request budget or slot capacity (writes cost a 20-bit PoW); the rendezvous
  then fails closed and must be retried.
- A compromised peer endpoint or a user who confirms a wrong SAS.
- The CDR guest uses the Rust `std` shim for pure-Rust decoders, but has **zero
  Wasm imports** and no WASI access. The `wasmi` engine/module is immutable and
  shared; the sandbox state (`Store` + `Instance` + memory) is fresh per file.
- Live Tor integration is not exercised by CI; the CI gate uses local TCP and
  the deterministic in-memory transport.
- `/dev/shm` is RAM-backed but is still a filesystem namespace; on systems
  without `/dev/shm` the Arti provider fails closed.

For extreme adversaries use **Tails, Qubes OS or Whonix**, verified boot,
hardware tokens, reproducible builds and offline signing. Do not treat this
repository as a substitute for OS-level hardening.

---

## Prebuilt binary

Every `v*` tag publishes a Cosign-signed x86_64 Linux binary on the
[releases page](https://github.com/Francy2009/PHANTOMROOM/releases). Releases
up to 3.0.5 contain the old GUI; 3.1.0 and later are terminal-only.

```bash
version=3.1.0   # pick a published tag
asset=PhantomRoom-$version-x86_64-linux
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset"
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset.sha256"
sha256sum -c "$asset.sha256"

chmod +x "$asset"
./"$asset" --help
```

The binary is a plain dynamically linked executable that needs only glibc —
no X11, Wayland or font libraries. It still requires a Linux kernel with
Landlock and Seccomp (the cage is mandatory) and `/dev/shm` for Tor mode.
Verify the signature with `cosign verify-blob --bundle "$asset.sigstore.json"
--certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/'
--certificate-oidc-issuer https://token.actions.githubusercontent.com "$asset"`.

## Reproducible releases

`.github/workflows/reproducible-release.yml` audits both dependency lockfiles
and runs formatting, Clippy, the full test suite, forbidden-dependency/unsafe
audits, a release build and Sigstore Cosign keyless signing for tagged releases.
The read-only validation job builds the binary; the privileged release job only
downloads and verifies that artifact, then signs and publishes it without
executing repository or dependency build scripts.

---

## Legal notice

This is **security research software**, provided “as is”, without warranty of
any kind. You are responsible for how you use it.

- **Legality depends on your jurisdiction.** Cryptographic software is subject
  to import/export controls, sanctions and local regulations in many
  countries. Check the law where you live and where you intend to use it
  before downloading, building, distributing or operating it.
- **Not a tool for illegal activity.** The project is designed for lawful
  privacy, research and testing. Do not use it to harass, defraud, access
  systems without authorization, or violate any applicable law.
- **No operator, no collection.** This repository does not operate relays,
  mailboxes or onion services for you; if you run them, you are the operator
  and are responsible for their compliance.
- **High-risk users** (journalists, activists, researchers, etc.) should
  consult a qualified lawyer and use a hardened operating system (Tails,
  Qubes OS, Whonix) in addition to this software.
- **No legal advice.** The maintainers are not lawyers. Nothing in this
  repository or its documentation constitutes legal advice.

## Changelog and security

- [`CHANGELOG.md`](CHANGELOG.md) — release history and known limitations.
- [`SECURITY.md`](SECURITY.md) — private vulnerability reporting and scope.
- [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) — findings and fixes of the 3.1.0 audit.

## License

This project is licensed under the **GNU Affero General Public License,
version 3 or later** (`AGPL-3.0-or-later`). The full text is in
[`LICENSE`](LICENSE).

Because the AGPL is a network-copyleft license, if you run a modified version
as a network service, you must offer the corresponding source code to the
users of that service.
