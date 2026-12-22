# 🧅 PHANTOMROOM (APEX v3.0)

**Zero-disk · zero-GPU · zero-JIT · zero-WebView ephemeral communication bunker.**

PHANTOMROOM is a Rust workspace for ephemeral, post-quantum rendezvous and
communication. It is designed for a hostile endpoint: no history on disk, no
GPU/WebView pixel leakage, no JIT, strict CDR for received files, and a kernel
cage that removes file-write and process-creation primitives after boot.

> **Status:** Steps 0–7 plus real peer sessions (Phase A: local TCP, Phase B:
> Tor onion service + quorum rendezvous). Tests and Clippy are green.
> This is a security research artifact, not a replacement for a hardened OS.

## Quick start — `phantom` (terminal app)

The simplest way to use PHANTOMROOM is the full-screen terminal app. It is
Tor-only and needs no IP addresses, mailboxes or join strings:

```bash
cargo build --release -p phantom-app
./target/release/phantom
```

1. **Vai online** — Tor boots in RAM and you get a code: a number plus ten
   words, shown in two parts. Dictate part 1 and send part 2 over a different
   channel: each part alone leaves at least 64 bits unknown. The code works
   for one connection and expires after 15 minutes.
2. **Connettiti** — the other person types the code (spaces, case and
   dashes do not matter; Tab completes a word, typos are caught by the
   checksum). The app derives your onion address from the words and finds
   you on Tor by itself.
3. **Verifica** — a pairing request appears on both screens with six words
   and six digits. Read them to each other (phone, in person): `S` if they
   match, `N` if they differ (someone is in the middle).
4. **Chat** — type and press Enter. `/file <path>` sends a file (Tab
   completes the path), `/apri <n>` shows a received file, `Esc` closes the
   room, `F12` is the panic wipe.

### Security features of the terminal app

- **Confirmation under duress.** On the verification page press `C` instead of
  `S`. Your screen behaves as with `S`, but the other person is warned that
  you are being forced. During the chat, `/ok` sends the same signal. The keys
  are not listed on screen, so agree on them beforehand. Someone watching your
  keyboard, or who has read this page, can still notice.
- **Rotating verification** (`/verifica`). Three words derived from the current
  ratchet key change during the conversation. Compare the same turn aloud now
  and then.
- **Conversation fingerprint** (`/impronta`). Four words that cover every
  message and file, in order. They match once both sides have received
  everything (one side's sent/received counts are the other's swapped).
- **Observer detection.** The home page lists what could see or record the
  terminal: tracers, `LD_PRELOAD`, `script`/`asciinema`, tmux/screen, SSH, X11,
  screen recorders, remote desktops. An empty list means "nothing detected":
  root-level malware, hardware keyloggers and cameras are invisible to it.
- **Hide that you use Tor** (`--ponti FILE`). Put bridge lines from
  <https://bridges.torproject.org> in a file, one per line, and install
  `lyrebird`, `obfs4proxy` or `snowflake-client` (`--trasporto PROGRAM` sets
  the path). If the bridges do not start, PHANTOM refuses to run instead of
  using Tor directly. The transport is a separate program outside the kernel
  cage, and a censor who knows the bridge address can still recognise it.
- **Constant background noise** (`--rumore`). The app exchanges constant-rate
  traffic with itself through Tor, and stops only while a real conversation
  provides the same rate. This costs about 1.4 GB per day in each direction,
  plus Tor overhead. It reduces, but does not eliminate, what the timing of
  your traffic reveals. What you *receive* follows the other person's speed:
  for it to match as well, they must use `--rumore` too.
- **Several paths** (`--percorsi`). Every encrypted cell is split 2-of-3 over
  three Tor circuits. A single circuit carries only random bytes, one of the
  three may fail without losing anything, and a circuit that alters data is
  identified and closed. Traffic triples. It does not hide the traffic pattern
  any better, and all three circuits still enter Tor through the same guard.
  Details, measurements and limits: [`docs/MULTIPATH.md`](docs/MULTIPATH.md)
  (Italian).

How the code-only rendezvous works: the host's onion-service identity key is
derived from the room code (`RoomCode::stretch`: Argon2id with 64 MiB, then a
BLAKE3 KDF with its own context) and the service runs in Tor restricted-discovery mode with
the code-derived client-auth key. The joiner computes the same `.onion`
address and client-auth key from the words. Knowing the address alone is not
enough to fetch the descriptor, and the tunnel handshake is still keyed by the
independent PAKE secret and gated by the SAS. The code keeps ~129 bits of
entropy, so guessing it offline against published descriptors is infeasible.

`phantom --demo` opens a practice room whose peer runs inside the process (no
network), to try the interface. `phantom --help` lists the options.

---

## Architecture

```text
+---------------------------- phantom-app (iced / tiny-skia CPU) ----------------------------+
|  Boot -> Home (create/join) -> Room -> Verify (blocking SAS) -> Chat                      |
|  one primary action per screen | focus-locked preview | mandatory USB guard | panic wipe       |
+---------------------------------------------+----------------------------------------------+
                                              |
+---------------------------------------------v----------------------------------------------+
| phantom-net: Arti (RAM) | Rendezvous 2-of-3 | Isochronous 4096B CBR | 3 paths | Decoy Loop |
+------+------------------+----------------------+----------------------+-------------------+
       |                  |                      |                      |
 phantom-crypto     phantom-mailboxd      phantom-wasm-cdr       phantom-tripwire
 SPAKE2 / PoW       RAM relay             wasmi CDR guest        USB diff / clipboard
 Shamir 2-of-3      10k slots / 2KB       PNG/JPEG/WebP          PanicTrigger / scrub
 ML-KEM-768         TTL 120s              text ANSI/bidi         dead-man switch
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
- No `wgpu`, `wry`, `tauri`, `webkit2gtk`, `cranelift` or `wasmtime`.
- GUI uses `iced` with the `tiny-skia` software renderer (CPU only).
- Received files are parsed only inside a fresh `wasmi` interpreter instance
  (no JIT, no executable Wasm pages, 500M fuel). The guest is linked with a fixed
  initial and maximum 64 MiB linear memory; a separate 128 MiB per-run logical-byte CDR buffer
  working set covers host/guest wire copies and the output payload. Neither
  number is a process RSS limit. All accessible guest linear memory is wiped
  before instance teardown.
- No application writes to disk: no temp files, logs, SQLite or Tor cache on
  disk. Arti state/cache is placed in `/dev/shm` (RAM-backed) with an
  ephemeral keystore.
- Every secret is zeroized; previews are focus-locked and wiped on
  `Unfocused`/minimise.

---

## Build

Requires Rust 1.92 or newer.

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

# GUI binary
cargo build --release -p phantom-app
# target/release/phantomroom
```

The CDR host build script (`crates/phantom-wasm-cdr/build.rs`) compiles and
embeds `wasm-guests/cdr-guest` automatically. The guest module has **zero Wasm
imports** (no WASI, filesystem, network, clock or environment access).

---

## Tests

```text
phantom-mem        13 tests   secret tiers, vault rotation/quota, Landlock/Seccomp
phantom-crypto    20 unit + 3 integration   SPAKE2, Shamir, ML-KEM handshake, SAS,
                                             1000-cell PQ ratchet with re-keying
phantom-wasm-cdr   4 unit + 5 + 3 integration   memory wiping, host limits,
                                                PNG EXIF removal, ANSI/bidi text,
                                                CDR bomb <200ms
phantom-mailboxd   8 unit          PoW binding, TTL, request budget, wire protocol v2
phantom-net        14 unit + 3 + 3 + 1 integration   quorum chaos, CBR 4096B invariance,
                                                   file CDR+vault, decoy session,
                                                   TCP transport (onion test ignored)
phantom-tripwire   17 unit          fail-closed USB baseline, direct panic event,
                                         clipboard scrub generations
phantom-app        18 unit + 5 integration
                                          flow, focus-lock, panic, real TCP session
                                          (handshake/chat/file/panic), Tor parsing
```

---

## Threat model (honest scope)

### What it protects against

- **Disk forensics after shutdown:** the app creates no files, logs, history,
  SQLite databases or Tor cache on disk.
- **Casual RAM inspection of idle UI:** vault blobs are XChaCha20-Poly1305
  encrypted; plaintext exists only in short-lived checkout/preview buffers.
- **Metadata leaks in received files:** PNG/JPEG/WebP are reconstructed from
  pixels; EXIF/GPS/XMP/ICC/comments are discarded.
- **Terminal/text injection:** ANSI/OSC/CSI and Unicode bidi overrides are
  removed from documents.
- **MITM pairing:** SPAKE2 + ML-KEM-768 + X25519 with a blocking
  six-emoji/six-digit SAS that both people must compare out of band.
- **Quantum harvest-now-decrypt-later:** hybrid X25519 + ML-KEM-768 and a
  continuous PQ double ratchet with periodic re-encapsulation.
- **Traffic analysis of message timing/size:** isochronous 4096-byte CBR cells
  with CHAFF during silence, three metronome gears, skipped (never burst)
  missed ticks, and a decoy room whose peer is local.
- **Single/dual mailbox failure:** quorum rendezvous over three blind
  mailboxes; Shamir 2-of-3 tolerates one dead or Byzantine share.
- **USB exfiltration / dead-man token removal:** every session captures a
  non-empty USB baseline before it starts. The bus is polled every 15 ms, and
  insertion, removal or enumeration failure raises the atomic panic trigger.
  On Linux every sysfs device entry is read strictly, so a device that cannot
  be probed is an enumeration failure rather than an unchanged bus.
  A direct event subscription wakes the panic path without waiting for the
  250 ms UI heartbeat. Sessions are blocked if a baseline cannot be captured.
- **Screenshots on Windows:** `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
  is applied to the window handle through `phantom-mem`. WER heap collection is
  disabled and plaintext secret mappings are excluded from WER reports; vault
  ciphertext is not registered per allocation, avoiding WER's registry limit.
  Independently configured OS crash dumps are not covered.

### What it does **not** protect against

- A compromised firmware, bootloader, kernel, hypervisor or rootkit.
- OS hibernation/swap files, crash dumps outside the process, or physical RAM
  freezing / DMA attacks.
- A malicious peripheral present **before** the USB baseline is captured.
- On non-Linux platforms the USB guard uses `nusb`'s native enumeration and
  cannot prove per-device completeness; strict fail-closed sysfs validation is
  currently Linux-only.
- Clipboard history exclusion and native clipboard ownership are not
  implemented. The scrubber only requests a clear after 20 seconds and avoids
  letting an older scrub timer clear a newer copy made through the same handle;
  an OS clipboard manager may retain sensitive text, and another application's
  later clipboard content may be cleared by a backend without ownership
  detection.
- A compromised build toolchain, dependency supply chain, or signed release
  key.
- Tor-level attacks (global adversary, traffic confirmation, malicious relays).
- A compromised peer endpoint or a user who confirms a wrong SAS.
- Image previews are intentionally not uploaded to a GPU; the UI shows text
  and image dimensions while keeping the RGBA buffer in CPU RAM. The renderer
  does not receive the full pixel buffer.
- The CDR guest uses the Rust `std` shim for pure-Rust decoders, but has **zero
  Wasm imports** and no WASI access. The `wasmi` engine/module is immutable and
  shared; the sandbox state (`Store` + `Instance` + memory) is fresh per file.
- Live Tor integration is not exercised by CI; the CI gate uses local TCP and
  the deterministic in-memory transport. The ignored `tor_onion_service_roundtrip`
  test validates the onion service manually on Linux with network access.
- `/dev/shm` is RAM-backed but is still a filesystem namespace; on systems
  without `/dev/shm` the Arti provider fails closed.

For extreme adversaries use **Tails, Qubes OS or Whonix**, verified boot,
hardware tokens, reproducible builds and offline signing. Do not treat this
repository as a substitute for OS-level hardening.

---

## Prebuilt binary

Every `v*` tag publishes a Cosign-signed x86_64 Linux binary on the
[releases page](https://github.com/Francy2009/PHANTOMROOM/releases):

```bash
asset=PhantomRoom-3.0.5-x86_64-linux
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v3.0.5/$asset"
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v3.0.5/$asset.sha256"
sha256sum -c "$asset.sha256"

chmod +x "$asset"
./"$asset" --help
./"$asset"                    # GUI
./"$asset" --mailboxd         # blind mailbox relay only
```

The binary is a plain dynamically linked executable (glibc, X11/Wayland and
font libraries must be installed) — no AppImage wrapper, no sandbox escape
hatch. It still requires a Linux kernel with `/dev/shm` for real Tor mode.
Verify the signature with `cosign verify-blob --bundle "$asset.sigstore.json"
--certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/'
--certificate-oidc-issuer https://token.actions.githubusercontent.com "$asset"`.

## Running a real session

### Phase A — local TCP (no Tor)

Open two terminals / two app instances:

```bash
# Host: generates a room code and listens
cargo run --release -p phantom-app -- --listen 127.0.0.1:9000

# Joiner: paste the code shown by the host
cargo run --release -p phantom-app -- --connect 127.0.0.1:9000 --code "1234-word-word-word-word-word"
```

You can also start the host/joiner from the **Local TCP session** section of the
pairing screen. Both peers perform the real X25519 + ML-KEM-768 handshake, show
the same six-emoji/six-digit SAS, and enter the workspace only after both
confirm. Chat, file transfer (CDR + BLAKE3 + `RamVault`), gear changes and
`PANIC_WIPE` travel over the isochronous 4096-byte tunnel. The USB tripwire is
local: a detected bus change triggers the local panic path, which sends
`PANIC_WIPE` to the peer.

### Phase B — real Tor tunnel

The tunnel is a real Arti onion service; the quorum rendezvous can use three
local `phantom-mailboxd` instances (or `.onion` mailboxes, routed through Arti).

```bash
# Three RAM-only blind mailboxes
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7001 target/release/phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7002 target/release/phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7003 target/release/phantom-mailboxd &

# Host: launches the tunnel onion service, publishes it via the quorum,
# and displays a join string in the pairing screen.
target/release/phantomroom --tor-host \
  --mailbox 127.0.0.1:7001 \
  --mailbox 127.0.0.1:7002 \
  --mailbox 127.0.0.1:7003

# Joiner: paste the host join string (PHANTOM1|...)
target/release/phantomroom --tor-join --join 'PHANTOM1|...'
```

The join string contains the room code and the three distinct mailbox endpoints.
The host must stay online while the joiner reconstructs the descriptor from at
least two mailbox shares and connects to the onion service. The handshake,
SAS, chat, files and panic cells are identical to Phase A.

The mailbox uses wire protocol v2. Writes require proof-of-work bound to the
operation, slot tag, advertised endpoint and complete payload. Slots cannot be
overwritten or remotely deleted, and active slots are never evicted to make
room. A non-loopback listener must set `PHANTOM_MAILBOX_POW_ENDPOINT` to the
exact `HOST:PORT` (or `[IPv6]:PORT`) clients use; loopback listeners derive it
from the bound socket automatically. Requests are limited globally and per
connection, and oversized responses are rejected by clients before allocation.

**Platform note:** the real Arti provider needs Linux `/dev/shm` for its
RAM-backed state/cache. On Windows and macOS it fails closed instead of
writing Tor state to disk; the GUI still runs in local Phase A mode. Live Tor
is not exercised by CI; `cargo test -p phantom-net --test step9 -- --ignored`
runs the onion-service round-trip manually on a Linux host with network access.

## Reproducible releases

`.github/workflows/reproducible-release.yml` audits both dependency lockfiles
and runs formatting, Clippy, the full test suite, forbidden-dependency/unsafe
audits, a release build and Sigstore Cosign keyless signing for tagged releases.
The read-only validation job builds the binary; the privileged release job only
downloads and verifies that artifact, then signs and publishes it without
executing repository or dependency build scripts.

Verify a release artifact:

```bash
cosign verify-blob \
  --bundle phantomroom.sigstore.json \
  --certificate-identity-regexp 'https://github.com/.*/PHANTOMROOM/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  target/release/phantomroom
```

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

## License

This project is licensed under the **GNU Affero General Public License,
version 3 or later** (`AGPL-3.0-or-later`). The full text is in
[`LICENSE`](LICENSE).

Because the AGPL is a network-copyleft license, if you run a modified version
as a network service, you must offer the corresponding source code to the
users of that service.
