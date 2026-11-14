# 🧅 PHANTOMROOM (APEX v3.0)

**Zero-disk · zero-GPU · zero-JIT · zero-WebView ephemeral communication bunker.**

PHANTOMROOM is a Rust workspace for ephemeral, post-quantum rendezvous and
communication. It is designed for a hostile endpoint: no history on disk, no
GPU/WebView pixel leakage, no JIT, strict CDR for received files, and a kernel
cage that removes file-write and process-creation primitives after boot.

> **Status:** Steps 0–7 implemented. Tests and Clippy are green.
> This is a security research artifact, not a replacement for a hardened OS.

---

## Architecture

```text
+---------------------------- phantom-app (iced / tiny-skia CPU) ----------------------------+
|  BootView -> ScrambledPairingView -> SasVerifyView (blocking) -> BunkerWorkspaceView      |
|  focus-locked preview | scrambled keypad | CBR indicator | USB toggle | panic wipe         |
+---------------------------------------------+----------------------------------------------+
                                              |
+---------------------------------------------v----------------------------------------------+
| phantom-net: Arti (RAM) | Quorum Rendezvous 2-of-3 | Isochronous 4096B CBR | Decoy Loop   |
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
  (no JIT, no executable Wasm pages, 500M fuel, 64 MiB linear-memory cap).
- No application writes to disk: no temp files, logs, SQLite or Tor cache on
  disk. Arti state/cache is placed in `/dev/shm` (RAM-backed) with an
  ephemeral keystore.
- Every secret is zeroized; previews are focus-locked and wiped on
  `Unfocused`/minimise.

---

## Build

```bash
# Toolchain
rustup target add wasm32-unknown-unknown
rustup component add clippy rustfmt

# Workspace
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# CDR guest (embedded by the host build script)
cargo build \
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
phantom-mem        9 tests   secret tiers, vault rotation/quota, Landlock/Seccomp
phantom-crypto    11 unit + 3 integration   SPAKE2, Shamir, ML-KEM handshake, SAS,
                                            1000-cell PQ ratchet with re-keying
phantom-wasm-cdr   3 integration   PNG EXIF removal, ANSI/bidi text, CDR bomb <200ms
phantom-mailboxd   3 unit          PoW, TTL/LRU, wire protocol
phantom-net        2 + 3 integration   quorum chaos, CBR 4096B invariance,
                                        file CDR+vault, decoy session
phantom-tripwire   5 unit          nusb graceful, USB diff <5ms, clipboard scrub
phantom-app        3 unit          focus-lock wipe, scrambled keypad, panic wipe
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
- **Shoulder-surfing / MITM pairing:** SPAKE2 + ML-KEM-768 + X25519 with a
  six-emoji/six-digit SAS.
- **Quantum harvest-now-decrypt-later:** hybrid X25519 + ML-KEM-768 and a
  continuous PQ double ratchet with periodic re-encapsulation.
- **Traffic analysis of message timing/size:** isochronous 4096-byte CBR cells
  with CHAFF during silence, three metronome gears, and a decoy peer.
- **Single/dual mailbox failure:** quorum rendezvous over three blind
  mailboxes; Shamir 2-of-3 tolerates one dead or Byzantine share.
- **USB exfiltration / dead-man token removal:** 15 ms USB bus diff raises an
  atomic panic trigger.
- **Clipboard history leakage:** ephemeral copy with OS history exclusion and
  automatic scrub after 20 s.
- **Screenshots on Windows:** `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
  is applied to the window handle through `phantom-mem`.

### What it does **not** protect against

- A compromised firmware, bootloader, kernel, hypervisor or rootkit.
- OS hibernation/swap files, crash dumps outside the process, or physical RAM
  freezing / DMA attacks.
- A malicious peripheral present **before** the USB baseline is captured.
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
- Live Tor integration is compiled but not exercised in CI; tests use the
  deterministic in-memory transport.
- `/dev/shm` is RAM-backed but is still a filesystem namespace; on systems
  without `/dev/shm` the Arti provider fails closed.

For extreme adversaries use **Tails, Qubes OS or Whonix**, verified boot,
hardware tokens, reproducible builds and offline signing. Do not treat this
repository as a substitute for OS-level hardening.

---

## Current GUI demo scope

The `iced` binary is a **local demonstration shell** of the secure workflow:

- room-code generation/parsing, scrambled keypad, blocking SAS gate;
- local chat transcript (RAM only);
- drag-and-drop file → CDR (`wasmi`) → `RamVault` → focus-locked preview;
- panic wipe (`PANIC WIPE` / `Ctrl+Shift+Backspace`);
- metronome-gear selection and USB-tripwire toggle state.

The GUI does **not yet** establish a live peer session: `tunnel_sender` is not
connected to a `QuorumRendezvous` / `IsochronousTunnel`, chat is local, the USB
guard loop is not spawned by the UI, and Arti bootstrap is used only as a
readiness probe. Those transport, crypto, file-transfer and decoy components
are implemented and tested at library level (see `phantom-net` tests).

On non-Linux hosts the real Arti provider fails closed because there is no
guaranteed RAM-backed `/dev/shm`; the GUI still runs in local demo mode.

---

## Reproducible releases

`.github/workflows/reproducible-release.yml` runs formatting, Clippy, the full
test suite, forbidden-dependency/unsafe audits, a release build and Sigstore
Cosign keyless signing for tagged releases.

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

## License

This project is licensed under the **GNU Affero General Public License,
version 3 or later** (`AGPL-3.0-or-later`). The full text is in
[`LICENSE`](LICENSE).

Because the AGPL is a network-copyleft license, if you run a modified version
as a network service, you must offer the corresponding source code to the
users of that service.
