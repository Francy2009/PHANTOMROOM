# 🧅 PHANTOMROOM (APEX v3.0)

**Zero-disk · zero-GPU · zero-JIT · zero-WebView ephemeral communication bunker.**

PHANTOMROOM is a Rust workspace for ephemeral, post-quantum rendezvous and
communication. It is designed for a hostile endpoint: no history on disk, no
GPU/WebView pixel leakage, no JIT, strict CDR for received files, and a kernel
cage that leaves the program, after boot, only what a conversation needs.

> **Status:** one program, `phantom`, which runs in the terminal and talks only
> through Tor. This is a security research artifact, not a replacement for a
> hardened OS.

## Quick start — `phantom` (terminal app)

PHANTOMROOM is a full-screen terminal app. It works only through Tor and needs
no IP addresses, servers or accounts:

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
   room, `F12` is the panic wipe. Files are read from your personal folder,
   `/tmp`, connected disks and the folder where you started the app; never hidden
   files or folders, which hold keys and passwords.

Every message and file you send has a tick: `✓` it is on its way, `✓✓` it has
appeared in the other person's app (for a file: checked and stored), `✗` it did
not arrive, or for a file no confirmation came in time: the app says which.
`✓✓` does not mean that it was read. The confirmation takes the
place of a noise cell, so nothing changes for whoever watches the traffic. It
is the other app that sends it: one modified on purpose can lie about what it
received, but cannot confirm something you did not send. Messages are
numbered: if one went missing, the app would say so and stop confirming.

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
  for it to match as well, they must use `--rumore` too. The noise hides when a
  conversation starts only if it was already there: wait until the header says
  `● rumore` before you go online or connect.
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
+---------------------------- phantom-app (ratatui, in the terminal) ------------------------+
|  Home (go online / connect) -> Code -> Verify (blocking SAS) -> Chat                       |
|  one action per screen | focus-locked preview | mandatory USB guard | panic wipe           |
+---------------------------------------------+----------------------------------------------+
                                              |
+---------------------------------------------v----------------------------------------------+
| phantom-net: Arti (RAM) | code-derived onion | Isochronous 4096B CBR | 3 paths | Decoy Loop|
+------+-----------------------------------------+----------------------+-------------------+
       |                                         |                      |
 phantom-crypto                           phantom-wasm-cdr       phantom-tripwire
 room codes / Argon2id                    wasmi CDR guest        USB diff / clipboard
 Shamir 2-of-3                            PNG/JPEG/WebP          PanicTrigger / scrub
 ML-KEM-768 + X25519                      text ANSI/bidi         dead-man switch
 PQ Double Ratchet                        fuel + 64MB cap
       |                                         |                      |
+------v-----------------------------------------v----------------------v-------------------+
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
`0x03 RATCHET_KEM_INIT`, `0x04 RATCHET_KEM_RESP`, `0x05 CHAT_RECEIPT`
(every message up to this number was shown, u64 LE), `0x10 FILE_OFFER`,
`0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`, `0x13 FILE_CHUNK`,
`0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

---

## Security invariants

- `#![forbid(unsafe_code)]` in every crate except `phantom-mem`.
- `phantom-mem` is the only crate allowed to issue OS syscalls and is the only
  crate containing `unsafe`.
- No `wgpu`, `wry`, `tauri`, `webkit2gtk`, `cranelift` or `wasmtime`.
- No graphical toolkit: the program writes text to the terminal and nothing
  else.
- Received files are parsed only inside a fresh `wasmi` interpreter instance
  (no JIT, no executable Wasm pages, 500M fuel). The guest is linked with a fixed
  initial and maximum 64 MiB linear memory; a separate 128 MiB per-run logical-byte CDR buffer
  working set covers host/guest wire copies and the output payload. Neither
  number is a process RSS limit. All accessible guest linear memory is wiped
  before instance teardown.
- No application writes to disk: no temp files, logs, SQLite or Tor cache on
  disk. Arti state/cache is placed in `/dev/shm` (RAM-backed) with an
  ephemeral keystore.
- Every secret is zeroized; previews are focus-locked and wiped when the
  terminal loses the focus.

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

# The program
cargo build --release -p phantom-app
# target/release/phantom
```

The CDR host build script (`crates/phantom-wasm-cdr/build.rs`) compiles and
embeds `wasm-guests/cdr-guest` automatically. The guest module has **zero Wasm
imports** (no WASI, filesystem, network, clock or environment access).

---

## Tests

```bash
cargo test --workspace
```

Every push is checked by [`ci.yml`](.github/workflows/ci.yml): the test suite,
fuzzing of everything that arrives from outside, known-answer vectors computed
again by an independent Python program, memory checks on the `unsafe` code, and
once a week real conversations over a private Tor network.
[`TESTING.md`](TESTING.md) says which attack each test stands for and how to run
everything on your own machine.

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
- **MITM pairing:** a key derived from the room code (Argon2id) authenticates an
  ML-KEM-768 + X25519 exchange, followed by a blocking
  six-emoji/six-digit SAS that both people must compare out of band.
- **Quantum harvest-now-decrypt-later:** hybrid X25519 + ML-KEM-768 and a
  continuous PQ double ratchet with periodic re-encapsulation.
- **Traffic analysis of message timing/size:** isochronous 4096-byte CBR cells
  with CHAFF during silence, three metronome gears, skipped (never burst)
  missed ticks, and a decoy room whose peer is local.
- **A program taken over from outside:** if a bug let somebody run their own code
  inside PHANTOM, the kernel (Landlock and Seccomp, on Linux) would still refuse
  to write to disk, read hidden files or anything outside the places listed above
  under *Chat*, start programs, type commands into the terminal, signal other
  programs, talk to local services (session bus, SSH agent, Docker), use anything
  but outgoing TCP, or turn data into code.
  With `--ponti` it can only reach the ports of the bridges.
- **USB exfiltration / dead-man token removal:** every session captures a
  non-empty USB baseline before it starts. The bus is polled every 15 ms, and
  insertion, removal or enumeration failure raises the atomic panic trigger.
  On Linux every sysfs device entry is read strictly, so a device that cannot
  be probed is an enumeration failure rather than an unchanged bus.
  A direct event subscription wakes the panic path without waiting for the
  next redraw. Sessions are blocked if a baseline cannot be captured.

### What it does **not** protect against

- A compromised firmware, bootloader, kernel, hypervisor or rootkit.
- Crash dumps made outside the process, or physical RAM freezing / DMA attacks.
- A swap area on the disk. When the system runs short of memory, or hibernates,
  it may copy there what is in RAM, messages and keys included, and it stays
  there after the program has closed. The home page says when this can happen,
  and `--require-locked-secrets` then refuses to start. One of these prevents it:
  - `sudo swapoff -a` before starting the program (until the next reboot);
  - `sudo setcap cap_ipc_lock=ep phantom`, once: the program then locks
    everything it uses in RAM. Hibernation needs Linux 6.5 or newer, which
    refuses it while the program is running;
  - `systemd-run --user --scope -p MemorySwapMax=0 ./phantom`, with the same
    condition on hibernation.
- Whoever takes over the program all the same reads the conversation in progress
  and the files that you could send, sees which programs are running, and draws
  what they like on the screen. Without `--ponti` they can connect to any address,
  including programs that listen on this computer, because a Tor relay may have
  any address and any port. The limit on ports needs Linux 6.7 or newer.
- A malicious peripheral present **before** the USB baseline is captured.
- On non-Linux platforms the USB guard uses `nusb`'s native enumeration and
  cannot prove per-device completeness; strict fail-closed sysfs validation is
  currently Linux-only.
- The app never touches the clipboard. What you select and copy with the
  terminal is handled by the terminal and by the clipboard manager of the
  system, which may keep it.
- A compromised build toolchain, dependency supply chain, or signed release
  key.
- Tor-level attacks (global adversary, traffic confirmation, malicious relays).
- A compromised peer endpoint or a user who confirms a wrong SAS.
- The terminal emulator draws what you read: it is another program, it may use
  the GPU and keep a history of its own. Pictures are never drawn: the app shows
  only their size.
- The CDR guest uses the Rust `std` shim for pure-Rust decoders, but has **zero
  Wasm imports** and no WASI access. The `wasmi` engine/module is immutable and
  shared; the sandbox state (`Store` + `Instance` + memory) is fresh per file.
- The public Tor network is not exercised by CI, which uses a private Tor
  network once a week and in-memory transports on every push. The
  ignored `tor_onion_service_roundtrip` test validates the onion service on the
  public network, manually, on Linux.
- If the program is killed (`kill -9`) or crashes, the state of Tor, which says
  which relays were used but holds no messages and no keys, stays in `/dev/shm`
  until the computer is turned off. Leaving, `F12` and closing the window remove
  it.
- `/dev/shm` is RAM-backed but is still a filesystem namespace; on systems
  without `/dev/shm` the Arti provider fails closed.

For extreme adversaries use **Tails, Qubes OS or Whonix**, verified boot,
hardware tokens, reproducible builds and offline signing. Do not treat this
repository as a substitute for OS-level hardening.

---

## Prebuilt binary

Every `v*` tag publishes a Cosign-signed x86_64 Linux binary on the
[releases page](https://github.com/Francy2009/PHANTOMROOM/releases). **The
releases up to v3.0.4 contain the old graphical program**, which no longer
exists: until a newer one is published, build from source as above.

```bash
version=X.Y.Z
asset=phantom-$version-x86_64-linux
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset"
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset.sha256"
sha256sum -c "$asset.sha256"

chmod +x "$asset"
./"$asset"
```

The binary is a plain dynamically linked executable: it needs glibc 2.35 or
newer and libgcc, which every distribution based on glibc has, and nothing
else. The checksum only finds a damaged download; the
signature, below, says who built it.

**Platform note:** Tor needs `/dev/shm` for its RAM-backed state. Without it (on
Windows and macOS) the app refuses to go online instead of writing Tor state to
disk; only the practice room works.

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
  --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$asset"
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
- **No operator, no collection.** This repository does not operate relays
  or onion services for you; if you run them, you are the operator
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
