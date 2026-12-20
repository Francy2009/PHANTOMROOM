# 🧅 PHANTOMROOM

**A private room for two people that exists only while you are in it.**

🇮🇹 [Leggi in italiano](README.it.md)

PHANTOMROOM is a terminal program that lets two people talk and exchange files
over an end-to-end encrypted, post-quantum tunnel, on a local network or
through Tor. When the room closes there is nothing left to find: no history,
no logs, no files on disk.

```text
  ROOM CODE — give it to your peer over an independent channel:

    5746-powwow-engaged-hypnotism-dinghy-expulsion-deodorize-majority-precinct-landowner-prologue

  SAFETY CODE (SAS): 🦊 🦉 🦎 🐸 🐢 🦋   (fox owl lizard frog turtle butterfly)   478005

[*] both sides confirmed the SAS: the room is open
peer │ ciao, mi senti?
```

> **Status:** version 3.2.0, terminal-only. Local TCP and Tor sessions work
> end to end; tests and Clippy are green; the handshake has a machine-checked
> [formal model](formal/) and the parsers are continuously fuzzed. This is
> **security research software**, not a replacement for a hardened operating
> system. The latest audit is in [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md).

---

## Contents

1. [What it is, in plain words](#what-it-is-in-plain-words)
2. [How a conversation works](#how-a-conversation-works)
3. [Quick start](#quick-start)
4. [Commands and options](#commands-and-options)
5. [Talking through Tor](#talking-through-tor)
6. [The technology, explained like a human](#the-technology-explained-like-a-human)
7. [Architecture](#architecture)
8. [What it protects against, and what it does not](#what-it-protects-against-and-what-it-does-not)
9. [Building and testing](#building-and-testing)
10. [Prebuilt binary and releases](#prebuilt-binary-and-releases)
11. [Legal notice, security, license](#legal-notice)

---

## What it is, in plain words

Think of a room in a building that does not appear on any floor plan.

- **To get in you need a code** of ten words. Only the person who created the
  room knows it, and they tell it to you in person, on the phone, on paper.
- **Once inside, you both check a short "safety code"** of six animals and six
  digits out loud. If they match, nobody is sitting in the middle listening.
- **Everything you say is locked in a box** that even a future quantum
  computer should not be able to open, and the lock keeps changing.
- **From the outside the room always sounds the same.** It sends data at a
  steady rhythm whether you are typing, sending a photo or silent, so an
  observer cannot tell when you talk.
- **When you leave, the room disappears.** Nothing was ever written to disk.
  If something goes wrong, one keystroke destroys everything immediately, on
  both sides.

What it is **not**: a messenger with contacts, accounts or history. There is
no server that stores your messages, no chat list, no backup. Each room is
used once and thrown away.

---

## How a conversation works

```mermaid
flowchart TD
    A["Alice runs<br/><b>phantomroom host</b>"] --> B["The program prints a<br/>10-word ROOM CODE"]
    B --> C["Alice gives the code to Bob<br/>in person, by phone, on paper<br/>(never through the same computer)"]
    C --> D["Bob runs <b>phantomroom join</b><br/>and types the code (hidden)"]
    D --> E["The two programs agree on secret keys<br/>(SPAKE2 + X25519 + ML-KEM-768)"]
    E --> F["Both screens show a SAFETY CODE<br/>6 animals + 6 digits"]
    F --> G{"Alice and Bob compare it<br/>out loud. Same on both?"}
    G -- "yes: both type /confirm" --> H["🔓 The room is open<br/>chat and files"]
    G -- "no: /reject" --> X["Someone is in the middle.<br/>Leave immediately."]
    H --> I["/quit: the room closes,<br/>nothing remains"]
    H --> P["/panic or Ctrl+C:<br/>everything wiped on both sides"]
```

Two rules matter more than any cryptography:

1. **Give the room code through a different channel** than the computer you
   are using (voice, paper, in person).
2. **Compare the safety code out loud.** Never type `/confirm` because "it is
   probably fine". If the animals or digits differ, someone is intercepting
   the connection.

---

## Quick start

### 1. Build

You need Rust 1.92 or newer on Linux. No graphics libraries are required.

```bash
rustup target add wasm32-unknown-unknown
cargo build --release -p phantom-app
# the program is now at target/release/phantomroom
```

Or download a signed binary: see [Prebuilt binary](#prebuilt-binary-and-releases).

### 2. Check your machine

```bash
phantomroom doctor
```

`doctor` tests, in a throw-away child process, what this computer can really
enforce: whether the kernel cage blocks file writes, program launches and
unlisted syscalls, whether keys can be locked in RAM, whether swap or
`/dev/shm` could leak Tor state, whether the USB dead-man switch can work and
whether your terminal could keep a copy of the screen. Each line is `ok`,
`warn` or `FAIL` with a plain explanation; the exit code is 0 only when the
machine is ready.

### 3. Open a room (local network)

On the first computer:

```bash
phantomroom host --listen 0.0.0.0:9000
```

```text
  ROOM CODE — give it to your peer over an independent channel:

    5746-powwow-engaged-hypnotism-dinghy-expulsion-deodorize-majority-precinct-landowner-prologue

  Anyone who sees it can join or decrypt the rendezvous. Do not paste it
  into a chat, e-mail or terminal multiplexer log. /clear wipes the screen.

[*] type /help for commands; Ctrl+C is the panic wipe
[*] listening on 0.0.0.0:9000
```

### 4. Join it

On the second computer (replace the address with the host's):

```bash
phantomroom join --connect 192.168.1.20:9000
```

```text
Room code (input hidden):
[*] connecting to 192.168.1.20:9000
[*] TCP connection with 192.168.1.20:9000
```

The code is typed while the screen hides it, so it never ends up in the shell
history or in the list of running processes.

### 5. Compare the safety code

Both screens now show the same line:

```text
  SAFETY CODE (SAS): 🦊 🦉 🦎 🐸 🐢 🦋   (fox owl lizard frog turtle butterfly)   478005

  Compare it with your peer by voice or in person — NOT through this chat.
  Type /confirm only if every emoji and digit matches, /reject otherwise.
```

Read it to each other. If it matches, both type `/confirm`:

```text
/confirm
[*] confirmed; waiting for the peer
[*] both sides confirmed the SAS: the room is open
```

### 6. Talk and send files

```text
ciao, mi senti?
peer │ forte e chiaro
/send /home/alice/map.png
[*] sending map.png (PNG 800x600, 91234 bytes)
/quit
[*] leaving the room
```

Everything the other person writes starts with `peer │`, so they can never
fake a line that looks like it came from the program.

> **Local TCP mode is not anonymous:** the other side sees your IP address.
> For anonymity use [Tor mode](#talking-through-tor).

---

## Commands and options

### Starting the program

| Command | What it does |
| --- | --- |
| `phantomroom host [--listen ADDR]` | Create a room on the local network (default `127.0.0.1:9000`) |
| `phantomroom join [--connect ADDR]` | Join a local room; asks for the room code |
| `phantomroom tor-host --mailbox H:P` ×3 | Create a room reachable only through Tor |
| `phantomroom tor-join` | Join a Tor room; asks for the `PHANTOM1` join bundle |
| `phantomroom decoy` | Open a fake room with a local fake peer: realistic traffic, nothing leaves the machine |
| `phantomroom doctor` | Check what this machine can protect (cage, locked memory, swap, USB, terminal) |
| `phantomroom --help` / `--version` | Help and version |

| Option | Meaning |
| --- | --- |
| `--gear stealth\|balanced\|burst` | Speed of the constant-rate tunnel (default `balanced`, see below) |
| `--require-locked-secrets` | Refuse to start unless keys can be locked in RAM (never swapped) |
| `--no-usb-guard` | Run without the USB dead-man switch (**not recommended**) |
| `--code CODE` / `--join BUNDLE` | Pass the secret as an argument. **Insecure**: visible in `ps` and shell history |

Unknown or mistyped options are rejected: a typo in a safety flag never
silently turns a protection off.

### Inside the room

| You type | What happens |
| --- | --- |
| `any text` | Send a chat message (only after both sides confirmed) |
| `//text` | Send a message that starts with `/` |
| `/confirm` | The safety code matches |
| `/reject` | The safety code does **not** match: leave immediately |
| `/send PATH` | Clean the file in a sandbox and send it (text, PNG, JPEG, WebP, up to 8 MiB) |
| `/files` | List sent and received files (received ones stay encrypted in RAM) |
| `/show ID` | Print a received text file (images are never displayed) |
| `/drop ID` | Destroy a received file |
| `/gear NAME` | Change speed: `stealth`, `balanced`, `burst` |
| `/status` | Show the session state |
| `/clear` | Wipe the screen **and** the terminal's scrollback |
| `/panic` or **Ctrl+C** | Destroy everything, tell the peer to do the same, exit |
| `/quit` or **Ctrl+D** | Leave the room normally |

Closing the terminal or losing the SSH connection (SIGHUP, SIGTERM) also
triggers the panic wipe.

### The three gears

The tunnel always sends exactly the same amount of data per second, whatever
you do. You only choose how fast that constant stream is:

| Gear | Constant rate | Cells per second | An 8 MiB photo takes | When to use |
| --- | --- | --- | --- | --- |
| `stealth` | 16 KiB/s | 4 | ≈ 9 minutes | Text only, minimal footprint |
| `balanced` | 128 KiB/s | 32 | ≈ 65 seconds | Default |
| `burst` | 512 KiB/s | 128 | ≈ 16 seconds | Sending files |

Changing gear is visible to an observer (the rhythm changes), but what you
send at a given gear is not.

---

## Talking through Tor

In Tor mode neither person learns the other's IP address and there is no
direct connection. The host's computer becomes a hidden `.onion` service that
only the joiner can even find.

The difficulty is: how does the joiner learn the secret `.onion` address
without a server that could betray it? PHANTOMROOM uses three small "mailbox"
relays that only ever see encrypted fragments.

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice (tor-host)
    participant M as 3 blind mailboxes
    participant B as Bob (tor-join)

    A->>A: start a hidden .onion service<br/>(only the room code unlocks it)
    A-->>B: JOIN BUNDLE given out of band<br/>(room code + 3 mailbox addresses)
    A->>M: SPAKE2 message (+ proof of work)
    B->>M: SPAKE2 message (+ proof of work)
    M-->>A: Bob's message
    M-->>B: Alice's message
    Note over A,B: both now share a key that only<br/>someone with the room code can compute
    A->>M: .onion address cut into 3 encrypted pieces<br/>(one per mailbox, any 2 rebuild it)
    M-->>B: at least 2 of the 3 pieces
    B->>B: rebuild the .onion address
    B->>A: connect through Tor
    Note over A,B: same handshake, safety code<br/>and chat as local mode
```

Running it:

```bash
# Three RAM-only mailboxes (ideally run by three different people or servers)
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7001 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7002 phantom-mailboxd &
PHANTOM_MAILBOX_LISTEN=127.0.0.1:7003 phantom-mailboxd &

# Alice
phantomroom tor-host --mailbox 127.0.0.1:7001 --mailbox 127.0.0.1:7002 --mailbox 127.0.0.1:7003

# Bob (asks for the PHANTOM1 bundle, input hidden)
phantomroom tor-join
```

Things worth knowing:

- **The mailboxes learn nothing useful.** They store opaque bytes for at most
  120 seconds, in RAM, and every write costs a small proof of work so they
  cannot be flooded cheaply. Nobody can overwrite or delete a slot.
- **One mailbox can be down or lying** and the rendezvous still works: any
  two of the three pieces rebuild the address, and wrong pieces are rejected.
- **There is a time window.** After printing the bundle the host waits about
  100 seconds for the joiner. If it expires, start again.
- Tor mode needs Linux with `/dev/shm`: Tor's working state is kept in RAM.
  On other systems it refuses to start instead of writing to disk.
- A mailbox listening on a public address must set
  `PHANTOM_MAILBOX_POW_ENDPOINT` to the exact `HOST:PORT` clients use.

---

## The technology, explained like a human

Every piece below has two parts: **the idea** in everyday words, and **under
the hood** for those who want the technical names.

### 🔑 The room code

**The idea.** Ten words like `5746-powwow-engaged-hypnotism-…`. Guessing it is
like guessing a 39-digit number: it is not going to happen. The last word is a
check word, so a typo is caught immediately instead of failing mysteriously.

**Under the hood.** A slot number (1–9999) plus nine words from the 7776-word
EFF list give ≈ 129.6 bits of entropy. The tenth word is a BLAKE3 checksum.
Two independent keys are derived from the code with BLAKE3's KDF: a public
tag to find the right mailbox slot, and a secret that never leaves the machine.

### 🤝 Proving you know the code without saying it (SPAKE2)

**The idea.** Imagine proving to someone that you know a password without ever
saying it, in a way that an eavesdropper who records everything learns
nothing, not even enough to try guesses at home. That is what a PAKE
(password-authenticated key exchange) does.

**Under the hood.** SPAKE2 over Ed25519. An attacker who intercepts the
exchange gets at most one online guess per attempt, and with 129 bits of code
that is useless.

### 🔒🔒 Two locks instead of one (hybrid post-quantum)

**The idea.** Today's encryption could be broken by a large quantum computer
in the future. Someone could record your conversation now and decrypt it in
fifteen years ("harvest now, decrypt later"). So every key is protected by
**two different locks**: a classic one that is well proven today, and a new
one designed to resist quantum computers. An attacker has to break both.

**Under the hood.** X25519 (classic elliptic curve) combined with ML-KEM-768
(the NIST post-quantum standard, FIPS 203). The whole handshake transcript is
authenticated with a BLAKE3 MAC keyed by the SPAKE2 result, so nothing can be
swapped along the way.

### 🦊 The safety code (SAS)

**The idea.** If someone sits in the middle and pretends to be Bob to Alice
and Alice to Bob, the two screens will show **different** animals and digits.
Reading them to each other takes ten seconds and defeats the attack, however
clever it is.

**Under the hood.** A Short Authentication String of 6 emoji (from a set of
16) and 6 digits, derived from the handshake transcript. Chat and files are
blocked until both sides confirm it.

### 🔁 Locks that keep changing (the ratchet)

**The idea.** Even if someone stole the key in use right now, they could read
only a short stretch of conversation: not what came before, and not what
comes after. The key changes all the time, and every old key is destroyed.

**Under the hood.** A post-quantum double ratchet. Every cell uses a fresh key
from a hash chain, and every 256 cells or 60 seconds (whichever comes first:
about every 8 seconds at the default gear) the two sides run a new
X25519 + ML-KEM-768 exchange inside the tunnel. Since 3.1.0 the ratchet also
notices if an attacker **deletes** cells from the stream: it tolerates the
small reordering the network can cause, but a missing cell is detected within
eight cells and the tunnel closes.

### 🚂 The train that always leaves full (constant-rate traffic)

**The idea.** Even when nobody can read your messages, the *rhythm* of the
traffic can tell a lot: when you type, how long your messages are, when you
send a photo. PHANTOMROOM works like a train that leaves at a fixed interval,
always with the same number of carriages, all identical and sealed. Some
carry your words, most carry nothing. From outside you cannot tell which.

```text
  what you do:    ·   "hi"  ·   ·   ·  [ photo ............... ]  ·   ·   ·
  on the wire:    ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮   ▮
                  every ▮ = exactly 4096 bytes, same interval, always encrypted
```

**Under the hood.** An isochronous tunnel: every cell is exactly 4096 bytes
and leaves on a fixed metronome. Empty cells are encrypted padding (CHAFF). A
late tick is skipped, never caught up in a burst. The `decoy` room produces
the same pattern with a local fake peer.

```text
| nonce 24B | ciphertext 4056B | Poly1305 tag 16B |
                       |
                       +-- cell_type 1B | payload_len 2B LE | stream_id 4B LE | data/pad 4049B
```

Cell types: `0x00 CHAFF`, `0x01 SAS_CONFIRM`, `0x02 CHAT_MSG`,
`0x03 RATCHET_KEM_INIT`, `0x04 RATCHET_KEM_RESP`, `0x10 FILE_OFFER`,
`0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`, `0x13 FILE_CHUNK`,
`0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

### 🧼 Files go through quarantine (CDR)

**The idea.** A photo can carry much more than pixels: the GPS position where
it was taken, the phone model, the date, hidden comments. A malicious file can
also be crafted to attack the program that opens it. So PHANTOMROOM never
trusts a file: it opens it inside a sealed box with no doors, extracts **only
the pixels or the plain text**, and builds a brand-new clean file from them.
It is like retyping a letter instead of forwarding the original envelope.

```mermaid
flowchart LR
    F["photo.jpg<br/>(pixels + GPS + camera + comments)"] --> S
    subgraph S ["Sealed sandbox (Wasm interpreter)"]
        direction TB
        D["decode"] --> K["keep only pixels<br/>or plain text"]
    end
    S --> N["brand-new PNG<br/>(pixels only)"]
    N --> T["encrypted tunnel"]
    T --> V["the peer's sandbox<br/>checks it again"]
    V --> R["encrypted RAM vault<br/>(never on disk)"]
```

This happens **twice**: on your side before sending, so your metadata never
leaves your computer, and on the peer's side when receiving, so a hostile
file never reaches their program directly. Text files lose terminal escape
codes and invisible Unicode tricks.

**Under the hood.** Content Disarm and Reconstruction inside a `wasmi`
interpreter (no JIT, no executable memory) with **zero imports**: the guest
cannot touch files, network, clock or environment. Each file gets a fresh
instance with a 64 MiB memory cap and a fuel limit, so a "decompression bomb"
is stopped in under 200 ms, and its memory is wiped afterwards. Received
files live only in the `RamVault`, encrypted with XChaCha20-Poly1305 under a
master key that rotates every 30 seconds.

### 🧱 Locking itself in (kernel cage)

**The idea.** Before the session starts, the program asks the Linux kernel to
take away its own abilities: it can no longer create files, start other
programs, load drivers, debug other processes or change the system. If an
attacker ever found a bug in PHANTOMROOM, they would end up in a room with no
doors.

**Under the hood.** Landlock removes every writable path (only Tor mode keeps
`/dev/shm`). On Linux 6.7+ it also limits TCP: a local host may only listen on
its own port, a joiner may only connect to the host's port, the decoy room may
do neither, and Tor mode may only connect out. On Linux 6.12+ it also cuts
off abstract Unix sockets and signals to other processes. Seccomp then works
as an **allowlist**: only the roughly 140 syscalls the program actually needs
are permitted (anything else fails with `ENOSYS`), `prctl` and `ioctl` are
restricted to harmless operations (no `TIOCSTI` keystroke injection), and a
denylist on top makes `execve`, process creation, `ptrace`, mounts, module
loading, `userfaultfd` and `io_uring` fail with `EPERM` even if the allowlist
were ever widened. Core dumps and debugger attachment are disabled. Keys live in `memfd_secret` or
`mlock`ed memory with guard pages, so they are never swapped to disk, and are
zeroized after use. Only one crate (`phantom-mem`) contains `unsafe` code;
every other crate forbids it.

### 🔌 The dead-man switch (USB tripwire)

**The idea.** Plug a USB key in before starting. If anyone pulls it out, or
plugs anything else in (a fake keyboard, a storage stick), the room is
destroyed instantly. Walk away from the computer with the key in your pocket
and the room dies behind you.

**Under the hood.** The USB bus is snapshotted when the session starts and
polled every 15 ms. Any insertion, removal or enumeration error triggers the
panic wipe. Without a USB bus the session refuses to start unless you pass
`--no-usb-guard`.

### 💥 The panic button

**The idea.** One keystroke and everything is gone, on both computers.

```mermaid
flowchart LR
    T["Ctrl+C · /panic<br/>terminal closed · USB change<br/>peer's panic"] --> W["wipe the encrypted vault<br/>and all keys"]
    W --> N["send PANIC_WIPE to the peer<br/>(their room is destroyed too)"]
    N --> C["clear screen<br/>and scrollback"]
    C --> X["the process aborts<br/>immediately"]
```

---

## Architecture

The project is split into small crates, each with a single job. Arrows mean
"uses".

```mermaid
flowchart TD
    APP["<b>phantom-app</b><br/>terminal program: commands,<br/>safety code, chat, files, panic"]
    NET["<b>phantom-net</b><br/>constant-rate tunnel, Tor (Arti),<br/>quorum rendezvous, file transfer, decoy"]
    CRYPTO["<b>phantom-crypto</b><br/>room code, SPAKE2, X25519 + ML-KEM-768,<br/>safety code, PQ ratchet, Shamir, PoW"]
    CDR["<b>phantom-wasm-cdr</b><br/>sealed sandbox that cleans<br/>images and text"]
    TRIP["<b>phantom-tripwire</b><br/>USB dead-man switch,<br/>clipboard scrubbing"]
    MAIL["<b>phantom-mailboxd</b><br/>blind RAM-only mailbox<br/>(runs as a separate server)"]
    MEM["<b>phantom-mem</b><br/>locked memory, encrypted RAM vault,<br/>Landlock + Seccomp cage<br/><i>the only crate with unsafe code</i>"]

    APP --> NET
    APP --> CRYPTO
    APP --> CDR
    APP --> TRIP
    APP --> MEM
    NET --> CRYPTO
    NET --> CDR
    NET --> MAIL
    NET --> MEM
    CDR --> MEM
    MAIL --> CRYPTO
```

What happens when the program starts, in order:

```mermaid
flowchart LR
    P["parse arguments<br/>(strict)"] --> H["process hardening<br/>(no core dumps, no debugger)"]
    H --> L["check that keys can<br/>be locked in RAM"]
    L --> K["enter the kernel cage<br/>(Landlock + Seccomp)"]
    K --> S["read the secret<br/>(hidden input)"]
    S --> R["start the network<br/>and the session"]
```

The cage is entered **before** any network code runs, so nothing that talks
to the outside world ever runs with full privileges.

### Security rules enforced in code and CI

- `#![forbid(unsafe_code)]` in every crate except `phantom-mem`.
- No GUI toolkit, window system, renderer or JIT: `iced`, `winit`, `wgpu`,
  `wry`, `tauri`, `webkit2gtk`, `cranelift`, `wasmtime` and similar are
  rejected by CI if they ever enter the dependency tree.
- No application writes to disk: no temp files, logs, SQLite or Tor cache.
- Every byte the peer controls (chat, file names, text files) is stripped of
  ANSI/OSC/CSI escapes, control characters, carriage returns and bidi/zero-width
  characters before it reaches your terminal, and carries the `peer │` prefix.
- Every secret is zeroized after use. Room codes and bundles are read from
  standard input straight into locked memory, never into a normal buffer.
- The handshake is checked by a [ProVerif model](formal/) in CI; twelve
  [fuzz targets](fuzz/) attack every parser weekly; property tests hammer
  the ratchet with random reordering, loss, bit flips and replays.
- A [real Tor session](tests/chutney/) runs weekly over a private Tor test
  network built with Chutney.
- `cargo audit` runs on both lockfiles in CI; the few advisories that cannot
  be fixed upstream are listed with a written justification in
  [`SECURITY.md`](SECURITY.md).

---

## What it protects against, and what it does not

Honesty matters more than marketing. Here is the real scope.

### ✅ It protects against

| Threat | How |
| --- | --- |
| Someone examining the disk afterwards | Nothing is ever written: no files, logs, history, Tor cache. The panic wipe also clears the terminal scrollback |
| Someone in the middle of the connection | SPAKE2 + hybrid handshake + safety code compared out loud |
| Recording today, decrypting with a quantum computer later | X25519 + ML-KEM-768 and a continuously re-keyed post-quantum ratchet |
| An attacker silently deleting messages | The ratchet detects a missing cell within eight cells and closes the tunnel |
| Traffic analysis (when and how much you talk) | Constant-rate 4096-byte cells, chaff, fixed gears, decoy rooms |
| Metadata in photos (GPS, camera, date) | Images rebuilt from pixels on both sides; the original never leaves your machine |
| Malicious files | Opened only in a sealed Wasm sandbox with memory and time limits |
| Fake lines and terminal tricks | Escape codes and invisible characters removed, fixed `peer │` prefix |
| Secrets leaking via `ps` or shell history | Room codes and bundles are typed with hidden input |
| One mailbox being down or malicious | Any 2 of 3 mailboxes are enough; bad pieces are rejected |
| Someone grabbing the computer or plugging in a USB device | The USB dead-man switch triggers the panic wipe |
| A bug in PHANTOMROOM being exploited | The kernel cage leaves an attacker no files to write and no programs to start |

### ❌ It does not protect against

- **A compromised computer:** malicious firmware, kernel, hypervisor, rootkit
  or keylogger sees everything you see.
- **Your terminal and its tools:** your terminal emulator, `tmux`/`screen`,
  an SSH client or a session recorder may keep their own copy of the screen.
  `/clear` asks the terminal to forget, but cannot erase what another program
  already copied. Secrets are read from standard input into locked memory,
  but the kernel's own terminal line buffer is outside the program's reach.
- **The operating system's memory handling:** hibernation, swap, crash dumps
  outside the process, physical RAM freezing or DMA attacks.
- **A peer you should not trust**, or a safety code confirmed without
  actually comparing it.
- **Powerful Tor adversaries** able to watch large parts of the network.
- **Mailbox denial of service:** an attacker can exhaust a mailbox's capacity;
  the rendezvous then fails safely and must be retried.
- **USB devices present before the session starts**, or any USB event when
  `--no-usb-guard` is used. Strict USB checks are Linux-only.
- **A compromised build toolchain or dependency supply chain.**
- **Local TCP mode is not anonymous:** the peer sees your IP address.

For extreme threats use **Tails, Qubes OS or Whonix**, verified boot and
hardware tokens alongside this software.

---

## Building and testing

Requires Rust 1.92 or newer. No system GUI libraries.

```bash
# Toolchain
rustup target add wasm32-unknown-unknown
rustup component add clippy rustfmt

# Check, test, lint
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

# Fuzzing (nightly + cargo-fuzz), formal model (ProVerif 2.05), live Tor test
cargo +nightly fuzz run ratchet_cell --fuzz-dir fuzz
formal/check.sh
CHUTNEY_PATH=/path/to/chutney tests/chutney/run.sh

# Terminal program and mailbox relay
cargo build --release -p phantom-app -p phantom-mailboxd
# target/release/phantomroom
# target/release/phantom-mailboxd
```

The sandbox guest (`wasm-guests/cdr-guest`) is compiled and embedded
automatically by `crates/phantom-wasm-cdr/build.rs`. It has **zero Wasm
imports**: no WASI, files, network, clock or environment.

### What the tests cover

| Crate | Tests | Covers |
| --- | --- | --- |
| `phantom-mem` | 21 unit + subprocess | secret memory tiers, vault rotation and quota, Landlock fs/net, Seccomp allowlist, cage probe, locked stdin reader |
| `phantom-crypto` | 22 unit + 3 integration + 6 property | SPAKE2, Shamir, ML-KEM handshake, safety code, ratchet reordering, deleted-cell detection, old-chain retirement; random conversations, losses, bit flips, replays |
| `phantom-wasm-cdr` | 4 unit + 8 integration | memory wiping, host limits, EXIF removal, ANSI/bidi text, decompression bomb < 200 ms |
| `phantom-mailboxd` | 8 unit + 2 integration | proof-of-work binding, TTL, request budget, wire protocol v2 |
| `phantom-net` | 14 unit + 7 integration | quorum chaos, constant 4096-byte cells, file transfer, decoy session, TCP (live Tor test is manual) |
| `phantom-tripwire` | 17 unit | fail-closed USB baseline, panic event, clipboard scrubbing |
| `phantom-app` | 20 unit + 5 integration | strict CLI parsing, `doctor`, escape stripping, safety-code rendering, PNG metadata stripping, real TCP session |

On top of the unit tests:

| Tool | Where | What |
| --- | --- | --- |
| cargo-fuzz (libFuzzer) | [`fuzz/`](fuzz/) | 12 targets: ratchet and tunnel cells, mailbox protocol, room codes, join bundles, Shamir, chat sanitiser, CDR, CLI, terminal input |
| ProVerif | [`formal/`](formal/) | secrecy, authentication, forward secrecy, hybrid PQ security and offline-guessing resistance of the handshake |
| Chutney | [`tests/chutney/`](tests/chutney/) | a full `tor-host`/`tor-join` session over a private Tor network |

Against the real Tor network, on a Linux host with network access:
`cargo test -p phantom-net --test step9 -- --ignored`.

---

## Prebuilt binary and releases

Every `v*` tag publishes Cosign-signed Linux binaries on the
[releases page](https://github.com/Francy2009/PHANTOMROOM/releases). Releases
up to 3.0.5 contain the old GUI; 3.1.0 and later are terminal-only.

| Asset (from 3.2.0) | For |
| --- | --- |
| `PhantomRoom-VERSION-x86_64-linux` | x86_64, glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, Fedora…) |
| `PhantomRoom-VERSION-x86_64-linux-musl` | x86_64, fully static: runs on any distribution, including Alpine and Tails |
| `PhantomRoom-VERSION-aarch64-linux` | 64-bit ARM: Raspberry Pi OS 64-bit, ARM servers and laptops |

```bash
version=3.2.0   # pick a published tag
asset=PhantomRoom-$version-x86_64-linux-musl   # or -x86_64-linux, -aarch64-linux
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset"
curl -LO "https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version/$asset.sha256"
sha256sum -c "$asset.sha256"

chmod +x "$asset"
./"$asset" --help
```

The binaries need no X11, Wayland, font or SQLite libraries (the musl one
needs nothing at all), a Linux kernel with Landlock and Seccomp (the cage is
mandatory) and `/dev/shm` for Tor mode. Run `phantomroom doctor` first. Verify the signature with:

```bash
cosign verify-blob --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$asset"
```

`.github/workflows/reproducible-release.yml` audits both dependency lockfiles
and runs formatting, Clippy, the full test suite, forbidden-dependency and
`unsafe` audits, three release builds (checking that the musl one is really
static) and keyless Sigstore signing. The privileged
release job only downloads and verifies the artifact built by the read-only
job, then signs and publishes it without running any build script.

---

## Legal notice

This is **security research software**, provided "as is", without warranty of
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
- [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) — findings and fixes of the 3.1.0 audit,
  with the 3.2.0 follow-up.
- [`formal/`](formal/) — the ProVerif model of the handshake and what it proves.

## License

This project is licensed under the **GNU Affero General Public License,
version 3 or later** (`AGPL-3.0-or-later`). The full text is in
[`LICENSE`](LICENSE).

Because the AGPL is a network-copyleft license, if you run a modified version
as a network service, you must offer the corresponding source code to the
users of that service.
