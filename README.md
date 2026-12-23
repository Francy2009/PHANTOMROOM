# 🧅 PHANTOMROOM

**Conversations between two people, in the terminal, only through Tor, that
leave nothing on the disk.**

> [!WARNING]
> **Read this first.**
>
> - **As is, without any warranty.** As far as the law allows, nobody answers for
>   what this program does or fails to do: sections 15, 16 and 17 of the
>   [licence](LICENSE).
> - **No professional has audited its security.** Only its author has reviewed
>   and tested it, with the help of an artificial intelligence. That finds
>   mistakes. It does not prove that none are left.
> - **It is a scientific project**, made to study and to experiment. Do not trust
>   it with anything that would put somebody in danger if it came out.
> - **Its authors are against any illegal use.** This says what we think. It is
>   not a condition: it takes nothing away from the rights that the licence gives.
>   The law sets the limits, and whoever uses the program answers for it.
>
> *In italiano:* il programma è fornito **così com'è, senza alcuna garanzia**.
> **Nessun professionista ne ha controllato la sicurezza.** È un **progetto
> scientifico**: non affidargli niente che, se venisse fuori, metterebbe in
> pericolo qualcuno. **Siamo contrari a ogni uso illegale.** È una dichiarazione,
> non una condizione in più della licenza.

The program is called `phantom` and speaks Italian. There are no accounts, no
servers and no addresses to exchange: one person reads a code to the other. Both
people need the same version.

## What you need

- **Linux 6.2 or newer, on an x86-64 processor**, with Landlock enabled (the file
  `/sys/kernel/security/lsm` names it). Ubuntu 24.04, Debian 13 and what came
  after them have such a kernel. Ubuntu 22.04 has one only if it uses the HWE
  kernel, Debian 12 does not. On anything older the program refuses to start: it
  never runs without its cage. There is no version for Windows or macOS.
- **A USB bus that the system can see.** Each conversation is guarded by a watch
  on the USB devices, and does not start without it. Many virtual machines and
  containers have no bus.
- **Rust 1.92 or newer and a C compiler** to build it. The tests and the releases
  use Rust 1.99.1.

## Quick start

```bash
git clone https://github.com/Francy2009/PHANTOMROOM
cd PHANTOMROOM
rustup target add wasm32-unknown-unknown
scripts/build-release.sh
./target/release/phantom
```

`./target/release/phantom --demo` opens a practice room with a simulated person
and without network. `--help` lists the options.

1. **Vai online** (go online). Tor starts in RAM and you get a code: a number and
   ten words, in two parts. Read part 1 aloud and send part 2 in another way (a
   message, a note). The code works for one connection and expires after 15
   minutes.
2. **Connettiti** (connect). The other person types the code. Spaces, capitals and
   dashes do not matter, Tab completes a word, and typing mistakes are found. The
   app works out your address from the words and finds you on Tor by itself.
3. **Verifica** (verify). Both screens show six words and six digits. Read them to
   each other, on the telephone or in person: press `S` if they are the same, `N`
   if they differ, because then somebody is in the middle.
4. **Chat.** Type and press Enter. `/file <path>` sends a file (Tab completes the
   path), `/apri <n>` shows a received one, `Esc` closes the room, `F12` wipes
   everything and quits. Files are read from your personal folder, `/tmp`,
   connected disks and the folder where you started the app; never hidden files or
   folders, which hold keys and passwords.

Every message and file you send has a tick: `✓` it is on its way, `✓✓` it has
appeared in the other person's app (for a file: checked and stored), `✗` it did
not arrive, or for a file no confirmation came in time: the app says which. `✓✓`
does not mean that it was read. The confirmation takes the place of a noise cell,
so nothing changes for whoever watches the traffic. It is the other app that
sends it: one modified on purpose can lie about what it received, but cannot
confirm something you did not send. Messages are numbered: if one went missing,
the app would say so and stop confirming.

## What else it does

- **Confirmation under duress.** On the verification page press `C` instead of
  `S`. Your screen behaves as with `S`, but the other person is warned that you
  are being forced. During the chat, `/ok` sends the same signal. The keys are not
  listed on the screen, so agree on them beforehand. Someone watching your
  keyboard, or who has read this page, can still notice.
- **Rotating verification** (`/verifica`). Three words, derived from the keys in
  use at that moment, change during the conversation. Compare the same turn aloud
  now and then.
- **Fingerprint of the conversation** (`/impronta`). Six words, worked out when you
  ask, that cover every message and file in order. They match once both sides have
  received everything (the sent and received counts of one side are the other's,
  swapped). If the app says that the confirmation of a file was lost, they may
  differ without anybody having touched anything.
- **Who else may see the screen.** The home page lists what could see or record the
  terminal: tracers, `LD_PRELOAD`, `script` or `asciinema`, tmux and screen, SSH,
  X11, screen recorders, remote desktops. An empty list means "nothing found":
  malware with administrator rights, hardware keyloggers and cameras are invisible
  to it.
- **Hiding that you use Tor** (`--ponti FILE`). Put bridge lines from
  <https://bridges.torproject.org> in a file, one per line, and install `lyrebird`,
  `obfs4proxy` or `snowflake-client` (`--trasporto PROGRAM` sets the path). If the
  bridges do not start, phantom refuses to run instead of using Tor directly. The
  transport is a separate program outside the kernel cage, and a censor who knows
  the address of the bridge can still recognise it.
- **Constant background noise** (`--rumore`). The app exchanges constant traffic with
  itself through Tor, and fills what a real conversation leaves empty. This costs
  about 1.4 GB per day in each direction, plus what Tor adds. It reduces, but does
  not eliminate, what the timing of your traffic reveals. What you *receive* follows
  the other person's speed: for it to match as well, they must use `--rumore` too.
  The noise hides when a conversation starts only if it was already there: wait
  until the header says `● rumore` before you go online or connect.
- **Several paths** (`--percorsi`). Every encrypted cell is split 2-of-3 over three
  Tor circuits. A single circuit carries only random bytes, one of the three may
  fail without losing anything, and a circuit that alters data is identified and
  closed. Traffic triples. It does not hide the shape of the traffic any better, and
  all three circuits still enter Tor through the same relay. Details, measurements
  and limits: [`docs/MULTIPATH.md`](docs/MULTIPATH.md) (in Italian).

---

## What it protects, and what it does not

### What it is made to protect

- **What you write, from whoever is in between.** Every conversation starts with
  X25519 together with ML-KEM-768, so that who records it today cannot read it one
  day with a quantum computer. The keys are renewed every 256 cells or 60 seconds.
  The room code authenticates the exchange, and the six words and six digits show
  whether somebody who knows the code sits in the middle. The connection to the
  first Tor relay asks for the same two kinds of keys.
- **The code, if only half of it is stolen.** Whoever sees only part 1 still has to
  guess 64.6 bits, whoever sees only part 2 has 52. Each attempt takes 64 MiB of
  memory and about a tenth of a second (Argon2id), and it is useless once the code
  has been used or has expired.
- **When you write and how much.** Cells are always 4096 bytes long and leave at a
  fixed rhythm, full or empty: 16, 128 or 512 KiB per second (`/velocita`).
- **The disk.** The app writes no files, logs, history or Tor data on it. What Tor
  needs is in `/dev/shm`, which is in RAM, and is removed at the end.
- **The RAM, afterwards.** Whether it ends in the normal way, with `F12`, after an
  internal error that it notices or because the terminal was closed, the program
  writes zeros over all its memory before giving it back. The keys of the room are
  forgotten as soon as they are no longer needed.
- **The computer, from a file or from the other person.** Received files are opened
  only in a sandbox (WebAssembly, interpreted, with limits on memory and time).
  Pictures are rebuilt from their pixels, which leaves out EXIF, GPS and everything
  else. Text loses the characters that give orders to the terminal or turn its
  direction around. If a bug let somebody run their own code inside phantom all the
  same, the kernel (Landlock and seccomp) would still refuse to write on the disk,
  to read hidden files or anything outside the places listed under *Chat*, to start
  programs, to type commands into the terminal, to signal other programs, to talk to
  local services (session bus, SSH agent, Docker), to use anything but outgoing TCP,
  and to turn data into code. With `--ponti` it can only reach the ports of the
  bridges.
- **You, if somebody unplugs the key.** Plugging in or removing any USB device during a
  conversation wipes everything and closes. The bus is looked at every 15
  milliseconds, and a device that cannot be read counts as a change.

### What it does **not** protect

- **From the other person.** They can photograph, copy or publish what you send, and a
  modified app can do so without showing it.
- **On a computer that is already compromised:** firmware, kernel, hypervisor,
  malware with administrator rights, a hardware keylogger, a malicious USB device
  that was there before. Nor from whoever freezes the RAM or reads it over DMA.
- **If the words are not compared,** or are compared through the chat itself, or
  somebody presses `S` without listening.
- **From whoever watches a large part of Tor**, or both ends of it, and compares the
  times; nor from malicious relays that manage to do the same. Your provider sees that
  you use Tor unless you use `--ponti`.
- **From an unlucky choice of the first relay.** Nothing is kept on the disk, so each
  start chooses new ones, while Tor Browser keeps the same ones for months. Over many
  starts it becomes more likely that one of them belongs to somebody hostile, who then
  sees your address and the times of your traffic, not the contents. With `--ponti`
  the first relay is always the bridge that you chose.
- **What the terminal keeps.** It is another program: it draws what you read, may use the
  graphics card, and may keep a history of its own. What you select and copy goes
  through it and through the clipboard of the system. The app never touches the
  clipboard.
- **The RAM, while the program is open.** Received files are kept encrypted there. On
  Linux 6.5 or newer their key is in memory that not even a debugger can read
  (`memfd_secret`). The keys of the conversation, what is on the screen, the last things
  typed and the last text pasted are in ordinary memory until something takes their place
  or the program ends. If the system stops the program at once (`kill -9`, no memory left,
  an access to memory that is not its own), that memory stays as it is, and the Tor data
  stays in `/dev/shm` until the computer is turned off. That data says which relays were
  used. It holds no messages and no keys.
- **A swap area on the disk.** When the system runs short of memory it may copy there what
  is in RAM, messages included, and it stays there after the program has closed. The
  home page says when this can happen, and `--require-locked-secrets` then refuses to
  start. One of these should prevent it:
  - `sudo swapoff -a` before starting the program (until the next reboot);
  - `sudo setcap cap_ipc_lock=ep phantom`, once: the program then locks everything it
    uses in RAM;
  - `systemd-run --user --scope -p MemorySwapMax=0 ./phantom`.
- **Whoever takes over the program all the same** reads the conversation in progress and
  the files that you could send, sees which programs are running, and draws what they
  like on the screen. Without `--ponti` they can connect to any address, including
  programs that listen on this computer, because a Tor relay may have any address and any
  port. The limit on the ports needs Linux 6.7 or newer.
- **The program that you did not build.** Neither a compromised compiler or library, nor a
  stolen account of the project, is something that it can notice.

For serious dangers use **Tails, Qubes OS or Whonix**, and tools that professionals have
examined.

### Known limits

- **The automatic tests never use the public Tor network**, only a private one of fifteen
  nodes. A single test, to be started by hand, uses the public one
  (`tor_onion_service_roundtrip`).
- A connection that is really lost, for example when you change Wi-Fi network, ends the
  conversation. A stop of the network that then goes on does not.
- The panic of one person closes the other side too, at any moment.
- Suspending the computer may make the USB devices appear again, and so wipe everything.
- While the program runs, the computer cannot hibernate, if it has Linux 6.5 or newer.
- Received pictures can be neither seen nor saved: the app shows only their size. Received
  text can be read.
- A photo of more than about 4 megapixels is refused (2 for a progressive JPEG). Its
  orientation, which is in the EXIF data, is lost. The name of the file is sent.
- A file can be up to 8 MiB. In one conversation you can receive at most 32, and about
  32 MiB in all. If both people offer one in the same instant, both are told that the other
  is busy.
- A program for the bridges that stops is noticed only because the connection is lost.
- With `--rumore`, Tor remembers in RAM the addresses that it has visited until the program
  ends. Without it, until the end of the conversation.

---

## How it works

**A code and nothing else.** The address of the onion service comes from the room code:
Argon2id with 64 MiB, then a BLAKE3 key derivation with a context of its own. The service
runs in the restricted mode of Tor, with a client key that comes from the code as well. The
joiner works out the same address and the same key from the words. Knowing the address is not
enough to find the service, and the handshake that follows is keyed by another secret, derived
separately from the same code. The code has about 129 bits, so nobody can guess it from what
the service publishes.

```text
+------------------------------------ phantom-app ------------------------------------+
|  terminal: home -> code -> verify (compare the words) -> chat        panic wipe     |
+-----------------------------------------+-------------------------------------------+
                                          |
+-----------------------------------------v-------------------------------------------+
|  phantom-net     Tor (Arti, in RAM), constant rhythm, 1 or 3 paths, files, bridges   |
+----------+-----------------------------+-------------------------------+------------+
           |                             |                               |
  phantom-crypto                 phantom-wasm-cdr                phantom-tripwire
  code, Argon2id                 sandbox (wasmi) that            watch on the USB
  X25519 + ML-KEM-768            rebuilds PNG, JPEG,             devices
  ratchet, Shamir 2-of-3         WebP and text
           |                             |                               |
+----------v-----------------------------v-------------------------------v------------+
|  phantom-mem     protected memory, vault, wiping, Landlock and seccomp cage          |
+-------------------------------------------------------------------------------------+
```

`phantom-text`, used by the app and inside the sandbox, decides what a terminal may show
of a text written by somebody else.

A cell is always 4096 bytes:

```text
| nonce 24 | encrypted 4056 | Poly1305 tag 16 |
                   |
                   +-- type 1 | length 2 | number of the message or file 4 | data or zeros 4049
```

Types: `0x00 CHAFF` (noise), `0x01 SAS_CONFIRM`, `0x02 CHAT_MSG`,
`0x03 RATCHET_KEM_INIT`, `0x04 RATCHET_KEM_RESP`, `0x05 CHAT_RECEIPT` (every message up to
this number was shown), `0x10 FILE_OFFER`, `0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`,
`0x13 FILE_CHUNK`, `0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

Rules that hold in the whole code, checked at every push:

- `unsafe` code only in `phantom-mem`, which is also the only crate that calls the system
  directly.
- No writes on the disk in the application, no graphical toolkit, no WebView, no
  just-in-time compiler.
- Files are parsed only by a new instance of the sandbox each time: no imports (no files, no
  network, no clock), 64 MiB of memory at most, a budget of instructions, and 128 MiB at most
  for what goes in and out.

The protocol is the project's own. It is made of known parts, but nobody else has examined
how they are put together, and the formal model in `formal/` proves nothing yet.

---

## Build and tests

`scripts/build-release.sh` builds `target/release/phantom` as it is released. The same program
comes out of `cargo build --locked --release -p phantom-app`, but with the names of the folders
of your computer inside, and so perhaps with yours: do not give that one to others. `--locked`
keeps the libraries at the versions that were tested. Newer ones may not even compile.

```bash
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Every push is checked by [`ci.yml`](.github/workflows/ci.yml): the tests, fuzzing of
everything that arrives from outside, keys and words computed again by an independent Python
program, memory checks on the `unsafe` code, and once a week real conversations over a private
Tor network. [`TESTING.md`](TESTING.md) says which attack each test stands for and how to run
everything on your own computer.

## Prebuilt program

A tag `v*` puts a program for x86-64 Linux on the
[releases page](https://github.com/Francy2009/PHANTOMROOM/releases). **The releases up to
v3.0.4 contain an older program**, with a graphical interface and other ways to connect. It is
not supported any more, and none of what is written here is about it.

A release made while the repository is public is signed with Cosign. The signature writes the
names of the account and of the repository, and the commit, in a public register for ever, so
those made while it is private have only the checksum, and no `.sigstore.json` file: leave out
that download and `cosign`.

With the number of the release in place of `X.Y.Z`, and Cosign 3 or newer:

```bash
version=X.Y.Z
asset=phantom-$version-x86_64-linux
base=https://github.com/Francy2009/PHANTOMROOM/releases/download/v$version
curl -LO "$base/$asset" -LO "$base/$asset.sha256" -LO "$base/$asset.sigstore.json"
sha256sum -c "$asset.sha256"
cosign verify-blob \
  --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$asset"
chmod +x "$asset"
./"$asset"
```

The checksum finds only a damaged download. The signature says that this repository built the
program. It needs glibc 2.35 or newer and libgcc, which every distribution based on glibc has.

The release workflow repeats the checks on the tagged commit in a job that cannot write to the
repository. Another job, which runs none of the code, publishes the result, after signing it if
the repository is public.

---

## Legal notice

This is not legal advice, and its authors are not lawyers.

- **No warranty.** The program is provided as is. The exclusions of warranty and liability are
  those of the licence (sections 15 to 17), and hold as far as the law of your country allows.
- **Against illegal use.** The project exists for research and for lawful privacy. Its authors
  do not approve of using it to harass, defraud, break into systems or break any other law. As
  said above, this adds no condition to the licence.
- **Encryption is regulated.** Some countries limit the use, import or export of cryptography.
  Look at the rules where you live, and where you want to use or distribute it.
- **Nobody runs anything for you.** The project has no servers, relays or accounts, and collects
  nothing. The onion service of a conversation runs on your computer.
- **Tor.** This product is not endorsed or sponsored by, or affiliated with, the
  [Tor Project](https://www.torproject.org). Tor is a trademark of The Tor Project; all rights
  reserved.
- **High risks.** Journalists, activists and anybody who risks a lot should ask people who do this
  for a living, and not rely on this program.

## Licence

Copyright (C) 2026 PHANTOMROOM Contributors

This program is free software: you can redistribute it and/or modify it under the terms of the GNU
Affero General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. It is distributed in the hope that it will be
useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. The text is in [`LICENSE`](LICENSE).

The program contains libraries by other people, under licences compatible with this one. Their list,
with the texts and the notices, is in [`NOTICES.txt`](crates/phantom-app/NOTICES.txt), which
`phantom --licenze` prints too. The words of the codes come from the
[long list of the Electronic Frontier Foundation](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
by Joseph Bonneau ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), with four of them
changed.

- [`CHANGELOG.md`](CHANGELOG.md): what has changed.
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability in private.
