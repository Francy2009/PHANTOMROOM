<p align="center">
  <img src="docs/images/hero.svg" width="880" alt="PHANTOMROOM: conversations between two people, in the terminal, only through Tor. Messages and noise travel in cells of the same size, at a fixed rhythm.">
</p>

<p align="center">
  <a href="https://github.com/Francy2009/PHANTOMROOM/releases"><img src="docs/images/badges/tag.svg" alt="The latest tag"></a>
  <a href="LICENSE"><img src="docs/images/badges/licence.svg" alt="Licence: AGPL-3.0-or-later"></a>
  <a href="#build-it-yourself"><img src="docs/images/badges/rust.svg" alt="The oldest Rust that builds it"></a>
  <a href="#what-you-need"><img src="docs/images/badges/linux.svg" alt="Linux 6.2 or newer, x86-64"></a>
  <a href="#how-it-works"><img src="docs/images/badges/network.svg" alt="Network: only Tor"></a>
  <a href="SECURITY.md"><img src="docs/images/badges/audit.svg" alt="Professional audit: none"></a>
</p>

<p align="center">
  <a href="#how-to-use-it"><b>How to use it</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#how-it-is-made"><b>How it is made</b></a> ·
  <a href="#what-it-protects-and-what-it-does-not"><b>What it protects, and what not</b></a> ·
  <a href="#legal-notice"><b>Legal notice</b></a>
</p>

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

`phantomroom` is a chat for two people that lives in the terminal. One person gets a
code of a few words and reads it to the other. The two programs find each other on
Tor from those words alone: no accounts, no servers of ours, no addresses to
exchange. The app writes nothing on the disk, and at the end it wipes the
conversation from the memory.

<p align="center">
  <img src="docs/images/conversation.gif" width="860" alt="Two computers in turn. The first goes online and gets a code, the second types it, both show the same six words, then they exchange messages, a text file and a picture: a bar fills up while the picture arrives, and what has arrived has a green label. At the end F12 empties both screens.">
</p>

*A real conversation between two copies of the program, built from the code of
version 4.4.0 and recorded inside one computer. Here they use the
private Tor network of the tests instead of the public one, and a simulated USB
bus. The waits are cut. The app speaks Italian: the bar above it says in English
what is happening.*

---

## How to use it

### What you need

| What | Which |
| --- | --- |
| **System** | Linux 6.2 or newer on an x86-64 processor (Intel or AMD), with Landlock enabled (the file `/sys/kernel/security/lsm` names it). Ubuntu 24.04, Debian 13 and what came after them are fine. Ubuntu 22.04 only with the HWE kernel, Debian 12 not. `uname -rm` tells you what you have. |
| **Other systems** | There is no version for Windows, macOS or ARM. On an older Linux the program refuses to start: it never runs without its cage. |
| **USB** | A USB bus that the system can see, because each conversation is guarded by a watch on it. Many virtual machines and containers have none. |
| **The other person** | The same version of `phantomroom`, on both sides. All the versions from 4.0.0 on understand each other too. Older ones do not. |

### Get it

Open the [releases page](https://github.com/Francy2009/PHANTOMROOM/releases) and
download the program, `phantomroom-…-x86_64-linux`, and the file with the same name that
ends in `.sha256`. (Up to v4.3.0 the program was called `phantom`, and so were these files.) Then, in
the folder where they are:

```bash
sha256sum -c phantomroom-*-x86_64-linux.sha256    # it must answer OK
chmod +x phantomroom-*-x86_64-linux
./phantomroom-*-x86_64-linux --demo
```

The checksum finds only a damaged download, not a false one. **The releases up to v3.0.4
contain an older program**, with a graphical interface: it is not supported any more, and
nothing on this page is about it. You can also [build it yourself](#build-it-yourself).

### Try it alone

`--demo` opens a practice room with a simulated person and without network. Press `1`,
then `S` when the words appear. Write something, open a file with `/apri 1`, and leave with
`F12`. The simulated person answers `ack` to everything and does not take files: one that you
send ends with `✗`.

### Talk to somebody

Start the program without `--demo` on both computers.

**1. One person goes online.** Press `1`, *Vai online*. The code appears at once: a number and
ten words, in two parts. Read part 1 aloud and send part 2 in another way (a message, a
note), so that whoever intercepts one of the two does not have enough. Wait until the page says
*Sei online*: it can take some minutes. The code works for one connection, and for 15 minutes.

<p align="center"><img src="docs/images/code.png" width="640" alt="The page of the code. Part 1, to be dictated, is a number and four words. Part 2, to be sent in another way, is six words. The code expires in about 12 minutes."></p>

**2. The other person connects.** Press `2`, *Connettiti*, type the code and press Enter.
Spaces, capitals and dashes do not matter, `Tab` completes a word, and typing mistakes are found.

**3. Compare the words.** Both screens show six words and six digits. Read them to each other,
on the telephone or in person. Press `S` if they are the same. Press `N` if they differ: somebody
is in the middle. **Only this step finds an intruder who knows the code, so do not skip it**, and
do not do it through the chat that you are about to open.

<p align="center"><img src="docs/images/verify.png" width="860" alt="The verification page on the two computers. Both show the same six animals and the same six digits."></p>

**4. Write.** Type and press Enter.

<p align="center"><img src="docs/images/chat.png" width="860" alt="The conversation on computer A: messages with two ticks, a text file that was received and opened, a picture that was sent, the fingerprint of the conversation, and on the right the room with the list of the files."></p>

| Write or press | What happens |
| --- | --- |
| `/file <path>` | sends a file (`Tab` completes the path) |
| `/apri <n>` | shows file number *n* |
| `/verifica` | three words that change during the conversation: compare the same turn aloud now and then |
| `/impronta` | six words for all the messages and files so far: the same on both sides once everything has arrived |
| `/velocita lenta`, `normale`, `veloce` | the fixed rhythm: 16, 128 (at the start) or 512 KiB per second |
| `F1` | help |
| `Esc` | closes the conversation, after asking |
| `F12` or `/panico` | **wipes everything and quits at once, without asking.** It closes the other side too |

Every message and file that you send has a tick:

| Tick | What it means |
| --- | --- |
| `✓` | it is on its way |
| `✓✓` | it has appeared in the other person's app (for a file: checked and stored). It does not mean that it was read |
| `✗` | it did not arrive, or for a file no confirmation came in time: the app says which |

> [!IMPORTANT]
> Plugging in or removing **any USB device** during a conversation wipes everything and closes the
> program, like `F12`. Suspending the computer may do the same. Nothing can be brought back.

### Files, and why you do not see the pictures

You can send plain text, PDF and DOCX documents, and PNG, JPEG or WebP pictures, up to 8 MiB.
**Of what arrives only the text can be read**, with `/apri`, because everything stays in RAM: the app
never writes on the disk and does not open other programs.

| You send | What arrives, and what the other person sees |
| --- | --- |
| Plain text | all of it |
| PDF or DOCX | **only its text**, as a text file (`report.pdf` becomes `report.pdf.txt`). The layout, the pictures, the formulas and the addresses behind the links are lost. A scanned document, which is made of pictures, cannot be sent, unless the scanner added the text |
| A picture | the picture, but only its name and its size are shown |

This is what `/apri` shows for a picture:

<p align="center"><img src="docs/images/picture.png" width="800" alt="What /apri shows for a picture: its size in pixels, that it was rebuilt without metadata, and that the terminal does not show pictures."></p>

This is not a fault of your computer. A terminal draws letters, and phantomroom has no viewer. It
cannot give the picture to another program either, and there is no command to save it: the kernel refuses to
let the app write on the disk or start other programs. So for now a picture can be sent and received,
but not looked at.

What else to know about files:

- While a file arrives, a bar shows how much is missing. Then it has a green label, `NUOVO FILE`, until
  you open it, or a red one that says why it did not arrive.
- Before a picture leaves, its position, date, camera, previews and comments are taken out. The name of
  the file is sent.
- A PNG is also written again from its pixels alone, so nothing else of the old file leaves. One with few
  colours, such as a screenshot, may weigh twice as much, and if it goes over 8 MiB the app says so and
  does not send it. JPEG and WebP are not written again, because they would lose quality: **what somebody
  hid in them on purpose can remain**, and so can what is hidden in the pixels of any picture.
- The text is taken out of a document on your computer, and the document itself never leaves. Its author,
  comments and deleted revisions stay with you, except the text boxes and the stamps drawn on the page of
  a PDF, which are part of what is seen. **Text that the page covers does leave**, for example under a
  black rectangle, and so does the invisible one of a PDF or of a Word style.
- You read that text before it leaves: `S` sends it, `N` or `Esc` does not, and `Enter` does nothing.
  (4.2.0 sends it at once.)
- The text of a PDF comes out in the order in which the page draws it: tables and columns may be mixed
  up, Arabic and Hebrew may be reversed, and what was typed into a form may be missing. Of a DOCX the
  headers, the footers and the numbers of the lists are left out, and `[formula]` stands for a formula.
  An exponent becomes `10^6`. Documents with a password are refused.
- A file takes as long as the rhythm of whoever sends it allows. 1 MB: a minute with `/velocita lenta`,
  8 seconds with `normale`, 2 with `veloce`. 8 MiB: 9 minutes, 66 seconds, 18 seconds. `--percorsi`
  changes nothing. The times of `normale` and `veloce` were measured on a private Tor network: the
  public one can be slower.
- Pictures can have about 4 million pixels at most (2 million for a progressive JPEG), and 4096 on
  a side: many photos of a telephone are too big. Animated ones are refused.
- Files are read from your personal folder, `/tmp`, connected disks and the folder where you started
  the app. Hidden files, and what is in hidden folders, are never sent, wherever they are: they often hold
  keys and passwords. A link counts for the file that it points to. This is there to stop mistakes. Whoever
  took control of the program could still read the hidden files inside those places, but not the ones
  directly in your personal folder, such as `.ssh`: the kernel refuses those.
- In one conversation you can receive at most 32 files, and about 32 MiB in all.

### The line at the top

It is on every page, and says how things are. Green is good.

| On the line | What it means |
| --- | --- |
| <code>●&nbsp;Tor&nbsp;connesso</code> | connected through Tor |
| <code>○&nbsp;Tor&nbsp;visibile</code> | your provider can see that you use Tor (not what you say). With `--ponti` it becomes <code>●&nbsp;Tor&nbsp;nascosto</code> |
| <code>●&nbsp;solo&nbsp;in&nbsp;RAM</code> | the system cannot copy the memory of the program to the disk |
| `● kernel` | the cage around the program is closed |
| `● USB` | the watch on the USB devices is running (only during a conversation) |
| `● schermo` | nothing was found that records the terminal: tracers, recorders, tmux and screen, SSH, X11, remote desktops. It does not see malware with administrator rights, hardware keyloggers or cameras |

### Options

| Option | What it does |
| --- | --- |
| `--demo` | the practice room, without network |
| `--ponti FILE` | hides that you use Tor. Put bridge lines from <https://bridges.torproject.org> in the file, one per line, and install `lyrebird`, `obfs4proxy` or `snowflake-client`. If the bridges do not start, phantomroom refuses to run instead of using Tor directly |
| `--trasporto PROGRAM` | where that program is, if it is not found by itself |
| `--rumore` | constant noise through Tor also when you are not talking: about 1.4 GB per day in each direction |
| `--percorsi` | splits every cell over three Tor circuits. Two are enough, one alone says nothing. Traffic triples |
| `--require-locked-secrets` | refuses to start if the system could copy the memory to the disk |
| `--licenze`, `--version`, `--help` | licences, version, help |

<details>
<summary><b>More about bridges, noise and paths</b></summary>

- **Bridges.** The transport is a separate program outside the kernel cage, and a censor who knows the
  address of the bridge can still recognise it.
- **Noise.** The app exchanges constant traffic with itself through Tor, and fills what a real
  conversation leaves empty. It reduces, but does not eliminate, what the timing of your traffic
  reveals. What you *receive* follows the other person's speed: for it to match as well, they must use
  `--rumore` too. It hides when a conversation starts only if it was already there: wait until the
  line at the top says `● rumore` before you go online or connect.
- **Paths.** One of the three circuits may fail without losing anything, and one that alters data is
  identified and closed. This does not hide the shape of the traffic any better, and all three circuits
  still enter Tor through the same relay. Details, measurements and limits:
  [`docs/MULTIPATH.md`](docs/MULTIPATH.md) (in Italian).

</details>

<details>
<summary><b>If somebody forces you to confirm</b></summary>

On the verification page press `C` instead of `S`. Your screen behaves as with `S`, but the other person
is warned that you are being forced. During the chat, `/ok` sends the same signal. The keys are not
listed on the screen, so agree on them beforehand. Someone watching your keyboard, or who has read this
page, can still notice.

</details>

---

## How it works

### 1. From a code to a conversation

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/meeting-dark.svg">
  <img src="docs/images/meeting-light.svg" width="860" alt="The first person draws a random code and gives it to the second outside the program. Both programs compute the same onion address and the same secrets from it. The first opens the onion service, the second finds it. They exchange fresh keys, both show six words and six digits, and if they match the conversation starts.">
</picture>

**The code is the only thing to exchange.** A number and nine random words are about 129 bits, and the
tenth word is a check for typing mistakes. Both programs put the code through Argon2id, which takes
64 MiB of memory and about a tenth of a second for each attempt, and then through BLAKE3. Out come the
address of a Tor onion service, the key without which Tor does not let anybody find it, and a separate
secret for the next step. The two programs never send any of this to each other.

**The onion service lives for one meeting.** It runs on the computer of the person who went online, not
on a server. Once the other person has proved to know the code, it is stopped and its keys are deleted.

**Then come the real keys.** The two programs agree on new ones with X25519 together with ML-KEM-768. The
second is made to resist quantum computers, the first is known better: whoever wants to read the
conversation has to break both. The messages of this exchange are authenticated with the secret of the code.

**The six words catch whoever knows the code too.** They are worked out from the keys. Somebody in the
middle would have different keys with each side, and so different words. The first program commits to a
random number before it sees that of the other, so nobody can try combinations at home until the words
match: each attempt has a chance of about one in four thousand billion.

### 2. During the conversation

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cells-dark.svg">
  <img src="docs/images/cells-light.svg" width="860" alt="Messages and files are irregular. They are put in cells, and where there is nothing to say the cell holds noise. What leaves the computer is a steady line of cells of 4096 bytes. One cell: nonce 24 bytes, kind, length and number 7, data and zeros 4049, tag 16.">
</picture>

**Traffic has always the same shape.** Every cell is 4096 bytes long and leaves at a fixed rhythm. If
there is nothing to say, it carries noise. Whoever watches sees that you are connected, and not when you write or
how much. The confirmation behind `✓✓` takes the place of a noise cell too.

**Every cell has its own key**, which is deleted after use. Every 256 cells or 60 seconds the two
programs mix in new X25519 and ML-KEM-768 keys, without stopping. The keys of one moment are not enough
to read what came before.

**Messages are numbered.** If one went missing, the app would say so and stop confirming. A modified app
can lie about what it received, but cannot confirm something that you did not send.

**Files are opened in a closed box.** Pictures, documents and text are taken apart by a small WebAssembly
program with no access to files, network or clock, with limits on memory and time. A picture is rebuilt
from its pixels. A PDF or DOCX is opened only by whoever sends it: what travels is a text, and nobody has
to open a document that comes from somebody else. Text loses the characters that give orders to the
terminal or turn its direction around.

### 3. At the end

Whether it ends in the normal way, with `F12`, after an internal error that it notices or because the
terminal was closed, the program writes zeros over all its memory before giving it back. What Tor needs
while it runs is in `/dev/shm`, which is in RAM, and is removed.

<details>
<summary><b>The kinds of cells</b></summary>

`0x00 CHAFF` (noise), `0x01 SAS_CONFIRM`, `0x02 CHAT_MSG`, `0x03 RATCHET_KEM_INIT`,
`0x04 RATCHET_KEM_RESP`, `0x05 CHAT_RECEIPT` (every message up to this number was shown),
`0x10 FILE_OFFER`, `0x11 FILE_ACCEPT`, `0x12 FILE_REJECT`, `0x13 FILE_CHUNK`,
`0x14 FILE_COMPLETE`, `0xFF PANIC_WIPE`.

A cell is encrypted with XChaCha20-Poly1305. The kind takes 1 byte, the length 2, the number of the
message or file 4.

</details>

---

## How it is made

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/inside-dark.svg">
  <img src="docs/images/inside-light.svg" width="860" alt="Seven crates inside a cage of the kernel: phantom-app, phantom-net, phantom-crypto, phantom-wasm-cdr, phantom-tripwire, phantom-text and phantom-mem. The kernel allows outgoing TCP, one folder in RAM and reading the files that can be sent. It refuses writing on the disk, starting programs, the hidden files directly in the personal folder, local services, UDP and incoming connections, typing commands in the terminal, and turning data into code.">
</picture>

The program is written in Rust and split into seven parts, each with one job. Before it holds any
secret it closes itself in a cage of the Linux kernel. If a mistake let somebody run their own
code inside phantomroom, the kernel would still refuse what is in the list on the right.

| What we chose | Why |
| --- | --- |
| **Rust**, with `unsafe` code allowed only in `phantom-mem` | The compiler excludes many mistakes with memory. The part where it cannot help is small, and is tested on its own |
| **[Arti](https://arti.torproject.org)**, the Tor client written in Rust | Tor is inside the program: nothing to install, and its data can stay in RAM |
| **X25519 + ML-KEM-768, XChaCha20-Poly1305, BLAKE3, Argon2id** | Known algorithms, from public libraries. Only the splitting of `--percorsi` (Shamir, 2 of 3) is code of ours |
| **WebAssembly, interpreted ([wasmi](https://github.com/wasmi-labs/wasmi))** for files | Decoders of pictures and documents often have mistakes that a hostile file can use. Here they lead into a box with nothing in it |
| **Landlock and seccomp** | The limits are set by the kernel, and the program cannot take them away again |
| **A terminal ([ratatui](https://ratatui.rs))** | No graphics, no browser inside, no JavaScript: fewer things that can go wrong. The price is that pictures cannot be seen |

The way these known pieces are put together, the protocol, is our own, and nobody else has examined it.

**Who made it.** One person, with the help of an artificial intelligence (Claude) for the code, the
tests and the reviews. The [history](https://github.com/Francy2009/PHANTOMROOM/commits/main) of the
project says where. Up to version 3 it was another program, with a graphical interface and
other ways to connect. Version 4 is only for the terminal, and only for Tor. What changed is in
[`CHANGELOG.md`](CHANGELOG.md).

### What has been checked, and what has not

| Checked | How often |
| --- | --- |
| Tests of every part, and of the rules: no `unsafe` code outside `phantom-mem`, no writes on the disk | at every change of the code |
| Fuzzing: random and broken data into everything that arrives from outside | at every change, longer every week |
| Keys and words computed again by a separate Python program, which uses none of the Rust code | at every change |
| Memory mistakes in the `unsafe` code, with AddressSanitizer and Valgrind | at every change |
| Real conversations on a private Tor network of fifteen nodes, with nodes switched off or frozen | every week |

| Not checked | How things are |
| --- | --- |
| By a professional | never |
| On the public Tor network | this version not yet. By hand, between two terminals, the author tried 4.0.0 (the connection, the chat and a picture) and 4.2.0 (also a PDF): they worked. The automatic tests never use the public network. One test, to be started by hand, does (`tor_onion_service_roundtrip`) |
| Between two real computers | not confirmed yet |
| With a real USB bus, with `snowflake` or `webtunnel` bridges, with hibernation | not yet |
| With a mathematical proof | the model in [`formal/`](formal) is begun, and proves nothing yet |
| That anybody can build exactly the same program | not verified. Two computers of GitHub did, with the same compiler, libraries and system, and each release compares them again |

[`TESTING.md`](TESTING.md) says which attack each test stands for and how to run everything on your own
computer.

### Build it yourself

You need Rust 1.92 or newer and a C compiler. The tests and the releases use Rust 1.99.1.

```bash
git clone https://github.com/Francy2009/PHANTOMROOM
cd PHANTOMROOM
rustup target add wasm32-unknown-unknown
scripts/build-release.sh
./target/release/phantomroom --demo
```

`cargo build --locked --release -p phantom-app` builds the same program, but with the names of the
folders of your computer inside, and so perhaps with yours: do not give that one to others. `--locked`
keeps the libraries at the versions that were tested. Newer ones may not even compile.

```bash
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
```

<details>
<summary><b>How the releases are made, and how to check their signature</b></summary>

A tag `v*` starts a [workflow](.github/workflows/reproducible-release.yml) that runs every check on
that commit, builds the program twice and tries the finished one, in jobs that cannot write to the
repository. Another job, which runs none of the code, publishes the result. The program needs glibc 2.35 or newer and libgcc, which every distribution based
on glibc has.

A release made while the repository is public is also signed with Cosign, and has a file that ends in
`.sigstore.json`. The signature writes the names of the account and of the repository, and the commit, in a
public register for ever, so those made while it was private, from v4.0.0 to v4.2.0, have only the checksum. With
the number of the release in place of `X.Y.Z`, and Cosign 3 or newer:

```bash
asset=phantomroom-X.Y.Z-x86_64-linux
cosign verify-blob \
  --bundle "$asset.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/Francy2009/PHANTOMROOM/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$asset"
```

The signature says that this repository built the program.

</details>

---

## What it protects, and what it does not

| It is made to protect | It does **not** protect |
| --- | --- |
| What you write, from whoever is in between, also one day with a quantum computer | From the other person, who can photograph, copy or publish everything |
| When you write, and how much | On a computer that is already compromised |
| The code, if only half of it is stolen | If you do not compare the words by voice |
| The disk: the app writes nothing on it | From whoever watches both ends of Tor and compares the times |
| The memory, once the program has ended | The memory while the program is open, and a swap area on the disk |
| The computer, from the files that you receive | What the terminal itself keeps: its history, what you copy |
| You, if somebody unplugs a USB device | That you use Tor, unless you use `--ponti` |

For serious dangers use **Tails, Qubes OS or Whonix**, and tools that professionals have examined.

<details>
<summary><b>What it is made to protect, in detail</b></summary>

- **What you write.** The connection to the first Tor relay asks for keys that resist quantum computers
  too, so that who records the traffic today cannot find the circuits in it one day.
- **The code, if only half of it is stolen.** Whoever sees only part 1 still has to guess 64.6 bits,
  whoever sees only part 2 has 52. Each attempt costs an Argon2id, and is useless once the code has
  been used or has expired.
- **The disk.** The app writes no files, logs, history or Tor data on it.
- **The RAM, afterwards.** The keys of the room are forgotten as soon as they are no longer needed, and at
  the end everything is overwritten with zeros.
- **The computer, from a file or from the other person.** Besides the sandbox for files there is the cage. It
  refuses to write on the disk, to read anything outside the places listed
  [above](#files-and-why-you-do-not-see-the-pictures), to start programs, to type commands into the terminal,
  to signal other programs, to talk to local services (session bus, SSH agent, Docker), to use anything but
  outgoing TCP, and to turn data into code. With `--ponti` it can only reach the ports of the bridges.
- **You, if somebody unplugs the key.** The USB bus is looked at every 15 milliseconds, and a device that cannot
  be read counts as a change.

</details>

<details>
<summary><b>What it does not protect, in detail</b></summary>

- **From the other person.** A modified app can also copy what you send without showing it.
- **On a computer that is already compromised:** firmware, kernel, hypervisor, malware with administrator
  rights, a hardware keylogger, a malicious USB device that was there before. Nor from whoever freezes the RAM or
  reads it over DMA.
- **If the words are not compared,** or are compared through the chat itself, or somebody presses `S` without
  listening.
- **From whoever watches a large part of Tor**, or both ends of it, and compares the times; nor from malicious
  relays that manage to do the same.
- **From an unlucky choice of the first relay.** Nothing is kept on the disk, so each start chooses new ones, while
  Tor Browser keeps the same ones for months. Over many starts it becomes more likely that one of them belongs to
  somebody hostile, who then sees your address and the times of your traffic, not the contents. With `--ponti`
  the first relay is always the bridge that you chose.
- **What the terminal keeps.** It is another program: it draws what you read, may use the graphics card, and may keep
  a history of its own. What you select and copy goes through it and through the clipboard of the system. The app
  never touches the clipboard.
- **The RAM, while the program is open.** On Linux 6.5 or newer the messages, what you are typing and the key of the
  received files, which are encrypted, are in memory that the usual tools cannot copy, not even for the
  administrator (`memfd_secret`); if the system does not grant it, the home page says so. It is no obstacle for an
  administrator who takes control of the program. The keys of the conversation, the names of the files, what is on
  the screen, the last keys pressed and the last text pasted are in ordinary memory until something takes their
  place or the program ends. If the system stops the program at once (`kill -9`, no memory left, an access to memory that is
  not its own), that memory stays as it is, and the Tor data stays in `/dev/shm` until the computer is turned off.
  That data says which relays were used. It holds no messages and no keys.
- **A swap area on the disk.** When the system runs short of memory it may copy there what is in ordinary RAM, such as
  the keys and what is on the screen, and it stays there after the program has closed. The home page says when this can happen, and
  `--require-locked-secrets` then refuses to start. One of these should prevent it:
  - `sudo swapoff -a` before starting the program (until the next reboot);
  - `sudo setcap cap_ipc_lock=ep phantomroom`, once: the program then locks everything it uses in RAM;
  - `systemd-run --user --scope -p MemorySwapMax=0 ./phantomroom`.
- **Whoever takes over the program all the same** reads the conversation in progress and the files that you could
  send, sees which programs are running, and draws what they like on the screen. Without `--ponti` they can connect
  to any address, including programs that listen on this computer, because a Tor relay may have any address and
  any port. The limit on the ports needs Linux 6.7 or newer.
- **The program that you did not build.** Neither a compromised compiler or library, nor a stolen account of the
  project, is something that it can notice.

</details>

### Known limits

- A connection that is really lost, for example when you change Wi-Fi network, ends the conversation. A
  stop of the network that then goes on does not.
- The panic of one person closes the other side too, at any moment.
- While the program runs, the computer cannot hibernate, if it has Linux 6.5 or newer.
- If both people offer a file in the same instant, both are told that the other is busy.
- The orientation of a photo, which is in the hidden data, is lost.
- If the app says that the confirmation of a file was lost, the words of `/impronta` may differ without anybody
  having touched anything.
- A program for the bridges that stops is noticed only because the connection is lost.
- With `--rumore`, Tor remembers in RAM the addresses that it has visited until the program ends. Without it, until
  the end of the conversation.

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
`phantomroom --licenze` prints too. The words of the codes come from the
[long list of the Electronic Frontier Foundation](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
by Joseph Bonneau ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), with four of them
changed.

Found a vulnerability? [`SECURITY.md`](SECURITY.md) says how to report it in private.
