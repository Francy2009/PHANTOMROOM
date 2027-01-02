# Changelog

All notable changes to PHANTOMROOM are documented here.

## [Unreleased]

## [4.4.2] — 2027-01-02

Two small corrections to the protections of the memory. Neither defect let a stranger read a
conversation. It talks to all the versions from 4.0.0 on: nothing has changed in what travels
between the two people, nor in how the keys are made.

As for 4.0.0, no professional has audited this version.

### Corrected
- The wipe of the memory at the end could stop halfway, if the program that started PHANTOMROOM had
  left a certain signal blocked (`SIGUSR2`). Terminals normally do not. Now it is unblocked at the
  start.
- Whoever took control of the program could open its memory again to the other programs of the same
  user. Now the kernel refuses.

### Changed
- The readers of pictures and documents say what happens when a size written in a file does not fit
  in a number. No file is known that is read in another way because of this.
- A release comes out only after every check, those over a private Tor network too, and after the
  finished program has been tried. It is built by two computers, and the two files are compared.

## [4.4.1] — 2026-12-28

Four small defects, found by the automatic analysis of GitHub and then reproduced by hand. None
of them let a stranger read a conversation. It talks to all the versions from 4.0.0 on: nothing
has changed in what travels between the two people, nor in how the keys are made.

As for 4.0.0, no professional has audited this version.

### Corrected
- A PNG that is sent is written again from its pixels. Until now its position, date, camera and
  comments were taken out, but data hidden on purpose could remain: in colours of the palette
  that no pixel uses, in the colour of transparent pixels, after the last line. PNGs with few
  colours, such as screenshots, may weigh twice as much, and one that goes over 8 MiB is not
  sent: the app says so.
- The file that `/file` checks is now the same that it reads. Before, another program on the
  computer that put a link in its place at the right instant could make a hidden file leave.
- Whoever sends a file can no longer keep the exchange of files busy without end, one empty piece
  at a time. After 30 seconds a file has to arrive at a quarter of the rhythm of `/velocita lenta`
  at least. The stops of the network do not count. In the same way, answers that mean nothing no
  longer make whoever sends wait longer.
- Whoever took control of the program could change the dates of files and folders of the user, not
  their contents. Now the kernel changes nothing. It answers that it did, because Tor stops if it
  cannot set the dates of its own files.

### Corrected in the documents
- The README said that the hidden data of a picture is taken out. That is not true of what
  somebody hides on purpose in a JPEG or WebP, which are not written again because they would lose
  quality, nor in the pixels of any picture. Now it says so.

## [4.4.0] — 2026-12-27

The program has the name of the project again. It talks to all the versions from 4.0.0 on: nothing
has changed in what travels between the two people, nor in how the keys are made.

As for 4.0.0, no professional has audited this version.

### Changed
- The program is called `phantomroom`, no longer `phantom`: the command, the name at the top of the
  screen, `--help`, `--version`, the messages and the files of the releases. `phantom` was easy to
  take for the crypto wallet of that name, which has nothing to do with this project. There is no
  second command with the old name. Whoever had given the program `cap_ipc_lock` with `setcap` has
  to give it to the new file.

## [4.3.0] — 2026-12-26

It talks to 4.0.0, 4.1.0 and 4.2.0: nothing has changed in what travels between the two people.
Only who sends a document sees the difference.

As for 4.0.0, no professional has audited this version.

### Changed
- Before the text of a PDF or DOCX leaves, the app shows it and asks. `S` sends it, `N` or
  `Esc` does not, and `Enter` does nothing. Until now it left at once, and only then the app
  said that covered text leaves too. The question waits until nothing is being written, and
  for a moment takes no answer, so that a letter typed by chance does not send anything. The
  other files leave as before.
- The home page said that protected memory needs Linux 6.5 even where the system has it but
  grants too little. Now it says both.
- The pull requests that come from a fork go through the same checks as every push.

### Corrected in the documents
- The README, and this file for 4.2.0, said that the comments of a document stay with whoever
  sends it. That is not true of those drawn on the page of a PDF, such as text boxes and
  stamps: they are part of what is seen, and their text leaves.
- The README said that 4.2.0 had never been tried on the public Tor network. The author has
  tried it there by hand between two terminals, with a PDF too.

## [4.2.0] — 2026-12-25

It talks to 4.0.0 and 4.1.0: the text of a document travels as a text file, as before.
Only who has 4.2.0 can send PDF and DOCX documents. Whoever receives their text can have
an older version.

As for 4.0.0, no professional has audited this version.

### Added
- PDF and DOCX documents can be sent with `/file`. Only their text leaves, as a text file
  that the other person reads with `/apri`: the layout, the pictures and the scanned pages
  are lost, and the app says so. The text is taken out on the computer of whoever sends,
  inside the WebAssembly sandbox: the document itself never leaves, with its author, its
  comments and its deleted revisions, and nobody has to open a document that comes from
  somebody else. (Corrected later: the comments drawn on the page of a PDF do leave.)
- The README says how long a file takes, and that of what arrives only the text can be read.
- A fuzz target for the readers of documents.

### Changed
- The text of the conversation, and what is being typed, are in the memory that until now
  held only the keys of the received files (`memfd_secret`). The usual tools do not find
  them in a copy of the memory, the system never copies them to the disk, and wipes them
  even if the program is stopped at once. What is on the screen, and what is being sent or
  received, still passes through ordinary memory. Where the system does not grant that
  memory the home page says so, and the rest works as before.
- `/file` refuses every hidden file, and what is in hidden folders, wherever they are and
  also through a link. Until now it refused only those directly in the personal folder, such
  as `.ssh`: `Documents/.notes.txt` could be sent by whoever typed its path. `Tab` does not
  complete their names any more. This stops mistakes, not somebody who took control of the
  program: the kernel still refuses only those directly in the personal folder.
- With very long messages the conversation keeps fewer than 512 lines, but always at
  least 250.

### Corrected in the documents
- The README, and this file for 4.0.0, said that hidden files could not be sent. In 4.0.0
  and 4.1.0 that was true only of those directly in the personal folder.
- The README said that version 4 had never been tried on the public Tor network. The author
  has tried 4.0.0 there once.

## [4.1.0] — 2026-12-23

It talks to 4.0.0: nothing has changed in what travels between the two people.
Only who has 4.1.0 sees the files that arrive in the new way.

As for 4.0.0, no professional has audited this version.

### Changed
- A file that arrives is easy to see. While it travels, a bar under the conversation
  shows its name and how much is missing. Then it is a card in the conversation, green
  until the file is opened, that says what it is and how to look at it, or in red why it
  did not arrive. Before, there was one grey line at the end, and nothing until then.
- Whoever is reading older messages stays there when a file arrives, as for messages,
  and is told that there is a new file below.
- A new README, with pictures of the real program: how to use it, how it works, how it
  is made, what has been checked and what has not. The badge with the tag is drawn by
  `scripts/badges.py`. The checks fail if it is left behind, or if the tag of a release
  is not the version in `Cargo.toml`.
- The actions that make a release are the current ones. A release made while the
  repository is public will need Cosign 3 or newer to check its signature.

## [4.0.0] — 2026-12-23

A different program from 3.0.5: it runs in the terminal, only through Tor, and
does not talk to older versions.

No professional has audited this version. Where this file speaks of reviews and
audits, here and further down, it means work done by the author of the project
with the help of an artificial intelligence.

### Added
- `phantom`: a full-screen terminal app (ratatui/crossterm) with a linear flow
  — go online, connect with a code, verify six words and digits, chat and
  files. Italian interface, keyboard-only, focus-locked file previews,
  `F12` panic wipe, `--demo` practice room without network.
- Code-only Tor rendezvous: the host's onion identity is derived from the room
  code (`RoomCode::stretch`), so peers meet on Tor with nothing but
  the words — no IP addresses, mailboxes or join strings
  (`SessionHandle::go_online` / `SessionHandle::connect_with_code`).
- `RoomCode::parse_lenient` and `words_with_prefix` for typing codes by hand.
- Covert confirmation under duress, rotating verification words and a
  fingerprint of the whole conversation.
- Detection of terminal recorders, tracers, X11 and remote sessions.
- `--ponti` / `--trasporto`: Tor bridges with pluggable transports, failing
  closed. `--rumore`: constant background traffic through Tor.
- `--percorsi`: conversations over three Tor circuits. Each encrypted cell is
  shared 2-of-3 (Shamir over GF(256)) with a MAC per path and direction, so one
  circuit alone carries nothing readable and any one of them may fail. Paths
  are authenticated with the handshake's root key and opened before the tunnel
  starts; fewer than two is an error, never a silent fallback. Design, review
  of the original plan and measurements in `docs/MULTIPATH.md`.
- Delivery ticks next to every message and file: `✓` on its way, `✓✓` it has
  appeared in the other person's app, `✗` not arrived. Leaving a conversation
  says how many do not appear to have arrived. One new cell type
  (`0x05 CHAT_RECEIPT`), sent in place of a noise cell. Messages are numbered: a
  missing one raises an alarm.
- A much tighter kernel cage (Landlock and Seccomp). Whoever took control of the
  program could still read every file of the user, type commands into the
  terminal, talk to local services such as the session bus or the SSH agent, stop
  other programs, use UDP, wait for connections and turn data into code. The tests
  now try 35 ways out, and all are closed. System calls that newer versions of Linux
  add, such as `fchroot`, are refused too. With `--ponti` the program only reaches
  the ports of the bridges, and with `--demo` none. **The hidden files and
  folders directly in the personal folder can no longer be sent**, nor files outside the personal folder, `/tmp`, connected
  disks and the folder where the app was started.
- `phantom --licenze`: the licence of the program and those of everything inside it,
  which releases carry too. They ask for that, and it was not done. A library that
  does not go together with the AGPL is refused by the checks.
- Clear warnings at the top of the README, on the home page, in `--help` and in the
  releases: as is and without warranty, no professional audit, a scientific project,
  its authors are against any illegal use.
- `scripts/build-release.sh`: the program no longer contains the names of the folders of
  whoever builds it.
- `scripts/tor-testnet.sh` and `crates/phantom-app/tests/tor_network.rs`: a
  private Tor network on localhost and end-to-end sessions over it, relays
  killed and frozen and an obfs4 bridge included (`test-network` feature, never
  in releases).
- Continuous checks on every branch and once a week (`ci.yml`, `TESTING.md`):
  seven fuzz targets on everything that arrives from outside, known-answer
  vectors computed by an independent Python program, AddressSanitizer and
  Valgrind on the `unsafe` code, the private Tor network, a coverage report.
- `formal/phantom_handshake.spthy`: Tamarin model of the handshake. Work in
  progress: no lemma is proven yet.

### Removed
- The graphical program (`phantomroom`) with its toolkit, 153 libraries in all,
  and every way to connect without Tor: sessions over local TCP
  (`--listen` / `--connect`), mailbox sessions (`--tor-host` / `--tor-join`) and
  `PHANTOM1|...` strings. The only program is now `phantom`, and tagged releases
  publish it.
- The mailboxes, which the code-only rendezvous had replaced: `phantom-mailboxd`,
  its client and its proof of work, and SPAKE2, which only they used. With SPAKE2
  goes the last vulnerable copy of `curve25519-dalek` (RUSTSEC-2026-0620).
- What nothing used any more: the watcher of the clipboard, the enumeration of the USB
  devices through `nusb`, the rotation of the key of the vault.

### Security fixes

What can be read, now or later:
- The verification words had no commitment: a man in the middle who knew the
  room code could search offline for a response giving both people the same
  words (about 2^42 attempts). The initiator now commits to a nonce before
  seeing the responder's.
- Room codes are stretched with Argon2id, expire after 15 minutes and serve
  one connection; the onion key is then removed from memory.
- Whoever had stolen keys from one of the two people could sit in the middle and make
  both see the same rotating words, or the same words of `/impronta`: 33 seconds on a
  common computer for the latter. They now cost an Argon2id for each attempt, and
  `/impronta` has six words instead of four.
- The keys that open a conversation stayed in memory as long as it lasted, in 34 copies,
  and so did the messages. Keys now live in one place and go as soon as they have been
  used, and whatever the program gives back to the system is wiped first.
- After the end of the program the last keys pressed and the last screen stayed in the
  RAM. Every end, with `F12` too, now wipes all the memory of the program.
- The most protected memory that Linux has (`memfd_secret`) was asked for in a way that
  the system always refuses, and a weaker one was used without a word. Keys and opened
  files now use it, up to the limit that the system sets (often 8 MiB): encrypted files
  do not take it from them.
- With a swap area on the disk the system could copy messages and keys there, while the
  app said that they were only in RAM. It now says when this can happen, and
  `--require-locked-secrets` refuses to start.
- The key that finds the onion service of the other person stayed in memory for as long
  as Tor was in use.
- The connection to the first Tor relay used keys that a quantum computer could one day
  find. It now offers X25519MLKEM768 first.

What somebody can do to the program or to who uses it:
- The name of a received file could contain invisible characters that reverse
  the text: `photo…gnp.exe` was shown as `photoexe.png`. Found by fuzzing. The same rule
  now holds for messages and documents, and a message cannot show a row that looks like
  the beginning of another one.
- Photos left with their position, date, camera and previews, which only the app of the
  other person removed. They are now removed before sending.
- Six ways out of the kernel cage through `fcntl` and `inotify`, among them sending any
  signal to any program of the user.
- What a launcher had left open stayed open inside the cage.
- An internal error printed on the terminal what the program was handling.
- With `--rumore`, going online too early started a second Tor client: the noise stopped
  exactly when the conversation started.
- Tor's vanguards are enabled. `arti-client` leaves them out unless asked, and
  without them onion-service circuits resist less to someone looking for the
  entry guard.
- Arti state directories are created with mode 0700; with 0755 Arti refused
  to start, so real Tor mode did not work.
- `serde_json` 1.0.157 and `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620, -0649,
  -0650, -0659); arti 0.49 with SQLite 3.54.1 (RUSTSEC-2026-0459).

### Fixed
- On a computer with no USB device plugged in no conversation could start.
- Almost every real photo was refused: the sandbox had too little time for it.
- Two files one after the other could be confused, and then one that had arrived was
  reported as lost and the two fingerprints of the conversation differed.
- `Enter` confirmed the words of the verification. Only `S` does now.
- Keys that could not be renewed in time were reported as a flood of forged data.
- A bridge program that did not answer blocked the start for ever.
- In builds without optimisations, receiving an ordinary picture overflowed the
  stack of the sandbox and closed the whole application. Releases were not
  affected. Found by fuzzing.
- Pressing Tab after pasting a code with a non-breaking space, which some chat
  programs insert, closed the application. Found by fuzzing.
- The last piece of every cell stayed in Arti's buffer until the next one:
  messages, and the emergency wipe, arrived one metronome tick late.
- A code-only host ignored connections until Tor reported its service as
  published, up to three minutes; it now accepts them from the start.
- The program needed the SQLite library of the system and did not start without
  it. It is now inside the program, in the version fixed by `Cargo.lock`.
- `/velocita` had no effect: the new speed lasted for one cell.
- Messages longer than a cell (4049 bytes; about 2000 letters if all accented)
  disappeared without a word. The app now stops at the limit and says so.
- Messages written while a file was travelling waited behind it, up to a minute
  at the lowest speed, were shown only at its end, and more than 64 of them made
  it fail.
- At the lowest speed a file over about 500 KB was reported as failed although it
  had arrived; one refused after its last piece was reported after 30 seconds, as
  a timeout.
- A connection that stopped without closing was never reported, and messages
  looked sent. After 20 seconds without a cell the app now says so, and again
  when the connection is back.
- After `F12`, or after closing the window of the terminal, the state of Tor
  (which relays were used; no messages and no keys) stayed in `/dev/shm` until the
  computer was turned off.
- The practice room (`--demo`) raised a false security alarm at the first
  message, because the simulated person spoke before the words were confirmed.
- When the whole network stopped for more than about 30 seconds and then went on,
  the conversation could close, a file on its way fail and one of the three paths
  be given up. The time that the other person has to answer now runs only while
  cells arrive. A connection that is really lost, for example by changing Wi-Fi
  network, still ends the conversation.
- Two checks of the CI could not fail, whatever they found.

### Changed
- Background noise now has the rhythm of a real session, one cell per path at
  each tick, and fills what a session does not send.
- Shamir sharing no longer draws a quadratic amount of randomness and its
  multiplication has no data-dependent branches.
- What the app says is in Italian everywhere, errors included, and says why a
  conversation ended.
- Releases are signed with Cosign only while the repository is public: a signature
  writes its name in a public register for ever.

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

*Note added later: no professional has ever audited this program. The “external
audit” named here was not one.*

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
