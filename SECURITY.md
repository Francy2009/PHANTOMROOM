# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 3.x     | Yes       |
| < 3.0   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Use GitHub's private vulnerability reporting for this repository:

<https://github.com/Francy2009/PHANTOMROOM/security/advisories/new>

Include:

- affected version/commit;
- a minimal reproduction or proof of concept;
- impact and affected component (`phantom-mem`, `phantom-crypto`,
  `phantom-net`, `phantom-wasm-cdr`, `phantom-tripwire`, `phantom-app`,
  `phantom-mailboxd`);
- whether the issue is already public.

We aim to acknowledge reports within 7 days and to coordinate disclosure
within 90 days. Please do not include real secrets, private keys, onion
addresses or personal data in the report.

## Scope

In scope: memory isolation, zero-disk behaviour, CDR sandbox escapes, cell
format/ratchet, handshake/SAS, quorum rendezvous, Tor transport, file
transfer, panic wipe, terminal output sanitisation and secret handling on the
command line.

Out of scope: compromised firmware/kernel/hypervisor, physical DMA/RAM
freezing, Tor-level attacks, compromised build toolchain or dependencies,
user confirmation of a wrong SAS, and binaries built with the test-only
`test-network` feature (it replaces the Tor directory authorities on
purpose and is never part of a release).

Also useful to report: a property claimed by the [ProVerif model](formal/)
that the Rust code does not actually have, or a crash found with the
[fuzz targets](fuzz/).

See the threat model in [`README.md`](README.md) for the honest scope and
[`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) for the latest audit.

## Assumptions

Only what the code cannot enforce itself:

1. **The room code travels out of band.** Whoever sees it can derive the Tor
   client-auth key and decrypt the rendezvous shares. A `PHANTOM1` bundle
   contains the code, so treat it like the code.
2. **The SAS is compared on an independent channel.** If both people read the
   emoji through the chat they are about to open, the gate proves nothing.
3. **At most one of the three mailboxes is Byzantine.** Shamir 2-of-3 tolerates
   a dead or malicious relay; two colluding relays can deny or correlate.
4. **`/dev/shm` is tmpfs and `mlock` is permitted.** Both are verified at
   runtime: a non-tmpfs `/dev/shm` aborts Tor state creation, and an unlocked
   secret tier prints a warning (use `--require-locked-secrets` to refuse).
5. **Local TCP mode is not anonymous.** It is a demo: it shows the peer address
   and resolves hostnames through the system resolver.
6. **The terminal is trusted.** The terminal emulator, multiplexer or SSH
   client displaying the session can keep its own scrollback or logs. The
   panic wipe and `/clear` ask it to drop the scrollback, nothing more.
7. **Secrets are typed, not passed as arguments.** `--code`/`--join` exist for
   scripting but expose the secret to `ps` and shell history.
8. **The room code keeps its full length.** The public mailbox slot tag is a
   hash of the code, so a mailbox operator can test guesses offline; the
   129.6-bit entropy is what makes that useless (see `formal/`).
9. **The kernel supports the cage.** Landlock and Seccomp are mandatory;
   Landlock network rules need Linux 6.7+ and IPC scoping 6.12+. Run
   `phantomroom doctor` to see what a given machine enforces.

## Dependency advisories

`cargo audit` runs on both the workspace and standalone CDR guest lockfiles in
every CI build and fails on any advisory that is not listed in
[`.cargo/audit.toml`](.cargo/audit.toml). Three advisories are tracked there
because the fix is upstream and not yet released; each entry records why it is
not reachable here:

| Advisory | Crate | Why it does not apply |
| --- | --- | --- |
| RUSTSEC-2026-0459 | `libsqlite3-sys` (via arti) | Needs an attacker-written database + `-wal` pair. Arti's cache lives in a private, freshly created mode-0700 directory under `/dev/shm`. |
| RUSTSEC-2023-0071 | `rsa` (via arti's ssh-key fork) | Marvin attack requires an RSA decryption oracle. We only generate ed25519 onion keys in an in-RAM keystore and never parse untrusted RSA/SSH keys. |
| RUSTSEC-2026-0387 | `crypto-bigint` (via arti's ssh-key fork) | Timing variability affects secret ECDSA arithmetic. No secret ECDSA keys are handled; onion identity is ed25519. |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 (via `spake2` 0.4.0) | The faulty AVX-512 backend is compiled only on a nightly rustc; builds use the pinned stable toolchain (portable serial backend). The 5.x copy is on patched 5.1.0. |

`RUSTSEC-2024-0398` (`sharks`) was fixed in-tree: the dependency was removed and
Shamir sharing now uses uniform coefficients over GF(256).

Unmaintained or yanked transitive crates (currently `bincode`, `chrono`,
`humantime`, `paste`, all through arti) are reported as warnings in every run
instead of being silenced, so they stay visible. Removing the GUI in 3.1.0
dropped about 150 crates from the lockfile, `ttf-parser` among them.

The CDR host pins `wasmi` and its companion crates to non-yanked 2.0.3.
`wasmi` 2.0.0 through 2.0.2 are yanked, including the originally proposed
2.0.2 patch, so the lockfile uses 2.0.3 for the complete dependency family.
