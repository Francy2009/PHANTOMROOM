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
transfer, panic wipe and UI focus-lock.

Out of scope: compromised firmware/kernel/hypervisor, physical DMA/RAM
freezing, Tor-level attacks, compromised build toolchain or dependencies,
and user confirmation of a wrong SAS.

See the threat model in [`README.md`](README.md) for the honest scope.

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

## Dependency advisories

`cargo audit` runs on the lockfiles of the workspace, of the CDR guest and of
the fuzzing crate in every CI build and fails on any advisory that is not listed in
[`.cargo/audit.toml`](.cargo/audit.toml). Four advisories are tracked there
because the fix is upstream and not yet released; each entry records why it is
not reachable here:

| Advisory | Crate | Why it does not apply |
| --- | --- | --- |
| RUSTSEC-2026-0459 | `libsqlite3-sys` (via arti) | Needs an attacker-written database + `-wal` pair. Arti's cache lives in a private, freshly created mode-0700 directory under `/dev/shm`. |
| RUSTSEC-2023-0071 | `rsa` (via arti's ssh-key fork) | Marvin attack requires an RSA decryption oracle. We only generate ed25519 onion keys in an in-RAM keystore and never parse untrusted RSA/SSH keys. |
| RUSTSEC-2026-0387 | `crypto-bigint` (via arti's ssh-key fork) | Timing variability affects secret ECDSA arithmetic. No secret ECDSA keys are handled; onion identity is ed25519. |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 (via `spake2`) | The affected AVX-512 backend of 4.0.0-4.1.3 is only selected by a nightly compiler; releases use pinned stable Rust, and the fuzzing selects the serial backend. The 5.x copy is patched. |

`RUSTSEC-2024-0398` (`sharks`) was fixed in-tree: the dependency was removed and
Shamir sharing now uses uniform coefficients over GF(256).

Unmaintained or yanked transitive crates (currently `bincode`, `chrono`,
`humantime`, `paste`, `ttf-parser`) are reported as warnings in every run
instead of being silenced, so they stay visible.

The CDR host pins `wasmi` and its companion crates to non-yanked 2.0.3.
`wasmi` 2.0.0 through 2.0.2 are yanked, including the originally proposed
2.0.2 patch, so the lockfile uses 2.0.3 for the complete dependency family.
