# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 3.x     | Yes       |
| < 3.0   | No        |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Use GitHub's private vulnerability reporting for this repository:

<https://github.com/Francy2009/PHANTOMROOM-/security/advisories/new>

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

## Dependency advisories

`cargo audit` runs on every CI build and fails on any advisory that is not
listed in [`.cargo/audit.toml`](.cargo/audit.toml). Four advisories are
tracked there because the fix is upstream and not yet released; each entry
records why it is not reachable here:

| Advisory | Crate | Why it does not apply |
| --- | --- | --- |
| RUSTSEC-2024-0398 | `sharks` | Biased Shamir coefficients matter only when the same secret is shared 500-1500 times. We share a fresh AEAD ciphertext once per session and never re-share it. |
| RUSTSEC-2026-0459 | `libsqlite3-sys` (via arti) | Needs an attacker-written database + `-wal` pair. Arti's cache lives in a private `/dev/shm/phantomroom-arti-<pid>` directory (mode 0700), recreated empty on every start. |
| RUSTSEC-2023-0071 | `rsa` (via arti's ssh-key fork) | Marvin attack requires an RSA decryption oracle. We only generate ed25519 onion keys in an in-RAM keystore and never parse untrusted RSA/SSH keys. |
| RUSTSEC-2026-0387 | `crypto-bigint` (via arti's ssh-key fork) | Timing variability affects secret ECDSA arithmetic. No secret ECDSA keys are handled; onion identity is ed25519. |

Unmaintained or yanked transitive crates (currently `bincode`, `chrono`,
`humantime`, `paste`, `ttf-parser`, `wasmi` 2.x) are reported as warnings in
every run instead of being silenced, so they stay visible.
