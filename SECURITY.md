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
