# Security policy

## No professional has audited this program

No security professional, and nobody outside the project, has examined
PHANTOMROOM. Only its author has reviewed and tested it, with the help of an
artificial intelligence. Where [`CHANGELOG.md`](CHANGELOG.md) speaks of audits and
reviews it means that kind. They found and corrected many mistakes. They do not
prove that none are left, and are no guarantee of any kind.

It is a scientific project, provided as is and without any warranty. If you know
how to examine this kind of program, your report is very welcome.

## Supported versions

| Version | Supported |
|---------|-----------|
| What is on the default branch, and the releases after 3.0.4 | Yes |
| 3.0.0 to 3.0.4: an older program with a graphical interface | No |
| Before 3.0 | No |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use the private
reports of GitHub:

<https://github.com/Francy2009/PHANTOMROOM/security/advisories/new>

Include:

- the version or the commit;
- the shortest way to reproduce it, or a proof of concept;
- what somebody could do with it, and in which part (`phantom-mem`,
  `phantom-crypto`, `phantom-net`, `phantom-wasm-cdr`, `phantom-tripwire`,
  `phantom-text`, `phantom-app`);
- whether it is already public.

This is a project of volunteers. We try to answer within 7 days and to agree on
the publication within 90 days. Please do not send real secrets, private keys,
onion addresses or personal data.

## Scope

In scope: what is left in memory or on the disk, ways out of the kernel cage or
of the sandbox for files, the format of the cells and the renewal of the keys,
the handshake and the words to compare, the meeting with only a code, the use of
Tor, the transfer of files, the emergency wipe, what a terminal is made to do by
what it shows.

Out of scope: a compromised firmware, kernel or hypervisor, whoever reads or
freezes the RAM from outside, attacks on the Tor network itself, compromised
compilers or libraries, and somebody who confirms words that differ.

[`README.md`](README.md) says what the program is made to protect and what it does
not.

## Assumptions

Only what the code cannot enforce by itself:

1. **The code travels outside of the program.** Whoever sees all of it can work out
   the address and the client key of the onion service, and connect before the right
   person does. The words of the verification page would then differ.
2. **The words are compared by voice or in person.** Read through the chat that they
   are about to open, they prove nothing.
3. **What is in RAM stays in RAM.** The program refuses to put the data of Tor in a
   `/dev/shm` that is not in RAM, and the home page says when the system has a swap
   area on the disk, where it could copy messages and keys
   (`--require-locked-secrets` refuses to start then).

## Known vulnerabilities of the libraries

`cargo audit` looks at the lockfiles of the program, of the sandboxed decoder and
of the fuzzing at every push, and fails on any vulnerability that is not listed in
[`.cargo/audit.toml`](.cargo/audit.toml). Two are listed there. They come with Arti,
a corrected version does not exist yet, and the reason why they do not matter here
is written next to each one:

| Advisory | Library | Why it does not apply |
| --- | --- | --- |
| RUSTSEC-2023-0071 | `rsa` (through the SSH keys of Arti) | The attack needs somebody who decrypts with a private RSA key and can be timed. Here the only private keys are Ed25519 and X25519, in RAM. |
| RUSTSEC-2026-0387 | `crypto-bigint` (through the SSH keys of Arti) | It concerns the time taken by calculations on private ECDSA keys. There are none here. |

Libraries that nobody maintains any more (now `bincode`, `chrono`, `humantime` and
`paste`, all of them used by other libraries) are reported as warnings each time, so
that they stay visible.
