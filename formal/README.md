# Formal model of the PhantomRoom handshake

These files are a [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/)
model of the key agreement in `crates/phantom-crypto/src/handshake.rs`:
room code → SPAKE2 → hybrid X25519 + ML-KEM-768 tunnel handshake with a
transcript MAC → root key and SAS.

ProVerif works in the symbolic (Dolev–Yao) model: the attacker controls the
network completely (reads, drops, replays, forges any message it can build)
and runs an unbounded number of sessions in parallel, but treats the
cryptographic primitives as perfect.  A "true" result is a proof for every
possible interleaving in that model, not a test of a few runs.

| File | What it checks | Expected |
|---|---|---|
| `phantomroom.pvl` | shared primitives and the two roles | (library) |
| `handshake.pv` | root key secrecy; initiator→responder injective agreement; responder→initiator agreement; both under forward-secrecy (room code leaked after the session), "every classical DH broken" (quantum attacker) and "ML-KEM broken" sessions | 4 × true, 2 reachability × false |
| `handshake_sanity.pv` | with both key exchanges broken and the code leaked later, the recording **is** readable (the model is not vacuous) | false, false |
| `guessing.pv` | room code as a *weak* secret: the handshake gives no offline guessing oracle | true |
| `guessing_slot_tag.pv` | with the public mailbox slot tag in view, offline guessing **is** possible | false |

Run everything with

```sh
formal/check.sh        # needs `proverif` (2.05) on PATH
```

The `formal-verification` workflow builds ProVerif from its pinned source
release and runs the same script on every change to the model or the
handshake code.

## What the results mean

* **Secrecy + agreement hold** even if the room code leaks after the
  session, and even if *one* of the two key-exchange families (X25519 or
  ML-KEM-768) is broken by a future quantum computer.  Recording today's
  traffic and decrypting it later needs both families broken.
* **The handshake itself cannot be used to test guesses of the room code.**
* **The mailbox slot tag can.**  It is a plain hash of the room code and the
  blind mailboxes see it.  This is a known, deliberate design limit: room
  codes carry about 129.6 bits of entropy, so guessing is infeasible.  Never
  shorten the code on the assumption that SPAKE2 protects it.

## Limits of the model

* Symbolic model: no computational bounds, no side channels, no
  implementation bugs.  The Rust code is covered separately by unit and
  property tests, fuzzing (`fuzz/`) and the audit in `SECURITY-AUDIT.md`.
* SPAKE2 is abstracted as an encrypted key exchange with a password-keyed
  bijection (the textbook ProVerif treatment of password protocols).
* The double ratchet after the handshake is not modelled; its properties
  are checked by `crates/phantom-crypto/tests/ratchet_properties.rs`.
* The SAS comparison is a human step.  The model shows the two sides derive
  the same root key (and hence the same SAS) exactly when nobody tampered
  with the handshake.
