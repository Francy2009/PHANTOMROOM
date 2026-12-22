#!/usr/bin/env python3
"""Second, independent computation of everything PHANTOMROOM derives.

    reference.py --check          recompute vectors.txt and compare
    reference.py --check --full   the same, stretching the code for real
    reference.py --emit --full    write a new vectors.txt on standard output

The Rust tests compare the application with `vectors.txt`; this program
compares `vectors.txt` with the protocol as documented, computed with the
primitives of `primitives.py`. A change that alters a key, a word shown on the
screen or a byte on the wire breaks one of the two.

Stretching the room code (Argon2id, 64 MiB, 3 passes) takes this program more
than a minute. Without `--full` its result is read from `vectors.txt`, so
that one value is checked only by the Rust tests and by the weekly run.

The secrets in here are test values, used nowhere else.
"""

import base64
import hashlib
import pathlib
import struct
import sys

from primitives import (
    L,
    SPAKE2_M,
    SPAKE2_N,
    argon2id,
    blake3,
    blake3_derive_key,
    blake3_keyed,
    ed25519_public,
    mlkem768_decapsulate,
    mlkem768_encapsulate,
    mlkem768_keygen,
    self_check,
    spake2_key,
    spake2_message,
    x25519,
    xchacha20poly1305_seal,
)

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE / "vectors.txt"
WORDS = (HERE.parent / "wordlist.txt").read_text().splitlines()

EMOJI = "🦊🐼🦉🐙🦁🐸🦄🐝🦋🐢🦕🐳🦔🐧🦎🐬"
CELL, NONCE, TAG = 4096, 24, 16
CHAT, KEM_INIT, KEM_RESP = 0x02, 0x03, 0x04


def u16(value):
    return struct.pack("<H", value)


def u64(value):
    return struct.pack("<Q", value)


def filler(label, length):
    """Test entropy: looks random, is the same everywhere."""
    return hashlib.shake_256(b"phantomroom test vector " + label.encode()).digest(length)


# ---- room code -------------------------------------------------------------------


def checksum_word(slot, words):
    material = b"phantomroom 2026 code checksum v1" + u16(slot) + b"".join(map(u16, words))
    limit = 2**32 // len(WORDS) * len(WORDS)
    while True:
        value = int.from_bytes(blake3(material)[:4], "little")
        if value < limit:
            return value % len(WORDS)
        material += b"rejection"


def room_code(slot, words):
    words = [*words, checksum_word(slot, words)]
    return "-".join([str(slot), *(WORDS[i] for i in words)])


def onion_address(seed):
    public = ed25519_public(seed)
    checksum = hashlib.sha3_256(b".onion checksum" + public + b"\x03").digest()[:2]
    return base64.b32encode(public + checksum + b"\x03").decode().lower() + ".onion"


def code_vectors(out, stretched):
    code = room_code(4071, [0, 7775, 1234, 4096, 17, 6000, 2718, 3141, 5555])
    out["code"] = code
    out["code.slot_tag"] = blake3_derive_key("phantomroom 2026 mailbox slot tag v1", code.encode())
    out["code.pake_secret"] = blake3_derive_key("phantomroom 2026 spake2 secret v1", code.encode())
    master = stretched or argon2id(
        code.encode(), b"phantomroom 2026 code stretch v1", 3, 64 * 1024, 1, 32
    )
    out["code.stretched"] = master
    seed = blake3_derive_key("phantomroom 2026 onion identity v2", master)
    out["code.onion_seed"] = seed
    out["code.stretched_pake_secret"] = blake3_derive_key(
        "phantomroom 2026 stretched pake secret v1", master
    )
    out["code.onion_address"] = onion_address(seed)


# ---- handshake ---------------------------------------------------------------------


def pake_vectors(out):
    password = out["code.pake_secret"]
    id_a, id_b = b"phantomroom-host", b"phantomroom-joiner"
    entropy_a, entropy_b = filler("pake a", 64), filler("pake b", 64)
    a, b = (int.from_bytes(entropy, "little") % L for entropy in (entropy_a, entropy_b))
    message_a = spake2_message(password, a, SPAKE2_M)
    message_b = spake2_message(password, b, SPAKE2_N)
    key = spake2_key(password, id_a, id_b, message_a, message_b, a, message_b, SPAKE2_N)
    assert key == spake2_key(password, id_a, id_b, message_a, message_b, b, message_a, SPAKE2_M)
    out["pake.entropy_a"], out["pake.entropy_b"] = entropy_a, entropy_b
    out["pake.message_a"], out["pake.message_b"] = b"A" + message_a, b"B" + message_b
    out["pake.key"] = blake3_derive_key("phantomroom 2026 spake2 key v1", key)


def sas(root, nonce_i, nonce_r):
    stream = iter(blake3(b"phantomroom 2026 sas v2" + root + nonce_i + nonce_r, 512))

    def below(bound):
        return next(byte for byte in stream if byte < 256 - 256 % bound) % bound

    pool = list(range(16))
    for i in range(6):
        pick = i + below(16 - i)
        pool[i], pool[pick] = pool[pick], pool[i]
    return pool[:6], [below(10) for _ in range(6)]


def handshake_vectors(out):
    k_pake = out["pake.key"]
    nonce_i, nonce_r = filler("sas nonce i", 32), filler("sas nonce r", 32)
    secret_i, secret_r = filler("x25519 i", 32), filler("x25519 r", 32)
    seed, message = filler("ml-kem seed", 64), filler("ml-kem message", 32)
    ek, dk = mlkem768_keygen(seed)
    ct, kem_shared = mlkem768_encapsulate(ek, message)
    assert mlkem768_decapsulate(dk, ct) == kem_shared
    mac_key = blake3_derive_key("phantomroom 2026 pq transcript mac v1", k_pake)

    public_i, public_r = x25519(secret_i), x25519(secret_r)
    commitment = blake3_derive_key("phantomroom 2026 sas commitment v1", nonce_i)
    body_i = public_i + u64(len(ek)) + ek + commitment
    mac_i = blake3_keyed(mac_key, b"phantomroom-init-v2" + body_i)
    body_r = public_r + u64(len(ct)) + ct + nonce_r
    mac_r = blake3_keyed(mac_key, b"phantomroom-resp-v2" + body_i + mac_i + body_r)

    x_shared = x25519(secret_i, public_r)
    assert x_shared == x25519(secret_r, public_i)
    transcript = blake3(b"phantomroom-handshake-transcript-v2" + body_i + mac_i + body_r + mac_r)
    root = blake3_derive_key(
        "phantomroom 2026 handshake root v1", k_pake + x_shared + kem_shared + transcript
    )
    emoji, digits = sas(root, nonce_i, nonce_r)
    auth = blake3_derive_key("phantomroom 2026 tor onion client auth v1", k_pake)

    # postcard: fixed arrays as they are, vectors after their LEB128 length.
    out["handshake.init"] = public_i + b"\xa0\x09" + ek + commitment + mac_i
    out["handshake.resp"] = public_r + b"\xc0\x08" + ct + nonce_r + mac_r
    out["handshake.reveal"] = nonce_i
    out["handshake.x25519_secret_i"], out["handshake.x25519_secret_r"] = secret_i, secret_r
    out["handshake.mlkem_seed"], out["handshake.mlkem_shared"] = seed, kem_shared
    out["handshake.root_key"] = root
    out["handshake.sas_emoji"] = "".join(EMOJI[i] for i in emoji)
    out["handshake.sas_digits"] = "".join(map(str, digits))
    out["handshake.tor_auth_public"] = x25519(auth)


# ---- ratchet -------------------------------------------------------------------------


class Chain:
    """One direction of the ratchet, seen by the sender."""

    def __init__(self, seed, direction):
        self.key = blake3_derive_key(f"phantomroom 2026 ratchet chain {direction} v1", seed)
        self.index = 0

    def seal(self, cell_type, stream, payload):
        key = blake3_derive_key(
            "phantomroom 2026 ratchet message key v1", self.key + u64(self.index)
        )
        self.key = blake3_derive_key("phantomroom 2026 ratchet chain v1", self.key)
        self.index += 1
        body = struct.pack("<BHI", cell_type, len(payload), stream) + payload
        nonce = filler(f"cell nonce {key.hex()}", NONCE)
        body = body.ljust(CELL - NONCE - TAG, b"\0")
        return nonce + xchacha20poly1305_seal(key, nonce, body, b"phantomroom-ratchet-cell-v1")


def checkpoint(root, generation):
    return blake3_derive_key("phantomroom 2026 rotating verification v1", root + u64(generation))


def ratchet_vectors(out):
    handshake_root = out["handshake.root_key"]
    root = blake3_derive_key("phantomroom 2026 ratchet rekey root v1", handshake_root)
    seed = blake3_derive_key("phantomroom 2026 ratchet chain seed v1", handshake_root)
    host, joiner = Chain(seed, "i2r"), Chain(seed, "r2i")
    out["ratchet.checkpoint_0"] = checkpoint(root, 0)

    out["ratchet.host_cell_0"] = host.seal(CHAT, 7, "ciao, è una prova".encode())
    host.seal(CHAT, 7, b"lost on the way")
    out["ratchet.host_cell_2"] = host.seal(CHAT, 0xFFFFFFFF, filler("full cell", 4049))

    # A re-key: the host proposes, the joiner answers, both change chains.
    secret_i, secret_r = filler("re-key x25519 i", 32), filler("re-key x25519 r", 32)
    kem_seed = filler("re-key ml-kem", 64)
    ek, _ = mlkem768_keygen(kem_seed)
    ct, kem_shared = mlkem768_encapsulate(ek, filler("re-key message", 32))
    init = host.seal(KEM_INIT, 0, x25519(secret_i) + ek)
    resp = joiner.seal(KEM_RESP, 0, x25519(secret_r) + ct)
    transcript = blake3(
        b"phantomroom 2026 ratchet rekey transcript v1" + u64(CELL) + init + u64(CELL) + resp
    )
    fresh = x25519(secret_i, x25519(secret_r)) + kem_shared + transcript
    root = blake3_derive_key("phantomroom 2026 ratchet root v1", root + fresh)
    seed = blake3_derive_key("phantomroom 2026 ratchet chain seed v1", fresh)
    out["ratchet.rekey_x25519_secret"] = secret_i
    out["ratchet.rekey_mlkem_seed"] = kem_seed
    out["ratchet.rekey_init"], out["ratchet.rekey_resp"] = init, resp
    out["ratchet.root_after_rekey"] = root
    out["ratchet.joiner_cell_after_rekey"] = Chain(seed, "r2i").seal(CHAT, 7, b"new keys")
    # Shown every eight re-keys.
    out["ratchet.checkpoint_8"] = checkpoint(root, 8)
    out["ratchet.checkpoint_8_words"] = words_of(out["ratchet.checkpoint_8"], 3)


def words_of(digest, count):
    pairs = struct.unpack("<16H", digest)
    return " ".join(WORDS[value % len(WORDS)] for value in pairs[:count])


# ---- sharing ---------------------------------------------------------------------------


def gf_mul(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = a << 1 ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return product


def shares(secret, slopes):
    return [
        bytes(s ^ gf_mul(slope, x) for s, slope in zip(secret, slopes, strict=True))
        for x in (1, 2, 3)
    ]


def share_vectors(out):
    descriptor = f"{out['code.onion_address']}:80".encode()
    key = blake3_derive_key("phantomroom 2026 onion descriptor v1", out["code.pake_secret"])
    nonce = filler("descriptor nonce", NONCE)
    sealed = nonce + xchacha20poly1305_seal(key, nonce, descriptor, b"phantomroom-descriptor-v1")
    out["shamir.descriptor"] = descriptor.decode()
    for x, share in enumerate(shares(sealed, filler("descriptor slopes", len(sealed))), 1):
        out[f"shamir.share_{x}"] = bytes([x]) + share


def multipath_vectors(out):
    root = out["handshake.root_key"]
    host, joiner = b"\x01", b"\x02"
    nonce_i, nonce_r = filler("path nonce i", 32), filler("path nonce r", 32)

    cell = filler("shared cell", 96)
    out["paths.cell"] = cell
    for path, share in enumerate(shares(cell, filler("cell slopes", 96))):
        out[f"paths.share_{path}"] = share

    def link(sender, kind, body, *covered):
        key = blake3_derive_key("phantomroom 2026 multipath link mac v1", root + sender)
        return body + blake3_keyed(key, bytes([kind]) + body + b"".join(covered))

    path = b"\x02"
    out["paths.nonce_i"], out["paths.nonce_r"] = nonce_i, nonce_r
    out["paths.offer_host"] = link(host, 1, b"\x01\x02" + nonce_i)
    out["paths.offer_joiner"] = link(joiner, 1, b"\x01\x01" + nonce_r)
    out["paths.attach"] = link(joiner, 2, path + nonce_r)
    # These two cover more than they carry.
    out["paths.accept"] = nonce_i + link(host, 3, path + nonce_i + nonce_r)[65:]
    out["paths.confirm"] = link(joiner, 4, path + nonce_i + nonce_r)[65:]
    out["paths.start"] = link(host, 5, b"\x05")

    share = filler("whole share", CELL)
    for name, sender in (("host", host), ("joiner", joiner)):
        key = blake3_derive_key(
            "phantomroom 2026 multipath share mac v1", root + sender + path + nonce_i + nonce_r
        )
        for sequence in (0, 1):
            tag = blake3_keyed(key, u64(sequence) + share)[:16]
            out[f"paths.tag_{name}_{sequence}"] = tag
    out["paths.whole_share"] = share


# ---- the rest -----------------------------------------------------------------------------


def transcript_vectors(out):
    def link(previous, tag, item):
        return blake3_derive_key(
            "phantomroom 2026 transcript link v1",
            previous + bytes([tag]) + u64(len(item)) + item,
        )

    seed = blake3_derive_key("phantomroom 2026 transcript seed v1", out["handshake.root_key"])
    # Order: host's lines, host's files, joiner's lines, joiner's files.
    chains = [link(seed, direction | kind, b"") for direction in (0x10, 0x20) for kind in (1, 2)]
    counts = [0] * 4
    file_digest = blake3(b"a file")
    for slot, item in (
        (0, "ciao".encode()), (2, "sì".encode()), (0, b""), (1, file_digest), (2, b"x" * 4049),
    ):
        chains[slot] = link(chains[slot], 1 + slot % 2, item)
        counts[slot] += 1
    digest = blake3_derive_key(
        "phantomroom 2026 transcript summary v1", b"".join(chains) + b"".join(map(u64, counts))
    )
    out["transcript.digest"] = digest
    out["transcript.words"] = words_of(digest, 4)


def mailbox_vectors(out):
    endpoint, minute, bits = "mailbox.onion:7001", 29_000_000, 10
    tag, payload = out["code.slot_tag"], out["shamir.share_1"]
    context = blake3(
        b"phantomroom-pow-context-v2" + b"\0" + tag
        + u64(len(endpoint)) + endpoint.encode() + u64(len(payload)) + payload
    )
    prefix = b"phantomroom-pow-v2" + context + u64(minute)
    nonce = 0
    while int.from_bytes(blake3(prefix + u64(nonce)), "big") >> (256 - bits):
        nonce += 1
    out["mailbox.pow_context"] = context
    out["mailbox.pow_nonce"] = str(nonce)
    out["mailbox.put"] = (
        b"\x02\x00" + tag + u64(minute) + u64(nonce) + u16(len(payload)) + payload
    )
    out["mailbox.get"] = b"\x02\x01" + tag + bytes(18)


def compute(stretched):
    out = {}
    code_vectors(out, stretched)
    pake_vectors(out)
    handshake_vectors(out)
    ratchet_vectors(out)
    share_vectors(out)
    multipath_vectors(out)
    transcript_vectors(out)
    mailbox_vectors(out)
    return {
        name: value.hex() if isinstance(value, bytes) else value for name, value in out.items()
    }


def main():
    arguments = set(sys.argv[1:])
    if not arguments <= {"--check", "--emit", "--full"} or len(arguments - {"--full"}) != 1:
        raise SystemExit(__doc__)
    self_check()
    committed = {}
    if VECTORS.exists():
        lines = VECTORS.read_text().splitlines()
        committed = dict(line.split(" = ", 1) for line in lines if line and line[0] != "#")
    stretched = None if "--full" in arguments else bytes.fromhex(committed["code.stretched"])
    computed = compute(stretched)
    if "--emit" in arguments:
        print("# Written by reference.py: do not edit, see TESTING.md.")
        for name, value in computed.items():
            print(f"{name} = {value}")
        return
    wrong = [name for name in {**committed, **computed} if committed.get(name) != computed.get(name)]
    if wrong:
        raise SystemExit("vectors.txt differs from the reference: " + ", ".join(wrong))
    print(f"{len(computed)} vectors match the independent computation")
    if stretched:
        print("not recomputed here (use --full): code.stretched")


if __name__ == "__main__":
    main()
