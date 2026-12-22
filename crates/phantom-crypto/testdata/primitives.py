"""The primitives PHANTOMROOM uses, written again from their specifications.

Plain Python, standard library only, no code shared with the Rust crates: a
mistake would have to be made twice, in the same way, to go unnoticed. Not
constant-time and slow: for test vectors only, never for real secrets.

`self_check()` compares each primitive with the examples printed in its own
specification before any vector is produced.
"""

import hashlib
import hmac
import struct
from array import array

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF

# ---- BLAKE3 (https://github.com/BLAKE3-team/BLAKE3-specs) -----------------------

B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
B3_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
KEYED_HASH, DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 16, 32, 64


def _b3_g(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & M32
    t = v[d] ^ v[a]
    v[d] = (t >> 16 | t << 16) & M32
    v[c] = (v[c] + v[d]) & M32
    t = v[b] ^ v[c]
    v[b] = (t >> 12 | t << 20) & M32
    v[a] = (v[a] + v[b] + y) & M32
    t = v[d] ^ v[a]
    v[d] = (t >> 8 | t << 24) & M32
    v[c] = (v[c] + v[d]) & M32
    t = v[b] ^ v[c]
    v[b] = (t >> 7 | t << 25) & M32


def _b3_compress(cv, block, counter, length, flags):
    m = list(struct.unpack("<16I", block))
    v = [*cv, *B3_IV[:4], counter & M32, counter >> 32 & M32, length, flags]
    for step in range(7):
        _b3_g(v, 0, 4, 8, 12, m[0], m[1])
        _b3_g(v, 1, 5, 9, 13, m[2], m[3])
        _b3_g(v, 2, 6, 10, 14, m[4], m[5])
        _b3_g(v, 3, 7, 11, 15, m[6], m[7])
        _b3_g(v, 0, 5, 10, 15, m[8], m[9])
        _b3_g(v, 1, 6, 11, 12, m[10], m[11])
        _b3_g(v, 2, 7, 8, 13, m[12], m[13])
        _b3_g(v, 3, 4, 9, 14, m[14], m[15])
        if step < 6:
            m = [m[i] for i in B3_PERMUTATION]
    return [v[i] ^ v[i + 8] for i in range(8)] + [v[i + 8] ^ cv[i] for i in range(8)]


def _b3_chunk(key, chunk, counter, flags):
    """Last (not yet compressed) node of a chunk."""
    cv = key
    blocks = [chunk[i : i + 64] for i in range(0, len(chunk), 64)] or [b""]
    for i, block in enumerate(blocks):
        extra = (CHUNK_START if i == 0 else 0) | (CHUNK_END if i == len(blocks) - 1 else 0)
        node = (cv, block.ljust(64, b"\0"), counter, len(block), flags | extra)
        if i < len(blocks) - 1:
            cv = _b3_compress(*node)[:8]
    return node


def _b3_tree(key, data, counter, flags):
    """Root node of the subtree over `data` (not compressed)."""
    if len(data) <= 1024:
        return _b3_chunk(key, data, counter, flags)
    # The left subtree holds the largest power of two of chunks that leaves
    # at least one byte on the right.
    left = 1024
    while left * 2 < len(data):
        left *= 2
    halves = (
        _b3_tree(key, data[:left], counter, flags),
        _b3_tree(key, data[left:], counter + left // 1024, flags),
    )
    words = [word for half in halves for word in _b3_compress(*half)[:8]]
    return (key, struct.pack("<16I", *words), 0, 64, flags | PARENT)


def _b3(key, data, flags, length):
    cv, block, _, size, node_flags = _b3_tree(key, data, 0, flags)
    out = b""
    counter = 0
    while len(out) < length:
        words = _b3_compress(cv, block, counter, size, node_flags | ROOT)
        out += struct.pack("<16I", *words)
        counter += 1
    return out[:length]


def blake3(data, length=32):
    return _b3(B3_IV, data, 0, length)


def blake3_keyed(key, data):
    assert len(key) == 32
    return _b3(struct.unpack("<8I", key), data, KEYED_HASH, 32)


def blake3_derive_key(context, material, length=32):
    key = _b3(B3_IV, context.encode(), DERIVE_KEY_CONTEXT, 32)
    return _b3(struct.unpack("<8I", key), material, DERIVE_KEY_MATERIAL, length)


# ---- ChaCha20-Poly1305 (RFC 8439), XChaCha20 (draft-irtf-cfrg-xchacha-03) --------

CHACHA_CONSTANT = struct.unpack("<4I", b"expand 32-byte k")


def _chacha_quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & M32
    t = s[d] ^ s[a]
    s[d] = (t << 16 | t >> 16) & M32
    s[c] = (s[c] + s[d]) & M32
    t = s[b] ^ s[c]
    s[b] = (t << 12 | t >> 20) & M32
    s[a] = (s[a] + s[b]) & M32
    t = s[d] ^ s[a]
    s[d] = (t << 8 | t >> 24) & M32
    s[c] = (s[c] + s[d]) & M32
    t = s[b] ^ s[c]
    s[b] = (t << 7 | t >> 25) & M32


def _chacha_rounds(state):
    s = list(state)
    for _ in range(10):
        _chacha_quarter(s, 0, 4, 8, 12)
        _chacha_quarter(s, 1, 5, 9, 13)
        _chacha_quarter(s, 2, 6, 10, 14)
        _chacha_quarter(s, 3, 7, 11, 15)
        _chacha_quarter(s, 0, 5, 10, 15)
        _chacha_quarter(s, 1, 6, 11, 12)
        _chacha_quarter(s, 2, 7, 8, 13)
        _chacha_quarter(s, 3, 4, 9, 14)
    return s


def chacha20_block(key, counter, nonce):
    state = [*CHACHA_CONSTANT, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    return struct.pack("<16I", *((a + b) & M32 for a, b in zip(_chacha_rounds(state), state)))


def chacha20(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        stream = chacha20_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i : i + 64], stream))
    return bytes(out)


def hchacha20(key, nonce16):
    state = [*CHACHA_CONSTANT, *struct.unpack("<8I", key), *struct.unpack("<4I", nonce16)]
    s = _chacha_rounds(state)
    return struct.pack("<8I", *s[:4], *s[12:])


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    accumulator = 0
    for i in range(0, len(message), 16):
        block = int.from_bytes(message[i : i + 16] + b"\x01", "little")
        accumulator = (accumulator + block) * r % (2**130 - 5)
    return ((accumulator + s) & (2**128 - 1)).to_bytes(16, "little")


def _pad16(data):
    return b"\0" * (-len(data) % 16)


def chacha20poly1305_seal(key, nonce, plaintext, aad):
    ciphertext = chacha20(key, 1, nonce, plaintext)
    message = aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
    message += struct.pack("<QQ", len(aad), len(ciphertext))
    return ciphertext + poly1305(chacha20_block(key, 0, nonce)[:32], message)


def xchacha20poly1305_seal(key, nonce, plaintext, aad):
    assert len(nonce) == 24
    return chacha20poly1305_seal(
        hchacha20(key, nonce[:16]), b"\0" * 4 + nonce[16:], plaintext, aad
    )


# ---- Curve25519: X25519 (RFC 7748) and Ed25519 (RFC 8032) -------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def x25519(scalar, u=(9).to_bytes(32, "little")):
    k = int.from_bytes(scalar, "little")
    k = k & ~7 & (2**255 - 1) | 2**254
    x1 = int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % P, b * b % P, d * a % P, c * b % P
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def ed_recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P or (x == 0 and sign):
        raise ValueError("not a point")
    return P - x if x & 1 != sign else x


def ed_decode(data):
    value = int.from_bytes(data, "little")
    y, sign = value & (2**255 - 1), value >> 255
    return (ed_recover_x(y, sign), y, 1)


def ed_encode(point):
    x, y, z = point
    inverse = pow(z, -1, P)
    x, y = x * inverse % P, y * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def ed_add(p, q):
    # Projective, complete formula (add-2007-bl, a = -1).
    (x1, y1, z1), (x2, y2, z2) = p, q
    a = z1 * z2 % P
    b, c, d = a * a % P, x1 * x2 % P, y1 * y2 % P
    e = D * c * d % P
    f, g = b - e, b + e
    return (a * f * ((x1 + y1) * (x2 + y2) - c - d) % P, a * g * (d + c) % P, f * g % P)


def ed_mul(scalar, point):
    result = (0, 1, 1)
    while scalar:
        if scalar & 1:
            result = ed_add(result, point)
        point = ed_add(point, point)
        scalar >>= 1
    return result


ED_BASE_Y = 4 * pow(5, -1, P) % P
ED_BASE = (ed_recover_x(ED_BASE_Y, 0), ED_BASE_Y, 1)


def ed25519_public(seed):
    k = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little")
    return ed_encode(ed_mul(k & ~7 & (2**254 - 1) | 2**254, ED_BASE))


def ed25519_sign(seed, message):
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little") & ~7 & (2**254 - 1) | 2**254
    public = ed25519_public(seed)
    r = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % L
    encoded = ed_encode(ed_mul(r, ED_BASE))
    k = int.from_bytes(hashlib.sha512(encoded + public + message).digest(), "little") % L
    return encoded + ((r + k * a) % L).to_bytes(32, "little")


# ---- HKDF-SHA256 (RFC 5869) --------------------------------------------------------


def hkdf_sha256(salt, material, info, length):
    key = hmac.digest(salt or b"\0" * 32, material, "sha256")
    out = block = b""
    counter = 1
    while len(out) < length:
        block = hmac.digest(key, block + info + bytes([counter]), "sha256")
        out += block
        counter += 1
    return out[:length]


# ---- SPAKE2 over Ed25519, as in python-spake2 (the wire format of the Rust crate) --

SPAKE2_M = bytes.fromhex("15cfd18e385952982b6a8f8c7854963b58e34388c8e6dae891db756481a02312")
SPAKE2_N = bytes.fromhex("f04f2e7eb734b2a8f8b472eaf9c3c632576ac64aea650b496a8a20ff00e583c3")


def _spake2_password(password):
    return int.from_bytes(hkdf_sha256(b"", password, b"SPAKE2 pw", 48), "big") % L


def spake2_message(password, scalar, blinding):
    blind = ed_mul(_spake2_password(password), ed_decode(blinding))
    return ed_encode(ed_add(ed_mul(scalar, ED_BASE), blind))


def spake2_key(password, id_a, id_b, message_a, message_b, scalar, peer_message, peer_blinding):
    unblind = ed_mul(L - _spake2_password(password), ed_decode(peer_blinding))
    shared = ed_encode(ed_mul(scalar, ed_add(ed_decode(peer_message), unblind)))
    parts = [hashlib.sha256(item).digest() for item in (password, id_a, id_b)]
    return hashlib.sha256(b"".join([*parts, message_a, message_b, shared])).digest()


# ---- ML-KEM-768 (FIPS 203) -----------------------------------------------------------

Q = 3329
K, ETA, DU, DV = 3, 2, 10, 4


def _bit_reverse7(value):
    return int(f"{value:07b}"[::-1], 2)


ZETAS = [pow(17, _bit_reverse7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bit_reverse7(i) + 1, Q) for i in range(128)]


def _ntt(f):
    f, i, size = list(f), 1, 128
    while size >= 2:
        for start in range(0, 256, 2 * size):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + size):
                t = zeta * f[j + size] % Q
                f[j + size], f[j] = (f[j] - t) % Q, (f[j] + t) % Q
        size //= 2
    return f


def _ntt_inverse(f):
    f, i, size = list(f), 127, 2
    while size <= 128:
        for start in range(0, 256, 2 * size):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + size):
                t = f[j]
                f[j], f[j + size] = (t + f[j + size]) % Q, zeta * (f[j + size] - t) % Q
        size *= 2
    return [x * 3303 % Q for x in f]


def _ntt_mul(f, g):
    out = []
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        out += [(a0 * b0 + a1 * b1 % Q * GAMMAS[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return out


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _dot(row, vector):
    total = [0] * 256
    for f, g in zip(row, vector):
        total = _add(total, _ntt_mul(f, g))
    return total


def _encode(d, f):
    bits = sum(value << d * i for i, value in enumerate(f))
    return bits.to_bytes(32 * d, "little")


def _decode(d, data):
    bits, modulus = int.from_bytes(data, "little"), Q if d == 12 else 1 << d
    return [(bits >> d * i & (1 << d) - 1) % modulus for i in range(256)]


def _compress(d, f):
    return [((x << d) + Q // 2) // Q % (1 << d) for x in f]


def _decompress(d, f):
    return [(x * Q + (1 << d - 1)) >> d for x in f]


def _sample_ntt(seed):
    stream, out, position = hashlib.shake_128(seed).digest(168 * 12), [], 0
    while len(out) < 256:
        a, b, c = stream[position : position + 3]
        position += 3
        for value in (a + 256 * (b % 16), b // 16 + 16 * c):
            if value < Q and len(out) < 256:
                out.append(value)
    return out


def _sample_cbd(seed, nonce):
    bits = int.from_bytes(hashlib.shake_256(seed + bytes([nonce])).digest(64 * ETA), "little")
    pick = lambda i: bits >> i & 1
    return [
        (pick(4 * i) + pick(4 * i + 1) - pick(4 * i + 2) - pick(4 * i + 3)) % Q
        for i in range(256)
    ]


def _matrix(rho):
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def _pke_encrypt(ek, message, coins):
    t = [_decode(12, ek[384 * i : 384 * (i + 1)]) for i in range(K)]
    a = _matrix(ek[384 * K :])
    y = [_ntt(_sample_cbd(coins, i)) for i in range(K)]
    e1 = [_sample_cbd(coins, K + i) for i in range(K)]
    e2 = _sample_cbd(coins, 2 * K)
    u = [_add(_ntt_inverse(_dot([a[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]
    mu = _decompress(1, _decode(1, message))
    v = _add(_add(_ntt_inverse(_dot(t, y)), e2), mu)
    return b"".join(_encode(DU, _compress(DU, f)) for f in u) + _encode(DV, _compress(DV, v))


def mlkem768_keygen(seed):
    """Keys from the 64-byte seed `d || z`."""
    d, z = seed[:32], seed[32:]
    digest = hashlib.sha3_512(d + bytes([K])).digest()
    rho, sigma = digest[:32], digest[32:]
    a = _matrix(rho)
    s = [_ntt(_sample_cbd(sigma, i)) for i in range(K)]
    e = [_ntt(_sample_cbd(sigma, K + i)) for i in range(K)]
    t = [_add(_dot(a[i], s), e[i]) for i in range(K)]
    ek = b"".join(_encode(12, f) for f in t) + rho
    dk = b"".join(_encode(12, f) for f in s) + ek + hashlib.sha3_256(ek).digest() + z
    return ek, dk


def mlkem768_encapsulate(ek, message):
    digest = hashlib.sha3_512(message + hashlib.sha3_256(ek).digest()).digest()
    return _pke_encrypt(ek, message, digest[32:]), digest[:32]


def mlkem768_decapsulate(dk, ciphertext):
    s = [_decode(12, dk[384 * i : 384 * (i + 1)]) for i in range(K)]
    ek, digest, z = dk[384 * K : 768 * K + 32], dk[768 * K + 32 : 768 * K + 64], dk[768 * K + 64 :]
    size = 32 * DU
    u = [_decompress(DU, _decode(DU, ciphertext[size * i : size * (i + 1)])) for i in range(K)]
    v = _decompress(DV, _decode(DV, ciphertext[size * K :]))
    w = _add(v, [-x for x in _ntt_inverse(_dot(s, [_ntt(f) for f in u]))])
    message = _encode(1, _compress(1, w))
    derived = hashlib.sha3_512(message + digest).digest()
    if _pke_encrypt(ek, message, derived[32:]) != ciphertext:
        return hashlib.shake_256(z + ciphertext).digest(32)
    return derived[:32]


# ---- Argon2id (RFC 9106) ----------------------------------------------------------------


def _argon_permute(*s):
    """The permutation P on sixteen words."""
    s = list(s)
    for a, b, c, d in (
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    ):
        w, x, y, z = s[a], s[b], s[c], s[d]
        w = (w + x + 2 * (w & M32) * (x & M32)) & M64
        z ^= w
        z = z >> 32 | z << 32 & M64
        y = (y + z + 2 * (y & M32) * (z & M32)) & M64
        x ^= y
        x = x >> 24 | x << 40 & M64
        w = (w + x + 2 * (w & M32) * (x & M32)) & M64
        z ^= w
        z = z >> 16 | z << 48 & M64
        y = (y + z + 2 * (y & M32) * (z & M32)) & M64
        x ^= y
        x = x >> 63 | x << 1 & M64
        s[a], s[b], s[c], s[d] = w, x, y, z
    return s


def _argon_fill(x, y, previous=None):
    r = [a ^ b for a, b in zip(x, y)]
    v = r[:]
    for i in range(8):
        v[16 * i : 16 * i + 16] = _argon_permute(*v[16 * i : 16 * i + 16])
    for i in range(0, 16, 2):
        words = [None] * 16
        words[::2], words[1::2] = v[i::16], v[i + 1 :: 16]
        words = _argon_permute(*words)
        v[i::16], v[i + 1 :: 16] = words[::2], words[1::2]
    if previous is None:
        return array("Q", [a ^ b for a, b in zip(v, r)])
    return array("Q", [a ^ b ^ c for a, b, c in zip(v, r, previous)])


def _argon_hash(data, length):
    prefix = struct.pack("<I", length)
    if length <= 64:
        return hashlib.blake2b(prefix + data, digest_size=length).digest()
    block = hashlib.blake2b(prefix + data).digest()
    out = block[:32]
    while length - len(out) > 64:
        block = hashlib.blake2b(block).digest()
        out += block[:32]
    return out + hashlib.blake2b(block, digest_size=length - len(out)).digest()


def argon2id(password, salt, passes, memory_kib, lanes, length, secret=b"", data=b""):
    h0 = hashlib.blake2b(struct.pack("<6I", lanes, length, memory_kib, passes, 0x13, 2))
    for item in (password, salt, secret, data):
        h0.update(struct.pack("<I", len(item)) + item)
    h0 = h0.digest()
    segment = memory_kib // (4 * lanes)
    columns = 4 * segment
    memory = [[None] * columns for _ in range(lanes)]
    for lane in range(lanes):
        for column in (0, 1):
            memory[lane][column] = array(
                "Q", _argon_hash(h0 + struct.pack("<II", column, lane), 1024)
            )
    zero = array("Q", bytes(1024))
    for turn in range(passes):
        for part in range(4):
            for lane in range(lanes):
                independent = turn == 0 and part < 2
                control = array("Q", bytes(1024))
                control[:6] = array(
                    "Q", [turn, lane, part, lanes * columns, passes, 2]
                )
                first = 2 if turn == 0 and part == 0 else 0
                for index in range(first, segment):
                    column = part * segment + index
                    if independent and (index % 128 == 0 or index == first):
                        control[6] = index // 128 + 1
                        addresses = _argon_fill(zero, _argon_fill(zero, control))
                    before = memory[lane][column - 1]
                    word = addresses[index % 128] if independent else before[0]
                    j1, j2 = word & M32, word >> 32
                    source = lane if turn == 0 and part == 0 else j2 % lanes
                    if turn == 0:
                        area = part * segment
                    else:
                        area = columns - segment
                    if source == lane:
                        area += index - 1
                    elif index == 0:
                        area -= 1
                    offset = area - 1 - (area * (j1 * j1 >> 32) >> 32)
                    start = 0 if turn == 0 else (part + 1) % 4 * segment
                    reference = memory[source][(start + offset) % columns]
                    memory[lane][column] = _argon_fill(
                        before, reference, memory[lane][column] if turn else None
                    )
    final = memory[0][-1]
    for lane in range(1, lanes):
        final = array("Q", [a ^ b for a, b in zip(final, memory[lane][-1])])
    return _argon_hash(final.tobytes(), length)


# ---- examples printed in the specifications ---------------------------------------------


def self_check():
    h = bytes.fromhex

    def same(name, got, expected):
        if got != h(expected):
            raise SystemExit(f"{name}: got {got.hex()}, the specification says {expected}")

    # BLAKE3 README and test_vectors.json.
    same("blake3 empty", blake3(b""),
         "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    same("blake3 abc", blake3(b"abc"),
         "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
    # RFC 8439, 2.8.2.
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
            b"for the future, sunscreen would be it.")
    aad = h("50515253c0c1c2c3c4c5c6c7")
    key = bytes(range(0x80, 0xA0))
    sealed = chacha20poly1305_seal(key, h("070000004041424344454647"), text, aad)
    same("RFC 8439 tag", sealed[-16:], "1ae10b594f09e26a7e902ecbd0600691")
    # draft-irtf-cfrg-xchacha-03, A.3.1.
    sealed = xchacha20poly1305_seal(key, bytes(range(0x40, 0x58)), text, aad)
    same("XChaCha20 tag", sealed[-16:], "c0875924c1c7987947deafd8780acf49")
    # RFC 7748, 5.2 (first example).
    same("RFC 7748 5.2",
         x25519(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")),
         "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    # RFC 8032, 7.1, test 1.
    seed = h("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    same("RFC 8032 public 1", ed25519_public(seed),
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    same("RFC 8032 signature 1", ed25519_sign(seed, b""),
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    # RFC 5869, A.1.
    same("RFC 5869 A.1",
         hkdf_sha256(bytes(range(13)), b"\x0b" * 22, bytes(range(0xF0, 0xFA)), 42),
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    # RFC 9106, 5.3.
    same("RFC 9106 5.3",
         argon2id(b"\x01" * 32, b"\x02" * 16, 3, 32, 4, 32, b"\x03" * 8, b"\x04" * 12),
         "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
