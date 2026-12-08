"""HAVAL (version 1) in pure Python: 3, 4 or 5 passes, 128/224/256 bits.

Checked against the HAVAL of the PHP hash extension on 126 inputs (all pass
counts, lengths 0..1000 bytes, covering the padding edge cases).

The constants are the fractional part of pi (computed here, not typed in),
the rest follows the original specification by Zheng, Pieprzyk, Seberry.
"""

MASK = 0xFFFFFFFF


def _pi_words(count):
    """First `count` 32-bit words of the fractional part of pi."""
    bits = 32 * count + 64
    one = 1 << (bits + 16)
    # Machin: pi = 16 atan(1/5) - 4 atan(1/239)

    def atan_inv(x):
        total = term = one // x
        x2, n, sign = x * x, 3, -1
        while term:
            term //= x2
            total += sign * (term // n)
            sign, n = -sign, n + 2
        return total
    pi = 16 * atan_inv(5) - 4 * atan_inv(239)
    frac = (pi - 3 * one) >> 16            # fractional part, `bits` bits
    return [(frac >> (bits - 32 * (i + 1))) & MASK for i in range(count)]


_PI = _pi_words(8 + 4 * 32)
INIT = _PI[:8]
K = {2: _PI[8:40], 3: _PI[40:72], 4: _PI[72:104], 5: _PI[104:136]}

WORD_ORDER = {
    2: [5, 14, 26, 18, 11, 28, 7, 16, 0, 23, 20, 22, 1, 10, 4, 8,
        30, 3, 21, 9, 17, 24, 29, 6, 19, 12, 15, 13, 2, 25, 31, 27],
    3: [19, 9, 4, 20, 28, 17, 8, 22, 29, 14, 25, 12, 24, 30, 16, 26,
        31, 15, 7, 3, 1, 0, 18, 27, 13, 6, 21, 10, 23, 11, 5, 2],
    4: [24, 4, 0, 14, 2, 7, 28, 23, 26, 6, 30, 20, 18, 25, 19, 3,
        22, 11, 31, 21, 8, 27, 12, 9, 1, 29, 5, 15, 17, 10, 16, 13],
    5: [27, 3, 21, 26, 17, 11, 20, 29, 19, 0, 12, 7, 13, 8, 31, 10,
        5, 9, 14, 30, 18, 6, 28, 24, 2, 23, 16, 22, 4, 1, 25, 15],
}
for _o in WORD_ORDER.values():
    assert sorted(_o) == list(range(32))


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


# Boolean functions of seven 32-bit words
def _f1(x6, x5, x4, x3, x2, x1, x0):
    return (x1 & (x0 ^ x4)) ^ (x2 & x5) ^ (x3 & x6) ^ x0


def _f2(x6, x5, x4, x3, x2, x1, x0):
    return ((x2 & ((x1 & ~x3) ^ (x4 & x5) ^ x6 ^ x0)) ^ (x4 & (x1 ^ x5))
            ^ (x3 & x5) ^ x0)


def _f3(x6, x5, x4, x3, x2, x1, x0):
    return (x3 & ((x1 & x2) ^ x6 ^ x0)) ^ (x1 & x4) ^ (x2 & x5) ^ x0


def _f4(x6, x5, x4, x3, x2, x1, x0):
    return ((x4 & ((x5 & ~x2) ^ (x3 & ~x6) ^ x1 ^ x6 ^ x0))
            ^ (x3 & ((x1 & x2) ^ x5 ^ x6)) ^ (x2 & x6) ^ x0)


def _f5(x6, x5, x4, x3, x2, x1, x0):
    return ((x0 & ((x1 & x2 & x3) ^ ~x5)) ^ (x1 & x4) ^ (x2 & x5)
            ^ (x3 & x6))


# Fphi_{PASS, i}: the function F_i with its inputs permuted.
# Each entry is (F, permutation of (x6..x0) given as the indices of the
# original variables to feed in, listed for arguments x6, x5, ..., x0).
_PHI = {
    3: [(_f1, (1, 0, 3, 5, 6, 2, 4)), (_f2, (4, 2, 1, 0, 5, 3, 6)),
        (_f3, (6, 1, 2, 3, 4, 5, 0))],
    4: [(_f1, (2, 6, 1, 4, 5, 3, 0)), (_f2, (3, 5, 2, 0, 1, 6, 4)),
        (_f3, (1, 4, 3, 6, 0, 2, 5)), (_f4, (6, 4, 0, 5, 2, 1, 3))],
    5: [(_f1, (3, 4, 1, 0, 5, 2, 6)), (_f2, (6, 2, 1, 0, 3, 4, 5)),
        (_f3, (2, 6, 0, 4, 3, 1, 5)), (_f4, (1, 5, 3, 2, 0, 4, 6)),
        (_f5, (2, 5, 0, 6, 4, 3, 1))],
}


def _compress(state, block, passes):
    w = [int.from_bytes(block[4 * i:4 * i + 4], "little") for i in range(32)]
    t = list(state)                      # t[0..7]
    for p in range(1, passes + 1):
        func, perm = _PHI[passes][p - 1]
        for i in range(32):
            # roles rotate: step i treats t[(7 - i) % 8] as x7, etc.
            x = [t[(j - i) % 8] for j in range(8)]       # x[j] = x_j
            args = [x[k] for k in perm]                  # x6 ... x0 order
            f = func(*args) & MASK
            word = w[i] if p == 1 else (w[WORD_ORDER[p][i]] + K[p][i]) & MASK
            t[(7 - i) % 8] = (_rotr(f, 7) + _rotr(x[7], 11) + word) & MASK
    return [(state[i] + t[i]) & MASK for i in range(8)]


def _tailor(s, bits):
    """Fold the 256-bit state down to the requested length."""
    if bits == 256:
        return s[:8]
    if bits == 224:
        s = list(s)
        s[0] = (s[0] + ((s[7] >> 27) & 0x1F)) & MASK
        s[1] = (s[1] + ((s[7] >> 22) & 0x1F)) & MASK
        s[2] = (s[2] + ((s[7] >> 18) & 0x0F)) & MASK
        s[3] = (s[3] + ((s[7] >> 13) & 0x1F)) & MASK
        s[4] = (s[4] + ((s[7] >> 9) & 0x0F)) & MASK
        s[5] = (s[5] + ((s[7] >> 4) & 0x1F)) & MASK
        s[6] = (s[6] + (s[7] & 0x0F)) & MASK
        return s[:7]
    if bits == 128:
        s = list(s)
        t = (s[7] & 0xFF) | (s[6] & (0xFF << 24)) | (s[5] & (0xFF << 16)) \
            | (s[4] & (0xFF << 8))
        s[0] = (s[0] + _rotr(t, 8)) & MASK
        t = (s[7] & (0xFF << 8)) | (s[6] & 0xFF) | (s[5] & (0xFF << 24)) \
            | (s[4] & (0xFF << 16))
        s[1] = (s[1] + _rotr(t, 16)) & MASK
        t = (s[7] & (0xFF << 16)) | (s[6] & (0xFF << 8)) | (s[5] & 0xFF) \
            | (s[4] & (0xFF << 24))
        s[2] = (s[2] + _rotr(t, 24)) & MASK
        t = (s[7] & (0xFF << 24)) | (s[6] & (0xFF << 16)) \
            | (s[5] & (0xFF << 8)) | (s[4] & 0xFF)
        s[3] = (s[3] + t) & MASK
        return s[:4]
    raise ValueError("unsupported output length")


def haval(data, bits=224, passes=4):
    """HAVAL digest of `data` (bytes) as bytes."""
    if passes not in (3, 4, 5) or bits not in (128, 224, 256):
        raise ValueError("bad parameters")
    msg = bytearray(data)
    n_bits = len(data) * 8
    msg.append(0x01)
    while len(msg) % 128 != 118:
        msg.append(0)
    msg.append(((bits & 3) << 6) | (passes << 3) | 1)     # version = 1
    msg.append(bits >> 2)
    msg += (n_bits & ((1 << 64) - 1)).to_bytes(8, "little")
    state = list(INIT)
    for off in range(0, len(msg), 128):
        state = _compress(state, bytes(msg[off:off + 128]), passes)
    out = _tailor(state, bits)
    return b"".join(x.to_bytes(4, "little") for x in out)


def haval_hex(data, bits=224, passes=4):
    return haval(data, bits, passes).hex()
