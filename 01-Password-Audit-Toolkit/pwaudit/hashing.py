"""Hash functions used by the toolkit.

I keep all the hashing in one small file so the cracking engine just asks for
a digest by name. Everything here uses the Python standard library. NTLM needs
MD4, and newer OpenSSL builds drop MD4 from hashlib, so I added a tiny pure
Python MD4 as a fallback. It is slow but it only runs in a lab.
"""

import hashlib
import struct


def _md4_pure(data: bytes) -> str:
    # Plain RFC 1320 MD4. I wrote this so NTLM still works when OpenSSL has no md4.
    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    msg = bytearray(data)
    orig_len_bits = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def f(x, y, z):
            return (x & y) | (~x & z)

        def g(x, y, z):
            return (x & y) | (x & z) | (y & z)

        def h(x, y, z):
            return x ^ y ^ z

        for i in (0, 4, 8, 12):
            a = lrot(a + f(b, c, d) + x[i], 3)
            d = lrot(d + f(a, b, c) + x[i + 1], 7)
            c = lrot(c + f(d, a, b) + x[i + 2], 11)
            b = lrot(b + f(c, d, a) + x[i + 3], 19)
        for i in (0, 1, 2, 3):
            a = lrot(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = lrot(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = lrot(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = lrot(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
        for i in (0, 2, 1, 3):
            a = lrot(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = lrot(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d).hex()


def md4(data: bytes) -> str:
    try:
        return hashlib.new("md4", data).hexdigest()
    except (ValueError, TypeError):
        return _md4_pure(data)


def ntlm(password: str) -> str:
    # NTLM is MD4 of the password in UTF-16 little endian.
    return md4(password.encode("utf-16-le"))


# Map of the hash names the toolkit understands to a function that takes a
# candidate password string and returns the lower case hex digest.
ALGORITHMS = {
    "md5": lambda p: hashlib.md5(p.encode("utf-8")).hexdigest(),
    "sha1": lambda p: hashlib.sha1(p.encode("utf-8")).hexdigest(),
    "sha256": lambda p: hashlib.sha256(p.encode("utf-8")).hexdigest(),
    "sha512": lambda p: hashlib.sha512(p.encode("utf-8")).hexdigest(),
    "ntlm": ntlm,
}


def digest(algorithm: str, password: str) -> str:
    algorithm = algorithm.lower()
    if algorithm not in ALGORITHMS:
        raise ValueError("unknown algorithm: %s" % algorithm)
    return ALGORITHMS[algorithm](password)
