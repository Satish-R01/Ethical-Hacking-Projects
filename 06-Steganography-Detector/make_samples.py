"""Builds the fake sample files (all content is invented lab data). Run: python make_samples.py"""
import os
import random
import struct
import zlib

from stegaudit import lsb

random.seed(11)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
W = H = 128


def cover():
    """Flat colour regions with sparse noise: uneven histogram, like a logo or screenshot."""
    levels = [20, 21, 22, 60, 61, 100, 140, 141, 142, 143, 200, 201, 230]
    px = bytearray()
    for y in range(H):
        for x in range(W):
            base = levels[((x // 16) + (y // 16) * 3) % len(levels)]
            for c in range(3):
                v = base + (c * 7 if (x // 32 + y // 32) % 2 else 0)
                if random.random() < 0.03:
                    v += random.choice([-2, -1, 1, 2])
                px.append(max(0, min(255, v)))
    return bytes(px)


def bmp(samples):
    stride = (W * 3 + 3) // 4 * 4
    rows = b"".join(samples[y * W * 3:(y + 1) * W * 3] + b"\0" * (stride - W * 3) for y in range(H))
    head = b"BM" + struct.pack("<IHHI", 54 + len(rows), 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, W, H, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    return head + rows


def chunk(t, b):
    return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xffffffff)


def png(samples, extra_chunks=(), trailer=b""):
    raw = b"".join(b"\0" + samples[y * W * 3:(y + 1) * W * 3] for y in range(H))
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
    for t, b in extra_chunks:
        out += chunk(t, b)
    return out + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"") + trailer


def jpeg_like(trailer=b""):
    """Not a real photo: valid JPEG start and end markers around fake scan bytes (enough for marker logic)."""
    return b"\xff\xd8\xff\xe0" + bytes(random.randrange(256) for _ in range(600)) + b"\xff\xd9" + trailer


def zip_stub():
    return b"PK\x03\x04" + b"\x14\x00\x00\x00" + b"lab-secret-notes.txt" + b"fake archive body for the lab " * 3


def main():
    os.makedirs(OUT, exist_ok=True)
    c = cover()
    secret = b"LAB NOTE: meet at the fake server room 10.10.10.5, password is Winter#2026 (lab data only)." * 12
    w = lambda n, d: open(os.path.join(OUT, n), "wb").write(d)
    w("logo_clean.bmp", bmp(c))
    w("logo_clean.png", png(c))
    w("report_lsb.bmp", bmp(lsb.embed(c, secret)))
    keystream = random.Random(99)  # "encrypted" payload: looks random, no readable text, unknown header
    cipher = bytes(b ^ keystream.randrange(256) for b in secret * 2)
    w("chart_lsb.png", png(lsb.embed(c, cipher, magic=b"\x9f\x2a\x71\x0c")))
    w("banner_trailer.png", png(c, trailer=zip_stub()))
    w("photo_trailer.jpg", jpeg_like(b"secret config: db_user=labadmin db_pass=Lab#1234\n" * 3))
    w("icon_privchunk.png", png(c, extra_chunks=[(b"stEg", b"exfil-chunk:" + bytes(range(65, 91)) * 4)]))
    w("photo_clean.jpg", jpeg_like())
    plain = "\n".join("Meeting notes line %d about the lab project." % i for i in range(12)) + "\n"
    w("notes_clean.txt", plain.encode())
    bitsx = "".join(format(b, "08b") for b in b"lab key")
    zws = {"0": "\u200b", "1": "\u200c"}
    w("notes_zerowidth.txt", ("Quarterly summary" + "".join(zws[b] for b in bitsx) + " is ready.\n").encode("utf-8"))
    lines = []
    for i in range(12):
        lines.append("Status update %d: all fine." % i + random.choice([" ", "\t", " \t", "  \t"]))
    w("notes_snow.txt", "\n".join(lines).encode())


if __name__ == "__main__":
    main()
