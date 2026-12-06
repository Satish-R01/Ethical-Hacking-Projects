"""Minimal BMP (24 bit) and PNG (8 bit RGB/RGBA, not interlaced) readers, plus JPEG/GIF trailer logic."""
import struct
import zlib


class ImageError(Exception):
    pass


def kind(data):
    if data[:2] == b"BM":
        return "bmp"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    return "unknown"


def bmp_samples(data):
    off = struct.unpack_from("<I", data, 10)[0]
    w, h, bpp = struct.unpack_from("<iHH", data, 18)[0], 0, 0
    w, h = struct.unpack_from("<ii", data, 18)
    bpp = struct.unpack_from("<H", data, 28)[0]
    if bpp != 24:
        raise ImageError("only 24 bit BMP supported")
    h = abs(h)
    stride = (w * 3 + 3) // 4 * 4
    out = bytearray()
    for y in range(h):
        out += data[off + y * stride: off + y * stride + w * 3]
    return bytes(out)


def png_chunks(data):
    pos, chunks = 8, []
    while pos + 8 <= len(data):
        ln, typ = struct.unpack_from(">I4s", data, pos)
        body = data[pos + 8: pos + 8 + ln]
        crc = struct.unpack_from(">I", data, pos + 8 + ln)[0] if pos + 12 + ln <= len(data) else None
        ok = crc is not None and zlib.crc32(typ + body) & 0xffffffff == crc
        chunks.append({"type": typ.decode("latin1"), "len": ln, "body": body, "crc_ok": ok, "end": pos + 12 + ln})
        pos += 12 + ln
        if typ == b"IEND":
            break
    return chunks


def png_samples(data, chunks):
    ihdr = next(c for c in chunks if c["type"] == "IHDR")["body"]
    w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", ihdr)
    if depth != 8 or ctype not in (2, 6) or interlace:
        raise ImageError("only 8 bit RGB/RGBA non-interlaced PNG supported")
    bpp = 3 if ctype == 2 else 4
    raw = zlib.decompress(b"".join(c["body"] for c in chunks if c["type"] == "IDAT"))
    stride, prev, out = w * bpp, bytearray(w * bpp), bytearray()
    pos = 0
    for _ in range(h):
        f = raw[pos]
        row = bytearray(raw[pos + 1: pos + 1 + stride])
        pos += 1 + stride
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1:
                row[i] = (row[i] + a) & 255
            elif f == 2:
                row[i] = (row[i] + b) & 255
            elif f == 3:
                row[i] = (row[i] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if pa <= pb and pa <= pc else b if pb <= pc else c
                row[i] = (row[i] + pr) & 255
        out += row
        prev = row
    if bpp == 4:  # drop alpha
        out = bytearray(v for i, v in enumerate(out) if i % 4 != 3)
    return bytes(out)


def end_offset(data, k, chunks=None):
    """Offset where the image officially ends (None if unknown)."""
    if k == "png" and chunks:
        return chunks[-1]["end"] if chunks[-1]["type"] == "IEND" else None
    if k == "jpeg":
        i = data.rfind(b"\xff\xd9")
        return i + 2 if i != -1 else None
    if k == "gif":
        i = data.rfind(b"\x3b")
        return i + 1 if i != -1 else None
    if k == "bmp":
        return struct.unpack_from("<I", data, 2)[0]
    return None
