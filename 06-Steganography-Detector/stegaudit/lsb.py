"""LSB embed/extract used by the lab sample generator and by the detector's text test.
Layout: LSB of each colour sample, MSB first per byte. Header = 4 byte magic + 4 byte length."""
import struct


def bits(data):
    for b in data:
        for i in range(7, -1, -1):
            yield (b >> i) & 1


def embed(samples, payload, magic=b"LAB1"):
    blob = magic + struct.pack(">I", len(payload)) + payload
    if len(blob) * 8 > len(samples):
        raise ValueError("payload too big")
    out = bytearray(samples)
    for i, bit in enumerate(bits(blob)):
        out[i] = (out[i] & 0xFE) | bit
    return bytes(out)


def extract_bytes(samples, n):
    out = bytearray()
    for i in range(n):
        v = 0
        for j in range(8):
            idx = i * 8 + j
            v = (v << 1) | ((samples[idx] & 1) if idx < len(samples) else 0)
        out.append(v)
    return bytes(out)


def extract(samples, magic=b"LAB1"):
    head = extract_bytes(samples, 8)
    if head[:4] != magic:
        return None
    n = struct.unpack(">I", head[4:])[0]
    if n * 8 + 64 > len(samples):
        return None
    return extract_bytes(samples, 8 + n)[8:]
