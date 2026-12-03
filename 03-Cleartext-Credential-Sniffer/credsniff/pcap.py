"""Tiny pcap reader and writer (classic libpcap format, no pcapng). Only the standard library.
Understands Ethernet (with 802.1Q VLAN tags) and raw IPv4, then TCP and UDP."""
import struct
from dataclasses import dataclass

LINK_ETHERNET = 1
LINK_RAW = 101


class PcapError(Exception):
    pass


@dataclass
class Packet:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str          # "tcp" or "udp"
    payload: bytes
    seq: int = 0
    flags: int = 0      # TCP flags

    @property
    def syn(self):
        return bool(self.flags & 0x02)

    @property
    def fin(self):
        return bool(self.flags & 0x01)


def _ip(b):
    return ".".join(str(x) for x in b)


def parse_ipv4(data, ts):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = struct.unpack("!H", data[2:4])[0]
    proto = data[9]
    src, dst = _ip(data[12:16]), _ip(data[16:20])
    body = data[ihl:total] if total else data[ihl:]
    if proto == 6 and len(body) >= 20:
        sport, dport, seq, _ack, off_flags = struct.unpack("!HHIIH", body[:14])
        off = (off_flags >> 12) * 4
        return Packet(ts, src, dst, sport, dport, "tcp", bytes(body[off:]), seq, off_flags & 0x3F)
    if proto == 17 and len(body) >= 8:
        sport, dport = struct.unpack("!HH", body[:4])
        return Packet(ts, src, dst, sport, dport, "udp", bytes(body[8:]))
    return None


def parse_frame(frame, linktype, ts):
    if linktype == LINK_RAW:
        return parse_ipv4(frame, ts)
    if linktype != LINK_ETHERNET or len(frame) < 14:
        return None
    etype = struct.unpack("!H", frame[12:14])[0]
    off = 14
    while etype == 0x8100 and len(frame) >= off + 4:  # VLAN tag
        etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
        off += 4
    if etype != 0x0800:
        return None
    return parse_ipv4(frame[off:], ts)


def read(path):
    """Returns (packets, skipped_frames)."""
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            raise PcapError("file too short")
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            raise PcapError("not a classic pcap file (pcapng is not supported, convert with editcap -F pcap)")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(end + "I", head[20:24])[0]
        packets, skipped = [], 0
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(end + "IIII", rh)
            frame = f.read(incl)
            if len(frame) < incl:
                skipped += 1
                break
            ts = sec + frac / (1e9 if nano else 1e6)
            pkt = parse_frame(frame, linktype, ts)
            if pkt is None:
                skipped += 1
            else:
                packets.append(pkt)
    return packets, skipped


# ---------- writer (used to build the lab sample and in tests) ----------

def _csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _ipb(ip):
    return bytes(int(x) for x in ip.split("."))


def build_frame(src, dst, sport, dport, payload=b"", proto="tcp", seq=0, ack=0, flags=0x18):
    if proto == "tcp":
        l4 = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 64240, 0, 0) + payload
        num = 6
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        num = 17
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, num, 0, _ipb(src), _ipb(dst))
    iph = iph[:10] + struct.pack("!H", _csum(iph)) + iph[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + iph + l4


def write(path, frames):
    """frames: list of (timestamp, frame_bytes)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINK_ETHERNET))
        for ts, fr in frames:
            sec = int(ts)
            f.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)), len(fr), len(fr)))
            f.write(fr)
