"""TCP reassembly. Groups packets into connections, puts each direction in sequence order and
drops retransmitted segments, so a password split over many packets (telnet) is read in one piece."""
from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Conversation:
    client: str
    server: str
    cport: int
    sport: int
    start: float
    client_data: bytes = b""
    server_data: bytes = b""
    packets: int = 0
    retransmits: int = 0
    out_of_order: int = 0
    udp: list = field(default_factory=list)   # for UDP: list of (direction, payload)


def _assemble(segs):
    """segs: list of (seq, ts, payload). Returns (bytes, retransmits, out_of_order)."""
    ordered = sorted(segs, key=lambda x: (x[0], x[1]))
    out, nxt, retrans = bytearray(), None, 0
    for seq, _, data in ordered:
        if not data:
            continue
        if nxt is None:
            nxt = seq
        if seq + len(data) <= nxt:       # all of it seen already
            retrans += 1
            continue
        if seq < nxt:                     # partly seen
            data = data[nxt - seq:]
            seq = nxt
        out += data
        nxt = seq + len(data)
    first_seen = []
    for seq, _, data in sorted(segs, key=lambda x: x[1]):
        if data and seq not in first_seen:
            first_seen.append(seq)
    ooo = 0 if first_seen == sorted(first_seen) else 1
    return bytes(out), retrans, ooo


def _server_side(a, b, server_ports):
    """Guess who is the server: a known port wins, otherwise the lower port."""
    (ip1, p1), (ip2, p2) = a, b
    if p1 in server_ports and p2 not in server_ports:
        return b, a
    if p2 in server_ports and p1 not in server_ports:
        return a, b
    return (a, b) if p1 > p2 else (b, a)


def build(packets, server_ports):
    tcp = defaultdict(list)
    udp = defaultdict(list)
    syn_from = {}
    for p in packets:
        key = tuple(sorted([(p.src, p.sport), (p.dst, p.dport)]))
        if p.proto == "tcp":
            tcp[key].append(p)
            if p.syn and not (p.flags & 0x10):
                syn_from[key] = (p.src, p.sport)
        else:
            udp[key].append(p)
    convs = []
    for key, pkts in tcp.items():
        if key in syn_from:
            client = syn_from[key]
            server = key[0] if key[1] == client else key[1]
        else:
            client, server = _server_side(key[0], key[1], server_ports)
        c2s = [(p.seq, p.ts, p.payload) for p in pkts if (p.src, p.sport) == client]
        s2c = [(p.seq, p.ts, p.payload) for p in pkts if (p.src, p.sport) == server]
        cd, r1, o1 = _assemble(c2s)
        sd, r2, o2 = _assemble(s2c)
        convs.append(Conversation(client[0], server[0], client[1], server[1], min(p.ts for p in pkts),
                                  cd, sd, len(pkts), r1 + r2, o1 + o2))
    for key, pkts in udp.items():
        client, server = _server_side(key[0], key[1], server_ports)
        c = Conversation(client[0], server[0], client[1], server[1], min(p.ts for p in pkts), packets=len(pkts))
        c.udp = [("c2s" if (p.src, p.sport) == client else "s2c", p.payload) for p in sorted(pkts, key=lambda x: x.ts)]
        c.client_data = b"".join(d for side, d in c.udp if side == "c2s")
        convs.append(c)
    convs.sort(key=lambda c: c.start)
    return convs
