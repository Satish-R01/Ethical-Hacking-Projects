"""TCP connect scan and banner grabbing."""

import socket
from concurrent.futures import ThreadPoolExecutor

HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: lab\r\n\r\n"
REDIS_PROBE = b"INFO\r\n"


def parse_ports(spec):
    """'80,443,1000-1005' -> sorted list of ints."""
    ports = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo), int(hi)
            if lo > hi:
                raise ValueError("bad range %s" % part)
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError("port out of range: %d" % p)
    return sorted(ports)


def _is_open(host, port, timeout):
    with socket.socket() as s:
        s.settimeout(timeout)
        return s.connect_ex((host, port)) == 0


def scan_ports(host, ports, timeout=0.4, threads=100):
    """Return the open ports (connect scan)."""
    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = pool.map(lambda p: (p, _is_open(host, p, timeout)), ports)
        return sorted(p for p, ok in results if ok)


def _recv(sock, wait):
    sock.settimeout(wait)
    try:
        return sock.recv(1024)
    except OSError:
        return b""


def grab_banner(host, port, wait=0.8):
    """Listen first. If the service stays quiet, try an HTTP then a Redis probe."""
    for probe in (None, HTTP_PROBE, REDIS_PROBE):
        try:
            with socket.create_connection((host, port), timeout=wait) as s:
                if probe:
                    s.sendall(probe)
                data = _recv(s, wait)
        except OSError:
            data = b""
        if data:
            return data
    return b""


def clean(data):
    """Printable version of a banner for reports."""
    text = data.decode("latin-1")
    text = "".join(c if 32 <= ord(c) < 127 or c in "\r\n" else "." for c in text)
    return " ".join(text.split())[:160]


def talk(host, port, commands, wait=0.8, read_banner=True):
    """Send commands one by one and return all replies. Used by enumeration."""
    replies = []
    with socket.create_connection((host, port), timeout=wait) as s:
        if read_banner:
            _recv(s, wait)
        for cmd in commands:
            s.sendall(cmd)
            replies.append(_recv(s, wait).decode("latin-1", "replace").strip())
    return replies
