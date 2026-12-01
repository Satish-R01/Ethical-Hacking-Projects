"""Turn a raw banner into a service name, product and version."""

import re

# (service, product, regex). First match wins.
PATTERNS = [
    ("ftp", "vsftpd", re.compile(r"vsFTPd\s+([\d.]+)", re.I)),
    ("ssh", "openssh", re.compile(r"SSH-[\d.]+-OpenSSH_([\w.]+)", re.I)),
    ("smtp", "exim", re.compile(r"Exim\s+([\d.]+)", re.I)),
    ("smtp", "postfix", re.compile(r"Postfix", re.I)),
    ("http", "apache", re.compile(r"Apache/([\d.]+)", re.I)),
    ("http", "nginx", re.compile(r"nginx/([\d.]+)", re.I)),
    ("redis", "redis", re.compile(r"redis_version:([\d.]+)", re.I)),
    ("mysql", "mysql", re.compile(r"\x0a(\d+\.\d+\.\d+)[\w.-]*\x00")),
    ("telnet", "telnet", re.compile(r"login:\s*$", re.I)),
]


def identify(data):
    """Return dict(service, product, version) or service 'unknown'."""
    text = data.decode("latin-1")
    for service, product, rx in PATTERNS:
        m = rx.search(text)
        if m:
            version = m.group(1) if m.groups() else ""
            return {"service": service, "product": product, "version": version}
    if data.startswith(b"\xff\xfd") or data.startswith(b"\xff\xfb"):
        return {"service": "telnet", "product": "telnet", "version": ""}
    return {"service": "unknown", "product": "", "version": ""}
