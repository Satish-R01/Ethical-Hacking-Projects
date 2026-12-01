"""Service enumeration checks. Each check returns a dict or None."""

from . import scanner


def ftp_anonymous(host, port, wait=0.8):
    try:
        r = scanner.talk(host, port, [b"USER anonymous\r\n", b"PASS lab@lab\r\n", b"QUIT\r\n"], wait)
    except OSError:
        return None
    if len(r) > 1 and r[1].startswith("230"):
        return {
            "id": "ftp-anon",
            "title": "FTP allows anonymous login",
            "evidence": "USER anonymous / PASS lab@lab -> %s" % r[1],
            "risk": "Anyone can log in without an account and may read or upload files.",
            "fix": "Turn off anonymous_enable in the FTP config, or move to SFTP.",
            "severity": "high",
            "ceh": "Module 04 - Enumeration",
            "mitre": "T1078.001",
        }
    return None


def smtp_vrfy(host, port, wait=0.8):
    try:
        r = scanner.talk(host, port, [b"HELO lab\r\n", b"VRFY root\r\n", b"VRFY nosuchuser\r\n", b"QUIT\r\n"], wait)
    except OSError:
        return None
    if len(r) > 2 and r[1].startswith("25") and r[2].startswith("55"):
        return {
            "id": "smtp-vrfy",
            "title": "SMTP VRFY lets me enumerate users",
            "evidence": "VRFY root -> %s | VRFY nosuchuser -> %s" % (r[1], r[2]),
            "risk": "The server confirms which usernames exist, which helps password guessing and phishing.",
            "fix": "Disable VRFY and EXPN (disable_vrfy_command in Postfix, no VRFY in Exim).",
            "severity": "medium",
            "ceh": "Module 04 - Enumeration",
            "mitre": "T1087.002",
        }
    return None


def http_methods(host, port, wait=0.8):
    try:
        r = scanner.talk(host, port, [b"OPTIONS / HTTP/1.0\r\nHost: lab\r\n\r\n"], wait, read_banner=False)
    except OSError:
        return None
    allow = ""
    for line in (r[0] if r else "").splitlines():
        if line.lower().startswith("allow:"):
            allow = line.split(":", 1)[1].strip()
    bad = [m for m in ("PUT", "DELETE", "TRACE") if m in allow.upper()]
    if bad:
        return {
            "id": "http-methods",
            "title": "Risky HTTP methods enabled",
            "evidence": "Allow: %s" % allow,
            "risk": "%s can let someone change files or help cross-site tracing." % ", ".join(bad),
            "fix": "Allow only GET, POST and HEAD. Use TraceEnable off in Apache.",
            "severity": "medium",
            "ceh": "Module 04 - Enumeration",
            "mitre": "T1190",
        }
    return None


def redis_noauth(host, port, wait=0.8):
    try:
        r = scanner.talk(host, port, [b"INFO\r\n"], wait, read_banner=False)
    except OSError:
        return None
    if r and "redis_version" in r[0]:
        return {
            "id": "redis-noauth",
            "title": "Redis answers without a password",
            "evidence": "INFO returned server details without AUTH",
            "risk": "Anyone who can reach the port can read or change all the data.",
            "fix": "Set requirepass, bind to 127.0.0.1 and use protected-mode yes.",
            "severity": "high",
            "ceh": "Module 04 - Enumeration",
            "mitre": "T1190",
        }
    return None


# service name -> check functions
CHECKS = {
    "ftp": [ftp_anonymous],
    "smtp": [smtp_vrfy],
    "http": [http_methods],
    "redis": [redis_noauth],
}


def run_checks(host, port, service, wait=0.8):
    out = []
    for fn in CHECKS.get(service, []):
        res = fn(host, port, wait)
        if res:
            out.append(res)
    return out
