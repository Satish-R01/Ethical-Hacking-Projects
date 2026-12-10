"""Checks on one firmware tree. Each finding: id, title, severity, evidence, OWASP IoT Top 10, MITRE ATT&CK, fix."""
import hashlib
import re

from .firmware import version_tuple


def _f(fid, title, sev, ev, owasp, tech, fix, cat):
    return {"id": fid, "title": title, "severity": sev, "evidence": ev, "owasp_iot": owasp, "technique": tech, "fix": fix, "category": cat}


def lab_hash(pw):
    return "$lab$" + hashlib.sha256(pw.encode()).hexdigest()


def accounts(fw, cfg):
    out = []
    weak = {lab_hash(p): p for p in map(str, cfg["weak_passwords"])}
    for line in fw.get("etc/shadow").splitlines():
        parts = line.split(":")
        if len(parts) < 2 or not parts[0] or parts[0].startswith("#"):
            continue
        user, h = parts[0], parts[1]
        if h == "":
            out.append(_f("IOT001", "Empty password for %s" % user, "critical", "etc/shadow: %s has no password" % user, "I1 Weak, guessable or hardcoded passwords", "T1078.001", "Force a unique password at first setup.", "credentials"))
        elif h in weak:
            out.append(_f("IOT001", "Default/weak password for %s" % user, "critical", "etc/shadow: %s hash matches wordlist entry '%s'" % (user, weak[h]), "I1 Weak, guessable or hardcoded passwords", "T1078.001", "No shared default password; generate one per device.", "credentials"))
    return out


def services(fw, cfg):
    out, seen = [], set()
    text = "\n".join(fw.get(r) for r in fw.glob("etc/init.d/") + ["etc/inittab", "etc/rc.local"] if r in fw.files)
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#") or not s:
            continue
        for svc, why in cfg["risky_services"].items():
            name = svc.replace("_old", "")
            if re.search(r"\b%s\b" % re.escape(name), s) and svc not in seen:
                seen.add(svc)
                sev = "critical" if svc in ("telnetd", "gdbserver") else "high"
                out.append(_f("IOT002", "%s started at boot" % name, sev, "startup: %s (%s)" % (s[:70], why), "I2 Insecure network services", "T1021", "Remove %s, use SSH with keys and bind services to the LAN only." % name, "services"))
    return out


def debug_interfaces(fw, cfg):
    out = []
    for line in fw.get("etc/inittab").splitlines():
        s = line.strip()
        if not s.startswith("#") and any(m in s for m in cfg["debug_markers"] if m.startswith(("ttyS", "console"))):
            out.append(_f("IOT003", "Root shell on serial console", "high", "etc/inittab: %s" % s, "I9 Insecure default settings", "T1200", "Require login on the console or disable the UART shell in production.", "debug"))
    return out


def secrets(fw, cfg):
    out = []
    pats = {k: re.compile(v) for k, v in cfg["secret_patterns"].items()}
    for rel, text in fw.files.items():
        if rel in ("etc/shadow", "etc/passwd", "etc/versions.txt", "perms.txt"):
            continue
        for kind, rx in pats.items():
            m = rx.search(text)
            if m:
                sev = "critical" if kind == "private_key" else "high"
                shown = m.group(0)[:28] + ("..." if len(m.group(0)) > 28 else "")
                out.append(_f("IOT004", "Hardcoded %s in %s" % (kind.replace("_", " "), rel), sev, "%s: %s" % (rel, shown), "I1 Weak, guessable or hardcoded passwords", "T1552.001", "Generate secrets per device at first boot and keep keys out of the image.", "secrets"))
    return out


def components(fw, cfg):
    out = []
    found = {}
    for line in fw.get("etc/versions.txt").splitlines():
        m = re.match(r"\s*([A-Za-z0-9_+-]+)\s*[=: ]\s*v?([0-9][0-9A-Za-z.]*)", line)
        if m:
            found[m.group(1).lower()] = m.group(2)
    for c in cfg["vulnerable_components"]:
        v = found.get(c["name"])
        if v and version_tuple(v) < version_tuple(c["below"]):
            out.append(_f("IOT005", "Outdated %s %s" % (c["name"], v), "high" if c["name"] in ("linux", "busybox") else "medium", "etc/versions.txt: %s %s is below %s (%s) [%s]" % (c["name"], v, c["below"], c["issue"], c["cve_hint"]), "I5 Use of insecure or outdated components", "T1190", "Rebuild the image with a maintained %s." % c["name"], "components"))
    return out


def web_cgi(fw, cfg):
    out = []
    risky = re.compile(r"(system\s*\(|eval\s|`[^`]*\$|\bsh -c\b|\bping\b[^\n]*\$)")
    for rel in fw.glob("www/cgi-bin/"):
        text = fw.get(rel)
        user_input = re.search(r"QUERY_STRING|\$_GET|\$_POST|\$QUERY|read\s+POST|CONTENT_LENGTH|getenv", text)
        if user_input and risky.search(text):
            out.append(_f("IOT006", "CGI passes input to a shell: %s" % rel, "critical", "%s: user input reaches %s" % (rel, risky.search(text).group(0).strip()[:25]), "I3 Insecure ecosystem interfaces", "T1190", "Validate input with an allowlist and avoid shell calls in CGI scripts.", "web"))
    return out


def update_process(fw, cfg):
    out = []
    for rel in fw.glob(suffix="update.sh") + fw.glob(suffix="upgrade.sh"):
        t = fw.get(rel)
        bad = []
        if re.search(r"(wget|curl)[^\n]*http://", t):
            bad.append("downloads over http")
        if "--no-check-certificate" in t or re.search(r"curl[^\n]* -k\b", t):
            bad.append("skips certificate check")
        if not re.search(r"(sha256sum|openssl dgst|gpg|signature|verify)", t):
            bad.append("no checksum or signature check")
        if bad:
            out.append(_f("IOT007", "Insecure firmware update (%s)" % rel, "high" if len(bad) >= 2 else "medium", "%s: %s" % (rel, ", ".join(bad)), "I4 Lack of secure update mechanism", "T1195.002", "Serve updates over HTTPS and verify a vendor signature before flashing.", "update"))
    return out


def file_permissions(fw, cfg):
    out = []
    for line in fw.get("perms.txt").splitlines():
        m = re.match(r"\s*([-d][rwxsStT-]{9})\s+\S+\s+\S+\s+\S+\s+(\S+)", line)
        if not m:
            continue
        mode, path = m.groups()
        if mode[8] == "w" and (path.startswith("/etc/") or path.startswith("/bin") or path.startswith("/sbin") or path.endswith(".sh")):
            out.append(_f("IOT008", "World-writable %s" % path, "high", "perms.txt: %s %s" % (mode, path), "I9 Insecure default settings", "T1222.002", "chmod o-w and review the image build.", "permissions"))
        elif mode[3] == "s" and not path.startswith(("/bin/busybox", "/usr/bin/passwd")):
            out.append(_f("IOT008", "Unexpected SUID file %s" % path, "medium", "perms.txt: %s %s" % (mode, path), "I9 Insecure default settings", "T1548.001", "Remove the SUID bit unless the binary needs it.", "permissions"))
    return out


def transport(fw, cfg):
    out = []
    for rel in fw.glob("etc/") + fw.glob("www/"):
        if rel.endswith((".conf", ".cfg")):
            for m in re.finditer(r"(?i)ssl_protocols?\s*[= ]\s*([^\n;]+)", fw.get(rel)):
                bad = [p for p in cfg["weak_tls"] if re.search(r"(?<![\w.])%s(?![\w.])" % re.escape(p), m.group(1))]
                if bad:
                    out.append(_f("IOT009", "Weak TLS in %s" % rel, "medium", "%s: %s" % (rel, m.group(0).strip()[:50]), "I7 Insecure data transfer and storage", "T1040", "Allow TLS 1.2 and 1.3 only.", "transport"))
    return out


CHECKS = [accounts, services, debug_interfaces, secrets, components, web_cgi, update_process, file_permissions, transport]


def run_all(fw, cfg):
    out = []
    for c in CHECKS:
        out.extend(c(fw, cfg))
    return out
