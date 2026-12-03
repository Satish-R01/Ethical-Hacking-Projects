"""One parser per cleartext protocol. Each takes a Conversation and returns a list of Cred dicts:
{proto, user, secret, result, detail}. result is valid, failed or unknown."""
import base64
import re
from urllib.parse import parse_qsl


def _lines(data):
    return [ln for ln in data.decode("latin-1").replace("\r\n", "\n").split("\n") if ln != ""]


def _cred(proto, user, secret, result, detail):
    return {"proto": proto, "user": user, "secret": secret, "result": result, "detail": detail}


def _replies(data):
    """Server replies for FTP/SMTP style protocols, joining multi line replies like 250-... 250 ..."""
    out = []
    for ln in _lines(data):
        if len(ln) >= 4 and ln[:3].isdigit() and ln[3] == "-":
            continue
        out.append(ln)
    return out


def ftp(conv):
    cmds, reps = _lines(conv.client_data), _replies(conv.server_data)
    creds, user = [], None
    for i, c in enumerate(cmds):
        verb, _, arg = c.partition(" ")
        if verb.upper() == "USER":
            user = arg
        elif verb.upper() == "PASS":
            rep = reps[i + 1] if i + 1 < len(reps) else ""
            res = "valid" if rep.startswith("230") else "failed" if rep.startswith("530") else "unknown"
            creds.append(_cred("FTP", user, arg, res, rep[:60]))
    return creds


def pop3(conv):
    cmds, reps = _lines(conv.client_data), _lines(conv.server_data)
    creds, user = [], None
    for i, c in enumerate(cmds):
        verb, _, arg = c.partition(" ")
        if verb.upper() == "USER":
            user = arg
        elif verb.upper() == "PASS":
            rep = reps[i + 1] if i + 1 < len(reps) else ""
            res = "valid" if rep.startswith("+OK") else "failed" if rep.startswith("-ERR") else "unknown"
            creds.append(_cred("POP3", user, arg, res, rep[:60]))
    return creds


IMAP_LOGIN = re.compile(r'^(\S+)\s+LOGIN\s+("?)([^"\s]+)\2\s+("?)(.+?)\4$', re.I)


def imap(conv):
    reps = _lines(conv.server_data)
    creds = []
    for c in _lines(conv.client_data):
        m = IMAP_LOGIN.match(c)
        if not m:
            continue
        tag = m.group(1)
        rep = next((r for r in reps if r.startswith(tag + " ")), "")
        res = "valid" if rep.upper().startswith(tag.upper() + " OK") else "failed" if rep.startswith(tag + " NO") else "unknown"
        creds.append(_cred("IMAP", m.group(3), m.group(5), res, rep[:60]))
    return creds


def _b64(s):
    try:
        return base64.b64decode(s.strip(), validate=True).decode("utf-8", "replace")
    except (ValueError, base64.binascii.Error):
        return None


def smtp(conv):
    cmds, reps = _lines(conv.client_data), _replies(conv.server_data)
    creds = []
    i = 0
    while i < len(cmds):
        up = cmds[i].upper()
        if up.startswith("AUTH PLAIN"):
            parts = cmds[i].split()
            if len(parts) == 3:
                blob, idx = parts[2], i
            else:
                blob, idx = (cmds[i + 1] if i + 1 < len(cmds) else ""), i + 1
            dec = _b64(blob) or ""
            bits = dec.split("\0")
            if len(bits) >= 3:
                rep = reps[idx + 1] if idx + 1 < len(reps) else ""
                creds.append(_cred("SMTP", bits[1], bits[2], _smtp_res(rep), "AUTH PLAIN, " + rep[:50]))
            i = idx + 1
            continue
        if up.startswith("AUTH LOGIN") and i + 2 < len(cmds):
            user, pw = _b64(cmds[i + 1]), _b64(cmds[i + 2])
            rep = reps[i + 3] if i + 3 < len(reps) else ""
            if user is not None and pw is not None:
                creds.append(_cred("SMTP", user, pw, _smtp_res(rep), "AUTH LOGIN, " + rep[:50]))
            i += 3
            continue
        i += 1
    return creds


def _smtp_res(rep):
    return "valid" if rep.startswith("235") else "failed" if rep[:3] in ("535", "534", "454") else "unknown"


def _strip_iac(data):
    out, i = bytearray(), 0
    while i < len(data):
        b = data[i]
        if b == 255 and i + 1 < len(data):
            cmd = data[i + 1]
            if cmd in (251, 252, 253, 254):
                i += 3
                continue
            if cmd == 250:  # sub negotiation until IAC SE
                end = data.find(b"\xff\xf0", i)
                i = end + 2 if end >= 0 else len(data)
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out)


def telnet(conv):
    typed = _strip_iac(conv.client_data).decode("latin-1").replace("\r\n", "\n").replace("\r\0", "\n").replace("\r", "\n")
    shown = _strip_iac(conv.server_data).decode("latin-1")
    lines = [ln for ln in typed.split("\n")]
    if "login:" not in shown.lower() or len(lines) < 2:
        return []
    user, pw = lines[0].strip(), lines[1]
    after = shown.lower().split("password:", 1)[-1]
    if "incorrect" in after or "failed" in after:
        res = "failed"
    elif "last login" in after or re.search(r"[$#]\s*$", after.strip() + " ") or "welcome" in after:
        res = "valid"
    else:
        res = "unknown"
    return [_cred("Telnet", user, pw, res, "typed after login: prompt")]


USER_FIELDS = ("username", "user", "login", "email", "uname", "user_name")
PASS_FIELDS = ("password", "pass", "passwd", "pwd", "user_pass")


def _http_messages(data, is_request):
    msgs, rest = [], data
    while rest:
        head, sep, rest2 = rest.partition(b"\r\n\r\n")
        if not sep:
            break
        lines = head.decode("latin-1").split("\r\n")
        hdrs = {}
        for ln in lines[1:]:
            k, _, v = ln.partition(":")
            hdrs.setdefault(k.strip().lower(), []).append(v.strip())
        n = int((hdrs.get("content-length") or ["0"])[0] or 0)
        body, rest = rest2[:n], rest2[n:]
        if is_request and not re.match(r"^[A-Z]+ \S+ HTTP/", lines[0]):
            break
        msgs.append({"first": lines[0], "headers": hdrs, "body": body})
    return msgs


def http(conv):
    reqs = _http_messages(conv.client_data, True)
    resps = _http_messages(conv.server_data, False)
    creds = []
    for i, rq in enumerate(reqs):
        rs = resps[i] if i < len(resps) else None
        code = int(rs["first"].split()[1]) if rs and len(rs["first"].split()) > 1 else 0
        path = rq["first"].split()[1]
        for auth in rq["headers"].get("authorization", []):
            if auth.lower().startswith("basic "):
                dec = _b64(auth[6:]) or ""
                user, _, pw = dec.partition(":")
                res = "valid" if 200 <= code < 400 else "failed" if code in (401, 403) else "unknown"
                creds.append(_cred("HTTP Basic", user, pw, res, "%s -> %s" % (path, code or "no reply")))
        if rq["first"].startswith("POST") and rq["body"]:
            form = dict(parse_qsl(rq["body"].decode("latin-1"), keep_blank_values=True))
            pk = next((k for k in form if k.lower() in PASS_FIELDS), None)
            if pk:
                uk = next((k for k in form if k.lower() in USER_FIELDS), None)
                text = rs["body"].decode("latin-1").lower() if rs else ""
                if code in (301, 302, 303) or (code == 200 and "set-cookie" in (rs or {}).get("headers", {})
                                                and "invalid" not in text):
                    res = "valid"
                elif code in (401, 403) or "invalid" in text or "wrong" in text:
                    res = "failed"
                else:
                    res = "unknown"
                creds.append(_cred("HTTP Form", form.get(uk, ""), form[pk], res, "POST %s -> %s" % (path, code or "no reply")))
        if rs:
            for ck in rs["headers"].get("set-cookie", []):
                if "secure" not in ck.lower():
                    name, _, val = ck.split(";")[0].partition("=")
                    creds.append(_cred("HTTP Cookie", name, val, "valid" if val else "unknown",
                                       "session cookie sent without Secure on %s" % path))
    return creds


def _ber_len(b, i):
    n = b[i]
    if n < 0x80:
        return n, i + 1
    k = n & 0x7F
    return int.from_bytes(b[i + 1:i + 1 + k], "big"), i + 1 + k


def snmp_community(payload):
    """SNMP v1/v2c: SEQUENCE { INTEGER version, OCTET STRING community, PDU }"""
    try:
        if payload[0] != 0x30:
            return None
        _, i = _ber_len(payload, 1)
        if payload[i] != 0x02:
            return None
        ln, i = _ber_len(payload, i + 1)
        version = int.from_bytes(payload[i:i + ln], "big")
        i += ln
        if payload[i] != 0x04:
            return None
        ln, i = _ber_len(payload, i + 1)
        return version, payload[i:i + ln].decode("latin-1")
    except (IndexError, UnicodeDecodeError):
        return None


def snmp(conv):
    creds, seen = [], set()
    answered = any(side == "s2c" for side, _ in conv.udp)
    for side, data in conv.udp:
        if side != "c2s":
            continue
        got = snmp_community(data)
        if got and got[1] not in seen:
            seen.add(got[1])
            creds.append(_cred("SNMP", "v%s" % ("1" if got[0] == 0 else "2c"), got[1],
                               "valid" if answered else "unknown", "community string, agent %s" %
                               ("answered" if answered else "did not answer")))
    return creds


PARSERS = {"ftp": ftp, "pop3": pop3, "imap": imap, "smtp": smtp, "telnet": telnet, "http": http, "snmp": snmp}
