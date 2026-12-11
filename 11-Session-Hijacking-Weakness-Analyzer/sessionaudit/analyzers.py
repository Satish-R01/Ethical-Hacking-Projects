"""Analyzers work on saved lab capture data only (no network access)."""
import base64
import binascii
import math
import re
from collections import Counter

# finding id -> (title, CEH topic, MITRE, severity)
INFO = {
    "predictable": ("Predictable / sequential session IDs", "Session prediction", "T1539", "CRITICAL"),
    "low_entropy": ("Low entropy session IDs", "Brute forcing session IDs", "T1539", "HIGH"),
    "fixation": ("Session fixation: ID not changed after login", "Session fixation", "T1563", "HIGH"),
    "flags": ("Missing cookie flags", "Session sniffing / XSS theft", "T1539", "MEDIUM"),
    "long_life": ("Session lifetime too long", "Session replay", "T1550.004", "LOW"),
    "encoded_data": ("Token carries readable data (user, time)", "Session prediction", "T1539", "HIGH"),
    "url_token": ("Session ID in the URL", "Session leakage (Referer, logs)", "T1539", "MEDIUM"),
    "no_logout_invalidation": ("Token still valid after logout", "Session replay", "T1550.004", "HIGH"),
    "no_binding": ("Token accepted from a different IP / user agent", "Session hijacking", "T1550.004", "MEDIUM"),
}


def shannon(s):
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


def charset_bits(tok):
    """Bits per character from the observed alphabet, not above the log2 of the alphabet size."""
    if re.fullmatch(r"[0-9]+", tok):
        size = 10
    elif re.fullmatch(r"[0-9a-f]+", tok):
        size = 16
    elif re.fullmatch(r"[A-Za-z0-9]+", tok):
        size = 62
    else:
        size = 64
    return math.log2(size)


def estimate_entropy(tokens):
    """Conservative estimate: min(Shannon over all chars, alphabet bits) * length, then penalise duplicates."""
    if not tokens:
        return 0.0
    per_char = min(shannon("".join(tokens)), charset_bits(tokens[0]))
    bits = per_char * len(tokens[0])
    if len(set(tokens)) < len(tokens):
        bits /= 2
    return round(bits, 1)


def as_int(tok):
    for base in (10, 16):
        try:
            return int(tok, base)
        except ValueError:
            continue
    return None


def sequential(tokens, max_step):
    nums = [as_int(t) for t in tokens]
    if len(tokens) < 3 or any(n is None for n in nums):
        return False
    steps = [b - a for a, b in zip(nums, nums[1:])]
    return all(0 < s <= max_step for s in steps)


def decoded_data(tok):
    """True if the token base64 decodes into readable text such as user:timestamp."""
    try:
        raw = base64.urlsafe_b64decode(tok + "=" * (-len(tok) % 4)).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if re.search(r"[a-z]{3,}", raw) and re.search(r"[:|,;]", raw):
        return raw
    return None


def analyze_app(app, cfg):
    """app is a dict from the capture file; returns a list of findings."""
    out = []
    toks = app["tokens"]

    def add(fid, evidence):
        t, ceh, m, s = INFO[fid]
        out.append({"id": fid, "title": t, "ceh": ceh, "mitre": m, "severity": s, "evidence": evidence})

    if sequential(toks, cfg["sequential_max_step"]):
        add("predictable", f"tokens grow by small steps: {', '.join(toks[:3])} ...")
    bits = estimate_entropy(toks)
    if bits < cfg["min_entropy_bits"] or len(toks[0]) < cfg["min_length"]:
        add("low_entropy", f"about {bits} bits over {len(toks[0])} characters (need {cfg['min_entropy_bits']})")
    dec = decoded_data(toks[0])
    if dec:
        add("encoded_data", f"base64 token decodes to '{dec}'")
    if app.get("pre_login_token") and app.get("pre_login_token") == app.get("post_login_token"):
        add("fixation", "same session ID before and after login")
    missing = [f for f in cfg["required_flags"] if f.lower() not in {x.lower() for x in app.get("cookie_flags", [])}]
    if missing:
        add("flags", "missing: " + ", ".join(missing))
    if app.get("max_age_hours", 0) > cfg["max_session_hours"]:
        add("long_life", f"cookie lives {app['max_age_hours']} h (limit {cfg['max_session_hours']} h)")
    if app.get("token_in_url"):
        add("url_token", "login redirect carries ?sid= in the URL")
    if app.get("valid_after_logout"):
        add("no_logout_invalidation", "replayed old token after logout still returned 200")
    if app.get("accepted_from_other_ip"):
        add("no_binding", "replay from a different IP and user agent returned 200")
    return out
