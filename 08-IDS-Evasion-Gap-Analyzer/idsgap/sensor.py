"""A small model of an IDS sensor: it normalizes the packet text a bit, then matches rule content."""
import re
import urllib.parse


def normalize(text, s):
    t = text
    for _ in range(int(s["url_decode_passes"])):
        t = urllib.parse.unquote(t)
    if s["url_decode_passes"]:
        t = t.replace("%00", "")
    if s["strip_sql_comments"]:
        t = re.sub(r"/\*.*?\*/", " ", t)
    if s["collapse_slashes"]:
        t = re.sub(r"/\./", "/", t)
        t = re.sub(r"/{2,}", "/", t)
    return t


def match(rule, segments, s):
    """Returns True if the rule fires on this list of packets."""
    packets = ["".join(segments)] if s["reassemble_stream"] else segments
    for p in packets:
        t = normalize(p, s)
        needle = rule["content"]
        if rule["nocase"] and s["honor_nocase"]:
            if needle.lower() in t.lower():
                return True
        elif needle in t:
            return True
    return False


def detect(rules, segments, s):
    return [r for r in rules if match(r, segments, s)]
