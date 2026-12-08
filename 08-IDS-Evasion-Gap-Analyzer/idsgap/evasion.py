"""Transforms that change how a payload looks but keep its meaning. Used only on the saved sample strings.
Each returns a list of segments (one string = one packet). CEH: Evading IDS, Firewalls and Honeypots."""
import re
import urllib.parse


def _enc(s):
    return "".join("%%%02x" % ord(c) if c in " ;<>'/.=" else c for c in s)


def url_encode(t):
    return [_enc(t)]


def double_encode(t):
    return [urllib.parse.quote(_enc(t), safe="")]


def mixed_case(t):
    return ["".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(t))]


def sql_comment(t):
    return [t.replace(" ", "/**/")]


def tab_space(t):
    return [t.replace(" ", "\t")]


def plus_space(t):
    return [t.replace(" ", "+")]


def slash_obfuscation(t):
    return [t.replace("/", "//").replace("//", "/./", 1) if "/" in t else t]


def fragment(t):
    mid = len(t) // 2
    return [t[:mid], t[mid:]]


def null_byte(t):
    return [t.replace(" ", "%00 ", 1)]


TRANSFORMS = {
    "url-encode": url_encode, "double-encode": double_encode, "mixed-case": mixed_case, "sql-comment": sql_comment,
    "tab-space": tab_space, "plus-space": plus_space, "slash-obfuscation": slash_obfuscation,
    "tcp-fragment": fragment, "null-byte": null_byte,
}

FIX = {
    "url-encode": "normalize URL encoding before matching (http_inspect / decode once)",
    "double-encode": "decode repeatedly (2+ passes) or alert on any %25 in the URI",
    "mixed-case": "add nocase to the rule",
    "sql-comment": "strip /**/ comments or add a pcre like union\\s*(/\\*.*?\\*/)*\\s*select",
    "tab-space": "match whitespace with pcre \\s+ instead of one space",
    "plus-space": "treat + as space after decoding",
    "slash-obfuscation": "collapse // and /./ in the path before matching",
    "tcp-fragment": "enable stream reassembly so the rule sees the joined payload",
    "null-byte": "drop %00 before matching and alert on it",
}


def canonical(text):
    """Reduce any variant to a canonical form to prove it still means the same thing."""
    s = text
    for _ in range(3):
        s = urllib.parse.unquote(s)
    s = s.replace("\x00", "")
    s = re.sub(r"/\*.*?\*/", " ", s)
    s = s.replace("+", " ").replace("\t", " ")
    s = re.sub(r"/\./", "/", s)
    s = re.sub(r"/{2,}", "/", s)
    return re.sub(r"\s+", " ", s).lower()
