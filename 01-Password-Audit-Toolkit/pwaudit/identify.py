"""Hash identification.

Given a hash string this guesses which algorithm made it, using the length and
the characters. It is a guess, same as hashid or hash-identifier. Several
algorithms share a length (MD5 and NTLM are both 32 hex chars), so I return a
list of candidates in the order I would try them.
"""

import re

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# length in hex chars -> candidate algorithms, best guess first
_BY_LENGTH = {
    32: ["md5", "ntlm"],
    40: ["sha1"],
    64: ["sha256"],
    128: ["sha512"],
}


def identify(hash_str: str):
    """Return a list of likely algorithm names for a raw hash string."""
    h = hash_str.strip()
    if not h or not HEX_RE.match(h):
        return []
    return list(_BY_LENGTH.get(len(h), []))


def looks_like_hash(token: str) -> bool:
    token = token.strip()
    return bool(token) and HEX_RE.match(token) is not None and len(token) in _BY_LENGTH
