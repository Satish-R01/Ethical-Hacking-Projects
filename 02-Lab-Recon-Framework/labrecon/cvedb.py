"""Version to CVE lookup from a local JSON file. No internet needed."""

import json
import re


def version_tuple(text):
    """'7.2p2' -> (7, 2, 2), '2.4.49' -> (2, 4, 49)."""
    nums = re.findall(r"\d+", text or "")
    return tuple(int(n) for n in nums)


def _pad(a, b):
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)), b + (0,) * (n - len(b))


def in_range(version, start, fixed):
    v, lo = _pad(version_tuple(version), version_tuple(start))
    v, hi = _pad(v, version_tuple(fixed))
    return lo <= v < hi


class CVEDatabase:
    def __init__(self, entries):
        self.entries = entries

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f)["entries"])

    def lookup(self, product, version):
        if not product or not version:
            return []
        hits = [
            e for e in self.entries
            if e["product"] == product and in_range(version, e["affected_from"], e["fixed_in"])
        ]
        return sorted(hits, key=lambda e: -e["cvss"])
