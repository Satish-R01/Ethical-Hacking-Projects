"""The cracking engine.

This is a dictionary attack with rules. For each hash I know the algorithm, I
build candidates from the wordlist and the rules, hash each candidate and
compare. It is a lab tool, so it only ever cracks the sample hashes that ship
with the project.
"""

import time

from . import hashing
from . import rules as rules_mod


def load_wordlist(path):
    words = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            w = line.rstrip("\n")
            if w:
                words.append(w)
    return words


def build_candidate_map(words, rules):
    """Pre-build the candidate list once. Reused for every hash and algorithm."""
    out = []
    seen = set()
    for w in words:
        for cand in rules_mod.candidates(w, rules):
            if cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def crack_one(hash_str, algorithm, candidates):
    """Return the plaintext for one hash, or None if no candidate matched."""
    target = hash_str.strip().lower()
    for cand in candidates:
        if hashing.digest(algorithm, cand) == target:
            return cand
    return None


def crack_all(entries, words, rules):
    """entries is a list of dicts with keys: username, hash, algorithm.

    Returns a result list, one dict per entry, plus simple run stats.
    """
    candidates = build_candidate_map(words, rules)
    results = []
    start = time.time()
    for e in entries:
        algo = e["algorithm"]
        plain = None
        if algo in hashing.ALGORITHMS:
            plain = crack_one(e["hash"], algo, candidates)
        results.append({
            "username": e.get("username", ""),
            "hash": e["hash"],
            "algorithm": algo,
            "cracked": plain is not None,
            "plaintext": plain,
        })
    elapsed = time.time() - start
    stats = {
        "candidates_per_hash": len(candidates),
        "hashes_total": len(entries),
        "hashes_cracked": sum(1 for r in results if r["cracked"]),
        "seconds": round(elapsed, 3),
    }
    return results, stats
