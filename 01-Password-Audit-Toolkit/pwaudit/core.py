"""Core engine. Loads the input, runs cracking and policy, ties it together."""

import os

from . import cracking, identify, policy, reporting


def load_config(path):
    defaults = {
        "min_length": 12,
        "min_classes": 3,
        "wordlist": "samples/wordlist.txt",
        "rules": "samples/rules.txt",
    }
    if path and os.path.exists(path):
        import yaml
        with open(path, "r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        defaults.update({k: v for k, v in loaded.items() if v is not None})
    return defaults


def load_entries(path):
    """Read a hash file. Each line is user:hash or user:hash:algorithm.

    When the algorithm is missing I guess it from the hash shape. 32 char hex
    is ambiguous (md5 or ntlm), so if no algorithm is given I default to md5
    and note it.
    """
    entries = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) == 2:
                user, h = parts
                algo = (identify.identify(h) or ["unknown"])[0]
            elif len(parts) >= 3:
                user, h, algo = parts[0], parts[1], parts[2].lower()
            else:
                continue
            entries.append({"username": user, "hash": h, "algorithm": algo})
    return entries


def run_audit(hash_file, config, base_dir="."):
    entries = load_entries(hash_file)
    wordlist = cracking.load_wordlist(os.path.join(base_dir, config["wordlist"]))
    from . import rules as rules_mod
    rules = rules_mod.load_rules(os.path.join(base_dir, config["rules"]))

    results, stats = cracking.crack_all(entries, wordlist, rules)
    findings, summary = policy.analyze(
        results, min_length=config["min_length"], min_classes=config["min_classes"]
    )
    report = {
        "tool": "Password Audit Toolkit",
        "tester": reporting.TESTER,
        "summary": summary,
        "stats": stats,
        "findings": findings,
        "results": results,
    }
    return report
