"""Password policy analysis.

After cracking I look at the cracked passwords and the raw hashes and build a
list of findings: weak algorithms, reused passwords, short passwords, no
complexity, and the overall cracked rate. Each finding has evidence, a risk
level, a fix, the CEH module and a MITRE ATT&CK id, which is what the report
needs.
"""

import re
from collections import Counter

# Algorithms that are fast or unsalted and should not store user passwords.
WEAK_ALGORITHMS = {"md5", "sha1", "ntlm"}

CEH_MODULE = "CEH Module 06 - System Hacking (Password Cracking)"


def _complexity(pw):
    classes = 0
    if re.search(r"[a-z]", pw):
        classes += 1
    if re.search(r"[A-Z]", pw):
        classes += 1
    if re.search(r"[0-9]", pw):
        classes += 1
    if re.search(r"[^A-Za-z0-9]", pw):
        classes += 1
    return classes


def analyze(results, min_length=12, min_classes=3):
    findings = []

    cracked = [r for r in results if r["cracked"]]
    total = len(results)

    # 1. Overall cracked rate
    if cracked:
        pct = round(100.0 * len(cracked) / total, 1) if total else 0.0
        risk = "high" if pct >= 50 else "medium"
        findings.append({
            "id": "PA-001",
            "title": "Passwords recovered by dictionary attack",
            "evidence": "%d of %d hashes cracked (%s%%) with a small wordlist and rules"
                        % (len(cracked), total, pct),
            "risk": risk,
            "fix": "Enforce long passphrases, block common words, add a slow salted hash.",
            "ceh_module": CEH_MODULE,
            "mitre": "T1110.002 Brute Force: Password Cracking",
        })

    # 2. Weak hash algorithm in use
    algos = sorted({r["algorithm"] for r in results if r["algorithm"] in WEAK_ALGORITHMS})
    if algos:
        findings.append({
            "id": "PA-002",
            "title": "Weak or unsalted hash algorithm",
            "evidence": "Hashes stored with: " + ", ".join(algos),
            "risk": "high",
            "fix": "Store passwords with bcrypt, scrypt or Argon2, never raw MD5/SHA1/NTLM.",
            "ceh_module": CEH_MODULE,
            "mitre": "T1003 OS Credential Dumping",
        })

    # 3. Reused passwords (same cracked plaintext for more than one user)
    plain_counts = Counter(r["plaintext"] for r in cracked)
    reused = {p: c for p, c in plain_counts.items() if c > 1}
    if reused:
        who = "; ".join("%s used by %d accounts" % (p, c) for p, c in reused.items())
        findings.append({
            "id": "PA-003",
            "title": "Reused passwords across accounts",
            "evidence": who,
            "risk": "high",
            "fix": "Block shared passwords, check against a breach list, use unique secrets.",
            "ceh_module": CEH_MODULE,
            "mitre": "T1078 Valid Accounts",
        })

    # 4. Short passwords
    short = [r for r in cracked if len(r["plaintext"]) < min_length]
    if short:
        sample = ", ".join("%s(%d)" % (r["username"], len(r["plaintext"])) for r in short[:6])
        findings.append({
            "id": "PA-004",
            "title": "Passwords shorter than policy",
            "evidence": "%d cracked passwords under %d chars: %s"
                        % (len(short), min_length, sample),
            "risk": "medium",
            "fix": "Require at least %d characters, prefer passphrases." % min_length,
            "ceh_module": CEH_MODULE,
            "mitre": "T1110 Brute Force",
        })

    # 5. Low complexity
    low = [r for r in cracked if _complexity(r["plaintext"]) < min_classes]
    if low:
        sample = ", ".join("%s" % r["username"] for r in low[:6])
        findings.append({
            "id": "PA-005",
            "title": "Passwords below complexity policy",
            "evidence": "%d cracked passwords use fewer than %d character classes: %s"
                        % (len(low), min_classes, sample),
            "risk": "medium",
            "fix": "Require a mix of upper, lower, digit and symbol, or a long passphrase.",
            "ceh_module": CEH_MODULE,
            "mitre": "T1110 Brute Force",
        })

    summary = {
        "total": total,
        "cracked": len(cracked),
        "uncracked": total - len(cracked),
        "findings": len(findings),
        "high": sum(1 for f in findings if f["risk"] == "high"),
    }
    return findings, summary
