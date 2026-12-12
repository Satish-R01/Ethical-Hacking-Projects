import hashlib
import json
from collections import defaultdict
from math import gcd
from pathlib import Path

HEX_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
REF = {
    "CRY001": "CEH Module 20, T1110.002 Password Cracking",
    "CRY002": "CEH Module 20, T1110.002 Password Cracking",
    "CRY003": "CEH Module 20 (block cipher modes), T1600 Weaken Encryption",
    "CRY004": "CEH Module 20 (nonce misuse), T1600",
    "CRY005": "CEH Module 20 (key length), T1600.001",
    "CRY006": "CEH Module 20 (RSA attacks), T1600",
    "CRY007": "CEH Module 20 (batch GCD attack), T1552.004",
    "CRY008": "CEH Module 20 (SSL/TLS attacks), T1557",
    "CRY009": "CEH Module 20 (weak ciphers), T1557",
}
FIX = {
    "CRY001": "Move to bcrypt/scrypt/Argon2 with a per-user salt and force a reset.",
    "CRY002": "Replace unsalted fast hashes with Argon2id or bcrypt.",
    "CRY003": "Use AES-GCM or AES-CBC with random IV plus MAC, never ECB.",
    "CRY004": "Use a fresh random 96-bit nonce per message or a counter, rotate the key.",
    "CRY005": "Generate RSA 2048+ (3072 for long term) or use Ed25519 / ECDSA P-256.",
    "CRY006": "Use e=65537 and proper padding (OAEP / PSS).",
    "CRY007": "Regenerate both keys with a good CSPRNG, revoke the old certificates.",
    "CRY008": "Disable SSLv3, TLS1.0 and TLS1.1, allow TLS1.2+ only.",
    "CRY009": "Remove RC4, 3DES, EXPORT, NULL and MD5 cipher suites.",
}
NAME = {
    "CRY001": "Unsalted hash cracked from wordlist", "CRY002": "Unsalted fast hash", "CRY003": "ECB mode (repeating blocks)",
    "CRY004": "Nonce / IV reuse", "CRY005": "RSA key too short", "CRY006": "RSA weak public exponent",
    "CRY007": "RSA modulus shares a prime (factorable)", "CRY008": "Obsolete TLS/SSL protocol", "CRY009": "Weak cipher suite",
}


def finding(rid, obj, detail, cfg):
    return {"rule": rid, "name": NAME[rid], "object": obj, "score": cfg["weights"][rid], "ref": REF[rid], "detail": detail, "fix": FIX[rid]}


def load(folder, name):
    p = Path(folder) / f"{name}.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return []


def check_hashes(items, cfg):
    words = {}
    for w in cfg["wordlist"]:
        for algo in ("md5", "sha1", "sha256"):
            words[getattr(hashlib, algo)(str(w).encode()).hexdigest()] = str(w)
    out = []
    for it in items:
        hx = it["hash"].lower()
        if it["hash"].startswith(("$2a$", "$2b$", "$2y$", "$argon2", "$6$", "$scrypt")):
            continue
        if len(hx) in HEX_LEN:
            if hx in words:
                masked = words[hx][0] + "*" * (len(words[hx]) - 1)
                out.append(finding("CRY001", it["user"], f"{HEX_LEN[len(hx)]} cracked from lab wordlist (plaintext starts with '{words[hx][0]}', length {len(words[hx])}: {masked})", cfg))
            else:
                out.append(finding("CRY002", it["user"], f"{HEX_LEN[len(hx)]} without salt, not in the small lab wordlist", cfg))
    return out


def check_ecb(items, cfg):
    out, bs = [], cfg["block_size"]
    for it in items:
        raw = bytes.fromhex(it["hex"])
        blocks = [raw[i:i + bs] for i in range(0, len(raw) - bs + 1, bs)]
        reps = len(blocks) - len(set(blocks))
        if reps >= cfg["min_ecb_repeats"]:
            out.append(finding("CRY003", it["name"], f"{reps} repeated {bs}-byte block(s) in {len(blocks)} blocks (declared mode {it.get('mode')})", cfg))
    return out


def check_nonces(items, cfg):
    seen = defaultdict(list)
    for it in items:
        seen[(it["key_id"], it["nonce"].lower())].append(it)
    return [finding("CRY004", k[0], f"nonce {k[1][:8]}... used {len(v)} times with the same key ({v[0]['alg']})", cfg) for k, v in seen.items() if len(v) > 1]


def check_rsa(items, cfg):
    out = []
    mods = [(it["name"], int(it["n"])) for it in items]
    for it in items:
        n = int(it["n"])
        if n.bit_length() < cfg["min_rsa_bits"]:
            out.append(finding("CRY005", it["name"], f"{n.bit_length()} bit modulus, minimum {cfg['min_rsa_bits']}", cfg))
        if it["e"] in cfg["weak_exponents"]:
            out.append(finding("CRY006", it["name"], f"public exponent e={it['e']}", cfg))
    for i in range(len(mods)):
        for j in range(i + 1, len(mods)):
            g = gcd(mods[i][1], mods[j][1])
            if 1 < g < mods[i][1]:
                for nm in (mods[i][0], mods[j][0]):
                    out.append(finding("CRY007", nm, f"gcd with {mods[j][0] if nm == mods[i][0] else mods[i][0]} gives a {g.bit_length()} bit prime, private key can be rebuilt", cfg))
    return out


def check_tls(items, cfg):
    out = []
    for it in items:
        bad_p = [p for p in it["protocols"] if p in cfg["bad_protocols"]]
        if bad_p:
            out.append(finding("CRY008", it["host"], "offers " + ", ".join(bad_p), cfg))
        bad_c = [c for c in it["ciphers"] if any(str(w) in c for w in cfg["bad_cipher_words"]) or c.endswith("3DES-EDE-CBC") or "CBC3" in c]
        if bad_c:
            out.append(finding("CRY009", it["host"], "offers " + ", ".join(bad_c), cfg))
    return out


def run_all(folder, cfg):
    f = []
    f += check_hashes(load(folder, "hashes"), cfg)
    f += check_ecb(load(folder, "ciphertexts"), cfg)
    f += check_nonces(load(folder, "nonces"), cfg)
    f += check_rsa(load(folder, "rsa_keys"), cfg)
    f += check_tls(load(folder, "tls_configs"), cfg)
    return f


def grade(findings):
    worst = max([x["score"] for x in findings], default=0)
    total = min(100, worst + 5 * max(0, len(findings) - 1))
    return total, ("A" if total == 0 else "B" if total < 35 else "C" if total < 60 else "D" if total < 80 else "F")
