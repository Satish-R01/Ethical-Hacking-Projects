"""Builds fake lab crypto artifacts. Everything is generated locally from fixed seeds, nothing real."""
import hashlib, json, random
from pathlib import Path

R = random.Random(2026)
OUT = Path(__file__).resolve().parent / "samples"
OUT.mkdir(exist_ok=True)


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        n = R.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(n):
            return n


h = lambda f, s: getattr(hashlib, f)(s.encode()).hexdigest()
hashes = [
    {"user": "alice", "algo": "md5", "hash": h("md5", "password")},
    {"user": "bob", "algo": "sha1", "hash": h("sha1", "summer2026")},
    {"user": "carol", "algo": "sha256", "hash": h("sha256", "Zx9!kLm2#qWe-lab-long")},
    {"user": "dave", "algo": "md5", "hash": h("md5", "letmein")},
    {"user": "erin", "algo": "bcrypt", "hash": "$2b$12$LabSampleSaltLabSampleSOabcdefghijklmnopqrstuvwxyz01234"},
    {"user": "svc_lab", "algo": "sha256", "hash": h("sha256", "changeme")},
]
ecb_block = bytes(range(16))
enc = [
    {"name": "legacy-export.bin", "mode": "AES-ECB", "hex": (ecb_block + bytes(R.getrandbits(8) for _ in range(16)) + ecb_block + bytes(16)).hex()},
    {"name": "backup-2026.bin", "mode": "AES-CBC", "hex": bytes(R.getrandbits(8) for _ in range(64)).hex()},
]
nonces = [
    {"key_id": "k-payments", "alg": "AES-GCM", "nonce": "a1b2c3d4e5f60718293a4b5c"},
    {"key_id": "k-payments", "alg": "AES-GCM", "nonce": "0f1e2d3c4b5a69788796a5b4"},
    {"key_id": "k-payments", "alg": "AES-GCM", "nonce": "a1b2c3d4e5f60718293a4b5c"},
    {"key_id": "k-logs", "alg": "AES-CTR", "nonce": "00112233445566778899aabbccddeeff"},
    {"key_id": "k-logs", "alg": "AES-CTR", "nonce": "ffeeddccbbaa99887766554433221100"},
]
p_shared, q1, q2 = prime(512), prime(512), prime(512)
rsa = [
    {"name": "web-frontend", "n": str(prime(1024) * prime(1024)), "e": 65537},
    {"name": "old-vpn", "n": str(prime(256) * prime(256)), "e": 65537},
    {"name": "iot-gateway-a", "n": str(p_shared * q1), "e": 65537},
    {"name": "iot-gateway-b", "n": str(p_shared * q2), "e": 65537},
    {"name": "legacy-signer", "n": str(prime(1024) * prime(1024)), "e": 3},
]
tls = [
    {"host": "app.lab.example", "protocols": ["TLSv1.2", "TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256"]},
    {"host": "legacy.lab.example", "protocols": ["SSLv3", "TLSv1.0", "TLSv1.2"], "ciphers": ["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "RC4-SHA"]},
    {"host": "mail.lab.example", "protocols": ["TLSv1.1", "TLSv1.2"], "ciphers": ["AES256-SHA", "EXP-RC4-MD5"]},
]
for name, data in (("hashes", hashes), ("ciphertexts", enc), ("nonces", nonces), ("rsa_keys", rsa), ("tls_configs", tls)):
    (OUT / f"{name}.json").write_text(json.dumps(data, indent=2))
