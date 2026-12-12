import hashlib
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cryptoaudit import config, checks, cli

CFG = config.load()
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_cracked_unsalted_md5():
    f = checks.check_hashes([{"user": "u", "hash": hashlib.md5(b"password").hexdigest()}], CFG)
    assert f[0]["rule"] == "CRY001" and "password" not in f[0]["detail"]


def test_strong_unsalted_not_cracked_but_flagged():
    f = checks.check_hashes([{"user": "u", "hash": hashlib.sha256(b"long-unknown-pass-xyz").hexdigest()}], CFG)
    assert f[0]["rule"] == "CRY002"


def test_bcrypt_is_fine():
    assert checks.check_hashes([{"user": "u", "hash": "$2b$12$abcdefghijklmnopqrstuv"}], CFG) == []


def test_ecb_detected_cbc_not():
    blk = "00" * 16
    assert checks.check_ecb([{"name": "a", "hex": blk + blk}], CFG)
    assert not checks.check_ecb([{"name": "b", "hex": "00" * 16 + "01" * 16}], CFG)


def test_nonce_reuse_only_same_key():
    n = [{"key_id": "k1", "alg": "AES-GCM", "nonce": "aa"}, {"key_id": "k2", "alg": "AES-GCM", "nonce": "aa"}]
    assert checks.check_nonces(n, CFG) == []
    n.append({"key_id": "k1", "alg": "AES-GCM", "nonce": "AA"})
    assert len(checks.check_nonces(n, CFG)) == 1


def test_rsa_short_exponent_and_shared_prime():
    p, q1, q2 = 1000003, 1000033, 1000037
    items = [{"name": "a", "n": str(p * q1), "e": 3}, {"name": "b", "n": str(p * q2), "e": 65537}]
    rules = [x["rule"] for x in checks.check_rsa(items, CFG)]
    assert "CRY005" in rules and "CRY006" in rules and rules.count("CRY007") == 2


def test_tls_protocols_and_ciphers():
    f = checks.check_tls([{"host": "h", "protocols": ["TLSv1.0", "TLSv1.2"], "ciphers": ["RC4-SHA", "ECDHE-RSA-AES128-GCM-SHA256"]}], CFG)
    assert {x["rule"] for x in f} == {"CRY008", "CRY009"}


def test_modern_tls_clean():
    assert checks.check_tls([{"host": "h", "protocols": ["TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384"]}], CFG) == []


def test_missing_file_is_empty(tmp_path):
    assert checks.run_all(tmp_path, CFG) == []


def test_grade():
    assert checks.grade([])[1] == "A"
    assert checks.grade([{"score": 60}, {"score": 40}])[1] in ("D", "F")


def test_sample_and_cli(tmp_path):
    f = checks.run_all(SAMPLES, CFG)
    rules = {x["rule"] for x in f}
    assert rules == {"CRY001", "CRY002", "CRY003", "CRY004", "CRY005", "CRY006", "CRY007", "CRY008", "CRY009"}
    assert cli.main([str(SAMPLES), "-o", str(tmp_path)]) == 2
    assert (tmp_path / "report.json").exists()
