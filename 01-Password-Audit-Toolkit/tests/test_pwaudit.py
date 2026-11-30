"""Tests for the Password Audit Toolkit. Run with: pytest"""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from pwaudit import core, cracking, hashing, identify, policy, reporting
from pwaudit import rules as rules_mod

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


# --- hashing -------------------------------------------------------------
def test_md5_known_value():
    assert hashing.digest("md5", "password") == "5f4dcc3b5aa765d61d8327deb882cf99"


def test_sha1_known_value():
    assert hashing.digest("sha1", "qwerty") == "b1b3773a05c0ed0176787a4f1574ff0075f7521e"


def test_ntlm_known_value():
    # NTLM of "password" is a well known test vector.
    assert hashing.ntlm("password") == "8846f7eaee8fb117ad06bdd830b7586c"


def test_pure_md4_matches_known_vector():
    # MD4("") RFC 1320 test vector, forces the pure python path.
    assert hashing._md4_pure(b"") == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_unknown_algorithm_raises():
    with pytest.raises(ValueError):
        hashing.digest("md7", "x")


# --- identify ------------------------------------------------------------
def test_identify_md5_length():
    assert "md5" in identify.identify("5f4dcc3b5aa765d61d8327deb882cf99")


def test_identify_sha256():
    assert identify.identify("a" * 64) == ["sha256"]


def test_identify_rejects_non_hex():
    assert identify.identify("not-a-hash!!") == []


# --- rules ---------------------------------------------------------------
def test_rule_capitalize_and_append():
    assert rules_mod.apply_rule("password", "c$1") == "Password1"


def test_rule_prepend_and_reverse():
    assert rules_mod.apply_rule("abc", "^!") == "!abc"
    assert rules_mod.apply_rule("abc", "r") == "cba"


def test_candidates_are_unique():
    cands = list(rules_mod.candidates("x", [":", ":", "u"]))
    assert cands == ["x", "X"]


# --- cracking ------------------------------------------------------------
def test_crack_one_finds_password():
    words = ["welcome"]
    rules = [":", "c$1"]
    cands = cracking.build_candidate_map(words, rules)
    h = hashing.digest("sha256", "Welcome1")
    assert cracking.crack_one(h, "sha256", cands) == "Welcome1"


def test_crack_one_returns_none_when_absent():
    cands = cracking.build_candidate_map(["abc"], [":"])
    h = hashing.digest("md5", "zzz-not-here")
    assert cracking.crack_one(h, "md5", cands) is None


# --- policy --------------------------------------------------------------
def test_policy_flags_weak_algo_and_reuse():
    results = [
        {"username": "a", "hash": "x", "algorithm": "md5", "cracked": True, "plaintext": "Password1"},
        {"username": "b", "hash": "y", "algorithm": "md5", "cracked": True, "plaintext": "Password1"},
    ]
    findings, summary = policy.analyze(results)
    ids = {f["id"] for f in findings}
    assert "PA-002" in ids  # weak algorithm
    assert "PA-003" in ids  # reuse
    assert summary["cracked"] == 2


def test_policy_complexity_counts_classes():
    assert policy._complexity("abc") == 1
    assert policy._complexity("Abc1!") == 4


# --- end to end over the shipped samples ---------------------------------
def test_full_audit_over_samples():
    config = core.load_config(os.path.join(BASE, "config.yaml"))
    report = core.run_audit(os.path.join(BASE, "samples/hashes.txt"), config, base_dir=BASE)
    assert report["summary"]["total"] == 12
    assert report["summary"]["cracked"] >= 8
    assert any(r["username"] == "mallory" and not r["cracked"] for r in report["results"])


def test_report_html_has_tester_name(tmp_path):
    config = core.load_config(os.path.join(BASE, "config.yaml"))
    report = core.run_audit(os.path.join(BASE, "samples/hashes.txt"), config, base_dir=BASE)
    out = tmp_path / "r.html"
    reporting.write_html(str(out), report["results"], report["findings"],
                         report["summary"], report["stats"])
    text = out.read_text()
    assert "Satish R" in text
    assert "github.com/Satish-R01" in text
