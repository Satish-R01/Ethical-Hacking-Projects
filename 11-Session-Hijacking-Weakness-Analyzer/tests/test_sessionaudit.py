import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sessionaudit import analyzers as A, scoring, cli, config

CFG = config.load()
GOOD = {"name": "x", "tokens": ["9f2c71ab03de45f6a1b2c3d4e5f60718", "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "f1e2d3c4b5a69788796a5b4c3d2e1f00"],
        "pre_login_token": "a", "post_login_token": "b", "cookie_flags": ["Secure", "HttpOnly", "SameSite"], "max_age_hours": 1}


def ids(app):
    return {f["id"] for f in A.analyze_app(app, CFG)}


def test_shannon_and_entropy():
    assert A.shannon("aaaa") == 0
    assert A.estimate_entropy(["12345678"]) < 40


def test_sequential_pos_neg():
    assert A.sequential(["100", "105", "110"], 1000)
    assert not A.sequential(["100", "9000000", "5"], 1000)
    assert not A.sequential(["100", "105"], 1000)


def test_decoded_data():
    import base64
    t = base64.urlsafe_b64encode(b"user7:1760000000").decode().rstrip("=")
    assert A.decoded_data(t) and A.decoded_data("9f2c71ab03de45f6a1b2c3d4e5f60718") is None


def test_good_app_is_clean():
    assert ids(GOOD) == set()


def test_each_finding():
    bad = dict(GOOD, tokens=["1001", "1002", "1003"], post_login_token="a", cookie_flags=["Secure"],
               max_age_hours=100, token_in_url=True, valid_after_logout=True, accepted_from_other_ip=True)
    got = ids(bad)
    assert {"predictable", "low_entropy", "fixation", "flags", "long_life", "url_token", "no_logout_invalidation", "no_binding"} <= got


def test_flags_message_lists_missing():
    f = [x for x in A.analyze_app(dict(GOOD, cookie_flags=["Secure"]), CFG) if x["id"] == "flags"][0]
    assert "HttpOnly" in f["evidence"] and "SameSite" in f["evidence"]


def test_score_grade_and_path():
    f = A.analyze_app(dict(GOOD, tokens=["1001", "1002", "1003"], post_login_token="a"), CFG)
    s, g, w = scoring.score(f, CFG)
    assert w == "CRITICAL" and g in ("D", "F")
    assert scoring.score([], CFG) == (0, "A", "NONE")
    assert "Predict" in scoring.hijack_steps(f)[0]


def test_sample_grades(tmp_path):
    res = {r["app"]: r for r in cli.run(ROOT / "samples" / "capture.json", CFG)}
    assert res["lab-shop"]["grade"] == "F" and res["lab-bank"]["grade"] == "A"
    assert "encoded_data" in {f["id"] for f in res["lab-forum"]["findings"]}


def test_cli_exit_and_reports(tmp_path):
    assert cli.main([str(ROOT / "samples" / "capture.json"), "-o", str(tmp_path)]) == 2
    assert (tmp_path / "report.json").exists() and (tmp_path / "report.html").exists()
