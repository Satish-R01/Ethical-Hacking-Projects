import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from idsgap import analyzer, cli, config, evasion, rules, sensor  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "samples", "rules.rules")
PAY = os.path.join(ROOT, "samples", "payloads.json")


def cfg(**kw):
    c = config.load()
    c["sensor"].update(kw)
    return c


def test_rules_parse_and_bad_lines(tmp_path):
    p = tmp_path / "r.rules"
    p.write_text('alert tcp any any -> any 80 (msg:"a"; content:"x"; nocase; sid:1;)\nthis is not a rule\n# comment\n')
    rs, bad = rules.parse(str(p))
    assert len(rs) == 1 and rs[0]["nocase"] and bad == 1


def test_canonical_proves_same_meaning():
    t = "GET /item?id=1 union select a"
    for name in ("url-encode", "double-encode", "sql-comment", "tab-space", "plus-space", "mixed-case"):
        assert evasion.canonical("".join(evasion.TRANSFORMS[name](t))) == evasion.canonical(t), name


def test_fragment_splits_into_two_packets():
    assert len(evasion.fragment("abcdef")) == 2


def test_sensor_nocase_and_decode():
    r = {"content": "union select", "nocase": True}
    s = cfg()["sensor"]
    assert sensor.match(r, ["UnIoN SeLeCt"], s)
    assert not sensor.match(r, ["union%20select"], dict(s, url_decode_passes=0))
    assert sensor.match(r, ["union%20select"], s)


def test_reassembly_catches_fragments():
    r = {"content": "<script", "nocase": True}
    s = cfg()["sensor"]
    assert not sensor.match(r, ["...<scr", "ipt>..."], s)
    assert sensor.match(r, ["...<scr", "ipt>..."], dict(s, reassemble_stream=True))


def test_default_sensor_has_gaps_hardened_fewer():
    rs, _ = rules.parse(RULES)
    pl = json.load(open(PAY))
    weak = analyzer.analyze(rs, pl, cfg())
    hard = analyzer.analyze(rs, pl, cfg(url_decode_passes=2, strip_sql_comments=True, collapse_slashes=True, reassemble_stream=True))
    assert weak["evaded"] > hard["evaded"] > 0
    assert weak["uncovered"] == ["rce-wget-lab"]


def test_double_encode_evades_single_decode():
    rs, _ = rules.parse(RULES)
    res = analyzer.analyze(rs, json.load(open(PAY)), cfg())
    assert any(g["evasion"] == "double-encode" and g["payload"] == "lfi-passwd" for g in res["gaps"])


def test_sql_comment_only_for_sql_payloads():
    rs, _ = rules.parse(RULES)
    res = analyzer.analyze(rs, json.load(open(PAY)), cfg())
    assert all(g["payload"].startswith("sqli") for g in res["gaps"] if g["evasion"] == "sql-comment")


def test_score_and_fix_summary():
    c = cfg()
    res = cli.run(RULES, PAY, c)
    assert 0 < res["gap_score"] <= 100 and res["fixes"]


def test_cli_exit_and_reports(tmp_path):
    assert cli.main([RULES, PAY, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["gaps"] and (tmp_path / "report.html").exists()
