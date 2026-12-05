import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from dosaudit import checks, cli, config, parser, report, scoring  # noqa: E402

SAMPLE = os.path.join(ROOT, "samples", "flows.csv")
CFG = config.load()


def fl(src, dst, dport=443, proto="tcp", flags="S", pkts=1, byt=60, dur=0.0, sport=40000, m=0, s=0):
    ts = "2026-01-01T00:%02d:%02dZ" % (m, s)
    return {"ts": ts, "_t": parser.parse_ts(ts), "src": src, "sport": sport, "dst": dst, "dport": dport, "proto": proto,
            "flags": flags, "pkts": pkts, "bytes": byt, "duration": dur}


def test_syn_flood_needs_volume_and_low_completion():
    flood = [fl("1.1.%d.%d" % (i // 200, i % 200), "10.0.0.10") for i in range(250)]
    assert checks.check_syn_flood(flood, CFG)
    assert not checks.check_syn_flood(flood[:50], CFG)


def test_busy_server_with_completed_handshakes_not_syn_flood():
    ok = [fl("1.1.%d.%d" % (i // 200, i % 200), "10.0.0.10", flags="SAF") for i in range(300)]
    assert not checks.check_syn_flood(ok, CFG)


def test_amplification_needs_many_reflectors():
    many = [fl("192.0.2.%d" % i, "10.0.0.20", proto="udp", flags="", sport=123, dport=5000 + i, pkts=10, byt=4000) for i in range(10)]
    assert checks.check_amplification(many, CFG)[0]["severity"] == "critical"
    assert not checks.check_amplification(many[:3], CFG)


def test_small_udp_replies_ignored():
    small = [fl("192.0.2.%d" % i, "10.0.0.20", proto="udp", flags="", sport=53, pkts=1, byt=100) for i in range(20)]
    assert not checks.check_amplification(small, CFG)


def test_slowloris_single_source():
    slow = [fl("203.0.113.9", "10.0.0.10", 80, flags="SA", pkts=5, byt=300, dur=120, sport=30000 + i) for i in range(50)]
    e = checks.check_slowloris(slow, CFG)
    assert e and e[0]["sources"] == 1


def test_http_flood_needs_many_sources():
    one = [fl("9.9.9.9", "10.0.0.30", flags="SAF", sport=1000 + i) for i in range(600)]
    assert not checks.check_http_flood(one, CFG)


def test_icmp_flood():
    assert checks.check_icmp_flood([fl("1.2.3.4", "10.0.0.40", proto="icmp", flags="", pkts=6000)], CFG)


def test_multi_vector_scores_higher():
    a = {"type": "syn_flood", "victim": "v", "severity": "high", "sources": 5, "start": "a"}
    b = {"type": "slowloris", "victim": "v", "severity": "medium", "sources": 1, "start": "b"}
    one = scoring.score_victims([a], CFG)[0]["score"]
    two = scoring.score_victims([a, b], CFG)[0]["score"]
    assert two == one + 30


def test_end_to_end_sample():
    summary, victims = cli.analyze(SAMPLE, CFG)
    assert summary["flows"] == 1772 and summary["events"] == 5
    assert victims[0]["victim"] == "10.0.0.10" and victims[0]["level"] == "Critical"
    assert {v["victim"]: v["vectors"] for v in victims}["10.0.0.20"] == ["amplification"]


def test_reports_and_exit(tmp_path):
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert d["victims"][0]["mitigations"]
    assert "10.0.0.10" in open(tmp_path / "report.html").read()
