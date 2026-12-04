import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wifiaudit import checks, cli, config, parser, scoring  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(ROOT, "samples", "scan.csv")
DEAUTH = os.path.join(ROOT, "samples", "deauth.csv")
CFG = config.load()


def ap(bssid, essid, privacy="WPA2", cipher="CCMP", auth="PSK", wps=False, power=-50):
    return {"bssid": bssid, "essid": essid, "privacy": privacy, "cipher": cipher, "auth": auth, "wps": wps,
            "power": power, "channel": 1, "beacons": 10}


def rules(f):
    return [x["rule"] for x in f]


def test_parser_reads_both_blocks():
    aps, st = parser.load_scan(SCAN)
    assert len(aps) == 9 and len(st) == 6
    assert any(s["probes"] == ["FreeWiFi", "Airport_Free", "HomeOffice-7"] for s in st)


def test_wep_open_tkip_wps():
    f = checks.check_encryption([ap("A", "x", "WEP", "WEP", ""), ap("B", "y", "OPN", "", ""),
                                 ap("C", "z", "WPA", "TKIP"), ap("D", "w", wps=True)], CFG)
    assert {"wep", "open_network", "tkip", "wps_enabled"} <= set(rules(f))


def test_good_ap_is_clean():
    assert checks.check_encryption([ap("A", "home")], CFG) == []


def test_evil_twin_vs_rogue():
    approved = ap("02:AA:00:00:00:01", "LabCorp-Staff")
    twin = ap("02:99:00:00:00:01", "LabCorp-Staff", "OPN", "", "")
    rogue = ap("02:99:00:00:00:02", "LabCorp-Staff")
    f = checks.check_rogue_and_twin([approved, twin, rogue], CFG)
    d = {x["bssid"]: x["rule"] for x in f}
    assert d == {"02:99:00:00:00:01": "evil_twin", "02:99:00:00:00:02": "rogue_ap"}


def test_approved_ap_not_flagged():
    assert checks.check_rogue_and_twin([ap("02:AA:00:00:00:01", "LabCorp-Staff")], CFG) == []


def test_deauth_threshold():
    few = [{"bssid": "A", "client": "C"}] * 5
    many = [{"bssid": "A", "client": "FF:FF:FF:FF:FF:FF"}] * 40
    assert checks.check_deauth(few, CFG) == []
    r = checks.check_deauth(many, CFG)
    assert r and "broadcast" in r[0]["evidence"]


def test_probe_leak_and_hidden_reveal():
    aps, st = parser.load_scan(SCAN)
    assert checks.check_probes(st, aps, CFG)
    assert checks.reveal_hidden(aps, st) == {"02:CC:00:00:00:22": "CorpBackhaul-Secure"}


def test_sample_audit_and_scores():
    res = cli.audit(SCAN, DEAUTH, CFG)
    assert res["posture"] == "Poor" and res["risk"] == 100
    r = set(rules(res["findings"]))
    assert {"evil_twin", "rogue_ap", "wep", "deauth_flood", "hidden_ssid", "probe_leak"} <= r
    assert res["per_ap"][0]["score"] >= res["per_ap"][-1]["score"]
    hidden = [f for f in res["findings"] if f["rule"] == "hidden_ssid"][0]
    assert "CorpBackhaul-Secure" in hidden["evidence"]


def test_cleanest_posture():
    _, total, posture = scoring.score([], CFG)
    assert (total, posture) == (0, "Good")


def test_cli_outputs(tmp_path):
    assert cli.main([SCAN, "--deauth", DEAUTH, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["aps"] == 9
    assert "Wireless Audit" in open(tmp_path / "report.html").read()
