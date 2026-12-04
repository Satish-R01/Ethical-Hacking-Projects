import argparse
import sys

from . import checks, config, parser, report, scoring


def audit(scan, deauth, cfg):
    aps, stations = parser.load_scan(scan)
    d = parser.load_deauth(deauth) if deauth else []
    findings = checks.run_all(aps, stations, d, cfg)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["bssid"]))
    per_ap, total, posture = scoring.score(findings, cfg)
    return {"aps": len(aps), "stations": len(stations), "findings": findings, "per_ap": per_ap,
            "risk": total, "posture": posture, "ceh": cfg["ceh_module"]}


def main(argv=None):
    p = argparse.ArgumentParser(prog="wifiaudit", description="Audit a SAVED wireless scan file. It never touches the air. "
                                "Lab use only - only for networks you own or have written permission to test.")
    p.add_argument("scan", help="airodump-style CSV")
    p.add_argument("--deauth", help="deauth log CSV (time,bssid,client)")
    p.add_argument("-c", "--config")
    p.add_argument("-o", "--output", default="output")
    a = p.parse_args(argv)
    res = audit(a.scan, a.deauth, config.load(a.config))
    report.write_all(res, a.output)
    print("%d APs, %d stations, %d findings - posture %s (%d/100)" % (res["aps"], res["stations"], len(res["findings"]), res["posture"], res["risk"]))
    for f in res["findings"]:
        print("  %-8s %-52s %-17s %s" % (f["severity"].upper(), f["title"][:52], f["bssid"], f["essid"]))
    return 1 if any(f["severity"] in ("critical", "high") for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
