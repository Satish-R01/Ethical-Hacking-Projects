import argparse
import json

from . import checks, config, report, scoring


def analyze(path, cfg):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    hosts = [scoring.host_summary(h, checks.run_all(h, cfg), cfg) for h in data["hosts"]]
    hosts.sort(key=lambda x: -x["score"])
    return {"hosts": hosts, "total_paths": sum(len(h["paths"]) for h in hosts)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="privesc", description="Linux privilege escalation path analyzer (saved lab data only, nothing is run)")
    ap.add_argument("enum", help="saved enumeration JSON")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    ap.add_argument("--fail-under", type=int, default=65, help="exit 1 when a host scores at or above this")
    a = ap.parse_args(argv)
    try:
        res = analyze(a.enum, config.load(a.config))
    except (OSError, ValueError, KeyError) as e:
        print("ERROR:", e)
        return 2
    report.write(res, a.out)
    print("%d hosts, %d escalation paths" % (len(res["hosts"]), res["total_paths"]))
    for h in res["hosts"]:
        print("%-15s score=%3d %-8s %d root paths" % (h["host"], h["score"], h["level"], h["root_paths"]))
        for p in h["paths"][:3]:
            print("    %3d %-9s %s" % (p["score"], p["technique"], p["vector"]))
    return 1 if any(h["score"] >= a.fail_under for h in res["hosts"]) else 0
