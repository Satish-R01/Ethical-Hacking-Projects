import argparse
import json
from . import config, analyzers, scoring, report


def run(path, cfg):
    data = json.load(open(path, encoding="utf-8"))
    results = []
    for app in data["apps"]:
        f = analyzers.analyze_app(app, cfg)
        risk, grade, worst = scoring.score(f, cfg)
        results.append({"app": app["name"], "risk": risk, "grade": grade, "worst": worst,
                        "findings": f, "attack_path": scoring.hijack_steps(f)})
    return sorted(results, key=lambda r: -r["risk"])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sessionaudit", description="Audit saved lab session captures (offline)")
    ap.add_argument("capture", help="JSON capture file")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    res = run(a.capture, config.load(a.config))
    report.write(res, a.output)
    for r in res:
        print(f"{r['app']:12} grade={r['grade']} risk={r['risk']:3} worst={r['worst']:8} findings={','.join(f['id'] for f in r['findings']) or '-'}")
    return 2 if any(r["worst"] in ("CRITICAL", "HIGH") for r in res) else 0
