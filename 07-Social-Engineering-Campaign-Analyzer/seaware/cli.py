import argparse

from . import analysis, config, parser, report


def main(argv=None):
    ap = argparse.ArgumentParser(prog="seaware", description="Analyze a saved phishing simulation export (offline, no emails are sent)")
    ap.add_argument("csv", help="simulation results CSV")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    try:
        rows, bad = parser.load(a.csv)
    except ValueError as e:
        print("error:", e)
        return 2
    res = analysis.analyze(rows, cfg)
    res["bad_rows"] = bad
    report.write(res, a.out)
    o = res["org"]
    print("%d emails (%d bad rows): click %.1f%%, submit %.1f%%, report %.1f%%  -> human risk index %d, grade %s" % (
        o["emails"], bad, o["click_rate"], o["submit_rate"], o["report_rate"], o["human_risk_index"], o["grade"]))
    print("Trend: " + "  ".join("%s %.1f%%" % (t["campaign"], t["click_rate"]) for t in res["trend"]))
    print("Worst triggers: " + ", ".join("%s %.1f%%" % (t["trigger"], t["click_rate"]) for t in res["by_trigger"][:3]))
    print("Departments by risk:")
    for d in res["departments"][:4]:
        print("  %-12s click %5.1f%%  report %5.1f%%  avg risk %5.1f%s" % (d["dept"], d["click_rate"], d["report_rate"], d["avg_risk"], "  ALERT" if d["alert"] else ""))
    print("Top people:")
    for u in res["users"][:5]:
        print("  %-32s %-10s score %3d %s" % (u["user"], u["dept"], u["score"], u["risk"]))
    print("Actions: %d (P1 %d)" % (len(res["actions"]), sum(1 for x in res["actions"] if x["priority"] == "P1")))
    return 1 if o["alert"] else 0
