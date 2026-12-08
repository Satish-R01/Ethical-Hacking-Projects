import argparse
import json

from . import analyzer, config, report, rules


def run(rules_path, payloads_path, cfg):
    rs, bad = rules.parse(rules_path)
    with open(payloads_path, encoding="utf-8") as f:
        pl = json.load(f)
    res = analyzer.analyze(rs, pl, cfg)
    res["rules"] = len(rs)
    res["bad_rules"] = bad
    res["gap_score"] = analyzer.score(res, cfg)
    res["fixes"] = analyzer.fix_summary(res)
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="idsgap", description="IDS evasion gap analyzer (saved rules and sample strings only)")
    ap.add_argument("rules")
    ap.add_argument("payloads")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    ap.add_argument("--hardened", action="store_true", help="model a sensor with normalization and reassembly on")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    if a.hardened:
        cfg["sensor"].update(url_decode_passes=2, strip_sql_comments=True, collapse_slashes=True, reassemble_stream=True)
    res = run(a.rules, a.payloads, cfg)
    report.write(res, a.out)
    print("%d rules, %d payloads (%d covered), %d variants tested, %d evaded (%.1f%%), gap score %d/100" % (
        res["rules"], res["payloads"], res["covered"], res["variants_tested"], res["evaded"], res["evasion_rate"], res["gap_score"]))
    if res["uncovered"]:
        print("no rule at all for: " + ", ".join(res["uncovered"]))
    for r in res["matrix"]:
        ev = [k for k, v in r["variants"].items() if v == "EVADED"]
        print("  %-12s evaded by: %s" % (r["payload"], ", ".join(ev) or "nothing"))
    for x in res["fixes"]:
        print("  FIX: %s -> %s" % (x["fix"], ", ".join(x["closes"])))
    return 1 if res["evaded"] else 0
