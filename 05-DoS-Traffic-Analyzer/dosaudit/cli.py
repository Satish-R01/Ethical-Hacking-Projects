import argparse

from . import checks, config, parser, report, scoring


def analyze(path, cfg):
    flows, bad = parser.load(path)
    events = []
    for chk in checks.ALL:
        events.extend(chk(flows, cfg))
    victims = scoring.score_victims(events, cfg)
    return {"flows": len(flows), "bad_rows": bad, "events": len(events)}, victims


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dosaudit", description="Analyze a SAVED flow CSV for DoS patterns. Offline only - "
                                 "never generates traffic. Lab use only, no permission = no use.")
    ap.add_argument("flows", help="flow CSV file")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    a = ap.parse_args(argv)
    summary, victims = analyze(a.flows, config.load(a.config))
    report.write(victims, summary, a.out)
    print("%d flows, %d attack events, %d victims" % (summary["flows"], summary["events"], len(victims)))
    for v in victims:
        print("%-12s %-13s score=%3d %-8s vectors: %s%s" % (v["victim"], v["name"], v["score"], v["level"], ", ".join(v["vectors"]),
                                                          " (distributed, %d sources)" % v["max_sources"] if v["distributed"] else ""))
    return 1 if any(v["level"] in ("High", "Critical") for v in victims) else 0
