"""Command line: analyze a pcap, or build the lab sample."""
import argparse
import os
import sys

from . import analyzer, config, labgen, pcap, report


def build_parser():
    p = argparse.ArgumentParser(prog="credsniff", description="Find cleartext credentials in a saved lab pcap")
    p.add_argument("-c", "--config", help="settings file (default config.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="read a pcap and report credentials")
    a.add_argument("pcap")
    a.add_argument("--show-secrets", action="store_true", help="print passwords in clear (lab only)")
    a.add_argument("--min-severity", choices=["Low", "Medium", "High", "Critical"], default="Low")
    a.add_argument("-o", "--out", help="folder for report.json and report.html")
    a.add_argument("--json", action="store_true")
    m = sub.add_parser("make-sample", help="write the fake lab capture")
    m.add_argument("--path", default=os.path.join("samples", "lab-capture.pcap"))
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd == "make-sample":
        os.makedirs(os.path.dirname(args.path) or ".", exist_ok=True)
        print("wrote %d packets to %s" % (labgen.build(args.path), args.path))
        return 0
    try:
        cfg = config.load(args.config)
    except OSError as ex:
        print("cannot read config: %s" % ex, file=sys.stderr)
        return 2
    try:
        packets, skipped = pcap.read(args.pcap)
    except (OSError, pcap.PcapError) as ex:
        print("cannot read pcap: %s" % ex, file=sys.stderr)
        return 2
    result = analyzer.analyze(packets, cfg, skipped)
    order = ["Low", "Medium", "High", "Critical"]
    result["findings"] = [f for f in result["findings"] if order.index(f["severity"]) >= order.index(args.min_severity)]
    shown = analyzer.redact(result, args.show_secrets or not cfg.get("mask_secrets", True))
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as f:
            f.write(report.to_json(shown))
        with open(os.path.join(args.out, "report.html"), "w", encoding="utf-8") as f:
            f.write(report.to_html(shown))
        print("reports written to %s" % args.out, file=sys.stderr)
    print(report.to_json(shown) if args.json else report.text(shown))
    return 1 if result["summary"]["credentials"] else 0
