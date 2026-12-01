"""Command line for the Lab Recon Framework."""

import argparse
import os
import sys
import time

from . import core, reporting, safety
from .lab import Lab

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _print_report(report):
    s = report["summary"]
    print("satish@kali lab recon")
    print("-" * 60)
    print("target      : %s (lab only)" % report["target"])
    print("ports tried : %d" % report["ports_scanned"])
    print("open ports  : %d" % s["open_ports"])
    print("-" * 60)
    print("%-6s %-8s %-18s %s" % ("PORT", "SERVICE", "PRODUCT", "CVES"))
    for v in report["services"]:
        prod = ("%s %s" % (v["product"], v["version"])).strip()
        print("%-6d %-8s %-18s %s" % (v["port"], v["service"], prod, ",".join(v["cves"]) or "-"))
    print("-" * 60)
    print("findings    : %d" % s["findings"])
    for f in report["findings"]:
        print("  [%-8s] %-5d %s" % (f["severity"].upper(), f["port"], f["title"]))


def _load(args):
    cfg_path = os.path.join(HERE, "config.yaml") if args.config is None else args.config
    return core.load_config(cfg_path)


def cmd_lab(args):
    cfg = _load(args)
    with Lab(cfg["lab"]["host"], cfg["lab"]["services"]) as lab:
        print("lab running on 127.0.0.1, press Ctrl+C to stop")
        for name, port in lab.ports.items():
            print("  %-7s %d" % (name, port))
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("stopped")
    return 0


def cmd_scan(args):
    cfg = _load(args)
    try:
        report = core.run_scan(args.target, cfg, base_dir=HERE, ports=args.ports)
    except safety.OutOfScope as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2
    _print_report(report)
    json_path, html_path = reporting.write_all(report, args.outdir)
    print("reports     : %s, %s" % (json_path, html_path))
    return 0


def cmd_run(args):
    """Start the built-in lab, scan it, stop it. Needs nothing else."""
    cfg = _load(args)
    with Lab(cfg["lab"]["host"], cfg["lab"]["services"]):
        return cmd_scan(argparse.Namespace(**dict(vars(args), target=cfg["lab"]["host"], ports=args.ports)))


def build_parser():
    p = argparse.ArgumentParser(prog="labrecon", description="Recon and enumeration for a local lab only")
    p.add_argument("-c", "--config", help="config file (default: config.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("lab", help="start the fake lab services and keep them running")
    sp.set_defaults(func=cmd_lab)

    sp = sub.add_parser("scan", help="scan a loopback target (start the lab first)")
    sp.add_argument("target", nargs="?", default="127.0.0.1")
    sp.add_argument("-p", "--ports", help="ports, e.g. 12000-13400,16379")
    sp.add_argument("-o", "--outdir", default="out")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("run", help="start the lab, scan it and stop it again")
    sp.add_argument("-p", "--ports", help="ports, e.g. 12000-13400,16379")
    sp.add_argument("-o", "--outdir", default="out")
    sp.set_defaults(func=cmd_run)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)
