"""Command line interface for the Password Audit Toolkit."""

import argparse
import os
import sys

from . import core, identify, reporting


def _cmd_audit(args):
    config = core.load_config(args.config)
    if args.wordlist:
        config["wordlist"] = args.wordlist
    if args.rules:
        config["rules"] = args.rules
    if args.min_length is not None:
        config["min_length"] = args.min_length

    report = core.run_audit(args.hashes, config, base_dir=args.base_dir)
    s = report["summary"]

    print("satish@kali password audit")
    print("-" * 42)
    print("hash file   : %s" % args.hashes)
    print("hashes      : %d" % s["total"])
    print("cracked     : %d" % s["cracked"])
    print("uncracked   : %d" % s["uncracked"])
    print("candidates  : %d per hash" % report["stats"]["candidates_per_hash"])
    print("-" * 42)
    for r in report["results"]:
        if r["cracked"]:
            print("[+] %-10s %-7s %s" % (r["username"], r["algorithm"], r["plaintext"]))
        else:
            print("[-] %-10s %-7s (not cracked)" % (r["username"], r["algorithm"]))
    print("-" * 42)
    print("findings    : %d (%d high risk)" % (s["findings"], s["high"]))
    for f in report["findings"]:
        print("  %s [%s] %s" % (f["id"], f["risk"].upper(), f["title"]))

    os.makedirs(args.outdir, exist_ok=True)
    json_path = os.path.join(args.outdir, "report.json")
    html_path = os.path.join(args.outdir, "report.html")
    reporting.write_json(json_path, report)
    reporting.write_html(html_path, report["results"], report["findings"],
                         report["summary"], report["stats"])
    print("-" * 42)
    print("json report : %s" % json_path)
    print("html report : %s" % html_path)
    return 1 if s["cracked"] else 0


def _cmd_identify(args):
    cands = identify.identify(args.hash)
    if not cands:
        print("could not identify: %s" % args.hash)
        return 1
    print("%s -> %s" % (args.hash, ", ".join(cands)))
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="pwaudit",
        description="Offline password audit toolkit for a lab. Use only on hashes you own.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="crack a sample hash file and build a report")
    a.add_argument("hashes", help="path to the hash file (user:hash[:algo] per line)")
    a.add_argument("-c", "--config", default="config.yaml", help="config file")
    a.add_argument("-w", "--wordlist", help="override the wordlist path")
    a.add_argument("-r", "--rules", help="override the rules path")
    a.add_argument("-m", "--min-length", type=int, help="minimum password length policy")
    a.add_argument("-o", "--outdir", default="out", help="where to write the reports")
    a.add_argument("--base-dir", default=".", help="base dir for wordlist/rules paths")
    a.set_defaults(func=_cmd_audit)

    i = sub.add_parser("identify", help="guess the algorithm of one hash")
    i.add_argument("hash", help="the hash string")
    i.set_defaults(func=_cmd_identify)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
