import argparse
import os

from . import checks, config, report, scoring
from .firmware import Firmware


def analyze(root, cfg):
    """root is one firmware folder, or a folder of firmware folders."""
    if not os.path.isdir(root):
        raise ValueError("not a folder: %s" % root)
    if os.path.isdir(os.path.join(root, "etc")):
        roots = [root]
    else:
        roots = [os.path.join(root, d) for d in sorted(os.listdir(root)) if os.path.isdir(os.path.join(root, d))]
    if not roots:
        raise ValueError("no firmware folders in %s" % root)
    images = []
    for r in roots:
        fw = Firmware(r)
        images.append(scoring.summarize(fw, checks.run_all(fw, cfg), cfg))
    images.sort(key=lambda i: -i["score"])
    return {"images": images}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iotaudit", description="IoT firmware security auditor (saved, extracted lab firmware only, nothing is run)")
    ap.add_argument("path", help="extracted firmware folder, or a folder holding several")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--out", default="output")
    ap.add_argument("--fail-under", type=int, default=55, help="exit 1 when an image scores at or above this")
    a = ap.parse_args(argv)
    try:
        res = analyze(a.path, config.load(a.config))
    except (OSError, ValueError) as e:
        print("ERROR:", e)
        return 2
    report.write(res, a.out)
    print("%d firmware images" % len(res["images"]))
    for im in res["images"]:
        print("%-22s score=%3d grade %s  (%d critical, %d high, %d medium)" % (im["image"], im["score"], im["grade"], im["counts"]["critical"], im["counts"]["high"], im["counts"]["medium"]))
        for c in im["chains"]:
            print("    CHAIN +%d %s" % (c["bonus"], c["title"]))
        for f in im["findings"][:4]:
            print("    %-8s %s %s" % (f["severity"], f["id"], f["title"]))
    return 1 if any(i["score"] >= a.fail_under for i in res["images"]) else 0
