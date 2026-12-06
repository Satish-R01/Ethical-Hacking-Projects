import argparse
import os

from . import config, lsb, images, report, scanner


def main(argv=None):
    p = argparse.ArgumentParser(prog="stegaudit", description="Find hidden data in saved image and text files. "
                                "Lab use only - sample files, permission ke bina use mat karo.")
    p.add_argument("path", help="file or folder to audit")
    p.add_argument("-c", "--config")
    p.add_argument("-o", "--output", default="output")
    p.add_argument("--extract", action="store_true", help="print the lab-format LSB message of a BMP/PNG sample")
    a = p.parse_args(argv)
    cfg = config.load(a.config)
    if a.extract:
        d = open(a.path, "rb").read()
        k = images.kind(d)
        s = images.bmp_samples(d) if k == "bmp" else images.png_samples(d, images.png_chunks(d))
        m = lsb.extract(s, cfg["lab_magic"].encode())
        print(m.decode("utf-8", "replace") if m else "no lab-format message")
        return 0 if m else 1
    results = scanner.scan_dir(a.path, cfg) if os.path.isdir(a.path) else [scanner.scan_file(a.path, cfg)]
    report.write(results, a.output)
    for r in results:
        print("%-22s %-7s score=%3d %-15s %s" % (r["file"], r["type"], r["score"], r["verdict"],
                                                   ", ".join(sorted({f["id"] for f in r["findings"]}))))
    return 1 if any(r["verdict"] != "clean" for r in results) else 0
