import argparse
from pathlib import Path
from . import analyzer, config, report


def run(folder, cfg):
    root = Path(folder)
    mf = root / "AndroidManifest.xml"
    if not mf.exists():
        raise FileNotFoundError(f"no AndroidManifest.xml in {folder}")
    pkg, findings = analyzer.analyze_manifest(mf, cfg)
    for p in sorted(root.glob("res/xml/*.xml")):
        findings += analyzer.analyze_network_config(p, cfg)
    for p in sorted(root.rglob("*.java")):
        findings += analyzer.analyze_source(p, cfg)
    # chain: exported deep-link activity whose class also has risky WebView code = remote content runs with JS + bridge
    exported = {f["object"].split(".")[-1]: f for f in findings if f["rule"] == "MA03"}
    for f in findings:
        if f["rule"] == "MA08" and f["object"] in exported and "getQueryParameter" in f["detail"]:
            for x in (f, exported[f["object"]]):
                x["score"] = min(100, x["score"] + cfg["chain_bonus"])
            f["detail"] += " -> reachable from a labnotes:// link, attacker URL runs JS with the bridge"
    meta = {"package": pkg, "findings": len(findings)}
    return findings, meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mobsast", description="Static analysis of a saved, decompiled lab Android app (offline)")
    ap.add_argument("folder", help="folder with AndroidManifest.xml, res/ and src/")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    try:
        findings, meta = run(a.folder, cfg)
    except FileNotFoundError as e:
        print("ERROR:", e)
        return 3
    report.write(findings, meta, a.output)
    print(f"package={meta['package']} findings={meta['findings']}")
    for x in sorted(findings, key=lambda x: -x["score"]):
        print(f"  [{x['severity']:8}] {x['rule']} {x['score']:3} {x['object']}: {x['name']} ({x['detail']})")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
