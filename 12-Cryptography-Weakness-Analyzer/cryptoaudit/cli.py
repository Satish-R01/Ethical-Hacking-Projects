import argparse
from . import config, checks, report


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cryptoaudit", description="Audit saved lab crypto artifacts (hashes, ciphertexts, nonces, RSA keys, TLS configs)")
    ap.add_argument("folder", help="folder with hashes.json, ciphertexts.json, nonces.json, rsa_keys.json, tls_configs.json")
    ap.add_argument("-c", "--config")
    ap.add_argument("-o", "--output", default="output")
    a = ap.parse_args(argv)
    cfg = config.load(a.config)
    findings = checks.run_all(a.folder, cfg)
    total, g = checks.grade(findings)
    meta = {"findings": len(findings), "risk": total, "grade": g}
    report.write(findings, meta, a.output)
    print(f"findings={len(findings)} risk={total}/100 grade={g}")
    for x in findings:
        print(f"  [{x['severity']:8}] {x['rule']} {x['object']:16} {x['detail']}")
    return 2 if any(x["severity"] in ("HIGH", "CRITICAL") for x in findings) else 0
