"""For each payload: baseline must be detected, then each evasion variant is tested. A gap = baseline caught, variant missed."""
from . import evasion, sensor

SEV = {"tcp-fragment": "high", "double-encode": "high", "url-encode": "high", "sql-comment": "high", "null-byte": "medium",
       "mixed-case": "medium", "tab-space": "medium", "plus-space": "medium", "slash-obfuscation": "medium"}


def analyze(rules, payloads, cfg):
    s = cfg["sensor"]
    results, gaps, uncovered = [], [], []
    for p in payloads:
        base = sensor.detect(rules, [p["text"]], s)
        if not base:
            uncovered.append(p["name"])
            continue
        row = {"payload": p["name"], "ceh": p["ceh"], "technique": p["technique"],
               "baseline": [r["sid"] for r in base], "variants": {}}
        for name, fn in evasion.TRANSFORMS.items():
            if name == "sql-comment" and p["ceh"] != "SQL injection":
                row["variants"][name] = "n/a"
                continue
            segs = fn(p["text"])
            same = evasion.canonical("".join(segs)) == evasion.canonical(p["text"])
            if not same:
                row["variants"][name] = "skipped"
                continue
            hit = sensor.detect(rules, segs, s)
            if segs == [p["text"]]:
                row["variants"][name] = "n/a"
            elif hit:
                row["variants"][name] = "caught"
            else:
                row["variants"][name] = "EVADED"
                gaps.append({"payload": p["name"], "evasion": name, "severity": SEV[name], "rules_missed": [r["sid"] for r in base],
                             "technique": p["technique"], "ceh": p["ceh"], "fix": evasion.FIX[name]})
        results.append(row)
    tested = sum(1 for r in results for v in r["variants"].values() if v in ("caught", "EVADED"))
    evaded = len(gaps)
    return {"payloads": len(payloads), "covered": len(results), "uncovered": uncovered, "variants_tested": tested,
            "evaded": evaded, "evasion_rate": round(100.0 * evaded / tested, 1) if tested else 0.0,
            "matrix": results, "gaps": gaps}


def score(res, cfg):
    pts = cfg["severity_points"]
    total = sum(pts[g["severity"]] for g in res["gaps"]) + 5 * len(res["uncovered"])
    return min(100, total)


def fix_summary(res):
    out = {}
    for g in res["gaps"]:
        out.setdefault(g["fix"], set()).add(g["evasion"])
    return [{"fix": k, "closes": sorted(v)} for k, v in sorted(out.items())]
