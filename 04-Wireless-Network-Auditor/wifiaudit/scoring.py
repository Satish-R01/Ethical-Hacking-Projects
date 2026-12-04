from collections import defaultdict


def score(findings, cfg):
    by = defaultdict(list)
    for f in findings:
        by[f["bssid"]].append(f)
    aps = []
    for bssid, fs in by.items():
        s = min(100, sum(cfg["points"][f["severity"]] for f in fs))
        aps.append({"bssid": bssid, "essid": next((f["essid"] for f in fs if f["essid"]), ""), "score": s,
                    "findings": [f["rule"] for f in fs]})
    aps.sort(key=lambda a: -a["score"])
    total = min(100, sum(cfg["points"][f["severity"]] for f in findings))
    posture = "Poor" if total >= 70 else "Weak" if total >= 40 else "Fair" if total >= 15 else "Good"
    return aps, total, posture
