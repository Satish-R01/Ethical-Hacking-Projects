"""Group events per victim and score them."""


def score_victims(events, cfg):
    by = {}
    for e in events:
        by.setdefault(e["victim"], []).append(e)
    out = []
    for victim, evs in by.items():
        pts = sum(cfg["severity_points"][e["severity"]] for e in evs)
        srcs = max(e["sources"] for e in evs)
        distributed = srcs >= 50
        if distributed:
            pts += cfg["distributed_bonus"]
        if len({e["type"] for e in evs}) >= 2:
            pts += 10      # multi-vector
        score = min(100, pts)
        level = "Critical" if score >= 80 else "High" if score >= 50 else "Medium" if score >= 25 else "Low"
        out.append({"victim": victim, "name": cfg["protected_hosts"].get(victim, "unknown"), "score": score, "level": level,
                    "vectors": sorted({e["type"] for e in evs}), "distributed": distributed, "max_sources": srcs,
                    "events": sorted(evs, key=lambda e: e["start"]),
                    "mitigations": [cfg["mitigations"][t] for t in sorted({e["type"] for e in evs})],
                    "ceh": cfg["ceh_module"]})
    out.sort(key=lambda v: -v["score"])
    return out
