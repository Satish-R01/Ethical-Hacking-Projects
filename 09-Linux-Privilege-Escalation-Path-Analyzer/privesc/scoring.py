"""Score each path (impact x ease) and each host (best path plus a small bonus for many independent paths)."""


def path_score(p, cfg):
    return round(cfg["impact_points"][p["impact"]] * 1.0 + 50 * cfg["effort_points"][p["effort"]])


def host_summary(host, paths, cfg):
    for p in paths:
        p["score"] = path_score(p, cfg)
    paths.sort(key=lambda p: -p["score"])
    best = paths[0]["score"] if paths else 0
    roots = [p for p in paths if p["impact"] == "root"]
    score = min(100, best + 5 * max(0, len(roots) - 1))
    level = "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 40 else "low" if paths else "clean"
    return {"host": host["host"], "start_user": host["user"], "score": score, "level": level,
            "root_paths": len(roots), "paths": paths,
            "chain": "%s -> %s -> root" % (host["user"], paths[0]["vector"]) if roots else "no direct root path"}
