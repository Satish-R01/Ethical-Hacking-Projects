"""Score a firmware image and find attack chains (combinations that matter more than single findings)."""

CHAINS = [
    ({"credentials", "services"}, "Remote takeover: default login plus cleartext remote service", 25, "T1078 > T1021"),
    ({"web", "components"}, "Remote code execution surface: injectable CGI on an outdated stack", 15, "T1190"),
    ({"secrets", "update"}, "Fleet compromise: shared secret plus unsigned updates", 20, "T1552 > T1195.002"),
    ({"debug", "credentials"}, "Physical takeover: serial root shell plus weak accounts", 10, "T1200 > T1078"),
]


def grade(score, cfg):
    for g, top in cfg["grades"].items():
        if score <= top:
            return g
    return "F"


def summarize(fw, findings, cfg):
    cats = {f["category"] for f in findings}
    chains = [{"title": t, "bonus": b, "mitre": m} for need, t, b, m in CHAINS if need <= cats]
    base = sum(cfg["severity_points"][f["severity"]] for f in findings)
    score = min(100, base + sum(c["bonus"] for c in chains))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings = sorted(findings, key=lambda f: order[f["severity"]])
    return {"image": fw.name, "files": len(fw.files), "score": score, "grade": grade(score, cfg), "chains": chains,
            "findings": findings, "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in order}}
