SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def score(findings, cfg):
    w = cfg["weights"]
    s = min(100, sum(w.get(f["id"], 5) for f in findings))
    grade = "A" if s == 0 else "B" if s < 20 else "C" if s < 40 else "D" if s < 70 else "F"
    worst = max((f["severity"] for f in findings), key=lambda x: SEV_ORDER[x], default="NONE")
    return s, grade, worst


def hijack_steps(findings):
    """Plain language attack path a tester would try next (in the lab only)."""
    ids = {f["id"] for f in findings}
    steps = []
    if "predictable" in ids or "encoded_data" in ids:
        steps.append("Predict the next valid session ID from the captured ones")
    if "fixation" in ids:
        steps.append("Plant a known session ID before the victim logs in")
    if "flags" in ids or "url_token" in ids:
        steps.append("Steal the cookie / URL token (sniffing, XSS, Referer leak)")
    if {"no_logout_invalidation", "no_binding", "long_life"} & ids:
        steps.append("Replay the stolen token from another machine")
    return steps
