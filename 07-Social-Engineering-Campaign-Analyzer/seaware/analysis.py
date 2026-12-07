"""Rates, per-user risk scores, department risk, trend, reflex clicks, training actions."""


def pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


def rate_by(rows, key):
    g = {}
    for r in rows:
        g.setdefault(r[key], []).append(r)
    out = []
    for k, rs in g.items():
        n = len(rs)
        out.append({key: k, "sent": n, "click_rate": pct(sum(r["clicked"] for r in rs), n),
                    "submit_rate": pct(sum(r["submitted"] for r in rs), n), "report_rate": pct(sum(r["reported"] for r in rs), n)})
    return sorted(out, key=lambda x: -x["click_rate"])


def level_for(score, cfg):
    for name in ("critical", "high", "medium"):
        if score >= cfg["risk_levels"][name]:
            return name
    return "low"


def user_risk(rows, cfg):
    g = {}
    for r in rows:
        g.setdefault(r["user"], []).append(r)
    p = cfg["points"]
    users = []
    for u, rs in g.items():
        fails = sum(1 for r in rs if r["clicked"] or r["submitted"])
        base = 0
        for r in rs:
            base += p["opened"] * r["opened"] + p["clicked"] * r["clicked"] + p["submitted"] * r["submitted"] + p["reported"] * r["reported"]
        base = max(base, 0)
        mult = cfg["repeat_multiplier"] ** max(0, fails - 1)
        weight = cfg["level_weight"].get(rs[0]["level"], 1.0)
        score = min(100, round(base * mult * weight))
        reflex = sum(1 for r in rs if r["seconds_to_click"] is not None and r["seconds_to_click"] <= cfg["fast_click_seconds"])
        users.append({"user": u, "dept": rs[0]["dept"], "level": rs[0]["level"], "campaigns": len(rs), "failed": fails,
                      "submitted": sum(r["submitted"] for r in rs), "reported": sum(r["reported"] for r in rs),
                      "reflex_clicks": reflex, "score": score, "risk": level_for(score, cfg),
                      "triggers_failed": sorted({r["trigger"] for r in rs if r["clicked"]})})
    return sorted(users, key=lambda x: -x["score"])


def dept_risk(rows, users, cfg):
    out = []
    for d in rate_by(rows, "dept"):
        us = [u for u in users if u["dept"] == d["dept"]]
        avg = round(sum(u["score"] for u in us) / len(us), 1) if us else 0
        resil = round(d["report_rate"] / d["click_rate"], 2) if d["click_rate"] else None
        d.update({"people": len(us), "avg_risk": avg, "resilience": resil,
                  "alert": d["click_rate"] >= 100 * cfg["dept_alert_click_rate"]})
        out.append(d)
    return sorted(out, key=lambda x: -x["avg_risk"])


def trend(rows):
    t = sorted(rate_by(rows, "campaign"), key=lambda x: x["campaign"])
    for i, x in enumerate(t):
        x["click_change"] = round(x["click_rate"] - t[i - 1]["click_rate"], 1) if i else None
    return t


def org_index(rows, users, cfg):
    n = len(rows)
    click = pct(sum(r["clicked"] for r in rows), n)
    sub = pct(sum(r["submitted"] for r in rows), n)
    rep = pct(sum(r["reported"] for r in rows), n)
    index = max(0, min(100, round(click * 1.0 + sub * 1.5 - rep * 0.5 + 10 * len([u for u in users if u["risk"] in ("high", "critical")]) / max(1, len(users)) * 3)))
    grade = "A" if index < 10 else "B" if index < 20 else "C" if index < 35 else "D" if index < 50 else "F"
    return {"emails": n, "click_rate": click, "submit_rate": sub, "report_rate": rep, "human_risk_index": index, "grade": grade,
            "alert": click >= 100 * cfg["org_alert_click_rate"]}


def actions(users, depts, cfg, rows):
    acts = []
    for u in users:
        if u["risk"] == "critical":
            acts.append({"who": u["user"], "priority": "P1", "do": "1:1 coaching, check this account for sign-in anomalies, MFA enforced; fails: %s" % ", ".join(u["triggers_failed"])})
        elif u["risk"] == "high":
            acts.append({"who": u["user"], "priority": "P2", "do": "Mandatory training module on: %s" % ", ".join(u["triggers_failed"] or ["reporting"])})
    for d in depts:
        if d["alert"]:
            acts.append({"who": d["dept"], "priority": "P2", "do": "Team workshop: click rate %.1f%%, report rate only %.1f%%" % (d["click_rate"], d["report_rate"])})
    worst = rate_by(rows, "trigger")
    if worst:
        t = worst[0]["trigger"]
        acts.append({"who": "everyone", "priority": "P3", "do": cfg["trigger_advice"].get(t, "Review") + " (worst trigger: %s, %.1f%% clicked)" % (t, worst[0]["click_rate"])})
    return acts


def ceh_map(rows, cfg):
    seen = {}
    for r in rows:
        keys = [r["attack_kind"]] + (["spear"] if r.get("targeting") == "spear" else [])
        for k in keys:
            m = cfg["ceh_mapping"].get(k)
            if m:
                s = seen.setdefault(k, {"technique": m["ceh"], "mitre": m["mitre"], "sent": 0, "clicked": 0})
                s["sent"] += 1
                s["clicked"] += r["clicked"]
    return [dict(v, kind=k, click_rate=pct(v["clicked"], v["sent"])) for k, v in seen.items()]


def analyze(rows, cfg):
    users = user_risk(rows, cfg)
    depts = dept_risk(rows, users, cfg)
    return {"org": org_index(rows, users, cfg), "trend": trend(rows), "by_trigger": rate_by(rows, "trigger"),
            "by_channel": rate_by(rows, "channel"), "departments": depts, "users": users,
            "ceh": ceh_map(rows, cfg), "actions": actions(users, depts, cfg, rows)}
