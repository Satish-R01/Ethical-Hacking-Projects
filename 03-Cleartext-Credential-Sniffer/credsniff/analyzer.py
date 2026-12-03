"""Runs the parsers on every conversation, then correlates: password reuse across services,
online guessing, privileged accounts and default SNMP communities. Scores every finding and host."""
import hashlib
from collections import defaultdict
from datetime import datetime, timezone

from . import protocols, streams


def fingerprint(secret):
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]


def mask(secret):
    if not secret:
        return "(empty)"
    return "%s%s (%d)" % (secret[0], "*" * min(len(secret) - 1, 8), len(secret))


def _sev(points, cfg):
    for name in ("Critical", "High", "Medium", "Low"):
        if points >= cfg["severity"][name]:
            return name
    return "Low"


def extract(convs, cfg):
    found = []
    for c in convs:
        kind = cfg["ports"].get(c.sport)
        if not kind:
            continue
        for cr in protocols.PARSERS[kind](c):
            cr.update({"client": c.client, "server": c.server, "port": c.sport,
                       "time": datetime.fromtimestamp(c.start, timezone.utc).isoformat(timespec="seconds")})
            found.append(cr)
    return found


def analyze(packets, cfg, skipped=0):
    convs = streams.build(packets, set(cfg["ports"]))
    creds = extract(convs, cfg)
    w, mitre, ceh = cfg["weights"], cfg["mitre"], cfg["ceh"]

    # reuse: same secret on different services or users (cookies are not passwords)
    by_fp = defaultdict(set)
    for c in creds:
        if c["proto"] not in ("HTTP Cookie", "SNMP") and c["secret"]:
            by_fp[fingerprint(c["secret"])].add((c["proto"], c["server"], c["user"]))
    reused = {fp for fp, where in by_fp.items() if len({(p, s) for p, s, _ in where}) > 1}

    # online guessing: many failures from one client to one service
    fails = defaultdict(int)
    for c in creds:
        if c["result"] == "failed":
            fails[(c["client"], c["server"], c["proto"])] += 1
    brute = {k for k, n in fails.items() if n >= cfg["bruteforce"]["failures"]}

    findings = []
    for c in creds:
        fp = fingerprint(c["secret"]) if c["secret"] else ""
        pts = w[c["result"]]
        tags, techs, modules = [], [mitre["sniffing"]["id"]], {ceh["default"]}
        if c["result"] == "valid":
            techs.append(mitre["valid_account"]["id"])
        if c["proto"] == "SNMP":
            techs.append(mitre["snmp"]["id"])
            modules.add(ceh["snmp"])
            if c["secret"].lower() in cfg["default_communities"]:
                tags.append("default community")
                pts += w["privileged_bonus"] if c["secret"].lower() == "private" else 0
        elif c["proto"] == "HTTP Cookie":
            techs.append(mitre["cookie"]["id"])
            modules.add(ceh["cookie"])
        if c["user"] and c["user"].lower() in cfg["privileged_users"] and c["result"] != "failed":
            tags.append("privileged account")
            pts += w["privileged_bonus"]
        if fp in reused:
            tags.append("password reused")
            pts += w["reuse_bonus"]
            techs.append(mitre["reuse"]["id"])
            modules.add(ceh["reuse"])
        if (c["client"], c["server"], c["proto"]) in brute:
            tags.append("online guessing")
            pts += w["bruteforce_bonus"] if c["result"] == "valid" else 0
            techs.append(mitre["bruteforce"]["id"])
            modules.add(ceh["bruteforce"])
        findings.append({
            "time": c["time"], "proto": c["proto"], "client": c["client"], "server": c["server"], "port": c["port"],
            "user": c["user"], "secret": c["secret"], "secret_fp": fp, "result": c["result"], "detail": c["detail"],
            "tags": tags, "points": pts, "severity": _sev(pts, cfg), "mitre": sorted(set(techs)),
            "ceh": sorted(modules), "fix": cfg["fixes"].get(c["proto"], ""),
        })

    hosts = defaultdict(lambda: {"score": 0, "services": set(), "valid": 0, "findings": 0})
    for f in findings:
        h = hosts[f["server"]]
        h["score"] = min(100, h["score"] + f["points"])
        h["services"].add("%s/%d" % (f["proto"].split()[0], f["port"]))
        h["findings"] += 1
        h["valid"] += f["result"] == "valid"
    host_list = sorted(({"host": k, "score": v["score"], "level": _sev(v["score"], cfg) if v["score"] < 100 else "Critical",
                         "services": sorted(v["services"]), "valid_creds": v["valid"], "findings": v["findings"]}
                        for k, v in hosts.items()), key=lambda x: (-x["score"], x["host"]))
    order = ["Critical", "High", "Medium", "Low"]
    findings.sort(key=lambda f: (order.index(f["severity"]), f["time"]))
    return {
        "summary": {
            "packets": len(packets), "skipped_frames": skipped, "conversations": len(convs),
            "retransmits": sum(c.retransmits for c in convs), "out_of_order_streams": sum(c.out_of_order for c in convs),
            "credentials": len(findings), "valid": sum(f["result"] == "valid" for f in findings),
            "reused_passwords": len(reused), "guessing_runs": len(brute),
            "by_severity": {s: sum(f["severity"] == s for f in findings) for s in order},
        },
        "hosts": host_list,
        "findings": findings,
    }


def redact(result, show_secrets=False):
    if show_secrets:
        return result
    out = dict(result)
    out["findings"] = [dict(f, secret=mask(f["secret"])) for f in result["findings"]]
    return out
