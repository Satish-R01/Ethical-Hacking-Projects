from collections import Counter, defaultdict


def _f(cfg, rule, bssid, essid, evidence, **extra):
    r = cfg["rules"][rule]
    d = {"rule": rule, "severity": r["sev"], "title": r["title"], "fix": r["fix"], "bssid": bssid, "essid": essid,
         "evidence": evidence, "ceh": cfg["ceh_module"]}
    d.update(extra)
    return d


def strength(ap):
    p = ap["privacy"].upper()
    if "WPA3" in p:
        return 4
    if "WPA2" in p:
        return 3
    if "WPA" in p:
        return 2
    if "WEP" in p:
        return 1
    return 0


def check_encryption(aps, cfg):
    out = []
    for ap in aps:
        p, name = ap["privacy"].upper(), ap["essid"] or "<hidden>"
        if "WEP" in p:
            out.append(_f(cfg, "wep", ap["bssid"], name, "privacy=%s" % ap["privacy"]))
        elif p in ("OPN", "OPEN", ""):
            out.append(_f(cfg, "open_network", ap["bssid"], name, "privacy=OPN channel %d" % ap["channel"]))
        elif "TKIP" in ap["cipher"].upper():
            out.append(_f(cfg, "tkip", ap["bssid"], name, "cipher=%s" % ap["cipher"]))
        if ap["wps"]:
            out.append(_f(cfg, "wps_enabled", ap["bssid"], name, "WPS = Yes"))
        if ap["essid"] in cfg["corporate_ssids"] and "PSK" in ap["auth"].upper() and ap["essid"] == "LabCorp-Staff":
            out.append(_f(cfg, "wpa2_psk_corp", ap["bssid"], name, "auth=%s" % ap["auth"]))
        if not ap["essid"]:
            out.append(_f(cfg, "hidden_ssid", ap["bssid"], name, "empty ESSID, %d beacons" % ap["beacons"]))
    return out


def check_rogue_and_twin(aps, cfg):
    out = []
    approved = {k.upper(): v for k, v in cfg["approved_aps"].items()}
    by_essid = defaultdict(list)
    for ap in aps:
        by_essid[ap["essid"]].append(ap)
    for essid in cfg["corporate_ssids"]:
        legit = [a for a in by_essid.get(essid, []) if a["bssid"] in approved]
        legit_strength = max([strength(a) for a in legit], default=3)
        for ap in by_essid.get(essid, []):
            if ap["bssid"] in approved:
                continue
            if strength(ap) < legit_strength:
                out.append(_f(cfg, "evil_twin", ap["bssid"], essid,
                              "not in approved list, security %s vs approved %s, signal %d dBm (approved: %s)" % (
                                  ap["privacy"] or "OPN", legit[0]["privacy"] if legit else "?", ap["power"],
                                  ", ".join("%d dBm" % a["power"] for a in legit) or "none seen")))
            else:
                out.append(_f(cfg, "rogue_ap", ap["bssid"], essid, "BSSID not in approved list, signal %d dBm" % ap["power"]))
    return out


def check_deauth(deauth, cfg):
    cnt = Counter(d["bssid"] for d in deauth)
    out = []
    for bssid, n in cnt.items():
        if n >= cfg["deauth_threshold"]:
            clients = {d["client"] for d in deauth if d["bssid"] == bssid}
            out.append(_f(cfg, "deauth_flood", bssid, "", "%d deauth frames, %d client(s) targeted%s" % (
                n, len(clients), " (broadcast)" if "FF:FF:FF:FF:FF:FF" in clients else ""), count=n))
    return out


def check_probes(stations, aps, cfg):
    out = []
    visible = {a["essid"] for a in aps}
    opens = {n.lower() for n in cfg["open_probe_names"]}
    for s in stations:
        risky = [p for p in s["probes"] if p.lower() in opens]
        if risky:
            out.append(_f(cfg, "probe_leak", s["bssid"] or "(not associated)", ", ".join(risky),
                          "client %s probes for open network(s) %s - a fake AP with that name would be joined" % (s["mac"], ", ".join(risky)),
                          client=s["mac"]))
    # hidden SSIDs revealed by clients that are associated to them
    return out


def reveal_hidden(aps, stations):
    """A client probing a name while associated to a hidden AP often reveals the real name."""
    by_b = {a["bssid"]: a for a in aps}
    revealed = {}
    for s in stations:
        ap = by_b.get(s["bssid"])
        if ap and not ap["essid"] and s["probes"]:
            revealed[ap["bssid"]] = s["probes"][0]
    return revealed


def run_all(aps, stations, deauth, cfg):
    f = check_encryption(aps, cfg) + check_rogue_and_twin(aps, cfg) + check_deauth(deauth, cfg) + check_probes(stations, aps, cfg)
    reveal = reveal_hidden(aps, stations)
    for x in f:
        if x["rule"] == "hidden_ssid" and x["bssid"] in reveal:
            x["evidence"] += "; a client probe reveals the name: %s" % reveal[x["bssid"]]
    return f
