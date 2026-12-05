"""Attack checks. Each returns a list of events: dict(type, victim, port, start, end, sources, detail, severity)."""
from collections import defaultdict


def _windows(flows, size):
    buckets = defaultdict(list)
    for f in flows:
        buckets[int(f["_t"] // size)].append(f)
    return buckets


def _ev(kind, victim, port, fl, sev, detail):
    srcs = {f["src"] for f in fl}
    return {"type": kind, "victim": victim, "port": port, "start": min(f["ts"] for f in fl), "end": max(f["ts"] for f in fl),
            "sources": len(srcs), "top_sources": sorted(srcs)[:3], "flows": len(fl), "severity": sev, "detail": detail}


def check_syn_flood(flows, cfg):
    c, out = cfg["syn_flood"], []
    for b in _windows([f for f in flows if f["proto"] == "tcp"], cfg["window_seconds"]).values():
        groups = defaultdict(list)
        for f in b:
            groups[(f["dst"], f["dport"])].append(f)
        for (dst, port), fl in groups.items():
            syn_only = [f for f in fl if f["flags"] == "S"]
            done = len(fl) - len(syn_only)
            ratio = done / len(fl)
            if len(syn_only) >= c["min_syn_flows"] and ratio <= c["max_completion"]:
                out.append(_ev("syn_flood", dst, port, syn_only, "high",
                               "%d SYN-only flows, only %d%% completed a handshake" % (len(syn_only), ratio * 100)))
    return out


def check_amplification(flows, cfg):
    c, out = cfg["amplification"], []
    ports = {int(p) for p in c["reflector_ports"]}
    for b in _windows([f for f in flows if f["proto"] == "udp" and f["sport"] in ports], cfg["window_seconds"]).values():
        groups = defaultdict(list)
        for f in b:
            if f["pkts"] and f["bytes"] / f["pkts"] >= c["min_bytes_per_pkt"]:
                groups[f["dst"]].append(f)
        for victim, fl in groups.items():
            refl = {f["src"] for f in fl}
            if len(refl) >= c["min_reflectors"]:
                names = sorted({c["reflector_ports"][f["sport"]] for f in fl})
                mb = sum(f["bytes"] for f in fl) / 1e6
                out.append(_ev("amplification", victim, fl[0]["dport"], fl, "critical",
                               "%s replies from %d reflectors, %.1f MB, victim never asked for them" % ("/".join(names), len(refl), mb)))
    return out


def check_http_flood(flows, cfg):
    c, out = cfg["http_flood"], []
    for b in _windows([f for f in flows if f["proto"] == "tcp" and f["dport"] in (80, 443) and f["flags"] != "S"],
                      cfg["window_seconds"]).values():
        groups = defaultdict(list)
        for f in b:
            groups[f["dst"]].append(f)
        for dst, fl in groups.items():
            n = len({f["src"] for f in fl})
            if len(fl) >= c["min_requests"] and n >= c["min_sources"]:
                out.append(_ev("http_flood", dst, fl[0]["dport"], fl, "high",
                               "%d completed web requests from %d sources in one window" % (len(fl), n)))
    return out


def check_slowloris(flows, cfg):
    c, out = cfg["slowloris"], []
    groups = defaultdict(list)
    for f in flows:
        if f["proto"] == "tcp" and f["dport"] in (80, 443) and f["duration"] >= c["min_duration"] and f["bytes"] <= c["max_bytes"]:
            groups[(f["src"], f["dst"])].append(f)
    for (src, dst), fl in groups.items():
        if len(fl) >= c["min_conns"]:
            out.append(_ev("slowloris", dst, fl[0]["dport"], fl, "medium",
                           "%s holds %d slow connections (avg %.0fs, under %d bytes each)" % (
                               src, len(fl), sum(f["duration"] for f in fl) / len(fl), c["max_bytes"])))
    return out


def check_icmp_flood(flows, cfg):
    c, out = cfg["icmp_flood"], []
    for b in _windows([f for f in flows if f["proto"] == "icmp"], cfg["window_seconds"]).values():
        groups = defaultdict(list)
        for f in b:
            groups[f["dst"]].append(f)
        for dst, fl in groups.items():
            pk = sum(f["pkts"] for f in fl)
            if pk >= c["min_pkts"]:
                out.append(_ev("icmp_flood", dst, 0, fl, "medium", "%d ICMP packets in one window" % pk))
    return out


ALL = [check_syn_flood, check_amplification, check_http_flood, check_slowloris, check_icmp_flood]
