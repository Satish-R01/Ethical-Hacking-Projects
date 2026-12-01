"""The recon engine: scan, fingerprint, look up CVEs, enumerate, build findings."""

import os
import time

import yaml

from . import cvedb, enum, fingerprint, safety, scanner

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def load_config(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def severity_from_cvss(score):
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _cve_finding(host, svc, cve):
    return {
        "id": cve["cve"],
        "title": "%s %s is affected by %s" % (svc["product"], svc["version"], cve["cve"]),
        "severity": severity_from_cvss(cve["cvss"]),
        "host": host,
        "port": svc["port"],
        "evidence": "Banner: %s | CVSS %.1f | %s" % (svc["banner"], cve["cvss"], cve["summary"]),
        "risk": cve["summary"] + ".",
        "fix": "Upgrade %s to %s or newer." % (svc["product"], cve["fixed_in"]),
        "ceh": "Module 03 - Scanning Networks",
        "mitre": "T1595.002",
    }


def _exposure_finding(host, svc):
    if svc["service"] == "telnet":
        title, risk, fix = (
            "Telnet is open",
            "Telnet sends logins and commands in clear text, so a sniffer can read them.",
            "Disable telnet and use SSH.",
        )
    else:
        title, risk, fix = (
            "FTP sends data in clear text",
            "FTP logins and files are not encrypted on the network.",
            "Use SFTP or FTPS instead.",
        )
    return {
        "id": "exposed-%s" % svc["service"],
        "title": title,
        "severity": "medium",
        "host": host,
        "port": svc["port"],
        "evidence": "Port %d open, banner: %s" % (svc["port"], svc["banner"]),
        "risk": risk,
        "fix": fix,
        "ceh": "Module 03 - Scanning Networks",
        "mitre": "T1046",
    }


def run_scan(host, config, base_dir=".", ports=None):
    """Scan one loopback host and return the full report dict."""
    ip = safety.check_target(host)
    scan_cfg = config["scan"]
    started = time.time()
    port_list = scanner.parse_ports(ports or scan_cfg["ports"])
    open_ports = scanner.scan_ports(ip, port_list, scan_cfg["timeout"], scan_cfg["threads"])
    db = cvedb.CVEDatabase.load(os.path.join(base_dir, config["cve_file"]))

    services, findings = [], []
    risky = set(config.get("risky_services", []))
    for port in open_ports:
        raw = scanner.grab_banner(ip, port, scan_cfg["banner_wait"])
        fp = fingerprint.identify(raw)
        svc = dict(fp, port=port, banner=scanner.clean(raw))
        svc["cves"] = [c["cve"] for c in db.lookup(fp["product"], fp["version"])]
        services.append(svc)

        for cve in db.lookup(fp["product"], fp["version"]):
            findings.append(_cve_finding(ip, svc, cve))
        if fp["service"] in risky:
            findings.append(_exposure_finding(ip, svc))
        for chk in enum.run_checks(ip, port, fp["service"], scan_cfg["banner_wait"]):
            chk.update(host=ip, port=port)
            findings.append(chk)

    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], f["port"], f["id"]))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "tool": "Lab Recon Framework",
        "tester": "Satish R (github.com/Satish-R01)",
        "target": ip,
        "ports_scanned": len(port_list),
        "services": services,
        "findings": findings,
        "summary": {
            "open_ports": len(open_ports),
            "findings": len(findings),
            "by_severity": counts,
            "seconds": round(time.time() - started, 2),
        },
    }
