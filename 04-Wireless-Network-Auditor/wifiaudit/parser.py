"""Reads the saved scan in an airodump-ng style CSV (APs block, blank line, stations block)
plus an optional deauth log (time,bssid,client)."""
import csv
import io


def _rows(text):
    return list(csv.reader(io.StringIO(text), skipinitialspace=True))


def load_scan(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    ap_part, _, st_part = text.partition("\n\n")
    aps, stations = [], []
    for r in csv.DictReader(io.StringIO(ap_part.strip()), skipinitialspace=True):
        r = {k.strip(): (v or "").strip() for k, v in r.items() if k}
        if not r.get("BSSID"):
            continue
        aps.append({"bssid": r["BSSID"].upper(), "channel": int(r.get("channel") or 0),
                    "privacy": r.get("Privacy", ""), "cipher": r.get("Cipher", ""), "auth": r.get("Authentication", ""),
                    "power": int(r.get("Power") or -100), "essid": r.get("ESSID", ""), "wps": r.get("WPS", "").lower() == "yes",
                    "beacons": int(r.get("# beacons") or 0)})
    for r in csv.DictReader(io.StringIO(st_part.strip()), skipinitialspace=True):
        r = {k.strip(): (v or "").strip() for k, v in r.items() if k}
        if not r.get("Station MAC"):
            continue
        stations.append({"mac": r["Station MAC"].upper(), "bssid": r.get("BSSID", "").upper(),
                         "power": int(r.get("Power") or -100),
                         "probes": [p.strip() for p in r.get("Probed ESSIDs", "").split("|") if p.strip()]})
    return aps, stations


def load_deauth(path):
    out = []
    with open(path, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out.append({"time": r["time"], "bssid": r["bssid"].upper(), "client": r["client"].upper()})
    return out
