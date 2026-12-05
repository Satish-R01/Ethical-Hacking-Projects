import csv
from datetime import datetime, timezone

FIELDS = ["ts", "src", "sport", "dst", "dport", "proto", "flags", "pkts", "bytes", "duration"]


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def load(path):
    """Read a flow CSV. Returns (flows, bad_rows)."""
    flows, bad = [], 0
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            try:
                flows.append({"ts": row["ts"], "_t": parse_ts(row["ts"]), "src": row["src"], "sport": int(row["sport"]),
                              "dst": row["dst"], "dport": int(row["dport"]), "proto": row["proto"].lower(),
                              "flags": row["flags"].upper(), "pkts": int(row["pkts"]), "bytes": int(row["bytes"]),
                              "duration": float(row["duration"])})
            except (KeyError, ValueError, AttributeError):
                bad += 1
    flows.sort(key=lambda x: x["_t"])
    return flows, bad
