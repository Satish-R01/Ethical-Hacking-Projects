import csv

REQUIRED = ["campaign", "user", "dept", "level", "template", "trigger", "channel", "attack_kind", "opened", "clicked", "submitted", "reported"]
FLAGS = ["opened", "clicked", "submitted", "reported"]


def load(path):
    """Returns (rows, bad_rows). Missing columns raise ValueError; a row with bad flags is counted and skipped."""
    rows, bad = [], 0
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        missing = [c for c in REQUIRED if c not in (r.fieldnames or [])]
        if missing:
            raise ValueError("missing columns: " + ", ".join(missing))
        for d in r:
            try:
                for k in FLAGS:
                    d[k] = int(d[k])
                    if d[k] not in (0, 1):
                        raise ValueError
                for k in ("seconds_to_click", "seconds_to_report"):
                    d[k] = int(d[k]) if d.get(k) not in (None, "") else None
                # logical rules: you cannot submit without clicking, or click without opening
                if d["submitted"] and not d["clicked"]:
                    raise ValueError
                if d["clicked"] and not d["opened"]:
                    d["opened"] = 1
            except (ValueError, TypeError):
                bad += 1
                continue
            rows.append(d)
    return rows, bad
