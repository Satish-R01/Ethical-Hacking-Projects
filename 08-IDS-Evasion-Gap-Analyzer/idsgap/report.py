import html
import json
import os


def write(res, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    names = sorted({v for r in res["matrix"] for v in r["variants"]})
    head = "".join("<th>%s</th>" % html.escape(n) for n in names)
    rows = ""
    for r in res["matrix"]:
        cells = "".join("<td style='background:%s'>%s</td>" % ("#f99" if r["variants"].get(n) == "EVADED" else "#cfc", r["variants"].get(n, "-")) for n in names)
        rows += "<tr><td>%s</td>%s</tr>" % (html.escape(r["payload"]), cells)
    fixes = "".join("<li>%s (%s)</li>" % (html.escape(x["fix"]), ", ".join(x["closes"])) for x in res["fixes"])
    doc = ("<!doctype html><meta charset=utf-8><title>IDS Gap</title><body style='font-family:sans-serif'><h1>IDS Evasion Gap Report</h1>"
           "<p>Saved rules and sample strings only. Gap score %d/100, evasion rate %s%%.</p><table border=1 cellpadding=4><tr><th>Payload</th>%s</tr>%s</table>"
           "<h2>Fixes</h2><ul>%s</ul></body>" % (res["gap_score"], res["evasion_rate"], head, rows, fixes))
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as f:
        f.write(doc)
