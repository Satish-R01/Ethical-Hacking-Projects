import csv
import html
import json
import os


def table(rows, cols):
    head = "".join("<th>%s</th>" % c for c in cols)
    body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % html.escape(str(r.get(c, ""))) for c in cols) for r in rows)
    return "<table><tr>%s</tr>%s</table>" % (head, body)


def write(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    with open(os.path.join(out, "users.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["user", "dept", "level", "failed", "reported", "score", "risk"])
        for u in res["users"]:
            w.writerow([u["user"], u["dept"], u["level"], u["failed"], u["reported"], u["score"], u["risk"]])
    o = res["org"]
    page = ("<!doctype html><meta charset=utf-8><title>Social engineering report</title><style>body{font-family:sans-serif;margin:2em}"
            "table{border-collapse:collapse;margin-bottom:1.5em}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
            "<h1>Social engineering campaign report (simulation)</h1><p>%d emails, click rate %s%%, submit rate %s%%, report rate %s%%. "
            "Human risk index <b>%d</b> (grade %s)</p><h2>Trend</h2>%s<h2>Triggers</h2>%s<h2>Departments</h2>%s"
            "<h2>Highest risk people</h2>%s<h2>CEH mapping</h2>%s<h2>Actions</h2>%s") % (
        o["emails"], o["click_rate"], o["submit_rate"], o["report_rate"], o["human_risk_index"], o["grade"],
        table(res["trend"], ["campaign", "sent", "click_rate", "submit_rate", "report_rate", "click_change"]),
        table(res["by_trigger"], ["trigger", "sent", "click_rate", "submit_rate", "report_rate"]),
        table(res["departments"], ["dept", "people", "click_rate", "report_rate", "avg_risk", "alert"]),
        table(res["users"][:10], ["user", "dept", "level", "failed", "score", "risk"]),
        table(res["ceh"], ["kind", "technique", "mitre", "sent", "click_rate"]),
        table(res["actions"], ["priority", "who", "do"]))
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
