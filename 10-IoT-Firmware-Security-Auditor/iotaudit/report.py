import html
import json
import os


def write(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    with open(os.path.join(out, "report.csv"), "w", encoding="utf-8") as f:
        f.write("image,id,severity,title,owasp_iot,mitre,evidence\n")
        for im in res["images"]:
            for x in im["findings"]:
                f.write(",".join('"%s"' % str(v).replace('"', "'") for v in (im["image"], x["id"], x["severity"], x["title"], x["owasp_iot"], x["technique"], x["evidence"])) + "\n")
    body = ""
    for im in res["images"]:
        rows = "".join("<tr class='%s'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            x["severity"], x["id"], x["severity"], html.escape(x["title"]), html.escape(x["evidence"]), html.escape(x["fix"])) for x in im["findings"])
        chains = "".join("<li><b>%s</b> (%s)</li>" % (html.escape(c["title"]), c["mitre"]) for c in im["chains"])
        body += "<h2>%s - score %d, grade %s</h2><ul>%s</ul><table border=1 cellpadding=4><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Evidence</th><th>Fix</th></tr>%s</table>" % (
            html.escape(im["image"]), im["score"], im["grade"], chains, rows)
    page = ("<!doctype html><meta charset=utf-8><title>IoT Firmware Audit</title><style>body{font-family:sans-serif;margin:2em}"
            ".critical td{background:#fde0e0}.high td{background:#ffe9d6}.medium td{background:#fff6d6}</style>"
            "<h1>IoT Firmware Security Audit</h1><p>Saved lab firmware trees only.</p>" + body)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page)
