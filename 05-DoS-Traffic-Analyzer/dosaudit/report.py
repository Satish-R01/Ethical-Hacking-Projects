import html
import json
import os


def write(victims, summary, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump({"summary": summary, "victims": victims}, f, indent=2)
    body = []
    for v in victims:
        rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>" % (
            e["start"], e["type"], e["severity"], e["sources"], html.escape(e["detail"])) for e in v["events"])
        fix = "".join("<li>%s</li>" % html.escape(m) for m in v["mitigations"])
        body.append("<h2>%s (%s) - %s %d/100</h2><p>Vectors: %s | %s</p><table><tr><th>Start</th><th>Type</th><th>Sev</th>"
                    "<th>Sources</th><th>Detail</th></tr>%s</table><ul>%s</ul>" % (
                        v["victim"], html.escape(v["name"]), v["level"], v["score"], ", ".join(v["vectors"]), v["ceh"], rows, fix))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>DoS Report</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>DoS Traffic Report (saved sample)</h1><p>%d flows, %d attack events</p>%s" % (
                    summary["flows"], summary["events"], "".join(body)))
