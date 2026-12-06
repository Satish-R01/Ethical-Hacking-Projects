import html
import json
import os


def write(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    rows = []
    for r in results:
        fl = "<br>".join("[%s] %s - %s <i>(%s, %s)</i>" % (x["severity"], html.escape(x["title"]), html.escape(x["evidence"]),
                                                       x["ceh"], x["mitre"]) for x in r["findings"]) or "-"
        rows.append("<tr class=%s><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
            r["verdict"], html.escape(r["file"]), r["type"], r["score"], r["verdict"], fl))
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Steganography report</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px;vertical-align:top}"
                ".stego-confirmed{background:#fde0e0}.suspicious{background:#fff3cd}</style><h1>Steganography report (samples)</h1>"
                "<table><tr><th>File</th><th>Type</th><th>Score</th><th>Verdict</th><th>Findings</th></tr>%s</table>" % "".join(rows))
