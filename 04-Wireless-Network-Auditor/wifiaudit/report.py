import html
import json
import os


def write_all(res, outdir):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        f["severity"], html.escape(f["title"]), html.escape(f["essid"]), f["bssid"], html.escape(f["evidence"]))
        for f in res["findings"])
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Wireless Audit</title><style>body{font-family:sans-serif;margin:2em}"
                "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px;font-size:13px}</style>"
                "<h1>Wireless Audit (saved scan, lab)</h1><p>%d APs, %d stations. Posture: %s (%d/100). CEH %s</p>"
                "<table><tr><th>Sev</th><th>Finding</th><th>SSID</th><th>BSSID</th><th>Evidence</th></tr>%s</table>" % (
                    res["aps"], res["stations"], res["posture"], res["risk"], html.escape(res["ceh"]), rows))
