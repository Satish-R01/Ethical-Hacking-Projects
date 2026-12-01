"""JSON and HTML report writers."""

import html
import json
import os

COLORS = {"critical": "#b00020", "high": "#d9480f", "medium": "#c28a00", "low": "#2b7a3d", "info": "#555"}


def write_json(report, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return path


def write_html(report, path):
    e = html.escape
    s = report["summary"]
    rows = "".join(
        "<tr><td>%d</td><td>%s</td><td>%s %s</td><td class='b'>%s</td><td>%s</td></tr>"
        % (v["port"], e(v["service"]), e(v["product"]), e(v["version"]), e(v["banner"]), e(", ".join(v["cves"]) or "-"))
        for v in report["services"]
    )
    cards = ""
    for f in report["findings"]:
        cards += (
            "<div class='card' style='border-left:6px solid %s'>"
            "<div class='h'><span class='sev' style='background:%s'>%s</span> %s <span class='p'>port %d</span></div>"
            "<p><b>Evidence:</b> %s</p><p><b>Risk:</b> %s</p><p><b>Fix:</b> %s</p>"
            "<p class='m'>%s | MITRE ATT&amp;CK %s | %s</p></div>"
            % (
                COLORS[f["severity"]], COLORS[f["severity"]], e(f["severity"].upper()), e(f["title"]), f["port"],
                e(f["evidence"]), e(f["risk"]), e(f["fix"]), e(f["ceh"]), e(f["mitre"]), e(f["id"]),
            )
        )
    sev = ", ".join("%d %s" % (n, k) for k, n in s["by_severity"].items())
    doc = """<!doctype html><html><head><meta charset="utf-8"><title>Lab Recon Report</title>
<style>
body{font-family:DejaVu Sans,Arial,sans-serif;margin:24px;color:#1b1b1f;font-size:12px}
.top{background:#14142a;color:#fff;padding:16px 20px;border-radius:6px}
.top h1{margin:0 0 6px 0;font-size:20px}.top div{font-size:12px;color:#c9c9e3}
h2{font-size:15px;margin:20px 0 8px 0}
table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ccc;padding:5px 7px;text-align:left;font-size:11px}
th{background:#eceef5}td.b{font-family:DejaVu Sans Mono,monospace;font-size:10px}
.card{border:1px solid #ddd;padding:8px 12px;margin:8px 0;border-radius:4px;page-break-inside:avoid}
.card p{margin:3px 0}.h{font-weight:bold;font-size:13px}.sev{color:#fff;padding:1px 6px;border-radius:3px;font-size:10px}
.p{color:#777;font-weight:normal;font-size:11px}.m{color:#555;font-size:10px}
</style></head><body>
<div class="top"><h1>Lab Recon Report</h1>
<div>Tester: Satish R (github.com/Satish-R01)</div>
<div>Target: %s (lab only) | ports scanned: %d | open ports: %d | findings: %d (%s)</div></div>
<h2>Services found</h2>
<table><tr><th>Port</th><th>Service</th><th>Product</th><th>Banner</th><th>CVEs</th></tr>%s</table>
<h2>Findings</h2>%s
<p class="m">Use only on systems you own or have written permission to test.</p>
</body></html>""" % (e(report["target"]), report["ports_scanned"], s["open_ports"], s["findings"], e(sev), rows, cards)
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
    return path


def write_all(report, outdir):
    os.makedirs(outdir, exist_ok=True)
    return write_json(report, os.path.join(outdir, "report.json")), write_html(report, os.path.join(outdir, "report.html"))
