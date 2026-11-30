"""Reporting.

Two outputs: a JSON file for tools, and an HTML report a person can read. The
HTML header shows the tester name because this is meant to go in a pentest
style report.
"""

import html
import json

TESTER = "Satish R (github.com/Satish-R01)"

RISK_COLOR = {"high": "#c0392b", "medium": "#d35400", "low": "#27ae60"}


def write_json(path, data):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def _rows_results(results):
    rows = []
    for r in results:
        plain = html.escape(r["plaintext"]) if r["cracked"] else "<i>not cracked</i>"
        state = "cracked" if r["cracked"] else "safe"
        rows.append(
            "<tr class='%s'><td>%s</td><td>%s</td><td class='mono'>%s...</td><td>%s</td></tr>"
            % (state, html.escape(r["username"]), html.escape(r["algorithm"]),
               html.escape(r["hash"][:16]), plain)
        )
    return "\n".join(rows)


def _rows_findings(findings):
    rows = []
    for f in findings:
        color = RISK_COLOR.get(f["risk"], "#555")
        rows.append(
            "<tr><td>%s</td><td><b>%s</b></td>"
            "<td><span class='pill' style='background:%s'>%s</span></td>"
            "<td>%s</td><td>%s</td><td class='mono'>%s</td></tr>"
            % (f["id"], html.escape(f["title"]), color, f["risk"].upper(),
               html.escape(f["evidence"]), html.escape(f["fix"]),
               html.escape(f["mitre"]))
        )
    return "\n".join(rows)


def build_html(results, findings, summary, stats):
    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Password Audit Report</title>
<style>
body {{ font-family: Arial, Helvetica, sans-serif; margin: 24px; color: #222; }}
h1 {{ margin-bottom: 2px; }}
.meta {{ color: #555; font-size: 13px; margin-bottom: 16px; }}
table {{ border-collapse: collapse; width: 100%; margin: 10px 0 22px; font-size: 13px; }}
th, td {{ border: 1px solid #ccc; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #2c3e50; color: #fff; }}
tr.cracked td {{ background: #fdecea; }}
.mono {{ font-family: "DejaVu Sans Mono", monospace; }}
.pill {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 11px; }}
.cards span {{ display:inline-block; background:#ecf0f1; border-radius:6px; padding:8px 14px; margin-right:8px; font-size:13px; }}
</style></head><body>
<h1>Password Audit Report</h1>
<div class="meta">Tester: {tester} &nbsp;|&nbsp; Scope: local sample hash file &nbsp;|&nbsp; {ceh}</div>
<div class="cards">
  <span><b>{total}</b> hashes</span>
  <span><b>{cracked}</b> cracked</span>
  <span><b>{high}</b> high risk findings</span>
  <span><b>{cps}</b> candidates/hash</span>
</div>
<h2>Findings</h2>
<table>
<tr><th>ID</th><th>Finding</th><th>Risk</th><th>Evidence</th><th>Fix</th><th>MITRE</th></tr>
{find_rows}
</table>
<h2>Cracked accounts</h2>
<table>
<tr><th>User</th><th>Algo</th><th>Hash</th><th>Password</th></tr>
{res_rows}
</table>
<p class="meta">Lab use only. Run this only on hashes from systems you own or have written permission to test.</p>
</body></html>
""".format(
        tester=TESTER,
        ceh=findings[0]["ceh_module"] if findings else "CEH Module 06 - System Hacking",
        total=summary["total"], cracked=summary["cracked"], high=summary["high"],
        cps=stats["candidates_per_hash"],
        find_rows=_rows_findings(findings),
        res_rows=_rows_results(results),
    )


def write_html(path, results, findings, summary, stats):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(build_html(results, findings, summary, stats))
