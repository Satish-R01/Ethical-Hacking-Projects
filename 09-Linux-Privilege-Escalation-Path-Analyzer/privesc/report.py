import html
import json
import os


def write(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    body = ""
    for h in res["hosts"]:
        rows = "".join("<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            p["score"], html.escape(p["vector"]), p["technique"], html.escape(p["detail"]), html.escape(p["fix"])) for p in h["paths"])
        body += "<h2>%s - %d (%s)</h2><p>%s</p><table border=1 cellpadding=4><tr><th>Score</th><th>Path</th><th>MITRE</th><th>Why</th><th>Fix</th></tr>%s</table>" % (
            h["host"], h["score"], h["level"], html.escape(h["chain"]), rows)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write("<!doctype html><meta charset=utf-8><title>Privesc paths</title><body style='font-family:sans-serif'><h1>Linux privilege escalation paths (saved lab data)</h1>%s</body>" % body)
    with open(os.path.join(out, "fixes.md"), "w", encoding="utf-8") as f:
        f.write("# Hardening checklist\n\n")
        for h in res["hosts"]:
            f.write("## %s\n" % h["host"])
            for p in h["paths"]:
                f.write("- [ ] %s: %s\n" % (p["vector"], p["fix"]))
            f.write("\n")
