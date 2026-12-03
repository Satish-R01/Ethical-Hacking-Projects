"""Terminal, JSON and HTML output."""
import html
import json

COLORS = {"Critical": "#b00020", "High": "#e65100", "Medium": "#f9a825", "Low": "#1565c0"}


def to_json(result):
    return json.dumps(result, indent=2)


def text(result):
    s = result["summary"]
    b = s["by_severity"]
    out = ["Packets: %d   Conversations: %d   Retransmits dropped: %d   Credentials: %d (%d valid)" % (
        s["packets"], s["conversations"], s["retransmits"], s["credentials"], s["valid"]),
        "Severity: %d Critical, %d High, %d Medium, %d Low   Reused passwords: %d   Guessing runs: %d" % (
        b["Critical"], b["High"], b["Medium"], b["Low"], s["reused_passwords"], s["guessing_runs"]), "",
        "%-9s %-12s %-13s %-10s %-22s %-7s %s" % ("SEVERITY", "PROTO", "SERVER", "USER", "SECRET", "RESULT", "TAGS")]
    for f in result["findings"]:
        out.append("%-9s %-12s %-13s %-10s %-22s %-7s %s" % (f["severity"], f["proto"], f["server"], (f["user"] or "-")[:10],
                                                           f["secret"][:22], f["result"], ", ".join(f["tags"])))
    out += ["", "%-14s %-6s %-9s %s" % ("HOST", "SCORE", "LEVEL", "CLEARTEXT SERVICES")]
    for h in result["hosts"]:
        out.append("%-14s %-6d %-9s %s" % (h["host"], h["score"], h["level"], ", ".join(h["services"])))
    return "\n".join(out)


def to_html(result):
    e = html.escape
    s = result["summary"]
    rows = "".join(
        "<tr><td><span class='sev' style='background:%s'>%s</span></td><td>%s</td><td>%s &rarr; %s:%d</td><td>%s</td>"
        "<td><code>%s</code></td><td>%s</td><td>%s</td><td>%s<br><small>%s</small></td><td>%s</td></tr>" % (
            COLORS[f["severity"]], e(f["severity"]), e(f["proto"]), e(f["client"]), e(f["server"]), f["port"],
            e(f["user"] or "-"), e(f["secret"]), e(f["result"]), e(", ".join(f["tags"]) or "-"), e(", ".join(f["mitre"])),
            e(", ".join(f["ceh"])), e(f["fix"])) for f in result["findings"])
    hosts = "".join("<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (e(h["host"]), h["score"], e(h["level"]),
                    e(", ".join(h["services"]))) for h in result["hosts"])
    return """<!doctype html><html><head><meta charset="utf-8"><title>Cleartext credential report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:30px;color:#222}table{border-collapse:collapse;width:100%%;margin-bottom:24px}
td,th{border:1px solid #ddd;padding:6px;font-size:14px;vertical-align:top}th{background:#f2f2f2}
.sev{color:#fff;padding:2px 8px;border-radius:5px;font-weight:bold}</style></head><body>
<h1>Cleartext Credential Report</h1>
<p>%d packets &middot; %d conversations &middot; %d credentials (%d valid) &middot; %d reused passwords &middot; %d guessing runs</p>
<h2>Hosts</h2><table><tr><th>Host</th><th>Score</th><th>Level</th><th>Cleartext services</th></tr>%s</table>
<h2>Findings</h2><table><tr><th>Severity</th><th>Protocol</th><th>Flow</th><th>User</th><th>Secret</th><th>Result</th>
<th>Tags</th><th>MITRE / CEH</th><th>Fix</th></tr>%s</table>
<p><small>Lab use only. Capture and read traffic only on networks you own or have written permission for.</small></p>
</body></html>""" % (s["packets"], s["conversations"], s["credentials"], s["valid"], s["reused_passwords"], s["guessing_runs"],
                     hosts, rows)
