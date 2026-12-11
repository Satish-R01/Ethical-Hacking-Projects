import html
import json
from pathlib import Path


def write(results, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    p = ["<!doctype html><meta charset=utf-8><title>Session audit</title><style>body{font-family:sans-serif;max-width:900px;margin:2em auto}</style><h1>Session Hijacking Weakness Report (lab data)</h1>"]
    for r in results:
        p.append(f"<h2>{html.escape(r['app'])} - grade {r['grade']} (risk {r['risk']})</h2><ul>")
        for f in r["findings"]:
            p.append(f"<li><b>{f['severity']}</b> {html.escape(f['title'])} [{html.escape(f['ceh'])}, {f['mitre']}]: {html.escape(f['evidence'])}</li>")
        p.append("</ul>")
        if r["attack_path"]:
            p.append("<p>Attack path: " + html.escape(" > ".join(r["attack_path"])) + "</p>")
    (out / "report.html").write_text("\n".join(p), encoding="utf-8")
