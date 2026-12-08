"""Parses a small Snort-like rule subset: msg, content, nocase, sid. Rules only describe text, nothing is executed."""
import re

RULE = re.compile(r"^alert\s+(\w+)\s+\S+\s+\S+\s+->\s+\S+\s+(\S+)\s+\((.*)\)\s*$")


def parse(path):
    rules, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = RULE.match(line)
            if not m:
                bad += 1
                continue
            opts = m.group(3)
            msg = re.search(r'msg:"([^"]*)"', opts)
            content = re.search(r'content:"([^"]*)"', opts)
            sid = re.search(r"sid:(\d+)", opts)
            if not (msg and content and sid):
                bad += 1
                continue
            rules.append({"proto": m.group(1), "port": m.group(2), "msg": msg.group(1), "content": content.group(1),
                          "nocase": "nocase;" in opts, "sid": int(sid.group(1))})
    return rules, bad
