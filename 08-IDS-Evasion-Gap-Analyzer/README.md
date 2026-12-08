# 08 - IDS Evasion Gap Analyzer

An IDS rule that matches `union select` looks fine until the attacker writes `UNION%09SELECT` or splits the request over two packets. This tool takes saved IDS rules (Snort-like subset) and saved sample attack strings, builds evasion variants of each string, checks whether the rules still fire on a modelled sensor, and lists the gaps with a fix for each.

It only works on text files. No packets are sent, no network is touched, and no live IDS is attacked. The sample payload strings are well-known textbook examples. Lab use only (permission ke bina use mat karo).

CEH module: Evading IDS, Firewalls and Honeypots (also SQL injection and web app hacking for the payload types).

## What it does

- Parses rules (`msg`, `content`, `nocase`, `sid`) and counts bad lines.
- Baseline: a payload must be caught first, otherwise it is listed as "no rule at all" (coverage gap).
- 9 evasion transforms: URL encode, double encode, mixed case, SQL comment (SQL payloads only), tab as space, plus as space, slash obfuscation, TCP fragmentation, null byte.
- Equivalence check: a variant counts only if it decodes back to the same meaning, so a gap is a real gap.
- Sensor model in `config.yaml`: decode passes, comment stripping, slash collapse, nocase, stream reassembly.
- Gap score 0-100, evasion rate, per-payload matrix and a fix list. `--hardened` shows the same rules with a better sensor.
- Output: terminal, JSON, HTML heat map. Exit code 1 when any variant evades.

## Architecture

`idsgap/rules.py`, `evasion.py`, `sensor.py`, `analyzer.py`, `report.py`, `cli.py`, `config.py`. Data in `samples/`.

## How to run

```bash
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/08-IDS-Evasion-Gap-Analyzer
pip install -r requirements.txt
python -m idsgap samples/rules.rules samples/payloads.json -o output
python -m idsgap samples/rules.rules samples/payloads.json --hardened
```

## Output on the sample data

Default sensor (decodes once, per-packet matching):

```
7 rules, 7 payloads (6 covered), 50 variants tested, 19 evaded (38.0%), gap score 100/100
no rule at all for: rce-wget-lab
  lfi-passwd   evaded by: double-encode
  sqli-union   evaded by: double-encode, sql-comment, tab-space, plus-space, tcp-fragment
  xss-script   evaded by: double-encode, tcp-fragment
  cmd-cat      evaded by: double-encode, mixed-case, tab-space, plus-space
  sqli-or      evaded by: double-encode, sql-comment, tab-space, plus-space
  shellshock   evaded by: double-encode, tab-space, plus-space
  FIX: add nocase to the rule -> mixed-case
  FIX: decode repeatedly (2+ passes) or alert on any %25 in the URI -> double-encode
  FIX: enable stream reassembly so the rule sees the joined payload -> tcp-fragment
  FIX: match whitespace with pcre \s+ instead of one space -> tab-space
  FIX: strip /**/ comments or add a pcre like union\s*(/\*.*?\*/)*\s*select -> sql-comment
  FIX: treat + as space after decoding -> plus-space
```

Hardened sensor (decode twice, strip comments, collapse slashes, reassemble):

```
7 rules, 7 payloads (6 covered), 50 variants tested, 9 evaded (18.0%), gap score 77/100
no rule at all for: rce-wget-lab
  lfi-passwd   evaded by: nothing
  sqli-union   evaded by: tab-space, plus-space
  xss-script   evaded by: nothing
  cmd-cat      evaded by: mixed-case, tab-space, plus-space
  sqli-or      evaded by: tab-space, plus-space
  shellshock   evaded by: tab-space, plus-space
  FIX: add nocase to the rule -> mixed-case
  FIX: match whitespace with pcre \s+ instead of one space -> tab-space
  FIX: treat + as space after decoding -> plus-space
```

Even the hardened sensor still misses whitespace tricks because the rules use a single space: the rule itself needs a regex.

## Limitations

The sensor is a simplified model, not Snort or Suricata. Rule subset only. Variants are static strings, not live traffic.

## Tests

10 tests: rule parsing, same-meaning proof, fragments, nocase and decode, reassembly, weak vs hardened sensor, double-encode gap, SQL-only comments, score and fixes, CLI and reports.

## Please read

Lab use only (permission ke bina use mat karo). Use this only to test and improve your own IDS rules. Do not use evasion strings against systems you do not own or have written permission to test.

Satish R - https://www.linkedin.com/in/cybersatish
