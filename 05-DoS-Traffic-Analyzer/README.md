# 05 - DoS Traffic Analyzer

An offline tool I built while learning CEH Module 10 (Denial-of-Service). It reads a saved flow log (NetFlow-style CSV), finds the common DoS patterns (SYN flood, reflection/amplification, HTTP flood, Slowloris, ICMP flood), groups them per victim host, scores each victim and suggests the mitigation for each vector.

It never generates traffic and never touches a network. The sample file is made up (fake lab hosts `10.0.0.x`, attacker addresses from documentation ranges). CEH Module 10 - Denial-of-Service.

## What it does

- SYN flood: many SYN-only flows to one host and port in a window, with a low share of finished handshakes (so a busy but healthy server is not flagged).
- Amplification: large UDP replies from DNS, NTP, Memcached, SSDP or CLDAP ports, coming from many reflectors to one victim who never asked for them.
- HTTP flood: many completed web requests from many sources in one window.
- Slowloris: one source holding many long connections that send almost nothing.
- ICMP flood: packet count per victim.
- Scoring per victim: severity points, bonus when 50+ sources (distributed) and when more than one vector is used. Level Low / Medium / High / Critical.
- Each victim gets mitigations for its vectors and the CEH module.
- Output: terminal summary, JSON and HTML. Exit code 1 for High or Critical victims.

## Architecture

- `dosaudit/parser.py`: reads the flow CSV, counts bad rows.
- `dosaudit/checks.py`: five attack checks.
- `dosaudit/scoring.py`: per-victim score and mitigations.
- `dosaudit/report.py`: JSON and HTML.
- `dosaudit/cli.py`: command line.
- `config.yaml`: thresholds, protected hosts, reflector ports, weights, mitigation text.

## How to run

```bash
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/05-DoS-Traffic-Analyzer
pip install -r requirements.txt
python -m dosaudit samples/flows.csv -o output
```

## Output on the sample

The sample has 1772 flows over 5 minutes: normal web, mail and DNS traffic plus five injected attacks.

```
1772 flows, 5 attack events, 4 victims
10.0.0.10    web-front     score= 80 Critical vectors: slowloris, syn_flood (distributed, 300 sources)
10.0.0.20    dns-resolver  score= 50 High     vectors: amplification
10.0.0.30    api-gateway   score= 50 High     vectors: http_flood (distributed, 107 sources)
10.0.0.40    mail          score= 20 Low      vectors: icmp_flood
```

## Limitations

- Thresholds are tuned for the small sample and need baselining on real traffic.
- Spoofed source addresses mean the source count is only a hint.
- No sampling-rate correction for real NetFlow/sFlow.

## Next steps

- Add a baseline learner per host and DNS water-torture detection.

## Tests

```bash
python -m pytest -q
```
10 tests: each attack check, healthy-server and small-reply false positives, multi-vector scoring, end to end on the sample, reports and exit code.

## Please read
Lab use only (permission ke bina use mat karo). This tool only reads saved sample files. Never run DoS tools against systems you do not own or do not have written permission to test, it is illegal. All hosts and addresses in the sample are fake.

Satish R - https://www.linkedin.com/in/cybersatish
