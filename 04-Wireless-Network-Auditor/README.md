# Wireless Network Auditor

An offline wireless audit tool I built while learning CEH Module 11 (Hacking Wireless Networks). It reads a saved scan in airodump-ng style CSV (access points and client stations) and an optional deauth log, then finds weak encryption, rogue access points, evil twins, deauth floods and clients that leak the networks they remember. Every access point gets a score and the whole site gets a posture rating.

It never touches the air: no scanning, no injection, no cracking. The sample files are made up (fake lab "LabCorp" with locally administered MAC addresses). CEH Module 11 - Hacking Wireless Networks, Module 08 - Sniffing.

## What it does

- Encryption check: WEP, open networks, WPA with TKIP, WPS enabled.
- Corporate SSID check: shared PSK on the staff network (should be 802.1X).
- Rogue AP: a BSSID that is not in the approved list but broadcasts a corporate SSID.
- Evil twin: same corporate SSID, not approved and with weaker security than the real ones (open, for example), with the signal compared.
- Deauth flood: counts deauth frames per BSSID against a threshold and notes broadcast targets.
- Probe leakage: clients probing for open names like `FreeWiFi` (a fake AP with that name would be joined automatically).
- Hidden SSID: flagged, and the real name is revealed when an associated client probes for it.
- Each finding has severity, fix and the CEH module. Per-AP score, site risk 0 to 100 and posture Good / Fair / Weak / Poor.
- Output: terminal summary, JSON and HTML. Exit code 1 when high or critical findings exist.

## Architecture

- `wifiaudit/parser.py`: reads the scan CSV (two blocks) and the deauth log.
- `wifiaudit/checks.py`: all checks and the hidden-SSID reveal.
- `wifiaudit/scoring.py`: per-AP and site score.
- `wifiaudit/report.py`: JSON and HTML.
- `wifiaudit/cli.py`: command line.
- `config.yaml`: approved BSSIDs, corporate SSIDs, thresholds, rule text and points.

## How to run

```bash
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/04-Wireless-Network-Auditor
pip install -r requirements.txt
python -m wifiaudit samples/scan.csv --deauth samples/deauth.csv -o output
```

## Output on the sample

```
9 APs, 6 stations, 12 findings - posture Poor (100/100)
  CRITICAL Possible evil twin (same SSID, weaker security)      02:BB:00:00:00:10 LabCorp-Staff
  CRITICAL Unapproved AP broadcasting a corporate SSID          02:BB:00:00:00:11 LabCorp-Guest
  CRITICAL WEP encryption (crackable in minutes)                02:CC:00:00:00:20 OldPrinter
  HIGH     Deauthentication flood                               02:AA:00:00:00:02 
  HIGH     WPS PIN enabled                                      02:AA:00:00:00:03 LabCorp-Guest
  HIGH     Open network, no encryption                          02:BB:00:00:00:10 LabCorp-Staff
  HIGH     WPA with TKIP cipher                                 02:CC:00:00:00:21 HomeOffice-7
  HIGH     Open network, no encryption                          02:CC:00:00:00:23 FreeWiFi
  MEDIUM   Client probes for remembered or open networks        (NOT ASSOCIATED)  FreeWiFi, Airport_Free
  MEDIUM   Corporate SSID uses a shared PSK                     02:AA:00:00:00:01 LabCorp-Staff
  MEDIUM   Corporate SSID uses a shared PSK                     02:AA:00:00:00:02 LabCorp-Staff
  LOW      Hidden SSID (name leaks in client probes)            02:CC:00:00:00:22 <hidden>
```

The important ones: `02:BB:00:00:00:10` copies the staff SSID with no encryption and a stronger signal than the real AP (evil twin), and the staff AP `...:02` is under a deauth flood, which is how an attacker pushes users onto the twin.

## Limitations and next steps

- Reads files only, no live capture on purpose.
- Rogue/twin logic depends on a correct approved list in `config.yaml`.
- Next: WPA3 transition mode checks, vendor lookup from the OUI and a map of signal strength.

## Tests

```bash
python -m pytest -q
```

## Please read
Lab use only. Scan and audit only wireless networks you own or have written permission to test. Attacking or capturing other people's Wi-Fi without permission is illegal. All networks, MAC addresses and clients in the sample are fake.

Satish R - https://www.linkedin.com/in/cybersatish
