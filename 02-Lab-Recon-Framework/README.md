# Lab Recon Framework

A recon and enumeration tool I built while learning CEH scanning and
enumeration. It does a TCP port scan, grabs banners, finds the product and
version, looks the version up in a local CVE file, and runs a few enumeration
checks. Then it writes a report.

It only works on a small fake lab that runs on 127.0.0.1. The tool refuses any
target that is not a loopback address. CEH Module 03 - Scanning Networks and
Module 04 - Enumeration.

## What it does
- Starts 7 fake services on localhost (FTP, SSH, Telnet, SMTP, HTTP, MySQL, Redis)
  that answer like old vulnerable servers
- TCP connect scan with threads and a port range from the config
- Banner grabbing. It listens first, then tries an HTTP and a Redis probe
- Fingerprints product and version with regex
- Matches the version to CVEs from `samples/cve_sample.json` (offline)
- Enumeration checks: FTP anonymous login, SMTP VRFY users, risky HTTP methods,
  Redis without a password
- Flags clear text services (telnet, ftp)
- Writes a JSON file and an HTML report. Each finding has evidence, risk, fix,
  CEH module and a MITRE ATT&CK id

## Architecture
```
labrecon/
  lab.py          the fake lab services (threads on 127.0.0.1)
  safety.py       scope guard, only loopback targets are allowed
  scanner.py      port parsing, connect scan, banner grab
  fingerprint.py  banner -> service, product, version
  cvedb.py        version compare and CVE lookup from the sample file
  enum.py         enumeration checks per service
  core.py         runs the whole flow and builds the findings
  reporting.py    JSON and HTML report
  cli.py          argparse command line (lab, scan, run)
```
Flow: check the target is loopback, scan ports, grab a banner from each open
port, fingerprint it, look up CVEs, run the enumeration checks, sort the
findings by severity, write the reports.

## Install
```
pip install -r requirements.txt
```
The scanner only uses the standard library. PyYAML reads `config.yaml`.

## Usage
```
# start the lab, scan it, stop it (easiest way)
python -m labrecon run

# or keep the lab running in one terminal
python -m labrecon lab
# and scan it from another terminal
python -m labrecon scan 127.0.0.1 -p 12000-13400,16379

# a public address is refused
python -m labrecon scan 8.8.8.8
```
Ports, timeouts, threads and the CVE file are in `config.yaml`.

## Sample output
```
satish@kali:~$ python -m labrecon run
target      : 127.0.0.1 (lab only)
ports tried : 1902
open ports  : 7
PORT   SERVICE  PRODUCT            CVES
12080  http     apache 2.4.49      CVE-2021-41773
12121  ftp      vsftpd 2.3.4       CVE-2011-2523
12222  ssh      openssh 7.2p2      CVE-2016-6210,CVE-2018-15473
...
findings    : 13
  [CRITICAL] 12121 vsftpd 2.3.4 is affected by CVE-2011-2523
  [HIGH    ] 12121 FTP allows anonymous login
```

## Screenshots
The tool running against the lab:

![Terminal output](docs/images/terminal.png)

The generated HTML report:

![HTML report](docs/images/report.png)

Findings by severity:

![Chart](docs/images/chart.png)

## Tests
```
python -m pytest -q
```
28 tests. They start the lab on random ports, so they do not clash with the
fixed ports used by the CLI.

## Limitations and next steps
- Connect scan only, no SYN scan or UDP
- Fingerprinting is banner based, so a fake or hidden banner fools it
- The CVE file has only 7 entries I picked for the lab. I want to load a real
  NVD feed later
- The lab services only send banners and a few canned replies, nothing real
- Next I want to add an Nmap XML export and an SMB check

## Please read
Use this only on systems you own or have written permission to test. It is
built for the local lab here and blocks every non-loopback target on purpose.
