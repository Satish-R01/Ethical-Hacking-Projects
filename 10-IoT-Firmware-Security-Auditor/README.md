# 10 - IoT Firmware Security Auditor

## What it does

Audits saved, already-extracted IoT firmware folders (plain text files from a lab image) and finds what a CEH IoT test would look for: default or empty passwords (checked against a wordlist), telnet/ftp/tftp/gdbserver started at boot, a root shell on the serial console, hardcoded private keys, API keys and Wi-Fi passphrases, outdated components (busybox, openssl, dnsmasq, lighttpd, kernel), CGI scripts that pass user input to a shell, insecure update scripts (http, no certificate check, no signature), world-writable and SUID files, and weak TLS settings. Each finding is mapped to the OWASP IoT Top 10 and MITRE ATT&CK, then scored per image with attack-chain bonuses and a grade (A to F).

## Why

IoT devices ship with the same few mistakes again and again. Finding them in the firmware before the device is deployed is cheap, and the chain view shows why two small issues together (default login plus telnet) are a full remote takeover.

## CEH module

Module 18 - IoT and OT Hacking (firmware analysis), also touches Module 06 - System Hacking (passwords) and Module 15 - SQL Injection / web app checks for the CGI part.

## Architecture

```
firmware folder -> firmware.py (reads files, nothing is run) -> checks.py (9 checks, IOT001-IOT009) -> scoring.py (severity points + chain bonus + grade) -> report (JSON, CSV, HTML)
```

All wordlists, patterns, version limits and points are in `config.yaml`. Version limits are simplified lab values, check vendor advisories for real work.

## How to run

```bash
pip install -r requirements.txt
python make_samples.py                     # optional, rebuilds the fake firmware trees
python -m iotaudit samples -o output       # a folder of firmware folders, or one firmware folder
python -m pytest -q
```

Exit code is 1 when an image scores 55 or more (`--fail-under` to change).

## Output on the sample

Three fake images: a cheap router with everything wrong, an IP camera with a few problems and a hardened control image that must stay clean. Passwords in the sample use a lab hash format and the keys are obvious placeholders.

```
3 firmware images
lab-router-fw-1.0      score=100 grade F  (6 critical, 9 high, 4 medium)
    CHAIN +25 Remote takeover: default login plus cleartext remote service
    CHAIN +15 Remote code execution surface: injectable CGI on an outdated stack
    CHAIN +20 Fleet compromise: shared secret plus unsigned updates
    CHAIN +10 Physical takeover: serial root shell plus weak accounts
    critical IOT001 Default/weak password for root
    critical IOT001 Default/weak password for admin
    critical IOT001 Empty password for support
    critical IOT002 telnetd started at boot
lab-camera-fw-2.3      score= 65 grade D  (1 critical, 1 high, 0 medium)
    CHAIN +25 Remote takeover: default login plus cleartext remote service
    critical IOT001 Default/weak password for viewer
    high     IOT002 ftpd started at boot
lab-hardened-fw-4.0    score=  0 grade A  (0 critical, 0 high, 0 medium)
```

## Limitations

Text files only: no binary unpacking, no firmware emulation, no real CVE database (component limits are simplified). Regex checks can miss obfuscated code. It never connects to a device.

## Tests

17 tests: each check with positive and negative cases, numeric wordlist entries, commented-out services, TLS version false positives, version comparison, chain bonus and cap, sample grades (router F, camera D, hardened A), CLI exit codes and bad input.

## Please read

Lab use only (permission ke bina use mat karo). Use it on firmware you own or have written permission to analyse, or to study for CEH. The samples are fake and contain no real keys, passwords or malware.

Satish R - https://www.linkedin.com/in/cybersatish
