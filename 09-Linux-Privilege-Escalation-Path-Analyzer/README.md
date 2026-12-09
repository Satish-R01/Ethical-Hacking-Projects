# 09 - Linux Privilege Escalation Path Analyzer

After getting a low-privilege shell, the next question is "how does this user become root?". This tool reads **saved enumeration data** of lab hosts (SUID files, sudo rules, capabilities, cron jobs, groups, file permissions, NFS exports, kernel version) and lists every escalation path, ranked by impact and ease, with a fix for each. It also scores each host so you can see which one to harden first.

It does not run anything, exploit anything or touch a network: it only reads `samples/enum.json`, which is fake lab data. Technique notes describe why a binary is risky, not how to attack. Lab use only (permission ke bina use mat karo).

CEH module: Module 06 - System Hacking (escalating privileges). MITRE ATT&CK: T1548.001, T1548.003, T1053.003, T1574.007, T1611, T1068 and others.

## What it does

- SUID: flags shell-capable binaries (find, nmap, vim...) and unusual non-standard SUID files.
- sudo: full sudo, and NOPASSWD rules on tools that can give a shell.
- Capabilities: `cap_setuid`, `cap_dac_override` and similar on binaries (handles names like `python3.8`).
- Root cron jobs that run a script the user can write.
- Writable PATH directories, world-writable `/etc/passwd`, readable `/etc/shadow`.
- docker/lxd group, NFS `no_root_squash`, passwords left in shell history (fake values).
- Kernel version against simplified Dirty COW / Dirty Pipe ranges (lab values, no distro backports).
- Scoring: path score = impact + ease; host score = best path plus a small bonus per extra root path (max 100). Output: terminal, JSON, HTML, `fixes.md` checklist.

## Architecture

`checks.py` (10 checks) -> `scoring.py` -> `report.py`, driven by `cli.py`. Binary lists, capability list, kernel ranges and weights are in `config.yaml`.

## How to run

```bash
cd Ethical-Hacking-Projects/09-Linux-Privilege-Escalation-Path-Analyzer
pip install -r requirements.txt
python -m privesc samples/enum.json -o output
python -m pytest -q
```

Exit code 1 when any host scores 65 or more (change with `--fail-under`), 2 on bad input.

## Output on the sample

```
4 hosts, 15 escalation paths
lab-web01       score=100 critical 4 root paths
    100 T1548.001 SUID binary /usr/bin/find
    100 T1548.003 sudo rule: (root) NOPASSWD: /usr/bin/vim /etc/nginx/nginx.conf
    100 T1548     File capability on /usr/bin/python3.8
lab-dev02       score=100 critical 6 root paths
    100 T1222.002 World-writable /etc/passwd
    100 T1611     User is in group docker
     80 T1548.003 sudo rule: (ALL) ALL
lab-db03        score=100 critical 2 root paths
    100 T1548.001 SUID binary /usr/bin/nmap
     80 T1068     Kernel 4.4.0 matches Dirty COW (CVE-2016-5195)
     75 T1548     File capability on /usr/bin/tar
lab-hardened04  score=  0 clean    0 root paths
```

`lab-hardened04` is the control host and must stay clean.

## Limitations

Only as good as the saved data. No check of sudo version bugs, writable service files or SELinux/AppArmor. Kernel ranges are simplified for teaching.

## Tests

10 tests: each check, versioned binary names, cron conditions, kernel boundaries, scoring cap, clean host, end to end with reports, bad input.

## Please read

Lab use only (permission ke bina use mat karo). Use it to harden your own systems or study for CEH. Never run enumeration on machines you do not own or have written permission to test.

Satish R - https://www.linkedin.com/in/cybersatish
