# Password Audit Toolkit

An offline password auditing tool I built while learning CEH system hacking. It
takes a file of password hashes, tries to crack them with a small wordlist and
rules, and then writes a report about how weak the passwords are. I made it to
understand how an auditor checks a password database without any online tools.

It runs only on the sample hash file in this folder, and those are made-up
accounts. CEH Module 06 - System Hacking (Password Cracking).

## What it does
- Identifies the hash type from its length (md5, sha1, sha256, sha512, ntlm)
- Cracks hashes with a dictionary attack plus a small rule engine (like a tiny
  version of John the Ripper rules, so `password` also becomes `Password1`)
- Supports md5, sha1, sha256, sha512 and NTLM (with a pure-Python MD4 fallback
  so NTLM still works when OpenSSL drops MD4)
- Builds a policy report: weak hash algorithm, reused passwords, short
  passwords, low complexity, and the overall cracked rate
- Writes a JSON file and a readable HTML report, each finding has evidence,
  risk, a fix, the CEH module and a MITRE ATT&CK id

## Architecture
The tool is a small Python package so each part is in its own file.

```
pwaudit/
  hashing.py    all the hash functions, including a pure-python MD4 for NTLM
  identify.py   guesses the algorithm from the hash length
  rules.py      the word mangling rule engine (:, c, u, $X, ^X, r, d ...)
  cracking.py   the dictionary + rules engine that does the actual cracking
  policy.py     turns the results into findings with risk and MITRE mapping
  reporting.py  writes the JSON and the HTML report
  core.py       loads input and config, runs cracking then policy
  cli.py        argparse command line (audit, identify)
```

The flow is simple: read the hash file, build candidates from the wordlist and
rules once, hash each candidate and compare, then analyse what cracked.

## Install
```
pip install -r requirements.txt
```
The tool itself only needs the standard library. PyYAML is for the config file,
the rest are only for the tests and the screenshots.

## Usage
```
# audit the sample hashes and write JSON + HTML reports to out/
python -m pwaudit audit samples/hashes.txt

# use a longer policy and your own wordlist
python -m pwaudit audit samples/hashes.txt -m 14 -w samples/wordlist.txt

# just identify one hash
python -m pwaudit identify 5f4dcc3b5aa765d61d8327deb882cf99
```

The hash file is one account per line, `user:hash` or `user:hash:algorithm`.
Settings like the wordlist, the rules file and the policy live in `config.yaml`.

## Sample output
```
satish@kali:~$ python -m pwaudit audit samples/hashes.txt
satish@kali password audit
------------------------------------------
hash file   : samples/hashes.txt
hashes      : 12
cracked     : 10
uncracked   : 2
candidates  : 260 per hash
------------------------------------------
[+] alice      md5     Password1
[+] bob        sha1    admin123
[+] dave       ntlm    Summer2025
[-] mallory    sha256  (not cracked)
[-] niaj       sha512  (not cracked)
------------------------------------------
findings    : 5 (3 high risk)
  PA-002 [HIGH] Weak or unsalted hash algorithm
  PA-003 [HIGH] Reused passwords across accounts
```

## Screenshots
The tool running on the sample hashes:

![Terminal output](docs/images/terminal.png)

The generated HTML report:

![HTML report](docs/images/report.png)

Cracked accounts by hash type:

![Chart](docs/images/chart.png)

## Limitations and next steps
- Dictionary + rules only, no brute force and no mask attack
- No salted formats yet (bcrypt, sha512crypt), only raw unsalted hashes
- The wordlist is tiny on purpose, so strong passwords (mallory, niaj) survive
- Pure-Python MD4 is slow, fine for a lab but not for big NTLM lists
- Next I want to add bcrypt support and read secretsdump output directly

## Please read
Use this only on hashes from systems you own or have written permission to
test. The sample accounts here are made up. Do not point it at real credentials
you are not allowed to audit.
