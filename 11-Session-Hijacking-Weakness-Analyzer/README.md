# 11 - Session Hijacking Weakness Analyzer

## What it does

Reads a saved capture of session data from lab web apps (a list of issued session tokens, cookie flags, lifetime, what happened at login and logout, replay results) and finds the weaknesses an attacker would use to hijack a session: predictable or sequential IDs, low entropy, tokens that carry readable data, session fixation, missing Secure / HttpOnly / SameSite, long lifetime, session ID in the URL, token still valid after logout and no binding to IP / user agent. Each app gets a risk score, a grade A-F, the CEH topic, MITRE ATT&CK technique and the likely attack path.

## CEH module

Module 11 - Session Hijacking (session prediction, fixation, sniffing, replay). MITRE: T1539 Steal Web Session Cookie, T1550.004 Web Session Cookie, T1563.

## How to run

```
pip install -r requirements.txt
python make_samples.py                 # optional, rebuilds the fake capture
python -m sessionaudit samples/capture.json -o output
python -m pytest -q
```

Works completely offline on saved data. It never connects to any server.

## Output on the sample

```
lab-shop     grade=F risk=100 worst=CRITICAL findings=predictable,low_entropy,fixation,flags,long_life,url_token,no_logout_invalidation,no_binding
lab-forum    grade=D risk= 55 worst=HIGH     findings=encoded_data,flags,long_life,no_logout_invalidation,no_binding
lab-legacy   grade=D risk= 50 worst=HIGH     findings=low_entropy,flags,long_life,no_binding
lab-bank     grade=A risk=  0 worst=NONE     findings=-
```

lab-shop issues IDs that grow by 7, lab-forum uses base64 of `userN:timestamp`, lab-legacy uses an 8 character md5 of the time, lab-bank uses 128 bit random IDs with all flags and is clean.

## How scoring works

Entropy is estimated as the smaller of the measured Shannon entropy and the alphabet size, times the token length (halved if tokens repeat). Every finding has a weight in `config.yaml`, the risk is capped at 100 and mapped to a grade. These are rough lab estimates, not a proof of randomness quality.

## Fixes

Use a CSPRNG with at least 64 bits (128 recommended), regenerate the ID at login, set Secure + HttpOnly + SameSite, keep sessions short, never put IDs in URLs, invalidate on the server at logout, and consider binding to client signals.

## Limitations

Offline analysis of saved data only. Statistical tests are simple (no NIST suite). Capture format is the JSON in `samples/capture.json`.

## Tests

`python -m pytest -q` runs 9 tests: entropy, sequential detection, base64 data detection, a clean app, every finding, missing flag text, scoring and attack path, sample grades and the CLI exit code.

## Please read

Lab use only (permission ke bina use mat karo). Analyse only captures from your own lab or systems where you have written permission. The sample tokens are made up and belong to no real system.

Satish R - https://www.linkedin.com/in/cybersatish
