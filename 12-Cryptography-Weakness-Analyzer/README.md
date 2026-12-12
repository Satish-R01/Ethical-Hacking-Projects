# 12 - Cryptography Weakness Analyzer

## What it does

Reads saved lab crypto artifacts as JSON (password hash dump, ciphertext blobs, AES nonces, RSA public keys, TLS server configs) and finds the weaknesses covered in CEH Cryptography: unsalted fast hashes (and cracks them against a tiny lab wordlist), ECB mode, nonce reuse, short RSA keys, weak exponent, **RSA moduli that share a prime** (batch GCD attack, the private key can be rebuilt) and obsolete TLS protocols / cipher suites. Each finding gets a score, a CEH / MITRE reference and a fix; the whole set gets a risk score and grade.

## Checks

| Rule | Finding | Reference |
|---|---|---|
| CRY001 | Unsalted hash cracked from wordlist | CEH Module 20, T1110.002 Password Cracking |
| CRY002 | Unsalted fast hash | CEH Module 20, T1110.002 Password Cracking |
| CRY003 | ECB mode (repeating blocks) | CEH Module 20 (block cipher modes), T1600 Weaken Encryption |
| CRY004 | Nonce / IV reuse | CEH Module 20 (nonce misuse), T1600 |
| CRY005 | RSA key too short | CEH Module 20 (key length), T1600.001 |
| CRY006 | RSA weak public exponent | CEH Module 20 (RSA attacks), T1600 |
| CRY007 | RSA modulus shares a prime (factorable) | CEH Module 20 (batch GCD attack), T1552.004 |
| CRY008 | Obsolete TLS/SSL protocol | CEH Module 20 (SSL/TLS attacks), T1557 |
| CRY009 | Weak cipher suite | CEH Module 20 (weak ciphers), T1557 |

## How to run

```bash
pip install -r requirements.txt
python -m cryptoaudit samples
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
findings=17 risk=100/100 grade=F
  [HIGH    ] CRY001 alice            md5 cracked from lab wordlist (plaintext starts with 'p', length 8: p*******)
  [HIGH    ] CRY001 bob              sha1 cracked from lab wordlist (plaintext starts with 's', length 10: s*********)
  [HIGH    ] CRY001 dave             md5 cracked from lab wordlist (plaintext starts with 'l', length 7: l******)
  [HIGH    ] CRY001 svc_lab          sha256 cracked from lab wordlist (plaintext starts with 'c', length 8: c*******)
  [HIGH    ] CRY004 k-payments       nonce a1b2c3d4... used 2 times with the same key (AES-GCM)
  [HIGH    ] CRY003 legacy-export.bin 1 repeated 16-byte block(s) in 4 blocks (declared mode AES-ECB)
  [HIGH    ] CRY007 iot-gateway-a    gcd with iot-gateway-b gives a 512 bit prime, private key can be rebuilt
  [HIGH    ] CRY007 iot-gateway-b    gcd with iot-gateway-a gives a 512 bit prime, private key can be rebuilt
  [MEDIUM  ] CRY008 legacy.lab.example offers SSLv3, TLSv1.0
  [MEDIUM  ] CRY008 mail.lab.example offers TLSv1.1
  [MEDIUM  ] CRY005 old-vpn          511 bit modulus, minimum 2048
  [MEDIUM  ] CRY005 iot-gateway-a    1024 bit modulus, minimum 2048
  [MEDIUM  ] CRY005 iot-gateway-b    1023 bit modulus, minimum 2048
  [MEDIUM  ] CRY009 legacy.lab.example offers DES-CBC3-SHA, RC4-SHA
  [MEDIUM  ] CRY009 mail.lab.example offers EXP-RC4-MD5
  [LOW     ] CRY006 legacy-signer    public exponent e=3
  [LOW     ] CRY002 carol            sha256 without salt, not in the small lab wordlist
```

## Architecture

```
hashes / ciphertexts / nonces / rsa_keys / tls_configs .json
   -> checks.py (one function per artifact type, CRY001-CRY009, weights in config.yaml)
   -> grade (worst finding + 5 per extra finding, A-F)
   -> report.json / report.html / findings.csv
```

`make_samples.py` builds the sample data from a fixed random seed (real 512 / 1024 bit primes, two gateways sharing one prime), so the run is repeatable.

## What I learned

- Two RSA keys that share one prime fall to a single `gcd()` call, no factoring needed.
- A mode name in metadata is not proof: ECB shows itself by repeating ciphertext blocks.
- Cracked passwords are only shown masked in reports (first letter and length).

## Limitations

- Offline analysis of saved data only, no network scanning and no attacks on live systems.
- Tiny wordlist, hash type guessed from length only. Padding oracles, timing and curve checks are not covered.
- All keys, hashes and hosts are fake (`.example`).

## Next steps

Add certificate chain parsing, ROCA / Debian weak key fingerprints, and hashcat-style rule mutations for the wordlist.

## Tests

`python -m pytest -q` runs 11 tests: cracked and uncracked unsalted hashes, bcrypt ignored, ECB vs CBC, nonce reuse per key, short key / exponent / shared prime, TLS protocol and cipher checks, modern TLS clean, missing files, grading, the full sample (all 9 rules) and CLI exit code.

## CEH module

Module 20 - Cryptography (hashing, block cipher modes, RSA attacks, SSL/TLS). MITRE: T1110.002, T1600, T1552.004, T1557.

## Please read

Lab use only (permission ke bina use mat karo). Analyse only your own lab data or data you have written permission to test. The sample hashes, keys and hosts are made up and belong to no real system.

Satish R - https://www.linkedin.com/in/cybersatish
