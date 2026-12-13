# 13 - Mobile App Static Security Analyzer

## What it does

Reads a saved, decompiled **lab Android app** (AndroidManifest.xml, network security config and Java source) and finds the usual mobile weaknesses: debuggable build, backup allowed, exported components without permission, cleartext traffic, risky permissions, hardcoded secrets (value never printed), weak crypto, trust-all TLS, risky WebView settings, world-readable storage, credentials in logs and old targetSdk. It also **chains** findings: an exported deep-link activity whose WebView has JavaScript, a JS bridge and a URL taken from the link is scored higher, because one crafted link reaches the bridge.

Everything runs on saved files. The sample app `LabNotes` is a made-up app written for this lab (no real APK, no real keys, hosts from documentation ranges).

## Checks

| Rule | Finding | Reference |
|---|---|---|
| MA01 | App is debuggable | MASVS-RESILIENCE / M7; CEH M17; T1404 |
| MA02 | Backup allowed | MASVS-STORAGE / M9; CEH M17 |
| MA03 | Exported component without permission | MASVS-PLATFORM / M8; CEH M17; T1404 |
| MA04 | Cleartext traffic allowed | MASVS-NETWORK / M5; CEH M17; T1040 |
| MA05 | Risky permission set | MASVS-PRIVACY / M6; CEH M17 |
| MA06 | Hardcoded secret in code | MASVS-STORAGE / M9; T1552.001 |
| MA07 | Weak cryptography | MASVS-CRYPTO / M10; CEH M20 |
| MA08 | Risky WebView settings | MASVS-PLATFORM / M4; CEH M17 |
| MA09 | TLS validation disabled | MASVS-NETWORK / M5; T1557 |
| MA10 | World readable storage | MASVS-STORAGE / M9 |
| MA11 | Sensitive data in logs | MASVS-STORAGE / M9; T1005 |
| MA12 | Outdated targetSdkVersion | MASVS-CODE / M8 |

## How to run

```bash
pip install -r requirements.txt
python -m mobsast samples/lab-app
python -m pytest -q
```

Reports are written to `output/` (report.json, report.html, findings.csv). Exit code is 2 when a HIGH or CRITICAL finding exists.

## Output on the sample

```
package=com.lab.notes findings=19
  [HIGH    ] MA09  70 ApiClient: TLS validation disabled (ApiClient.java:17 checkServerTrusted(X509Certificate[] chain, String)
  [HIGH    ] MA09  70 ApiClient: TLS validation disabled (ApiClient.java:23 ALLOW_ALL_HOSTNAME_VERIFIER)
  [HIGH    ] MA03  65 com.lab.notes.WebViewActivity: Exported component without permission (<activity> exported without permission (deep link))
  [HIGH    ] MA08  65 WebViewActivity: Risky WebView settings (JavaScript enabled + setAllowFileAccess(true), addJavascriptInterface, getQueryParameter -> reachable from a labnotes:// link, attacker URL runs JS with the bridge)
  [HIGH    ] MA06  60 ApiClient: Hardcoded secret in code (API_KEY = <literal, 29 chars> (value not printed))
  [HIGH    ] MA06  60 ApiClient: Hardcoded secret in code (DB_PASSWORD = <literal, 23 chars> (value not printed))
  [MEDIUM  ] MA07  50 ApiClient: Weak cryptography (ApiClient.java:9 Cipher.getInstance("DES/ECB/PKCS5Padding"))
  [MEDIUM  ] MA07  50 ApiClient: Weak cryptography (ApiClient.java:10 MessageDigest.getInstance("MD5"))
  [MEDIUM  ] MA10  50 ApiClient: World readable storage (ApiClient.java:11 MODE_WORLD_READABLE)
  [MEDIUM  ] MA03  45 com.lab.notes.SyncService: Exported component without permission (<service> exported without permission)
  [MEDIUM  ] MA03  45 com.lab.notes.NotesProvider: Exported component without permission (<provider> exported without permission)
  [MEDIUM  ] MA01  40 com.lab.notes: App is debuggable (android:debuggable=true)
  [MEDIUM  ] MA04  40 com.lab.notes: Cleartext traffic allowed (usesCleartextTraffic=true)
  [MEDIUM  ] MA04  40 network_security_config.xml: Cleartext traffic allowed (cleartextTrafficPermitted=true in network security config)
  [MEDIUM  ] MA09  35 network_security_config.xml: TLS validation disabled (user-installed CAs are trusted (interception friendly))
  [LOW     ] MA05  30 com.lab.notes: Risky permission set (permissions: READ_SMS, READ_CONTACTS, WRITE_EXTERNAL_STORAGE, RECORD_AUDIO)
  [LOW     ] MA11  30 ApiClient: Sensitive data in logs (ApiClient.java:8 Log.d("LabNotes", "login password)
  [LOW     ] MA02  25 com.lab.notes: Backup allowed (android:allowBackup=true (adb backup can copy app data))
  [LOW     ] MA12  25 com.lab.notes: Outdated targetSdkVersion (targetSdkVersion=28 < 30)
```

## Architecture

```
AndroidManifest.xml  -> analyze_manifest (flags, exported components, permissions, sdk)
res/xml/*.xml        -> analyze_network_config
src/**/*.java        -> analyze_source (secrets, crypto, TLS, storage, logs, WebView)
cli.run              -> chain bonus (deep link + WebView), report.json / report.html / findings.csv
```

Weights and permission scores are in `config.yaml`. References are OWASP MASVS / Mobile Top 10 and CEH module 17 (Hacking Mobile Platforms).

## Limitations

- Regex and XML checks only, no data flow analysis. Decompiled code from jadx or apktool must be saved first.
- Does not unpack APKs, check native libraries or test a running app.

## Next steps

Add iOS Info.plist checks, smali support, Firebase / cloud key patterns and a diff between two app versions.

## CEH module

Module 17 - Hacking Mobile Platforms (also Module 20 Cryptography for MA07). MITRE Mobile: T1404, T1040, T1557, T1552.001.

## Please read

Lab use only (permission ke bina use mat karo). Analyse only your own lab app or an app you have written permission to test. The sample app, keys and hosts are made up and belong to no real system.

## Tests

`python -m pytest -q` runs 12 tests: manifest flags, launcher / private / permission-protected components not flagged, deep-link activity, network config, secrets not echoed, crypto / TLS / storage / logs, safe file clean, chain bonus, missing manifest and CLI exit code with report files.

Satish R - https://www.linkedin.com/in/cybersatish
