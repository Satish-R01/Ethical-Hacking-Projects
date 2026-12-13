# Ethical-Hacking-Projects

Ethical hacking and network pentest tools I build while learning CEH topics.
Each folder has its own README, sample data or a small lab, and tests. Use only
on systems you own or have permission to test.

| No. | Project | What it does | CEH module |
|---|---|---|---|
| 01 | [Password Audit Toolkit](./01-Password-Audit-Toolkit) | Cracks sample password hashes with a wordlist and rules, then reports weak algorithms, reused and weak passwords | Module 06 - System Hacking |
| 02 | [Lab Recon Framework](./02-Lab-Recon-Framework) | Scans a local fake lab, grabs banners, matches versions to CVEs and runs enumeration checks | Module 03 - Scanning Networks, Module 04 - Enumeration |
| 03 | [Cleartext Credential Sniffer](./03-Cleartext-Credential-Sniffer) | Reads a saved lab pcap, rebuilds TCP streams and finds cleartext logins in FTP, Telnet, HTTP, SMTP, POP3, IMAP and SNMP, checks if they worked, finds password reuse and guessing, scores each host | Module 08 - Sniffing, Module 06 - System Hacking |
| 04 | [Wireless Network Auditor](./04-Wireless-Network-Auditor) | Reads a saved Wi-Fi scan and deauth log, finds WEP, open and TKIP networks, WPS, rogue APs, evil twins, deauth floods and clients leaking networks they remember, scores each AP | Module 11 - Hacking Wireless Networks |
| 05 | [DoS Traffic Analyzer](./05-DoS-Traffic-Analyzer) | Reads a saved flow log and finds SYN floods, reflection/amplification, HTTP floods, Slowloris and ICMP floods, groups them per victim host, scores them and suggests mitigations | Module 10 - Denial-of-Service |
| 06 | [Steganography Detector](./06-Steganography-Detector) | Audits saved image and text files for hidden data: bytes after the image end, private PNG chunks, LSB payloads (chi-square plus readable-text test) and zero-width or whitespace tricks, then scores each file | Module 06 - System Hacking (Steganography) |
| 07 | [Social Engineering Campaign Analyzer](./07-Social-Engineering-Campaign-Analyzer) | Reads a saved phishing simulation export and scores people and departments by click, submit and report behaviour, ranks the triggers that work (urgency, authority, reward), tracks the trend and lists training actions. | Module 09 Social Engineering |
| 08 | [IDS Evasion Gap Analyzer](./08-IDS-Evasion-Gap-Analyzer) | Builds encoding, case, comment, whitespace and fragmentation variants of saved attack strings and shows which ones slip past saved IDS rules, with a fix for each gap. | Evading IDS, Firewalls and Honeypots |
| 09 | [Linux Privilege Escalation Path Analyzer](./09-Linux-Privilege-Escalation-Path-Analyzer) | Reads saved lab enumeration data (SUID, sudo, capabilities, cron, groups, NFS, kernel) and ranks every path from user to root per host with MITRE mapping and a hardening checklist | Module 06 - System Hacking |
| 10 | [IoT Firmware Security Auditor](./10-IoT-Firmware-Security-Auditor) | Audits saved extracted lab firmware for default passwords, telnet and debug services, hardcoded keys, outdated components, injectable CGI and unsigned updates, joins findings into attack chains and grades each image | Module 18 - IoT and OT Hacking |
| 11 | [Session Hijacking Weakness Analyzer](./11-Session-Hijacking-Weakness-Analyzer) | Reads saved lab session captures and finds predictable or low entropy IDs, readable tokens, fixation, missing cookie flags, long lifetime, URL tokens and replay after logout, then scores each app and shows the likely hijack path | Module 11 - Session Hijacking |
| 12 | [Cryptography Weakness Analyzer](./12-Cryptography-Weakness-Analyzer) | Audits saved lab hashes, ciphertexts, nonces, RSA keys and TLS configs: cracks unsalted hashes from a small wordlist, finds ECB mode, nonce reuse, short or weak RSA keys, RSA moduli sharing a prime (batch GCD) and obsolete TLS or ciphers, then scores and grades | Module 20 - Cryptography |
| 13 | [Mobile App Static Security Analyzer](./13-Mobile-App-Static-Security-Analyzer) | Reads a saved decompiled lab Android app, finds debuggable builds, exported components, cleartext and trust-all TLS, hardcoded secrets, weak crypto and risky WebViews, and chains deep link to WebView risk | Module 17 |
