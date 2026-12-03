# Cleartext Credential Sniffer

An offline sniffing tool I built while learning CEH Module 08 (Sniffing). It
reads a saved packet capture, puts the TCP streams back together and pulls out
usernames, passwords, community strings and session cookies that travel in
clear text over FTP, Telnet, HTTP, SMTP, POP3, IMAP and SNMP. Then it checks
if each login worked, finds the same password used on many services and
password guessing runs, and gives every host a risk score.

It only reads a pcap file, it never captures live traffic. The sample capture
is made by the tool itself from a fake lab (10.10.10.0/24) with made up
accounts. CEH Module 08 - Sniffing, Module 06 - System Hacking, Module 04 -
Enumeration, Module 11 - Session Hijacking.

## What it does
- Own pcap reader (classic libpcap, Ethernet with VLAN tags or raw IP), no
  scapy or tshark needed
- TCP reassembly: puts segments in sequence order and drops retransmits, so a
  telnet password typed one letter per packet or an HTTP POST split over two
  packets is read in one piece
- 7 protocol parsers:
  - FTP `USER`/`PASS` with the 230/530 reply
  - Telnet login after removing option negotiation (IAC) bytes
  - HTTP Basic auth header and login forms (`password`, `pwd`, `pass` ...),
    plus session cookies sent without the Secure flag
  - SMTP `AUTH LOGIN` and `AUTH PLAIN` (base64 decoded) with the 235/535 reply
  - POP3 `USER`/`PASS` and IMAP `LOGIN`
  - SNMP v1/v2c community strings (BER decoded) and whether the agent answered
- Result for every login: valid, failed or unknown, read from the server reply
- Correlation:
  - password reuse across services, found by a SHA-256 fingerprint of the secret
  - online guessing: many failed logins from one client to one service, and
    the try that finally worked
  - privileged accounts (root, admin ...) and default SNMP communities
- Score per finding and per host (0 to 100), with MITRE ATT&CK ids and CEH
  modules, and a fix for each protocol
- Secrets are masked by default (`t*** (4)`), `--show-secrets` shows them
- Terminal table, JSON and HTML report

## Architecture
```
credsniff/
  pcap.py        pcap reader and writer, Ethernet/IPv4/TCP/UDP parsing
  streams.py     TCP reassembly and UDP grouping into conversations
  protocols.py   one parser per cleartext protocol
  analyzer.py    reuse, guessing, privileged accounts, scoring, masking
  report.py      terminal, JSON and HTML output
  labgen.py      builds the fake lab capture in samples/
  cli.py         analyze and make-sample commands
config.yaml      ports, weights, MITRE and CEH mapping, fixes
```

## Install
```
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/03-Cleartext-Credential-Sniffer
pip install -r requirements.txt
```

## Usage
```
python -m credsniff analyze samples/lab-capture.pcap
python -m credsniff analyze samples/lab-capture.pcap -o out
python -m credsniff analyze samples/lab-capture.pcap --min-severity High --json
python -m credsniff analyze samples/lab-capture.pcap --show-secrets   # lab only
python -m credsniff make-sample                                       # rebuild the sample
```
To use your own lab capture: `tcpdump -i <lab interface> -w lab.pcap` on your
own lab network, then run `analyze` on it. pcapng files must be converted
first with `editcap -F pcap in.pcapng out.pcap`.

## Sample output
```
Packets: 174   Conversations: 21   Retransmits dropped: 1   Credentials: 18 (10 valid)
Severity: 7 Critical, 3 High, 0 Medium, 8 Low   Reused passwords: 2   Guessing runs: 1

SEVERITY  PROTO        SERVER        USER       SECRET                 RESULT  TAGS
Critical  FTP          10.10.10.21   priya      S******** (11)         valid   password reused
Critical  FTP          10.10.10.21   admin      a******** (9)          valid   privileged account, password reused, online guessing
Critical  Telnet       10.10.10.23   root       t*** (4)               valid   privileged account
Critical  HTTP Form    10.10.10.80   priya      S******** (11)         valid   password reused
Critical  HTTP Basic   10.10.10.80   admin      a******** (9)          valid   privileged account, password reused
Critical  IMAP         10.10.10.143  priya      S******** (11)         valid   password reused
Critical  SNMP         10.10.10.161  v2c        p****** (7)            valid   default community
High      HTTP Cookie  10.10.10.80   SESSIONID  8******** (16)         valid   
High      SMTP         10.10.10.25   mailer     M******** (10)         valid   
High      SNMP         10.10.10.161  v2c        p***** (6)             valid   default community
Low       FTP          10.10.10.21   admin      a**** (5)              failed  online guessing
Low       FTP          10.10.10.21   admin      p******* (8)           failed  online guessing
Low       FTP          10.10.10.21   admin      1***** (6)             failed  online guessing
Low       FTP          10.10.10.21   admin      f** (3)                failed  online guessing
Low       FTP          10.10.10.21   admin      l****** (7)            failed  online guessing
Low       FTP          10.10.10.21   admin      q***** (6)             failed  online guessing
Low       HTTP Basic   10.10.10.80   guest      g**** (5)              failed  
Low       POP3         10.10.10.110  rahul      r******** (9)          failed  

HOST           SCORE  LEVEL     CLEARTEXT SERVICES
10.10.10.21    100    Critical  FTP/21
10.10.10.80    100    Critical  HTTP/80
10.10.10.161   85     Critical  SNMP/161
10.10.10.23    55     Critical  Telnet/23
10.10.10.143   50     Critical  IMAP/143
10.10.10.25    30     High      SMTP/25
10.10.10.110   5      Low       POP3/110
```
In the lab capture the workstation 10.10.10.50 logs in to FTP, the intranet
login form and IMAP as `priya` with the same password, logs in to telnet as
root and reads mail with a wrong POP3 password. An attacker box at
10.10.10.66 guesses the FTP admin password 7 times (the last one works, and
it is the same password as the intranet `/admin` Basic auth) and reads SNMP
with `public` and `private`. An app server sends mail with `AUTH LOGIN`
without TLS. The HTTPS and DNS traffic in the file is ignored.

## Tests
```
pip install pytest
python -m pytest -q
```

## Limitations and next steps
- Classic pcap only, no pcapng and no IPv6 yet
- Lockstep reply matching for FTP, POP3 and SMTP, pipelined commands can
  confuse the result
- No NTLM, Kerberos or SMB hashes yet. I want to add NTLMv2 hash extraction for
  offline cracking practice with my Password Audit Toolkit (01)
- No live capture on purpose, it only reads files

## Please read
Lab use only. Capture and read traffic only on networks you own or have
written permission to test. Reading other people's traffic without permission
is illegal. All hosts, accounts and passwords in the sample are fake.

Satish R - https://www.linkedin.com/in/cybersatish
