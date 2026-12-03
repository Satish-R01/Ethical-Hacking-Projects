"""Builds the fake lab capture in samples/lab-capture.pcap. Every host is in 10.10.10.0/24,
every account and password is made up. Run: python -m credsniff make-sample"""
import os
import random
import struct

from .pcap import build_frame, write


class Flow:
    """Writes one TCP connection with handshake, data and close."""

    def __init__(self, frames, t, client, cport, server, sport):
        self.f, self.t = frames, t
        self.c, self.cp, self.s, self.sp = client, cport, server, sport
        self.cseq, self.sseq = random.randint(1000, 10 ** 8), random.randint(1000, 10 ** 8)
        self._pkt(True, b"", 0x02)
        self.cseq += 1
        self._pkt(False, b"", 0x12)
        self.sseq += 1
        self._pkt(True, b"", 0x10)

    def _pkt(self, from_client, data, flags=0x18, seq=None):
        self.t += 0.003
        if from_client:
            fr = build_frame(self.c, self.s, self.cp, self.sp, data, seq=self.cseq if seq is None else seq, ack=self.sseq, flags=flags)
        else:
            fr = build_frame(self.s, self.c, self.sp, self.cp, data, seq=self.sseq if seq is None else seq, ack=self.cseq, flags=flags)
        self.f.append((self.t, fr))

    def cli(self, data):
        self._pkt(True, data)
        self.cseq += len(data)

    def srv(self, data):
        self._pkt(False, data)
        self.sseq += len(data)

    def cli_split_out_of_order(self, data, cut, retransmit=True):
        a, b = data[:cut], data[cut:]
        self._pkt(True, b, seq=self.cseq + len(a))   # second part arrives first
        self._pkt(True, a, seq=self.cseq)
        if retransmit:
            self._pkt(True, a, seq=self.cseq)        # and the first part is sent again
        self.cseq += len(data)

    def close(self):
        self._pkt(True, b"", 0x11)
        self._pkt(False, b"", 0x11)
        return self.t


def _udp(frames, t, src, sport, dst, dport, data):
    frames.append((t, build_frame(src, dst, sport, dport, data, proto="udp")))


def snmp_get(community, version=1):
    oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"  # sysDescr.0
    varbind = b"\x30" + bytes([len(oid) + 2]) + oid + b"\x05\x00"
    vbl = b"\x30" + bytes([len(varbind)]) + varbind
    pdu_body = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + vbl
    pdu = b"\xa0" + bytes([len(pdu_body)]) + pdu_body
    c = community.encode()
    body = b"\x02\x01" + bytes([version]) + b"\x04" + bytes([len(c)]) + c + pdu
    return b"\x30" + bytes([len(body)]) + body


def build(path):
    random.seed(42)
    frames = []
    t = 1764318600.0  # 2025-11-28 08:30 UTC, the lab day
    ws, kali = "10.10.10.50", "10.10.10.66"

    # FTP: priya logs in fine
    fl = Flow(frames, t, ws, 50101, "10.10.10.21", 21)
    fl.srv(b"220 (vsFTPd 2.3.4)\r\n")
    for c, r in ((b"USER priya\r\n", b"331 Please specify the password.\r\n"), (b"PASS Summer2026!\r\n", b"230 Login successful.\r\n"),
                 (b"LIST\r\n", b"150 Here comes the directory listing.\r\n"), (b"QUIT\r\n", b"221 Goodbye.\r\n")):
        fl.cli(c)
        fl.srv(r)
    t = fl.close() + 5

    # FTP: the attacker box guesses the admin password, the 7th try works
    for n, pw in enumerate(["admin", "password", "123456", "ftp", "letmein", "qwerty", "admin@123"]):
        fl = Flow(frames, t, kali, 41000 + n, "10.10.10.21", 21)
        fl.srv(b"220 (vsFTPd 2.3.4)\r\n")
        fl.cli(b"USER admin\r\n")
        fl.srv(b"331 Please specify the password.\r\n")
        fl.cli(b"PASS " + pw.encode() + b"\r\n")
        fl.srv(b"230 Login successful.\r\n" if pw == "admin@123" else b"530 Login incorrect.\r\n")
        t = fl.close() + 0.4

    # Telnet: root types one character per packet, with option negotiation
    fl = Flow(frames, t + 20, ws, 50202, "10.10.10.23", 23)
    fl.srv(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27")
    fl.cli(b"\xff\xfb\x18\xff\xfb\x20")
    fl.srv(b"Ubuntu 8.04\r\nmetasploitable login: ")
    for ch in b"root\r\n":
        fl.cli(bytes([ch]))
    fl.srv(b"Password: ")
    for ch in b"toor\r\n":
        fl.cli(bytes([ch]))
    fl.srv(b"\r\nLast login: Fri Nov 28 08:01:12 UTC 2025\r\nroot@metasploitable:~# ")
    fl.cli(b"id\r\n")
    t = fl.close() + 10

    # HTTP: login form (split out of order + retransmit), then basic auth to /admin
    fl = Flow(frames, t, ws, 50303, "10.10.10.80", 80)
    body = b"username=priya&password=Summer2026%21&remember=1"
    req = (b"POST /login HTTP/1.1\r\nHost: intranet.lab\r\nContent-Type: application/x-www-form-urlencoded\r\n"
           b"Content-Length: %d\r\n\r\n" % len(body)) + body
    fl.cli_split_out_of_order(req, 60)
    fl.srv(b"HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nSet-Cookie: SESSIONID=8f3a1c2e9b7d4f60; HttpOnly; Path=/\r\n"
           b"Content-Length: 0\r\n\r\n")
    fl.cli(b"GET /admin HTTP/1.1\r\nHost: intranet.lab\r\nAuthorization: Basic YWRtaW46YWRtaW5AMTIz\r\n\r\n")
    fl.srv(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nAdmin console")
    fl.cli(b"GET /admin HTTP/1.1\r\nHost: intranet.lab\r\nAuthorization: Basic Z3Vlc3Q6Z3Vlc3Q=\r\n\r\n")
    fl.srv(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"lab\"\r\nContent-Length: 0\r\n\r\n")
    t = fl.close() + 10

    # POP3: wrong password
    fl = Flow(frames, t, ws, 50404, "10.10.10.110", 110)
    fl.srv(b"+OK Dovecot ready.\r\n")
    for c, r in ((b"USER rahul\r\n", b"+OK\r\n"), (b"PASS rahul@123\r\n", b"-ERR [AUTH] Authentication failed.\r\n"),
                 (b"QUIT\r\n", b"+OK Logging out\r\n")):
        fl.cli(c)
        fl.srv(r)
    t = fl.close() + 10

    # IMAP: priya again, same password as FTP and the web login
    fl = Flow(frames, t, ws, 50505, "10.10.10.143", 143)
    fl.srv(b"* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS AUTH=PLAIN] Dovecot ready.\r\n")
    fl.cli(b"a1 LOGIN priya \"Summer2026!\"\r\n")
    fl.srv(b"a1 OK Logged in\r\n")
    fl.cli(b"a2 LOGOUT\r\n")
    fl.srv(b"* BYE\r\na2 OK Logout completed.\r\n")
    t = fl.close() + 10

    # SMTP: AUTH LOGIN by the mailer account, no STARTTLS
    fl = Flow(frames, t, "10.10.10.60", 50606, "10.10.10.25", 25)
    fl.srv(b"220 mail.lab ESMTP Postfix\r\n")
    for c, r in ((b"EHLO app01.lab\r\n", b"250-mail.lab\r\n250-PIPELINING\r\n250-AUTH LOGIN PLAIN\r\n250 8BITMIME\r\n"),
                 (b"AUTH LOGIN\r\n", b"334 VXNlcm5hbWU6\r\n"), (b"bWFpbGVy\r\n", b"334 UGFzc3dvcmQ6\r\n"),
                 (b"TWFpbCNQYXNzMQ==\r\n", b"235 2.7.0 Authentication successful\r\n"), (b"QUIT\r\n", b"221 2.0.0 Bye\r\n")):
        fl.cli(c)
        fl.srv(r)
    t = fl.close() + 10

    # SNMP: public and private both answer
    for n, comm in enumerate(["public", "private"]):
        _udp(frames, t + n, kali, 51600 + n, "10.10.10.161", 161, snmp_get(comm))
        _udp(frames, t + n + 0.01, "10.10.10.161", 161, kali, 51600 + n, snmp_get(comm)[:-2] + b"\x04\x00")
    t += 5

    # noise: TLS on 443 and DNS, nothing readable
    fl = Flow(frames, t, ws, 50707, "10.10.10.80", 443)
    fl.cli(b"\x16\x03\x01\x02\x00" + os.urandom(200))
    fl.srv(b"\x16\x03\x03\x00\x7a" + os.urandom(300))
    t = fl.close()
    for n in range(5):
        _udp(frames, t + n, ws, 53000 + n, "10.10.10.53", 53, struct.pack("!HHHHHH", n, 0x0100, 1, 0, 0, 0) + b"\x03lab\x00\x00\x01\x00\x01")

    frames.sort(key=lambda x: x[0])
    write(path, frames)
    return len(frames)
