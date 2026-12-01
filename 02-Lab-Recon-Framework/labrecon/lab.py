"""A tiny fake lab. Starts services on 127.0.0.1 that answer like old,
vulnerable servers. Nothing here is a real exploitable service, it only
sends banners and a few canned replies."""

import socket
import socketserver
import threading

FTP_BANNER = b"220 (vsFTPd 2.3.4)\r\n"
SSH_BANNER = b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10\r\n"
SMTP_BANNER = b"220 mail.lab ESMTP Exim 4.87 Ubuntu\r\n"
TELNET_BANNER = b"\xff\xfd\x18Ubuntu 16.04.7 LTS\r\nlab-host login: "
# MySQL handshake packet: length, seq, protocol 10, version string, null
MYSQL_BANNER = b"\x2a\x00\x00\x00\x0a5.5.20-log\x00\x01\x00\x00\x00abcdefgh\x00\xff\xf7\x08\x02\x00"
REDIS_INFO = b"# Server\r\nredis_version:4.0.9\r\nos:Linux 4.4.0 x86_64\r\ntcp_port:6379\r\n"


class _Base(socketserver.StreamRequestHandler):
    def setup(self):
        super().setup()
        self.request.settimeout(3)

    def send(self, data):
        self.wfile.write(data)
        self.wfile.flush()

    def lines(self):
        while True:
            try:
                line = self.rfile.readline(512)
            except OSError:
                return
            if not line:
                return
            yield line.decode("latin-1").strip()


class FTPHandler(_Base):
    def handle(self):
        self.send(FTP_BANNER)
        user = None
        for line in self.lines():
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                self.send(b"331 Please specify the password.\r\n")
            elif cmd == "PASS":
                if user and user.lower() in ("anonymous", "ftp"):
                    self.send(b"230 Login successful.\r\n")
                else:
                    self.send(b"530 Login incorrect.\r\n")
            elif cmd == "QUIT":
                self.send(b"221 Goodbye.\r\n")
                return
            else:
                self.send(b"500 Unknown command.\r\n")


class SMTPHandler(_Base):
    def handle(self):
        self.send(SMTP_BANNER)
        for line in self.lines():
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd in ("HELO", "EHLO"):
                self.send(b"250 mail.lab Hello\r\n")
            elif cmd == "VRFY":
                if arg.strip().lower() in ("root", "admin", "postmaster"):
                    self.send(("252 2.0.0 %s\r\n" % arg.strip()).encode())
                else:
                    self.send(b"550 5.1.1 User unknown\r\n")
            elif cmd == "QUIT":
                self.send(b"221 Bye\r\n")
                return
            else:
                self.send(b"502 Command not implemented\r\n")


class HTTPHandler(_Base):
    def handle(self):
        request = []
        for line in self.lines():
            if line == "":
                break
            request.append(line)
        if not request:
            return
        method = request[0].split(" ")[0].upper()
        head = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Type: text/html\r\n"
        if method == "OPTIONS":
            head += b"Allow: GET,POST,OPTIONS,TRACE,PUT,DELETE\r\n"
        self.send(head + b"Content-Length: 0\r\nConnection: close\r\n\r\n")


class RedisHandler(_Base):
    def handle(self):
        for line in self.lines():
            word = line.split(" ")[0].upper()
            if word == "INFO":
                self.send(b"$%d\r\n" % len(REDIS_INFO) + REDIS_INFO + b"\r\n")
            elif word == "PING":
                self.send(b"+PONG\r\n")
            elif word == "QUIT":
                self.send(b"+OK\r\n")
                return


def _greeter(banner):
    class Greeter(_Base):
        def handle(self):
            self.send(banner)
            try:
                self.request.recv(256)
            except OSError:
                pass

    return Greeter


HANDLERS = {
    "ftp": FTPHandler,
    "ssh": _greeter(SSH_BANNER),
    "telnet": _greeter(TELNET_BANNER),
    "smtp": SMTPHandler,
    "http": HTTPHandler,
    "mysql": _greeter(MYSQL_BANNER),
    "redis": RedisHandler,
}


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Lab:
    """Runs all lab services in background threads. Use as a context manager."""

    def __init__(self, host="127.0.0.1", services=None):
        if host != "127.0.0.1":
            raise ValueError("the lab binds to 127.0.0.1 only")
        self.host = host
        self.services = dict(services or {name: 0 for name in HANDLERS})
        self.servers = {}
        self.ports = {}

    def start(self):
        for name, port in self.services.items():
            srv = _Server((self.host, port), HANDLERS[name])
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.servers[name] = srv
            self.ports[name] = srv.server_address[1]
        return self

    def stop(self):
        for srv in self.servers.values():
            srv.shutdown()
            srv.server_close()
        self.servers.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
