"""Scope guard. The tool only talks to loopback addresses."""

import ipaddress
import socket


class OutOfScope(Exception):
    pass


def check_target(host):
    """Return the resolved IP if the host is loopback, else raise OutOfScope."""
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        raise OutOfScope("cannot resolve %r" % host)
    if not ip.is_loopback:
        raise OutOfScope(
            "%s is not a loopback address. This tool is lab only, it will not scan it." % host
        )
    return str(ip)
