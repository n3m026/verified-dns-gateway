"""DNS Cookies (RFC 7873) with the interoperable server-cookie layout of RFC 9018.

A server cookie is Version(1) | Reserved(3) | Timestamp(4) | Hash(8). The hash binds the client
cookie, the timestamp and the client IP to a server secret, so a valid server cookie proves the
client has received a reply at its claimed address before (it is not spoofing its source).
UDP clients presenting one bypass response rate limiting, as in BIND.

RFC 9018 specifies SipHash-2-4 so anycast instances from different vendors agree; a single
implementation may use any strong PRF. This uses HMAC-SHA256 truncated to 8 bytes (stdlib).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import time

import dns.edns
import dns.message

COOKIE = dns.edns.OptionType.COOKIE
#: RFC 9018 section 4.3: accept cookies up to 1 hour old (and up to 5 minutes in the future).
MAX_AGE = 3600
MAX_FUTURE = 300


class CookieError(Exception):
    """Malformed COOKIE option: the query gets FORMERR (RFC 7873 section 5.2.2)."""


class Cookies:
    def __init__(self, secret: bytes | None = None, clock=time.time) -> None:
        self.secret = secret or os.urandom(32)
        self._clock = clock

    def _hash(self, client_cookie: bytes, header: bytes, ip: str) -> bytes:
        ip_bytes = ipaddress.ip_address(ip).packed
        return hmac.new(self.secret, client_cookie + header + ip_bytes, hashlib.sha256).digest()[:8]

    def make(self, client_cookie: bytes, ip: str) -> bytes:
        header = b"\x01\x00\x00\x00" + int(self._clock()).to_bytes(4, "big")
        return header + self._hash(client_cookie, header, ip)

    def valid(self, server_cookie: bytes, client_cookie: bytes, ip: str) -> bool:
        if len(server_cookie) != 16 or server_cookie[0] != 1:
            return False
        ts = int.from_bytes(server_cookie[4:8], "big")
        now = int(self._clock())
        if ts > now + MAX_FUTURE or now - ts > MAX_AGE:
            return False
        return hmac.compare_digest(server_cookie[8:], self._hash(client_cookie, server_cookie[:8], ip))

    @staticmethod
    def extract(query: dns.message.Message) -> tuple[bytes, bytes] | None:
        """(client_cookie, server_cookie) from the query's COOKIE option, or None if absent."""
        for opt in query.options:
            if opt.otype == COOKIE:
                if not isinstance(opt, dns.edns.CookieOption):
                    raise CookieError("malformed COOKIE option")
                client, server = opt.client, opt.server
                if len(client) != 8 or not (len(server) == 0 or 8 <= len(server) <= 32):
                    raise CookieError("malformed COOKIE option")
                return client, server
        return None

    def check_wire(self, wire: bytes, ip: str) -> bool:
        """Cheap pre-check for the UDP rate limiter: does this query carry a valid server
        cookie for `ip`? Any parse problem simply means 'no'."""
        try:
            q = dns.message.from_wire(wire)
            found = self.extract(q)
        except Exception:
            return False
        return bool(found and found[1] and self.valid(found[1], found[0], ip))
