#!/usr/bin/env python3
"""End-to-end smoke test for `docker compose up` (stdlib only, no dig/curl needed).

Checks, against the published 127.0.0.1 ports:
  1. the registry is deployed (eth_getCode at the address served in /config.json)
  2. example.bdns resolves to 192.0.2.10 over DoH GET and POST, UDP and TCP (every answer
     proof-verified against the block's stateRoot by the resolver); ANY is REFUSED
  3. an unregistered .bdns name is NXDOMAIN; a non-managed name is REFUSED (no upstream)
  4. the dashboard is served with a strict CSP (no 'unsafe-inline'), rejects POST, and
     serves config.json
Exit code 0 = all checks passed.
"""

from __future__ import annotations

import base64
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request

RPC = "http://127.0.0.1:8545"
DOH = "http://127.0.0.1:8053/dns-query"
UDP = ("127.0.0.1", 5300)
DASH = "http://127.0.0.1:8080"
NOERROR, NXDOMAIN, REFUSED = 0, 3, 5


def query(name: str, qtype: int = 1, qid: int = 0) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1, one question
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def _skip_name(msg: bytes, off: int) -> int:
    while True:
        ln = msg[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:  # compression pointer
            return off + 2
        off += 1 + ln


def parse(msg: bytes) -> tuple[int, list[str]]:
    """Return (rcode, [A/AAAA addresses])."""
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        off = _skip_name(msg, off) + 4
    addrs = []
    for _ in range(an):
        off = _skip_name(msg, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        rdata = msg[off : off + rdlen]
        off += rdlen
        if rtype == 1:
            addrs.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28:
            addrs.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return flags & 0x000F, addrs


def http(url: str, data: bytes | None = None, headers: dict | None = None, method: str | None = None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310 - fixed local URLs
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def doh_get(name: str, qtype: int = 1) -> tuple[int, list[str]]:
    q = base64.urlsafe_b64encode(query(name, qtype)).rstrip(b"=").decode()
    status, _, body = http(f"{DOH}?dns={q}")
    assert status == 200, f"DoH GET {name}: HTTP {status}"
    return parse(body)


def doh_post(name: str) -> tuple[int, list[str]]:
    status, _, body = http(DOH, query(name), {"Content-Type": "application/dns-message"})
    assert status == 200, f"DoH POST {name}: HTTP {status}"
    return parse(body)


def doh_any() -> tuple[int, list[str]]:
    q = base64.urlsafe_b64encode(query("example.bdns", qtype=255)).rstrip(b"=").decode()
    status, _, body = http(f"{DOH}?dns={q}")
    assert status == 200, f"DoH ANY: HTTP {status}"
    return parse(body)


def udp(name: str) -> tuple[int, list[str]]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(query(name, qid=0x5A5A), UDP)
        msg, _ = s.recvfrom(4096)
    assert msg[:2] == b"\x5a\x5a", "UDP answer has wrong query id"
    return parse(msg)


def tcp(name: str) -> tuple[int, list[str]]:
    """RFC 7766: 2-byte big-endian length prefix."""
    q = query(name, qid=0x7A7A)
    with socket.create_connection(("127.0.0.1", UDP[1]), timeout=3) as s:
        s.sendall(struct.pack(">H", len(q)) + q)
        (n,) = struct.unpack(">H", s.recv(2))
        msg = b""
        while len(msg) < n:
            msg += s.recv(n - len(msg))
    assert msg[:2] == b"\x7a\x7a", "TCP answer has wrong query id"
    return parse(msg)


def wait_ready(timeout: float = 180) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            rcode, addrs = doh_get("example.bdns")
            status, _, _ = http(f"{DASH}/healthz")
            if rcode == NOERROR and addrs and status == 200:
                return
            last = f"rcode={rcode} addrs={addrs} dashboard={status}"
        except Exception as exc:  # services still starting
            last = repr(exc)
        time.sleep(2)
    raise SystemExit(f"stack not ready after {timeout}s: {last}")


def main() -> int:
    checks: list[tuple[str, bool, str]] = []

    def check(label: str, ok: bool, info: str = "") -> None:
        checks.append((label, ok, info))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({info})" if info else ""))

    wait_ready()

    status, _, body = http(f"{DASH}/config.json")
    cfg = json.loads(body) if status == 200 else {}
    check("dashboard serves config.json", status == 200 and cfg.get("chainId") == 31337, str(cfg))

    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
                          "params": [cfg.get("registry"), "latest"]}).encode()
    _, _, body = http(RPC, payload, {"Content-Type": "application/json"})
    code = json.loads(body).get("result", "0x")
    check("registry deployed on anvil", len(code) > 2, f"{cfg.get('registry')} code={len(code) // 2 - 1} bytes")

    rcode, addrs = doh_get("example.bdns")
    check("DoH GET example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs = doh_post("example.bdns")
    check("DoH POST example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs = doh_get("v6.bdns", qtype=28)
    check("DoH GET v6.bdns AAAA", rcode == NOERROR and addrs == ["2001:db8::10"], f"{rcode} {addrs}")
    rcode, addrs = udp("example.bdns")
    check("UDP example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs = tcp("example.bdns")
    check("TCP (RFC 7766) example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, _ = doh_any()
    check("ANY query REFUSED", rcode == REFUSED, str(rcode))
    rcode, _ = doh_get("never-registered.bdns")
    check("unregistered .bdns is NXDOMAIN", rcode == NXDOMAIN, str(rcode))
    rcode, _ = udp("example.com")
    check("non-managed name REFUSED (no upstream)", rcode == REFUSED, str(rcode))

    status, headers, body = http(f"{DASH}/")
    csp = headers.get("Content-Security-Policy", "")
    check("dashboard index served", status == 200 and b'id="root"' in body, str(status))
    check("CSP present, no unsafe-inline/eval",
          "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp, csp)
    check("X-Content-Type-Options nosniff", headers.get("X-Content-Type-Options") == "nosniff")
    status, _, _ = http(f"{DASH}/", b"x", method="POST")
    check("dashboard rejects POST", status == 405, str(status))

    failed = [c for c in checks if not c[1]]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} smoke checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
