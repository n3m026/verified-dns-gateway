#!/usr/bin/env python3
"""End-to-end smoke test for `docker compose up` (stdlib only, no dig/curl needed).

Checks, against the published 127.0.0.1 ports:
  1. the v3 registry and registrar are deployed (eth_getCode at the addresses in /config.json)
  2. example.bdns resolves to 192.0.2.10 over DoH GET and POST, UDP and TCP (every answer
     proof-verified against the block's stateRoot by the resolver); AAAA, TXT and a CNAME on a
     subname resolve; ANY is REFUSED
  3. an unregistered .bdns name is NXDOMAIN; a non-managed name is REFUSED (no upstream)
  4. DNSSEC: the apex serves a DNSKEY and a DO query gets an RRSIG with its answer
  5. the resolver's /metrics and /healthz endpoints work
  6. the dashboard is served with a strict CSP (no 'unsafe-inline'), rejects POST, and
     serves config.json (skipped with SMOKE_SKIP_DASHBOARD=1, e.g. without Docker)
Exit code 0 = all checks passed.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import struct
import sys
import time
import urllib.error
import urllib.request

RPC = os.environ.get("SMOKE_RPC", "http://127.0.0.1:8545")
DOH = os.environ.get("SMOKE_DOH", "http://127.0.0.1:8053/dns-query")
UDP = ("127.0.0.1", int(os.environ.get("SMOKE_DNS_PORT", "5300")))
DASH = os.environ.get("SMOKE_DASH", "http://127.0.0.1:8080")
METRICS = os.environ.get("SMOKE_METRICS", "http://127.0.0.1:9153")
CONFIG = os.environ.get("SMOKE_CONFIG")  # read config.json from a file instead of the dashboard
SKIP_DASH = os.environ.get("SMOKE_SKIP_DASHBOARD") == "1"
NOERROR, NXDOMAIN, REFUSED = 0, 3, 5
A, NS, CNAME, TXT, AAAA, RRSIG, DNSKEY, ANY = 1, 2, 5, 16, 28, 46, 48, 255


def query(name: str, qtype: int = A, qid: int = 0, do: bool = False) -> bytes:
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1 if do else 0)  # RD=1, one question
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".") if p) + b"\x00"
    msg = header + qname + struct.pack(">HH", qtype, 1)
    if do:  # OPT RR: root owner, type 41, payload 1232, DO bit set
        msg += b"\x00" + struct.pack(">HHIH", 41, 1232, 0x00008000, 0)
    return msg


def _skip_name(msg: bytes, off: int) -> int:
    while True:
        ln = msg[off]
        if ln == 0:
            return off + 1
        if ln & 0xC0 == 0xC0:  # compression pointer
            return off + 2
        off += 1 + ln


def parse(msg: bytes) -> tuple[int, list[str], list[int]]:
    """Return (rcode, [A/AAAA addresses], [answer RR types])."""
    _, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    for _ in range(qd):
        off = _skip_name(msg, off) + 4
    addrs, types = [], []
    for _ in range(an):
        off = _skip_name(msg, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off : off + 10])
        off += 10
        rdata = msg[off : off + rdlen]
        off += rdlen
        types.append(rtype)
        if rtype == A:
            addrs.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == AAAA:
            addrs.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return flags & 0x000F, addrs, types


def http(url: str, data: bytes | None = None, headers: dict | None = None, method: str | None = None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310 - fixed local URLs
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def doh_get(name: str, qtype: int = A, do: bool = False):
    q = base64.urlsafe_b64encode(query(name, qtype, do=do)).rstrip(b"=").decode()
    status, _, body = http(f"{DOH}?dns={q}")
    assert status == 200, f"DoH GET {name}: HTTP {status}"
    return parse(body)


def doh_post(name: str):
    status, _, body = http(DOH, query(name), {"Content-Type": "application/dns-message"})
    assert status == 200, f"DoH POST {name}: HTTP {status}"
    return parse(body)


def udp(name: str, qtype: int = A):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(query(name, qtype, qid=0x5A5A), UDP)
        msg, _ = s.recvfrom(4096)
    assert msg[:2] == b"\x5a\x5a", "UDP answer has wrong query id"
    return parse(msg)


def tcp(name: str):
    """RFC 7766: 2-byte big-endian length prefix."""
    q = query(name, qid=0x7A7A)
    with socket.create_connection(UDP, timeout=3) as s:
        s.sendall(struct.pack(">H", len(q)) + q)
        (n,) = struct.unpack(">H", s.recv(2))
        msg = b""
        while len(msg) < n:
            msg += s.recv(n - len(msg))
    assert msg[:2] == b"\x7a\x7a", "TCP answer has wrong query id"
    return parse(msg)


def load_config() -> tuple[int, dict]:
    if CONFIG:
        with open(CONFIG, encoding="utf-8") as fh:
            return 200, json.load(fh)
    status, _, body = http(f"{DASH}/config.json")
    return status, (json.loads(body) if status == 200 else {})


def wait_ready(timeout: float = 180) -> None:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            rcode, addrs, _ = doh_get("example.bdns")
            status = 200 if SKIP_DASH else http(f"{DASH}/healthz")[0]
            if rcode == NOERROR and addrs and status == 200:
                return
            last = f"rcode={rcode} addrs={addrs} dashboard={status}"
        except Exception as exc:  # services still starting
            last = repr(exc)
        time.sleep(2)
    raise SystemExit(f"stack not ready after {timeout}s: {last}")


def code_size(address: str | None) -> int:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getCode",
                          "params": [address, "latest"]}).encode()
    _, _, body = http(RPC, payload, {"Content-Type": "application/json"})
    return len(json.loads(body).get("result", "0x")) // 2 - 1


def main() -> int:
    checks: list[tuple[str, bool, str]] = []

    def check(label: str, ok: bool, info: str = "") -> None:
        checks.append((label, ok, info))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({info})" if info else ""))

    wait_ready()

    status, cfg = load_config()
    check("config.json served with registry + registrar",
          status == 200 and cfg.get("chainId") == 31337 and "registrar" in cfg, str(cfg))
    check("registry deployed on anvil", code_size(cfg.get("registry")) > 0, str(cfg.get("registry")))
    check("registrar deployed on anvil", code_size(cfg.get("registrar")) > 0, str(cfg.get("registrar")))

    rcode, addrs, _ = doh_get("example.bdns")
    check("DoH GET example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs, _ = doh_post("example.bdns")
    check("DoH POST example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs, _ = doh_get("ipv6.bdns", qtype=AAAA)
    check("DoH GET ipv6.bdns AAAA", rcode == NOERROR and addrs == ["2001:db8::10"], f"{rcode} {addrs}")
    rcode, addrs, _ = udp("example.bdns")
    check("UDP example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, addrs, _ = tcp("example.bdns")
    check("TCP (RFC 7766) example.bdns A", rcode == NOERROR and addrs == ["192.0.2.10"], f"{rcode} {addrs}")
    rcode, _, types = udp("example.bdns", TXT)
    check("UDP example.bdns TXT", rcode == NOERROR and types == [TXT], f"{rcode} {types}")
    rcode, _, types = udp("www.example.bdns", A)
    check("subname www.example.bdns is a CNAME", rcode == NOERROR and types == [CNAME], f"{rcode} {types}")
    rcode, _, _ = doh_get("example.bdns", ANY)
    check("ANY query REFUSED", rcode == REFUSED, str(rcode))
    rcode, _, _ = doh_get("never-registered.bdns")
    check("unregistered .bdns is NXDOMAIN", rcode == NXDOMAIN, str(rcode))
    rcode, _, _ = udp("example.com")
    check("non-managed name REFUSED (no upstream)", rcode == REFUSED, str(rcode))

    rcode, _, types = doh_get("bdns", DNSKEY, do=True)
    check("DNSSEC: apex DNSKEY + RRSIG", rcode == NOERROR and DNSKEY in types and RRSIG in types, str(types))
    rcode, addrs, types = doh_get("example.bdns", A, do=True)
    check("DNSSEC: signed A answer", addrs == ["192.0.2.10"] and RRSIG in types, str(types))

    status, _, body = http(f"{METRICS}/metrics")
    check("resolver /metrics", status == 200 and b"bdns_queries_total" in body, str(status))
    status, _, body = http(f"{METRICS}/healthz")
    check("resolver /healthz", status == 200, body.decode(errors="replace").strip())

    if not SKIP_DASH:
        status, headers, body = http(f"{DASH}/")
        csp = headers.get("Content-Security-Policy", "")
        check("dashboard index served", status == 200 and b'id="root"' in body, str(status))
        check("CSP present, no unsafe-inline/eval, RPC origin allowed",
              "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
              and "http://127.0.0.1:8545" in csp, csp)
        check("X-Content-Type-Options nosniff", headers.get("X-Content-Type-Options") == "nosniff")
        status, _, _ = http(f"{DASH}/", b"x", method="POST")
        check("dashboard rejects POST", status == 405, str(status))

    failed = [c for c in checks if not c[1]]
    print(f"\n{len(checks) - len(failed)}/{len(checks)} smoke checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
