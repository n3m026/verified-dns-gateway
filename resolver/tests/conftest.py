from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass, field

import dns.message
import dns.rdata
import dns.rdatatype
import pytest

from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver, Upstream
from bdns_resolver.registry import Lookup, RegistryError, name_chain

CHAIN_T0 = 1_700_000_000


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


def rdata(rdtype: str, text: str) -> bytes:
    """Presentation format -> RDATA wire (what the contract stores per record)."""
    return dns.rdata.from_text("IN", rdtype, text).to_wire()


@dataclass
class FakeRegistry:
    """In-memory stand-in for the v3 contract. `expiry` maps 2LDs to expiresAt; `names` maps
    every live name (2LD or subname) to {rrtype: (RDATA, ...)}."""

    chain_now: int = CHAIN_T0
    zone: str = "bdns"
    block: int = 0
    expiry: dict[str, int] = field(default_factory=dict)
    names: dict[str, dict[int, tuple[bytes, ...]]] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)
    fail: bool = False
    error: Exception = field(default_factory=lambda: RegistryError("rpc down"))

    def set(self, name: str, record: str, lease: int) -> None:
        """Register `name`'s 2LD for `lease` seconds and give `name` one A/AAAA record
        (a non-IP `record` stores malformed RDATA)."""
        self.expiry[name_chain(name, self.zone)[0]] = self.chain_now + lease
        try:
            ip = ipaddress.ip_address(record)
            rtype, wire = (dns.rdatatype.A if ip.version == 4 else dns.rdatatype.AAAA), ip.packed
        except ValueError:
            rtype, wire = dns.rdatatype.A, b""  # 3-byte A RDATA: malformed
        self.names.setdefault(name, {})[rtype] = (wire,)

    def set_rrset(self, name: str, rdtype: str, *texts: str) -> None:
        t = dns.rdatatype.from_text(rdtype)
        self.names.setdefault(name, {})[t] = tuple(rdata(rdtype, x) for x in texts)

    async def lookup(self, name: str, qtype: int) -> Lookup:
        self.calls.append(name)
        if self.fail:
            raise self.error
        cut = name_chain(name, self.zone)[0]
        exp = self.expiry.get(cut)
        base = {"name": name, "zone_cut": cut, "expires_at": exp or 0,
                "chain_now": self.chain_now, "block": self.block}
        if exp is None or self.chain_now > exp:
            return Lookup(zone_live=False, exists=False, **base)
        rr = self.names.get(name)
        top = self.names.get(cut, {})
        rrsets = {} if rr is None else {qtype: rr.get(qtype, ()), dns.rdatatype.CNAME: rr.get(dns.rdatatype.CNAME, ())}
        if name == cut and rr is not None:
            rrsets[dns.rdatatype.NS] = top.get(dns.rdatatype.NS, ()) if qtype == dns.rdatatype.NS else rrsets.get(dns.rdatatype.NS, ())
        return Lookup(
            zone_live=True, exists=rr is not None, rrsets=rrsets,
            delegation=top.get(dns.rdatatype.NS, ()), ds=top.get(dns.rdatatype.DS, ()), **base,
        )


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def registry() -> FakeRegistry:
    r = FakeRegistry()
    r.set("example.bdns", "192.0.2.10", 3600)
    r.set("v6.bdns", "2001:db8::10", 3600)
    r.set("short.bdns", "192.0.2.20", 10)
    r.set("garbage.bdns", "not-an-ip", 3600)
    return r


@pytest.fixture
def make_resolver(registry: FakeRegistry, clock: FakeClock):
    def _make(
        max_ttl: int = 30, negative_ttl: int = 5, upstream: Upstream | None = None
    ) -> Resolver:
        return Resolver(registry, TTLCache(max_ttl, negative_ttl, clock=clock), "bdns", upstream)

    return _make


@pytest.fixture
def resolver(make_resolver) -> Resolver:
    return make_resolver()


def query(name: str, rdtype: str = "A", **kw) -> bytes:
    return dns.message.make_query(name, dns.rdatatype.from_text(rdtype), **kw).to_wire()


def parse(wire: bytes) -> dns.message.Message:
    return dns.message.from_wire(wire)


class UpstreamSpy(asyncio.DatagramProtocol):
    """Fake upstream DNS server: records every query, answers A 203.0.113.53."""

    def __init__(self) -> None:
        self.seen: list[str] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        q = dns.message.from_wire(data)
        self.seen.append(q.question[0].name.to_text())
        r = dns.message.make_response(q)
        name = q.question[0].name
        # "big.*" answers with 60 A records (~1 KB): over the 512-byte UDP limit.
        big = name.to_text().startswith("big.")
        addrs = [f"203.0.113.{i + 1}" for i in range(60)] if big else ["203.0.113.53"]
        r.answer.append(dns.rrset.from_text_list(name, 60, "IN", "A", addrs))
        assert self.transport is not None
        self.transport.sendto(r.to_wire(), addr)


@pytest.fixture
async def upstream_spy():
    loop = asyncio.get_running_loop()
    transport, spy = await loop.create_datagram_endpoint(
        UpstreamSpy, local_addr=("127.0.0.1", 0)
    )
    spy.port = transport.get_extra_info("sockname")[1]
    yield spy
    transport.close()
