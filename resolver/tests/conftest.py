from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import dns.message
import dns.rdatatype
import pytest

from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver, Upstream
from bdns_resolver.registry import Lookup, RegistryError

CHAIN_T0 = 1_700_000_000


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


@dataclass
class FakeRegistry:
    """In-memory stand-in for the contract: name -> (record, expiresAt)."""

    chain_now: int = CHAIN_T0
    records: dict[str, tuple[str, int]] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)
    fail: bool = False
    error: Exception = field(default_factory=lambda: RegistryError("rpc down"))

    def set(self, name: str, record: str, lease: int) -> None:
        self.records[name] = (record, self.chain_now + lease)

    async def lookup(self, name: str) -> Lookup:
        self.calls.append(name)
        if self.fail:
            raise self.error
        rec = self.records.get(name)
        if rec is None or self.chain_now > rec[1]:
            return Lookup(False, "", rec[1] if rec else 0, self.chain_now)
        return Lookup(True, rec[0], rec[1], self.chain_now)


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
