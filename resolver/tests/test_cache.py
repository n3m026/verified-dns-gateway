from __future__ import annotations

import dns.rcode
import pytest

from bdns_resolver.cache import TTLCache
from bdns_resolver.registry import Lookup

from .conftest import CHAIN_T0, parse, query


def _active(remaining: int) -> Lookup:
    return Lookup(True, "192.0.2.1", CHAIN_T0 + remaining, CHAIN_T0)


def test_ttl_is_min_of_max_and_remaining(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    assert c.put("a", _active(3600)) == 30
    assert c.put("b", _active(7)) == 7
    assert c.put("n", Lookup(False, "", 0, CHAIN_T0)) == 5


def test_entry_evicted_exactly_at_deadline(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    c.put("a", _active(10))
    clock.advance(9.999)
    assert c.get("a") is not None
    clock.advance(0.001)
    assert c.get("a") is None
    assert len(c) == 0  # evicted on read, not just hidden


def test_zero_ttl_is_not_cached(clock):
    c = TTLCache(max_ttl=0, negative_ttl=0, clock=clock)
    assert c.put("a", _active(100)) == 0
    assert c.put("n", Lookup(False, "", 0, CHAIN_T0)) == 0
    assert len(c) == 0


def test_last_active_second_is_not_cached(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    assert c.put("a", _active(0)) == 0  # expiresAt == chain_now: answer once, TTL 0
    assert c.get("a") is None


def test_bounded_size(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, max_entries=2, clock=clock)
    for n in "abc":
        c.put(n, _active(100))
    assert len(c) == 2 and c.get("a") is None


def test_rejects_negative_config():
    with pytest.raises(ValueError):
        TTLCache(max_ttl=-1, negative_ttl=5)


# ---------------------------------------------- expiry boundary through the resolver


async def test_cached_answer_never_outlives_lease(make_resolver, registry, clock):
    """Lease ends in 10 s. The cached positive answer must disappear at 10 s and the next
    query must reach the chain, which now says expired -> NXDOMAIN."""
    resolver = make_resolver(max_ttl=30)
    r = parse((await resolver.handle(query("short.bdns."), udp=True)).wire)
    assert r.answer[0].ttl == 10
    assert registry.calls == ["short.bdns"]

    clock.advance(9)
    registry.chain_now += 9
    r = parse((await resolver.handle(query("short.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR and r.answer[0].ttl == 1  # served from cache
    assert registry.calls == ["short.bdns"]

    clock.advance(1)
    registry.chain_now += 2  # one second past expiresAt
    r = parse((await resolver.handle(query("short.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NXDOMAIN
    assert registry.calls == ["short.bdns", "short.bdns"]  # cache miss -> chain


async def test_negative_answer_cached_for_negative_ttl(make_resolver, registry, clock):
    resolver = make_resolver(negative_ttl=5)
    await resolver.handle(query("late.bdns."), udp=True)
    registry.set("late.bdns", "192.0.2.99", 3600)  # registered right after
    r = parse((await resolver.handle(query("late.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NXDOMAIN  # still negatively cached
    clock.advance(5)
    r = parse((await resolver.handle(query("late.bdns."), udp=True)).wire)
    assert r.answer[0][0].address == "192.0.2.99"
