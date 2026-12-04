from __future__ import annotations

import dns.rcode
import pytest

from bdns_resolver.cache import TTLCache
from bdns_resolver.registry import Lookup, node_of

from .conftest import CHAIN_T0, parse, query


def _active(remaining: int, name: str = "a.bdns", block: int = 0) -> Lookup:
    return Lookup(name=name, zone_live=True, exists=True, expires_at=CHAIN_T0 + remaining,
                  chain_now=CHAIN_T0, block=block)


def _missing(name: str = "n.bdns") -> Lookup:
    return Lookup(name=name, zone_live=False, exists=False, chain_now=CHAIN_T0)


A = 1


def k(name: str) -> tuple[str, int]:
    return (name, A)


def test_ttl_is_min_of_max_and_remaining(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    assert c.put(k("a.bdns"), _active(3600)) == 30
    assert c.put(k("b.bdns"), _active(7)) == 7
    assert c.put(k("n.bdns"), _missing()) == 5


def test_entry_evicted_exactly_at_deadline(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    c.put(k("a.bdns"), _active(10))
    clock.advance(9.999)
    assert c.get(k("a.bdns")) is not None
    clock.advance(0.001)
    assert c.get(k("a.bdns")) is None
    assert len(c) == 0  # evicted on read, not just hidden


def test_zero_ttl_is_not_cached(clock):
    c = TTLCache(max_ttl=0, negative_ttl=0, clock=clock)
    assert c.put(k("a.bdns"), _active(100)) == 0
    assert c.put(k("n.bdns"), _missing()) == 0
    assert len(c) == 0


def test_last_active_second_is_not_cached(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    assert c.put(k("a.bdns"), _active(0)) == 0  # expiresAt == chain_now: answer once, TTL 0
    assert c.get(k("a.bdns")) is None


def test_bounded_size_evicts_least_recently_used(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, max_entries=2, clock=clock)
    c.put(k("a.bdns"), _active(100))
    c.put(k("b.bdns"), _active(100))
    assert c.get(k("a.bdns")) is not None  # touch a: b is now least recently used
    c.put(k("c.bdns"), _active(100))
    assert len(c) == 2 and c.get(k("b.bdns")) is None and c.get(k("a.bdns")) is not None


def test_entries_are_per_qtype(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    c.put(("a.bdns", 1), _active(100))
    assert c.get(("a.bdns", 28)) is None


def test_invalidation_drops_the_whole_subtree(clock):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    for name in ("example.bdns", "www.example.bdns", "a.b.example.bdns", "other.bdns", "notexample.bdns"):
        c.put(k(name), _active(3600, name))
    c.put(("www.example.bdns", 28), _active(3600, "www.example.bdns"))
    assert c.invalidate_hash(node_of("example.bdns")) == 4  # the 2LD and everything below it
    assert c.get(k("other.bdns")) is not None and c.get(k("notexample.bdns")) is not None
    assert c.invalidate_hash(node_of("b.example.bdns")) == 0  # already gone
    c.put(k("x.y.bdns"), _active(3600, "x.y.bdns"))
    assert c.invalidate_hash(node_of("y.bdns")) == 1  # ancestors are learned on put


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
