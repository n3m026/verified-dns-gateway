from __future__ import annotations

import random

import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdatatype
import pytest

from bdns_resolver.core import MAX_QUERY_BYTES, MalformedQuery, Resolver

from .conftest import parse, query

# ------------------------------------------------------------------ managed zone


async def test_registered_name_returns_a_record(resolver: Resolver):
    r = parse((await resolver.handle(query("example.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR
    assert r.flags & dns.flags.AA
    assert not r.flags & dns.flags.RA  # no recursion offered when upstream is disabled
    (rrset,) = r.answer
    assert rrset.rdtype == dns.rdatatype.A
    assert rrset[0].address == "192.0.2.10"
    assert rrset.ttl == 30  # min(max_cache_ttl=30, remaining lease=3600)


async def test_ttl_is_bounded_by_remaining_lease(resolver: Resolver):
    r = parse((await resolver.handle(query("short.bdns."), udp=True)).wire)
    assert r.answer[0].ttl == 10  # lease ends in 10 s, below max_cache_ttl


async def test_ipv6_record_and_type_mismatch(resolver: Resolver):
    r = parse((await resolver.handle(query("v6.bdns.", "AAAA"), udp=True)).wire)
    assert r.answer[0][0].address == "2001:db8::10"
    r = parse((await resolver.handle(query("v6.bdns.", "A"), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR and not r.answer  # NODATA
    assert r.authority[0].rdtype == dns.rdatatype.SOA


async def test_lookup_is_case_insensitive(resolver: Resolver, registry):
    r = parse((await resolver.handle(query("ExAmple.BDNS."), udp=True)).wire)
    assert r.answer[0][0].address == "192.0.2.10"
    assert registry.calls == ["example.bdns"]  # the contract only stores lowercase


async def test_unregistered_name_is_nxdomain_with_soa(resolver: Resolver):
    r = parse((await resolver.handle(query("nobody.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NXDOMAIN
    assert r.authority[0].rdtype == dns.rdatatype.SOA
    assert r.authority[0].ttl == 5  # negative TTL


async def test_malformed_rdata_is_skipped_as_nodata(resolver: Resolver):
    r = parse((await resolver.handle(query("garbage.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR and not r.answer


async def test_registry_failure_is_servfail_not_forwarded(make_resolver, registry, upstream_spy):
    from bdns_resolver.core import Upstream

    resolver = make_resolver(upstream=Upstream("127.0.0.1", upstream_spy.port))
    registry.fail = True
    r = parse((await resolver.handle(query("example.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.SERVFAIL
    assert upstream_spy.seen == [] and resolver.upstream_queries == 0


async def test_apex_serves_soa_only(resolver: Resolver):
    r = parse((await resolver.handle(query("bdns.", "SOA"), udp=True)).wire)
    assert r.answer[0].rdtype == dns.rdatatype.SOA
    r = parse((await resolver.handle(query("bdns.", "A"), udp=True)).wire)
    assert not r.answer and r.authority[0].rdtype == dns.rdatatype.SOA


async def test_other_types_on_existing_name_are_nodata(resolver: Resolver):
    r = parse((await resolver.handle(query("example.bdns.", "MX"), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR and not r.answer


async def test_non_in_class_is_refused(resolver: Resolver):
    r = parse((await resolver.handle(query("example.bdns.", "A", rdclass="CH"), udp=True)).wire)
    assert r.rcode() == dns.rcode.REFUSED


# ------------------------------------------------------------------ other names


async def test_non_managed_name_refused_when_upstream_disabled(resolver: Resolver):
    r = parse((await resolver.handle(query("example.com."), udp=True)).wire)
    assert r.rcode() == dns.rcode.REFUSED
    assert resolver.upstream_queries == 0


# ------------------------------------------------------------------ protocol checks


async def test_multi_question_is_formerr(resolver: Resolver):
    m = dns.message.make_query("example.bdns.", "A")
    m.question.append(dns.message.make_query("v6.bdns.", "AAAA").question[0])
    r = parse((await resolver.handle(m.to_wire(), udp=True)).wire)
    assert r.rcode() == dns.rcode.FORMERR


async def test_non_query_opcode_is_notimp(resolver: Resolver):
    m = dns.message.make_query("example.bdns.", "A")
    m.set_opcode(dns.opcode.NOTIFY)
    r = parse((await resolver.handle(m.to_wire(), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOTIMP


async def test_responses_are_never_answered(resolver: Resolver):
    resp = dns.message.make_response(dns.message.make_query("example.bdns.", "A"))
    with pytest.raises(MalformedQuery):
        await resolver.handle(resp.to_wire(), udp=True)
    assert Resolver.formerr_for(resp.to_wire()) is None  # no reflection loops


async def test_edns_is_echoed(resolver: Resolver):
    r = parse((await resolver.handle(query("example.bdns.", use_edns=0), udp=True)).wire)
    assert r.edns == 0


async def test_udp_answer_truncates_with_tc_when_too_big(resolver: Resolver):
    from bdns_resolver.core import Resolver as R

    m = dns.message.make_query("example.bdns.", "A")
    resp = dns.message.make_response(m)
    for i in range(60):  # ~ 60 * 16 bytes of A records > 512
        resp.answer.append(dns.rrset.from_text(f"h{i}.bdns.", 30, "IN", "A", "192.0.2.1"))
    ans = R._encode(m, resp, 512)
    out = parse(ans.wire)
    assert out.flags & dns.flags.TC and not out.answer
    assert len(ans.wire) <= 512


# ------------------------------------------------------------------ malformed input


@pytest.mark.parametrize(
    "wire",
    [b"", b"\x00", b"\x12\x34" + b"\x00" * 9, b"\xff" * 12 + b"\x01", b"\x00" * (MAX_QUERY_BYTES + 1)],
)
async def test_malformed_packets_raise(resolver: Resolver, wire: bytes):
    with pytest.raises(MalformedQuery):
        await resolver.handle(wire, udp=True)


def test_formerr_echoes_id_and_never_amplifies():
    junk = b"\xab\xcd\x01\x00" + b"\xff" * 20
    out = Resolver.formerr_for(junk)
    assert out is not None and out[:2] == b"\xab\xcd"
    assert len(out) <= len(junk)
    msg = parse(out)
    assert msg.rcode() == dns.rcode.FORMERR and msg.flags & dns.flags.QR and msg.flags & dns.flags.RD
    assert Resolver.formerr_for(b"\x00" * 11) is None


async def test_random_garbage_never_crashes(resolver: Resolver):
    """2,000 random and bit-flipped packets: each either raises MalformedQuery or yields a
    parseable DNS response. Any other exception fails the test."""
    rng = random.Random(8484)
    seed = query("example.bdns.")
    for i in range(2000):
        if i % 2:
            wire = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 600)))
        else:
            b = bytearray(seed)
            for _ in range(rng.randint(1, 6)):
                b[rng.randrange(len(b))] = rng.getrandbits(8)
            wire = bytes(b)
        try:
            ans = await resolver.handle(wire, udp=True)
        except MalformedQuery:
            continue
        parse(ans.wire)
