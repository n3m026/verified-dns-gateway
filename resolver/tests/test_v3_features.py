"""v3 data model (CNAME, multi-record RRsets, delegation) and the level-4 features: online
DNSSEC with compact denial, DNS cookies, padding, metrics/health, single-flight, header quorum,
per-client limits on TCP/DoT/DoH, DNS over TLS."""

from __future__ import annotations

import asyncio
import datetime
import ssl
import struct

import dns.asyncquery
import dns.dnssec
import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from bdns_resolver.cache import TTLCache
from bdns_resolver.cookies import Cookies
from bdns_resolver.core import PAD_BLOCK, MalformedQuery, Resolver
from bdns_resolver.doh import make_app
from bdns_resolver.metrics import Health, Metrics
from bdns_resolver.metrics import make_app as metrics_app
from bdns_resolver.proof import ProofError
from bdns_resolver.registry import HeaderSource, RegistryError, RpcClient
from bdns_resolver.rrl import ResponseRateLimiter
from bdns_resolver.signer import ZoneSigner
from bdns_resolver.tcp import TcpServer, start_tcp
from bdns_resolver.udp import UdpServer

from .conftest import FakeClock, parse, query

ZONE = dns.name.from_text("bdns.")


@pytest.fixture
def signer() -> ZoneSigner:
    return ZoneSigner(ZONE, ed25519.Ed25519PrivateKey.generate())


@pytest.fixture
def signed(registry, clock, signer) -> Resolver:
    return Resolver(registry, TTLCache(30, 5, clock=clock), "bdns", signer=signer)


async def ask(resolver: Resolver, name: str, rdtype: str = "A", **kw) -> dns.message.Message:
    return parse((await resolver.handle(query(name, rdtype, **kw), udp=False)).wire)


def find(section, rdtype: int, covers: int | None = None):
    for rs in section:
        if rs.rdtype == rdtype and (covers is None or rs.covers == covers):
            return rs
    return None


# --------------------------------------------------------------- v3 data model


async def test_cname_is_answered_for_other_types(resolver, registry):
    registry.set_rrset("www.example.bdns", "CNAME", "example.bdns.")
    r = await ask(resolver, "www.example.bdns.", "A")
    (rs,) = r.answer
    assert rs.rdtype == dns.rdatatype.CNAME and rs[0].target.to_text() == "example.bdns."
    r = await ask(resolver, "www.example.bdns.", "CNAME")
    assert r.answer[0].rdtype == dns.rdatatype.CNAME


async def test_multi_record_rrsets(resolver, registry):
    registry.set_rrset("example.bdns", "TXT", '"v=spf1 -all"', '"hello world"')
    registry.set_rrset("example.bdns", "MX", "10 mail.example.bdns.", "20 backup.example.net.")
    registry.set_rrset("example.bdns", "A", "192.0.2.10", "192.0.2.11")
    r = await ask(resolver, "example.bdns.", "TXT")
    assert sorted(rd.to_text() for rd in r.answer[0]) == ['"hello world"', '"v=spf1 -all"']
    r = await ask(resolver, "example.bdns.", "MX")
    assert len(r.answer[0]) == 2
    r = await ask(resolver, "example.bdns.", "A")
    assert {rd.address for rd in r.answer[0]} == {"192.0.2.10", "192.0.2.11"}


async def test_missing_subname_under_live_2ld_is_nxdomain(resolver):
    r = await ask(resolver, "nothere.example.bdns.")
    assert r.rcode() == dns.rcode.NXDOMAIN


async def test_delegated_2ld_returns_referral(resolver, registry):
    registry.set("deleg.bdns", "192.0.2.1", 3600)
    registry.set_rrset("deleg.bdns", "NS", "ns1.example.net.", "ns2.example.net.")
    for name in ("www.deleg.bdns.", "deleg.bdns.", "deep.a.b.c.d.deleg.bdns."):
        r = await ask(resolver, name)
        assert r.rcode() == dns.rcode.NOERROR and not r.answer, name
        assert not r.flags & dns.flags.AA, "referrals are not authoritative"
        ns = find(r.authority, dns.rdatatype.NS)
        assert ns.name.to_text() == "deleg.bdns." and len(ns) == 2
    # DS lives in the parent zone: answered authoritatively, here as NODATA
    r = await ask(resolver, "deleg.bdns.", "DS")
    assert r.flags & dns.flags.AA and not r.answer
    registry.set_rrset("deleg.bdns", "DS", "12345 13 2 " + "ab" * 32)
    r = await ask(resolver, "uncached.deleg.bdns.")  # earlier answers are cached
    assert find(r.authority, dns.rdatatype.DS) is not None  # referral carries the DS


# --------------------------------------------------------------------- DNSSEC


def validate(rrset, rrsig, signer: ZoneSigner) -> None:
    dns.dnssec.validate(rrset, rrsig, {ZONE: signer.dnskey_rrset})


async def test_signed_positive_answer_validates(signed, signer):
    r = await ask(signed, "example.bdns.", want_dnssec=True)
    a = find(r.answer, dns.rdatatype.A)
    sig = find(r.answer, dns.rdatatype.RRSIG, dns.rdatatype.A)
    validate(a, sig, signer)
    assert r.ednsflags & dns.flags.DO


async def test_unsigned_without_do_bit(signed):
    r = await ask(signed, "example.bdns.")
    assert find(r.answer, dns.rdatatype.RRSIG, dns.rdatatype.A) is None
    r = await ask(signed, "nobody.bdns.")
    assert r.rcode() == dns.rcode.NXDOMAIN


async def test_compact_denial_for_nonexistent_name(signed, signer):
    r = await ask(signed, "nobody.bdns.", want_dnssec=True)
    assert r.rcode() == dns.rcode.NOERROR  # RFC 9824: NOERROR + NXNAME
    nsec = find(r.authority, dns.rdatatype.NSEC)
    assert nsec.name.to_text() == "nobody.bdns."
    assert nsec[0].next.to_text() == "\\000.nobody.bdns."
    assert "NXNAME" in nsec[0].to_text()
    validate(nsec, find(r.authority, dns.rdatatype.RRSIG, dns.rdatatype.NSEC), signer)
    validate(find(r.authority, dns.rdatatype.SOA),
             find(r.authority, dns.rdatatype.RRSIG, dns.rdatatype.SOA), signer)


async def test_nodata_nsec_denies_only_the_query_type(signed, signer):
    r = await ask(signed, "example.bdns.", "AAAA", want_dnssec=True)
    nsec = find(r.authority, dns.rdatatype.NSEC)
    text = nsec[0].to_text()
    assert " AAAA" not in text and " A " in text + " "
    validate(nsec, find(r.authority, dns.rdatatype.RRSIG, dns.rdatatype.NSEC), signer)


async def test_apex_dnskey_is_self_signed(signed, signer):
    r = await ask(signed, "bdns.", "DNSKEY", want_dnssec=True)
    keys = find(r.answer, dns.rdatatype.DNSKEY)
    validate(keys, find(r.answer, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), signer)
    assert keys[0].flags == 257


async def test_signed_referral_proves_insecure_delegation(signed, registry, signer):
    registry.set("deleg.bdns", "192.0.2.1", 3600)
    registry.set_rrset("deleg.bdns", "NS", "ns1.example.net.")
    r = await ask(signed, "www.deleg.bdns.", want_dnssec=True)
    assert find(r.authority, dns.rdatatype.RRSIG, dns.rdatatype.NS) is None, "cut NS is unsigned"
    nsec = find(r.authority, dns.rdatatype.NSEC)
    assert " DS" not in nsec[0].to_text() and " NS" in nsec[0].to_text()
    validate(nsec, find(r.authority, dns.rdatatype.RRSIG, dns.rdatatype.NSEC), signer)


def test_signer_key_types_and_ds(tmp_path):
    ZoneSigner.generate_pem(tmp_path / "k.pem")
    s = ZoneSigner.from_pem(ZONE, tmp_path / "k.pem")
    assert s.algorithm == dns.dnssec.Algorithm.ED25519
    assert s.ds().digest_type == 2
    p256 = ZoneSigner(ZONE, ec.generate_private_key(ec.SECP256R1()))
    assert p256.algorithm == dns.dnssec.Algorithm.ECDSAP256SHA256
    with pytest.raises(ValueError):
        ZoneSigner(ZONE, ec.generate_private_key(ec.SECP384R1()))


def test_print_ds_cli(tmp_path, capsys):
    from bdns_resolver.__main__ import main

    key = tmp_path / "zone.pem"
    with pytest.raises(SystemExit) as e:
        main(["--generate-dnssec-key", str(key)])
    assert e.value.code == 0
    with pytest.raises(SystemExit):
        main(["--print-ds", "--dnssec-key", str(key)])
    out = capsys.readouterr().out
    assert "bdns. IN DNSKEY 257 3 15" in out and "bdns. IN DS" in out


# -------------------------------------------------------------------- cookies


def _cookie_query(client: bytes, server: bytes = b"") -> bytes:
    return dns.message.make_query(
        "example.bdns.", "A", use_edns=0, options=[dns.edns.CookieOption(client, server)]
    ).to_wire()


async def test_server_cookie_is_returned_and_validates(registry, clock):
    cookies = Cookies(secret=b"s" * 32, clock=lambda: 1_700_000_000)
    res = Resolver(registry, TTLCache(30, 5, clock=clock), "bdns", cookies=cookies)
    r = parse((await res.handle(_cookie_query(b"C" * 8), udp=True, client="192.0.2.1")).wire)
    (opt,) = [o for o in r.options if o.otype == dns.edns.OptionType.COOKIE]
    assert opt.client == b"C" * 8 and len(opt.server) == 16
    assert cookies.valid(opt.server, b"C" * 8, "192.0.2.1")
    assert not cookies.valid(opt.server, b"C" * 8, "192.0.2.2"), "bound to the client IP"
    assert not cookies.valid(opt.server, b"D" * 8, "192.0.2.1"), "bound to the client cookie"
    late = Cookies(secret=b"s" * 32, clock=lambda: 1_700_000_000 + 3601)
    assert not late.valid(opt.server, b"C" * 8, "192.0.2.1"), "expires after an hour"


async def test_malformed_cookie_is_rejected(resolver):
    bad = dns.message.make_query(
        "example.bdns.", "A", use_edns=0, options=[dns.edns.GenericOption(10, b"short")]
    ).to_wire()
    with pytest.raises(MalformedQuery):
        await resolver.handle(bad, udp=True, client="192.0.2.1")


async def test_valid_cookie_bypasses_udp_rrl(registry, clock):
    cookies = Cookies(secret=b"s" * 32)
    res = Resolver(registry, TTLCache(30, 5, clock=clock), "bdns", cookies=cookies)
    server = UdpServer(res, rrl=ResponseRateLimiter(rate=0.0001, burst=1, slip=0))
    sent: list[bytes] = []

    class T:
        def sendto(self, data, addr):
            sent.append(data)

    server.transport = T()  # type: ignore[assignment]
    addr = ("192.0.2.1", 5353)
    good = _cookie_query(b"C" * 8, cookies.make(b"C" * 8, "192.0.2.1"))
    for wire in (good, good, query("example.bdns."), good):
        server.datagram_received(wire, addr)
        await asyncio.sleep(0.01)
    assert server.rate_limited == 1, "only the cookie-less query was limited"
    assert len(sent) == 3


# -------------------------------------------------------------------- padding


async def test_padding_only_on_encrypted_transports(resolver):
    wire = dns.message.make_query(
        "example.bdns.", "A", use_edns=0, options=[dns.edns.GenericOption(12, b"")]
    ).to_wire()
    padded = (await resolver.handle(wire, udp=False, encrypted=True)).wire
    assert len(padded) % PAD_BLOCK == 0
    plain = (await resolver.handle(wire, udp=False, encrypted=False)).wire
    assert len(plain) % PAD_BLOCK != 0


# ------------------------------------------------------------ metrics / health


async def test_metrics_and_health_endpoints(resolver):
    await ask(resolver, "example.bdns.")
    await ask(resolver, "example.bdns.")
    m = resolver.metrics
    assert m.value("bdns_cache_total", result="miss") == 1
    assert m.value("bdns_cache_total", result="hit") == 1
    text = m.render()
    assert 'bdns_queries_total{rcode="NOERROR",transport="stream"} 2' in text
    assert "bdns_lookup_latency_seconds_count 1" in text

    now = [1000.0]
    health = Health(m, max_poll_age=10, clock=lambda: now[0])
    async with TestClient(TestServer(metrics_app(m, health))) as c:
        assert (await c.get("/healthz")).status == 200  # starting
        now[0] += 11
        assert (await c.get("/healthz")).status == 503  # never polled
        m.set("bdns_last_poll_timestamp_seconds", now[0] - 1)
        assert (await c.get("/healthz")).status == 200
        body = await (await c.get("/metrics")).text()
        assert "# TYPE bdns_queries_total counter" in body


# ---------------------------------------------------------------- single-flight


async def test_concurrent_misses_share_one_chain_read(registry, clock):
    gate = asyncio.Event()
    calls = 0
    real = registry.lookup

    async def slow(name, qtype):
        nonlocal calls
        calls += 1
        await gate.wait()
        return await real(name, qtype)

    registry.lookup = slow  # type: ignore[method-assign]
    res = Resolver(registry, TTLCache(30, 5, clock=clock), "bdns")
    tasks = [asyncio.create_task(res.handle(query("example.bdns.", id=i), udp=False)) for i in range(20)]
    await asyncio.sleep(0.05)
    gate.set()
    answers = [parse(a.wire) for a in await asyncio.gather(*tasks)]
    assert calls == 1
    assert all(a.answer[0][0].address == "192.0.2.10" for a in answers)
    assert res.metrics.value("bdns_singleflight_shared_total") == 19


# ------------------------------------------------------------- header quorum


def _block(n: int, root: str = "11", h: str = "aa") -> dict:
    return {"number": hex(n), "hash": "0x" + h * 32, "stateRoot": "0x" + root * 32, "timestamp": hex(1000)}


@pytest.fixture
async def providers():
    """Three fake JSON-RPC providers; each test sets what each one returns."""
    replies: list[dict | None] = [None, None, None]
    servers, urls = [], []
    for i in range(3):
        async def handle(request, i=i):
            if replies[i] is None:
                return web.Response(status=503)
            body = await request.json()
            # a reply is a fixed block, or a function of the requested block ("latest", "0x7", ...)
            result = replies[i](body["params"][0]) if callable(replies[i]) else replies[i]
            return web.json_response({"jsonrpc": "2.0", "id": body["id"], "result": result})

        app = web.Application()
        app.router.add_post("/", handle)
        s = TestServer(app)
        await s.start_server()
        servers.append(s)
        urls.append(str(s.make_url("/")))
    yield urls, replies
    for s in servers:
        await s.close()


async def test_header_quorum(providers):
    urls, replies = providers
    clients = [RpcClient(u, timeout=2) for u in urls]
    replies[:] = [_block(7), _block(7), _block(7)]
    assert (await HeaderSource(clients, quorum=3, max_age=0).get()).number == 7

    replies[2] = _block(7, root="66")  # one provider lies about the state root
    with pytest.raises(ProofError, match="quorum"):
        await HeaderSource(clients, quorum=3, max_age=0).get()
    assert (await HeaderSource(clients, quorum=2, max_age=0).get()).state_root == bytes.fromhex("11" * 32)

    replies[0] = _block(7, root="66", h="bb")  # two providers lie, each differently
    with pytest.raises(ProofError, match="disagree"):
        await HeaderSource(clients, quorum=2, max_age=0).get()

    # the FIRST provider lies and the other two are honest: it is outvoted, whatever its position
    replies[:] = [_block(7, root="66", h="bb"), _block(7), _block(7)]
    metrics = Metrics()
    header = await HeaderSource(clients, quorum=2, max_age=0, metrics=metrics).get()
    assert header.state_root == bytes.fromhex("11" * 32) and header.providers == (1, 2)
    assert metrics.value("bdns_header_disagreements_total") == 1

    replies[:] = [_block(7), None, None]  # the others are down: an outage, not tampering
    with pytest.raises(RegistryError):
        await HeaderSource(clients, quorum=2, max_age=0).get()
    for c in clients:
        await c.close()


async def test_lagging_provider_is_not_mistaken_for_a_liar(providers):
    """One provider is a block behind (it answers null for the newest block). That is normal,
    not tampering: the quorum uses the newest block enough providers have reached."""
    urls, replies = providers
    clients = [RpcClient(u, timeout=2) for u in urls]
    ahead = lambda block: _block(6, h="a6") if block == "0x6" else _block(7)  # noqa: E731
    behind = lambda block: _block(6, h="a6") if block in ("latest", "0x6") else None  # noqa: E731
    replies[:] = [ahead, ahead, behind]
    metrics = Metrics()
    header = await HeaderSource(clients, quorum=2, max_age=0, metrics=metrics).get()
    assert header.number == 7 and header.providers == (0, 1)
    assert metrics.value("bdns_header_disagreements_total") == 0, "lag is not disagreement"
    # needing all three, the quorum settles on the block they all have
    header = await HeaderSource(clients, quorum=3, max_age=0).get()
    assert header.number == 6 and header.providers == (0, 1, 2)
    # the lagging provider listed first changes nothing
    replies[:] = [behind, ahead, ahead]
    assert (await HeaderSource(clients, quorum=2, max_age=0).get()).number == 7
    for c in clients:
        await c.close()


async def test_liar_cannot_stall_the_quorum_with_a_far_future_block(providers):
    urls, replies = providers
    clients = [RpcClient(u, timeout=2) for u in urls]
    replies[:] = [_block(999_999, root="66", h="bb"), _block(7), _block(7)]  # always claims block 999999
    header = await HeaderSource(clients, quorum=2, max_age=0).get()
    assert header.number == 7 and header.providers == (1, 2)
    for c in clients:
        await c.close()


async def test_quorum_one_is_failover(providers):
    urls, replies = providers
    clients = [RpcClient(u, timeout=2) for u in urls]
    replies[:] = [None, _block(7), _block(8)]  # the first provider is down
    header = await HeaderSource(clients, quorum=1, max_age=0).get()
    assert header.number == 7 and header.providers == (1,)
    replies[:] = [None, {"number": "0x1"}, None]  # the only one answering is malformed
    with pytest.raises(ProofError):
        await HeaderSource(clients, quorum=1, max_age=0).get()
    replies[:] = [None, None, None]
    with pytest.raises(RegistryError):
        await HeaderSource(clients, quorum=1, max_age=0).get()
    for c in clients:
        await c.close()


async def test_two_groups_reaching_a_low_quorum_is_ambiguous(providers):
    """With quorum <= n/2 two disjoint groups can both reach it; neither is believed."""
    urls, replies = providers
    a, b = RpcClient(urls[0], timeout=2), RpcClient(urls[1], timeout=2)
    replies[:] = [_block(7), _block(7, root="66", h="bb"), None]
    with pytest.raises(ProofError, match="ambiguous"):
        await HeaderSource([a, a, b, b], quorum=2, max_age=0).get()
    await a.close()
    await b.close()


async def test_header_is_reused_within_max_age(providers):
    urls, replies = providers
    replies[0] = _block(7)
    clock = FakeClock()
    client = RpcClient(urls[0], timeout=2)
    src = HeaderSource([client], max_age=1.0, clock=clock)
    assert (await src.get()).number == 7
    replies[0] = _block(8)
    assert (await src.get()).number == 7
    clock.advance(1.0)
    assert (await src.get()).number == 8
    with pytest.raises(ValueError):
        HeaderSource([client], quorum=2)
    await client.close()


# ------------------------------------------------------- TCP / DoT / DoH limits


async def test_tcp_per_client_connection_cap(resolver):
    srv = await asyncio.start_server(TcpServer(resolver, max_per_client=1).handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    r1, w1 = await asyncio.open_connection("127.0.0.1", port)
    await asyncio.sleep(0.05)
    r2, w2 = await asyncio.open_connection("127.0.0.1", port)
    assert await asyncio.wait_for(r2.read(), 2) == b""  # second connection from the same IP
    q = query("example.bdns.")
    w1.write(struct.pack(">H", len(q)) + q)
    await w1.drain()
    (n,) = struct.unpack(">H", await r1.readexactly(2))
    assert parse(await r1.readexactly(n)).answer
    for w in (w1, w2):
        w.close()
    srv.close()


async def test_tcp_query_rate_limit_closes_connection(resolver):
    limiter = ResponseRateLimiter(rate=0.0001, burst=1, slip=0)
    srv = await asyncio.start_server(TcpServer(resolver, limiter=limiter).handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    q = query("example.bdns.")
    writer.write((struct.pack(">H", len(q)) + q) * 2)
    await writer.drain()
    (n,) = struct.unpack(">H", await reader.readexactly(2))
    assert parse(await reader.readexactly(n)).answer
    assert await asyncio.wait_for(reader.read(), 2) == b""  # second query over the limit
    writer.close()
    srv.close()


async def test_doh_rate_limit_is_429(resolver):
    import base64

    limiter = ResponseRateLimiter(rate=0.0001, burst=1, slip=0)
    async with TestClient(TestServer(make_app(resolver, limiter))) as c:
        param = base64.urlsafe_b64encode(query("example.bdns.", id=0)).rstrip(b"=").decode()
        assert (await c.get("/dns-query", params={"dns": param})).status == 200
        resp = await c.get("/dns-query", params={"dns": param})
        assert resp.status == 429 and resp.headers["Retry-After"] == "1"
    assert resolver.metrics.value("bdns_rate_limited_total", transport="doh", action="429") == 1


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return tmp_path / "cert.pem", tmp_path / "key.pem"


async def test_dns_over_tls_end_to_end(resolver, tmp_path):
    cert, key = _self_signed(tmp_path)
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(cert, key)
    srv = await start_tcp(resolver, "127.0.0.1", 0, ssl_context=server_ctx)
    port = srv.sockets[0].getsockname()[1]
    client_ctx = ssl.create_default_context(cafile=str(cert))
    q = dns.message.make_query("example.bdns.", "A", use_edns=0,
                               options=[dns.edns.GenericOption(12, b"")])
    r = await dns.asyncquery.tls(q, "127.0.0.1", port=port, ssl_context=client_ctx,
                                 server_hostname="localhost", timeout=3)
    assert r.answer[0][0].address == "192.0.2.10"
    assert len(r.to_wire()) % PAD_BLOCK == 0, "DoT responses are padded (RFC 8467)"
    assert resolver.metrics.value("bdns_queries_total", transport="dot", rcode="NOERROR") == 1
    srv.close()


# ----------------------------------------------------------------------- CLI


def test_cli_validation(monkeypatch, tmp_path):
    from bdns_resolver.__main__ import parse_args

    monkeypatch.delenv("BDNS_RPC_URL", raising=False)
    reg = ["--registry", "0x" + "11" * 20]
    args = parse_args(reg + ["--rpc-url", "http://a", "--rpc-url", "http://b", "--quorum", "2"])
    assert args.rpc_url == ["http://a", "http://b"] and args.quorum == 2
    monkeypatch.setenv("BDNS_RPC_URL", "http://a, http://b,http://c")
    assert parse_args(reg).rpc_url == ["http://a", "http://b", "http://c"]
    with pytest.raises(SystemExit):
        parse_args(reg + ["--quorum", "4"])
    with pytest.raises(SystemExit):
        parse_args(reg + ["--dot-port", "853"])  # needs a certificate
    h = tmp_path / "code-hash"
    h.write_text("0x" + "ab" * 32 + "\n")
    assert parse_args(reg + ["--code-hash-file", str(h)]).expected_code_hash == "0x" + "ab" * 32
    assert parse_args(reg + ["--block-tag", "finalized"]).block_tag == "finalized"
    with pytest.raises(SystemExit):
        parse_args(reg + ["--block-tag", "pending"])


async def test_doh_client_ip_behind_trusted_proxy_only(resolver):
    """Behind a proxy every client shares the proxy's address; X-Forwarded-For fixes that, but
    only from a configured proxy, so a client cannot spoof its rate-limit bucket."""
    import base64

    param = base64.urlsafe_b64encode(query("example.bdns.", id=0)).rstrip(b"=").decode()
    limiter = ResponseRateLimiter(rate=0.0001, burst=1, slip=0)
    # untrusted peer: the header is ignored, so a spoofed address does not reset the bucket
    async with TestClient(TestServer(make_app(resolver, limiter))) as c:
        assert (await c.get("/dns-query", params={"dns": param}, headers={"X-Forwarded-For": "198.51.100.1"})).status == 200
        assert (await c.get("/dns-query", params={"dns": param}, headers={"X-Forwarded-For": "198.51.100.2"})).status == 429
    # trusted proxy (the test client connects from 127.0.0.1): each forwarded client has its own bucket
    limiter = ResponseRateLimiter(rate=0.0001, burst=1, slip=0)
    async with TestClient(TestServer(make_app(resolver, limiter, frozenset({"127.0.0.1"})))) as c:
        for ip in ("198.51.100.1", "203.0.113.9"):
            assert (await c.get("/dns-query", params={"dns": param}, headers={"X-Forwarded-For": ip})).status == 200
        assert (await c.get("/dns-query", params={"dns": param}, headers={"X-Forwarded-For": "198.51.100.1"})).status == 429
