"""ANY refusal, serve-stale scope, event invalidation, RRL and RFC 7766 TCP."""

from __future__ import annotations

import asyncio
import struct

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import pytest

from bdns_resolver import invalidation
from bdns_resolver.cache import MAX_STALE, STALE_TTL, TTLCache
from bdns_resolver.core import MAX_QUERY_BYTES, Upstream
from bdns_resolver.proof import ProofError
from bdns_resolver.metrics import Metrics
from bdns_resolver.registry import HeaderSource, Lookup, node_of
from bdns_resolver.rrl import ResponseRateLimiter, Verdict
from bdns_resolver.tcp import start_tcp
from bdns_resolver.udp import start_udp

from .conftest import CHAIN_T0, FakeClock, parse, query

# ------------------------------------------------------------------------ ANY


async def test_any_is_refused_for_managed_and_forwarded_names(make_resolver, upstream_spy):
    resolver = make_resolver(upstream=Upstream("127.0.0.1", upstream_spy.port))
    for name in ("example.bdns.", "bdns.", "example.com."):
        r = parse((await resolver.handle(query(name, "ANY"), udp=True)).wire)
        assert r.rcode() == dns.rcode.REFUSED, name
        assert not r.answer
    assert upstream_spy.seen == [] and resolver.upstream_queries == 0


# ------------------------------------------------------------------ serve-stale


async def test_serve_stale_only_on_rpc_outage(make_resolver, registry, clock):
    resolver = make_resolver(max_ttl=30)
    await resolver.handle(query("example.bdns."), udp=True)  # cache a verified answer
    clock.advance(31)  # past fresh TTL, still inside the 3600 s lease
    registry.chain_now += 31
    registry.fail = True  # RPC outage

    r = parse((await resolver.handle(query("example.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NOERROR
    assert r.answer[0][0].address == "192.0.2.10"
    assert r.answer[0].ttl <= STALE_TTL


async def test_proof_failure_is_never_served_stale(make_resolver, registry, clock):
    resolver = make_resolver(max_ttl=30)
    await resolver.handle(query("example.bdns."), udp=True)
    clock.advance(31)
    registry.fail, registry.error = True, ProofError("node hash does not match")
    r = parse((await resolver.handle(query("example.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.SERVFAIL


async def test_stale_never_outlives_lease(make_resolver, registry, clock):
    resolver = make_resolver(max_ttl=5)
    await resolver.handle(query("short.bdns."), udp=True)  # lease ends in 10 s
    clock.advance(11)
    registry.fail = True
    r = parse((await resolver.handle(query("short.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.SERVFAIL


def live(name: str, remaining: int = 3600, block: int = 0) -> Lookup:
    return Lookup(name=name, zone_live=True, exists=True, expires_at=CHAIN_T0 + remaining,
                  chain_now=CHAIN_T0, block=block)


def test_stale_window_capped(clock):
    c = TTLCache(max_ttl=30, negative_ttl=5, clock=clock)
    c.put(("a.bdns", 1), live("a.bdns", 365 * 86400))
    clock.advance(30 + MAX_STALE - 1)
    assert c.get_stale(("a.bdns", 1)) is not None
    clock.advance(1)
    assert c.get_stale(("a.bdns", 1)) is None
    c.put(("n.bdns", 1), Lookup(name="n.bdns", zone_live=False, exists=False, chain_now=CHAIN_T0))
    clock.advance(6)
    assert c.get_stale(("n.bdns", 1)) is None  # negative answers are never served stale


# ---------------------------------------------------------- event invalidation


def test_invalidate_by_name_hash_drops_fresh_and_stale(clock):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    c.put(("example.bdns", 1), live("example.bdns"))
    assert c.invalidate_hash(node_of("example.bdns"))
    assert c.get(("example.bdns", 1)) is None and c.get_stale(("example.bdns", 1)) is None
    assert not c.invalidate_hash(node_of("unknown.bdns"))


def test_reads_older_than_scanned_block_are_not_cached(clock):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    c.min_block = 10
    ttl = c.put(("a.bdns", 1), live("a.bdns", block=9))
    assert ttl == 0 and c.get(("a.bdns", 1)) is None
    assert c.put(("a.bdns", 1), live("a.bdns", block=10)) == 300


class FakeRpc:
    """Just enough of RpcRegistry for the poller: the head header + eth_getLogs."""

    address = "0x5FbDB2315678afecb367f032d93F642f64180aa3"

    def __init__(self) -> None:
        self.head = 5
        self.logs: dict[int, list[dict]] = {}
        self.ranges: list[tuple[int, int]] = []
        self.metrics = Metrics()
        self.headers = HeaderSource([object()], "latest")  # type: ignore[list-item]

    async def rpc(self, method: str, params: list) -> object:
        if method == "eth_getBlockByNumber":
            assert params == ["latest", False]
            return {"number": hex(self.head)}
        assert method == "eth_getLogs"
        f = params[0]
        start, end = int(f["fromBlock"], 16), int(f["toBlock"], 16)
        assert f["address"] == self.address and f["topics"] == [invalidation.TOPICS]
        self.ranges.append((start, end))
        return [log for b in range(start, end + 1) for log in self.logs.get(b, [])]


async def test_poller_evicts_names_from_event_topics(clock):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    rpc = FakeRpc()
    c.put(("old.bdns", 1), live("old.bdns", block=4))
    assert await invalidation.poll_once(rpc, c, first=True) == 1  # read before poller start
    assert c.min_block == 5

    c.put(("example.bdns", 1), live("example.bdns", block=5))
    c.put(("www.example.bdns", 1), live("www.example.bdns", block=5))
    c.put(("other.bdns", 1), live("other.bdns", block=5))
    topic = "0x" + node_of("example.bdns").hex()
    rpc.logs[7] = [{"topics": [invalidation.TOPICS[5], topic]}]  # RRsetChanged
    rpc.head = 1500
    assert await invalidation.poll_once(rpc, c) == 2  # the 2LD and its subname
    assert c.get(("example.bdns", 1)) is None and c.get(("other.bdns", 1)) is not None
    assert rpc.ranges == [(6, 1005), (1006, 1500)]  # chunked by MAX_RANGE
    assert c.min_block == 1500
    assert rpc.metrics.value("bdns_head_block") == 1500
    assert rpc.metrics.value("bdns_invalidations_total") == 3


async def test_poller_survives_rpc_errors(clock, monkeypatch):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    calls = 0

    class Down:
        address = FakeRpc.address
        metrics = Metrics()
        headers = HeaderSource([object()], "latest")  # type: ignore[list-item]

        async def rpc(self, method, params):
            nonlocal calls
            calls += 1
            raise RuntimeError("connection refused")

    task = asyncio.create_task(invalidation.run(Down(), c, interval=0.01))
    await asyncio.sleep(0.1)
    task.cancel()
    assert calls > 1  # kept retrying


# ------------------------------------------------------------------------ RRL


def test_rrl_token_bucket_slips_then_drops_and_refills():
    clock = FakeClock()
    rrl = ResponseRateLimiter(rate=10, burst=3, slip=2, clock=clock)
    verdicts = [rrl.check("198.51.100.7") for _ in range(7)]
    assert verdicts[:3] == [Verdict.ALLOW] * 3
    assert verdicts[3:] == [Verdict.DROP, Verdict.SLIP, Verdict.DROP, Verdict.SLIP]
    clock.advance(0.1)  # 0.1 s * 10/s = 1 token
    assert rrl.check("198.51.100.7") is Verdict.ALLOW
    assert rrl.check("198.51.100.200") is Verdict.DROP  # same /24 shares the bucket
    assert rrl.check("198.51.101.1") is Verdict.ALLOW  # different /24


def test_rrl_groups_ipv6_by_56_and_bounds_memory():
    rrl = ResponseRateLimiter(max_buckets=100)
    assert rrl.key("2001:db8:aa:bb00::1") == rrl.key("2001:db8:aa:bbff::9")
    for i in range(500):
        rrl.check(f"10.{i // 256}.{i % 256}.1")
    assert len(rrl) == 100


async def test_rrl_over_real_udp(make_resolver):
    rrl = ResponseRateLimiter(rate=0.001, burst=5, slip=2)
    transport, server = await start_udp(make_resolver(), "127.0.0.1", 0, rrl=rrl)
    port = transport.get_extra_info("sockname")[1]
    loop = asyncio.get_running_loop()
    got: list[bytes] = []

    class Client(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            got.append(data)

    client, _ = await loop.create_datagram_endpoint(Client, remote_addr=("127.0.0.1", port))
    try:
        for i in range(20):
            client.sendto(query("example.bdns.", id=i))
        await asyncio.sleep(0.5)
    finally:
        client.close()
        transport.close()
    full = [g for g in got if parse(g).answer]
    slips = [g for g in got if parse(g).flags & dns.flags.TC]
    assert len(full) == 5  # the burst
    assert len(slips) == 7  # every 2nd of the 15 limited replies is a TC "slip"
    assert len(got) == 12  # the other 8 were dropped
    assert server.rate_limited == 15
    assert all(len(g) <= len(query("example.bdns.")) for g in slips)  # never amplifies


# ------------------------------------------------------------- RFC 7766 TCP


@pytest.fixture
async def udp_tcp_server(make_resolver, upstream_spy):
    resolver = make_resolver(upstream=Upstream("127.0.0.1", upstream_spy.port, timeout=1.0))
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    tcp = await start_tcp(resolver, "127.0.0.1", port)  # same port number, TCP
    yield port
    transport.close()
    tcp.close()


async def test_tcp_resolves_managed_name(udp_tcp_server):
    r = await dns.asyncquery.tcp(
        dns.message.make_query("example.bdns.", "A"), "127.0.0.1", port=udp_tcp_server, timeout=2
    )
    assert r.answer[0][0].address == "192.0.2.10"


async def test_truncated_udp_answer_falls_back_to_tcp(udp_tcp_server):
    q = dns.message.make_query("big.example.", "A")  # 60 records upstream, ~1 KB
    udp = await dns.asyncquery.udp(q, "127.0.0.1", port=udp_tcp_server, timeout=2)
    assert udp.flags & dns.flags.TC and not udp.answer  # did not fit in 512 bytes
    full, used_tcp = await dns.asyncquery.udp_with_fallback(
        q, "127.0.0.1", port=udp_tcp_server, timeout=2
    )
    assert used_tcp and len(full.answer[0]) == 60


async def test_tcp_pipelined_framing_and_oversized_frame(udp_tcp_server):
    reader, writer = await asyncio.open_connection("127.0.0.1", udp_tcp_server)
    q1, q2 = query("example.bdns.", id=1), query("v6.bdns.", "AAAA", id=2)
    writer.write(struct.pack(">H", len(q1)) + q1 + struct.pack(">H", len(q2)) + q2)
    await writer.drain()
    answers = []
    for _ in range(2):
        (n,) = struct.unpack(">H", await reader.readexactly(2))
        answers.append(parse(await reader.readexactly(n)))
    assert [a.id for a in answers] == [1, 2]
    assert answers[1].answer[0][0].address == "2001:db8::10"

    writer.write(struct.pack(">H", MAX_QUERY_BYTES + 1))  # oversized frame
    await writer.drain()
    assert await asyncio.wait_for(reader.read(), 2) == b""  # server closed the connection
    writer.close()


async def test_tcp_garbage_gets_formerr(udp_tcp_server):
    reader, writer = await asyncio.open_connection("127.0.0.1", udp_tcp_server)
    junk = b"\xab\xcd\x01\x00" + b"\xff" * 20
    writer.write(struct.pack(">H", len(junk)) + junk)
    await writer.drain()
    (n,) = struct.unpack(">H", await reader.readexactly(2))
    msg = parse(await reader.readexactly(n))
    assert msg.id == 0xABCD and msg.rcode() == dns.rcode.FORMERR
    writer.close()


# -------------------------------------------- RPC error classification


@pytest.fixture
async def fake_rpc_server():
    """Tiny JSON-RPC server whose replies a test sets per method."""
    from aiohttp import web
    from aiohttp.test_utils import TestServer

    replies: dict = {}

    async def handle(request):
        body = await request.json()
        return web.json_response(replies[body["method"]])

    app = web.Application()
    app.router.add_post("/", handle)
    async with TestServer(app) as server:
        yield str(server.make_url("/")), replies


async def test_rpc_errors_are_outages_but_bad_headers_are_proof_failures(fake_rpc_server):
    from bdns_resolver.registry import RegistryError, RpcRegistry

    url, replies = fake_rpc_server
    reg = RpcRegistry(url, FakeRpc.address, timeout=1)
    replies["eth_getBlockByNumber"] = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000}}
    with pytest.raises(RegistryError):  # outage: serve-stale may apply
        await reg.lookup("example.bdns", 1)
    replies["eth_getBlockByNumber"] = {"jsonrpc": "2.0", "id": 1, "result": {"number": "0x1"}}
    reg.headers.invalidate()
    with pytest.raises(ProofError):  # malformed header: never stale
        await reg.lookup("example.bdns", 1)
    unreachable = RpcRegistry("http://127.0.0.1:9", FakeRpc.address, timeout=0.5)
    with pytest.raises(RegistryError):
        await unreachable.rpc("eth_blockNumber", [])
    with pytest.raises(ValueError):
        RpcRegistry(url, "0x1234")
    await reg.close()
    await unreachable.close()


async def test_tcp_connection_cap(make_resolver):
    from bdns_resolver.tcp import TcpServer

    server = await asyncio.start_server(TcpServer(make_resolver(), max_connections=0).handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    assert await asyncio.wait_for(reader.read(), 2) == b""  # refused: closed immediately
    writer.close()
    server.close()


# ------------------------------------------------------------- reorg detection


class ForkingRpc(FakeRpc):
    """A chain whose blocks have hashes, and which can be reorganised."""

    def __init__(self) -> None:
        super().__init__()
        self.fork = "a"

    def _block(self, n: int) -> dict:
        return {"number": hex(n), "hash": f"0x{self.fork}{n:063x}", "parentHash": f"0x{self.fork}{n - 1:063x}"}

    async def rpc(self, method: str, params: list) -> object:
        if method == "eth_getBlockByNumber":
            n = self.head if params[0] == "latest" else int(params[0], 16)
            return self._block(n) if n <= self.head else None
        return await super().rpc(method, params)


@pytest.mark.parametrize("new_head", [5, 6, 9, 3])  # same height, +1, further ahead, shorter chain
async def test_reorg_flushes_the_whole_cache(clock, new_head):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    rpc = ForkingRpc()
    await invalidation.poll_once(rpc, c, first=True)
    c.put(("example.bdns", 1), live("example.bdns", block=5))
    c.put(("other.bdns", 1), live("other.bdns", block=5))
    assert await invalidation.poll_once(rpc, c) == 0  # nothing happened: nothing dropped
    assert c.get(("example.bdns", 1)) is not None

    rpc.fork, rpc.head = "b", new_head  # block 5 is replaced by a different block
    assert await invalidation.poll_once(rpc, c) == 2
    assert len(c) == 0 and c.get_stale(("example.bdns", 1)) is None, "no stale copy survives"
    assert c.min_block == new_head and c.min_block_hash == rpc._block(new_head)["hash"]
    assert rpc.metrics.value("bdns_reorgs_total") == 1
    assert rpc.ranges == [], "no log scan across a reorg: everything was dropped instead"
    c.put(("example.bdns", 1), live("example.bdns", block=new_head))
    assert await invalidation.poll_once(rpc, c) == 0  # the new branch is now the baseline
    assert rpc.metrics.value("bdns_reorgs_total") == 1


async def test_normal_chain_growth_is_not_a_reorg(clock):
    c = TTLCache(max_ttl=300, negative_ttl=5, clock=clock)
    rpc = ForkingRpc()
    await invalidation.poll_once(rpc, c, first=True)
    c.put(("example.bdns", 1), live("example.bdns", block=5))
    for head in (6, 7, 2500):  # +1 (parent hash check), +1, far ahead (old block re-read)
        rpc.head = head
        await invalidation.poll_once(rpc, c)
    assert c.get(("example.bdns", 1)) is not None
    assert rpc.metrics.value("bdns_reorgs_total") == 0
    assert c.min_block == 2500 and c.min_block_hash == rpc._block(2500)["hash"]
