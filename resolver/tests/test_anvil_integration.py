"""End-to-end against the real v3 contracts (BdnsRegistry + BdnsRegistrar) on a local Anvil
chain, with real eth_getProof proofs. Skipped if anvil/forge are not installed, unless
REQUIRE_ANVIL=1 (CI), which turns a missing toolchain into a failure."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess  # nosec B404 - test harness launches local anvil/forge only
import time
from pathlib import Path

import aiohttp
import dns.asyncquery
import dns.dnssec
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import pytest
from web3 import Web3

from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver
from bdns_resolver.registry import RpcRegistry
from bdns_resolver.udp import start_udp

REPO = Path(__file__).resolve().parents[2]
ANVIL = os.environ.get("ANVIL_BIN") or shutil.which("anvil")
FORGE = os.environ.get("FORGE_BIN") or shutil.which("forge")
YEAR = 365 * 86400
A, AAAA, NS, TXT = 1, 28, 2, 16

if not (ANVIL and FORGE):
    if os.environ.get("REQUIRE_ANVIL") == "1":
        raise RuntimeError("REQUIRE_ANVIL=1 but anvil/forge not found")
    pytest.skip("anvil/forge not installed", allow_module_level=True)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _artifact(name: str) -> dict:
    return json.loads((REPO / f"out/{name}.sol/{name}.json").read_text())


class Chain:
    def __init__(self, w3: Web3, reg, rar, url: str) -> None:
        self.w3, self.reg, self.rar, self.url = w3, reg, rar, url
        self._next = 1  # rotate funded accounts: the registrar allows 5 purchases/hour/address

    def account(self) -> str:
        acct = self.w3.eth.accounts[self._next % 10]
        self._next += 1
        return acct

    def mine_at(self, ts: int) -> None:
        self.w3.provider.make_request("evm_setNextBlockTimestamp", [ts])
        self.w3.provider.make_request("evm_mine", [])

    def now(self) -> int:
        return self.w3.eth.get_block("latest")["timestamp"]

    def buy(self, who: str, label: str, duration: int = YEAR) -> tuple[bytes, int]:
        salt = Web3.keccak(text=f"salt-{label}-{who}")
        c = self.rar.functions.makeCommitment(label, who, salt).call()
        self._wait(self.rar.functions.commit(c).transact({"from": who}))
        self.mine_at(self.now() + 60)
        cost = self.rar.functions.rentPrice(label, duration).call() + self.rar.functions.premium(label).call()
        self._wait(self.rar.functions.register(label, duration, salt).transact({"from": who, "value": cost}))
        node = Web3.keccak(text=f"{label}.bdns")
        return node, self.reg.functions.nameRecord(node).call()[0]

    def set_rrset(self, who: str, node: bytes, rrtype: int, *rdatas: bytes) -> None:
        enc = b"".join(len(rd).to_bytes(2, "big") + rd for rd in rdatas)
        self._wait(self.reg.functions.setRRset(node, rrtype, enc).transact({"from": who}))

    def _wait(self, tx) -> None:
        receipt = self.w3.eth.wait_for_transaction_receipt(tx)
        assert receipt.status == 1


@pytest.fixture(scope="module")
def chain():
    subprocess.run([FORGE, "build", "--skip", "test", "--skip", "script"], cwd=REPO, check=True,
                   capture_output=True)  # nosec B603 - fixed argv, no shell
    port = _free_port()
    proc = subprocess.Popen(  # nosec B603 - fixed argv, no shell
        [ANVIL, "--port", str(port), "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    w3 = Web3(Web3.HTTPProvider(url))
    for _ in range(100):
        if w3.is_connected():
            break
        time.sleep(0.1)
    else:
        proc.kill()
        raise RuntimeError("anvil did not start")

    admin = w3.eth.accounts[0]
    ra, ga = _artifact("BdnsRegistry"), _artifact("BdnsRegistrar")
    tx = w3.eth.contract(abi=ra["abi"], bytecode=ra["bytecode"]["object"]).constructor(
        "bdns", admin, admin).transact({"from": admin})
    reg = w3.eth.contract(address=w3.eth.wait_for_transaction_receipt(tx).contractAddress, abi=ra["abi"])
    prices = [Web3.to_wei(0.5, "ether"), Web3.to_wei(0.1, "ether"), Web3.to_wei(0.005, "ether")]
    tx = w3.eth.contract(abi=ga["abi"], bytecode=ga["bytecode"]["object"]).constructor(
        reg.address, admin, prices, Web3.to_wei(100, "ether")).transact({"from": admin})
    rar = w3.eth.contract(address=w3.eth.wait_for_transaction_receipt(tx).contractAddress, abi=ga["abi"])
    w3.eth.wait_for_transaction_receipt(reg.functions.setRegistrar(rar.address).transact({"from": admin}))
    yield Chain(w3, reg, rar, url)
    proc.terminate()
    proc.wait(timeout=10)


def _ip(text: str) -> bytes:
    import ipaddress

    return ipaddress.ip_address(text).packed


async def _ask(port: int, name: str, rdtype: str = "A", **kw) -> dns.message.Message:
    return await dns.asyncquery.udp(
        dns.message.make_query(name, rdtype, **kw), "127.0.0.1", port=port, timeout=5
    )


def _registry(url, address, **kw) -> RpcRegistry:
    kw.setdefault("header_max_age", 0)  # tests mine blocks between queries
    return RpcRegistry(url, address, "bdns", **kw)


async def _serve(registry: RpcRegistry, max_ttl: int = 0):
    resolver = Resolver(registry, TTLCache(max_ttl, 0), "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    return transport, transport.get_extra_info("sockname")[1]


async def _ask_via(registry: RpcRegistry, name: str, rdtype: str = "A") -> dns.message.Message:
    transport, port = await _serve(registry)
    try:
        return await _ask(port, name, rdtype)
    finally:
        transport.close()
        await registry.close()


# ------------------------------------------------------------- core behaviour


async def test_resolves_live_registration_and_expiry_boundary(chain):
    who = chain.account()
    node, expires_at = chain.buy(who, "example")
    chain.set_rrset(who, node, A, _ip("192.0.2.77"))
    registry = _registry(chain.url, chain.reg.address)
    transport, port = await _serve(registry)  # no cache: pure chain logic
    try:
        r = await _ask(port, "example.bdns.")
        assert r.rcode() == dns.rcode.NOERROR and r.answer[0][0].address == "192.0.2.77"
        r = await _ask(port, "example.bdns.", "AAAA")
        assert r.rcode() == dns.rcode.NOERROR and not r.answer  # NODATA

        chain.mine_at(expires_at)  # last active second
        r = await _ask(port, "example.bdns.")
        assert r.rcode() == dns.rcode.NOERROR and r.answer[0].ttl == 0
        chain.mine_at(expires_at + 1)  # first expired second (grace: owner keeps it, no answer)
        assert (await _ask(port, "example.bdns.")).rcode() == dns.rcode.NXDOMAIN
        assert (await _ask(port, "never-registered.bdns.")).rcode() == dns.rcode.NXDOMAIN
    finally:
        transport.close()
        await registry.close()


async def test_answer_ttl_tracks_chain_lease(chain):
    who = chain.account()
    node, expires_at = chain.buy(who, "ttltest", 28 * 86400)
    chain.set_rrset(who, node, AAAA, _ip("2001:db8::77"))
    chain.mine_at(expires_at - 20)
    registry = _registry(chain.url, chain.reg.address)
    transport, port = await _serve(registry, max_ttl=300)
    try:
        r = await _ask(port, "ttltest.bdns.", "AAAA")
        assert r.answer[0][0].address == "2001:db8::77"
        assert r.answer[0].ttl == 20  # min(max_cache_ttl=300, expiresAt - block.timestamp)
    finally:
        transport.close()
        await registry.close()


async def test_subnames_long_rrsets_and_orphaning(chain):
    alice, bob = chain.account(), chain.account()
    parent, _ = chain.buy(alice, "family")
    chain._wait(chain.reg.functions.setSubname("family.bdns", "www", bob).transact({"from": alice}))
    sub = Web3.keccak(text="www.family.bdns")
    long_txt = b"\x3c" + b"x" * 60  # 61-byte TXT RDATA: the RRset spans 2 data slots
    chain.set_rrset(bob, sub, TXT, long_txt, b"\x02hi")
    chain.set_rrset(bob, sub, A, _ip("192.0.2.5"), _ip("192.0.2.6"))
    registry = _registry(chain.url, chain.reg.address)
    transport, port = await _serve(registry)
    try:
        r = await _ask(port, "www.family.bdns.", "TXT")
        assert sorted(len(rd.strings[0]) for rd in r.answer[0]) == [2, 60]
        r = await _ask(port, "www.family.bdns.")
        assert {rd.address for rd in r.answer[0]} == {"192.0.2.5", "192.0.2.6"}
        # parent authority: the parent's owner releases, and the whole subtree is gone
        chain._wait(chain.reg.functions.release(parent).transact({"from": alice}))
        assert (await _ask(port, "www.family.bdns.")).rcode() == dns.rcode.NXDOMAIN
    finally:
        transport.close()
        await registry.close()


async def test_delegated_2ld_is_a_referral(chain):
    who = chain.account()
    node, _ = chain.buy(who, "delegated")
    ns = dns.name.from_text("ns1.example.net.").to_wire()
    chain.set_rrset(who, node, NS, ns)
    r = await _ask_via(_registry(chain.url, chain.reg.address), "host.delegated.bdns.")
    assert not r.answer and r.authority[0].rdtype == dns.rdatatype.NS
    assert r.authority[0][0].target.to_text() == "ns1.example.net."


async def test_chain_down_is_servfail(chain):
    registry = RpcRegistry(f"http://127.0.0.1:{_free_port()}", chain.reg.address, timeout=0.5)
    r = await _ask_via(registry, "example.bdns.")
    assert r.rcode() == dns.rcode.SERVFAIL


# ----------------------------------------------------- tampered RPC responses


class TamperingRpc:
    """JSON-RPC proxy in front of Anvil that rewrites selected results (a lying RPC node)."""

    def __init__(self, upstream: str, mutate) -> None:
        self.upstream, self.mutate = upstream, mutate
        self.tampered = 0  # replies actually changed: a forgery that never applies proves nothing

    async def __aenter__(self) -> str:
        from aiohttp import ClientSession, web

        async def handle(request: web.Request) -> web.Response:
            body = await request.json()
            async with ClientSession() as s, s.post(self.upstream, json=body) as r:
                reply = await r.json()
            if "result" in reply:
                before = json.dumps(reply["result"], sort_keys=True)
                reply["result"] = self.mutate(body["method"], reply["result"])
                self.tampered += json.dumps(reply["result"], sort_keys=True) != before
            return web.json_response(reply)

        app = web.Application()
        app.router.add_post("/", handle)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # noqa: SLF001
        self.url = f"http://127.0.0.1:{port}"
        return self

    async def __aexit__(self, *exc) -> None:
        await self._runner.cleanup()


# A 192.0.2.77 vs 203.0.11.3 (same length, so RLP structure is unchanged). Quantities come
# back without leading zeros, so match the address bytes, not the framing.
REAL, FORGED = "c000024d", "cb000b03"


def _forge_value(method, result):
    if method == "eth_getProof":
        for item in result["storageProof"]:
            item["value"] = item["value"].replace(REAL, FORGED)
    return result


def _forge_value_and_proof_nodes(method, result):
    if method == "eth_getProof":
        for item in result["storageProof"]:
            item["value"] = item["value"].replace(REAL, FORGED)
            item["proof"] = [n.replace(REAL, FORGED) for n in item["proof"]]
    return result


def _forge_storage_hash(method, result):
    if method == "eth_getProof":
        result["storageHash"] = "0x" + "11" * 32
    return result


def _drop_account_proof(method, result):
    if method == "eth_getProof":
        result["accountProof"] = []
    return result


def _forge_state_root(method, result):
    if method == "eth_getBlockByNumber" and isinstance(result, dict):
        result["stateRoot"] = "0x" + "22" * 32
    return result


async def test_forged_rpc_responses_always_servfail(chain):
    who = chain.account()
    node, _ = chain.buy(who, "proofs")
    chain.set_rrset(who, node, A, _ip("192.0.2.77"))
    addr = chain.reg.address
    async with TamperingRpc(chain.url, lambda m, r: r) as honest:  # control: proxy, no tampering
        r = await _ask_via(_registry(honest.url, addr), "proofs.bdns.")
        assert r.answer[0][0].address == "192.0.2.77" and honest.tampered == 0
    for mutate in (_forge_value, _forge_value_and_proof_nodes, _forge_storage_hash,
                   _drop_account_proof, _forge_state_root):
        async with TamperingRpc(chain.url, mutate) as lying:
            r = await _ask_via(_registry(lying.url, addr), "proofs.bdns.")
            assert lying.tampered > 0, f"{mutate.__name__} did not change any reply"
            assert r.rcode() == dns.rcode.SERVFAIL, (mutate.__name__, r.to_text())
            assert not r.answer, mutate.__name__


async def test_code_hash_pin(chain):
    who = chain.account()
    node, _ = chain.buy(who, "pinned")
    chain.set_rrset(who, node, A, _ip("192.0.2.9"))
    code_hash = Web3.keccak(chain.w3.eth.get_code(chain.reg.address)).hex()
    ok = await _ask_via(_registry(chain.url, chain.reg.address, expected_code_hash=code_hash), "pinned.bdns.")
    assert ok.answer[0][0].address == "192.0.2.9"
    bad = await _ask_via(_registry(chain.url, chain.reg.address, expected_code_hash="0x" + "00" * 32), "pinned.bdns.")
    assert bad.rcode() == dns.rcode.SERVFAIL


async def test_header_quorum_detects_a_lying_provider(chain):
    """A provider that serves a self-consistent but fabricated header is what single-RPC proof
    checking cannot catch (G-01). With a quorum, it is outvoted or detected."""
    who = chain.account()
    node, _ = chain.buy(who, "quorum")
    chain.set_rrset(who, node, A, _ip("192.0.2.8"))
    addr = chain.reg.address
    async with TamperingRpc(chain.url, _forge_state_root) as liar, \
            TamperingRpc(chain.url, lambda m, r: r) as honest2:
        r = await _ask_via(_registry([chain.url, liar.url], addr, quorum=2), "quorum.bdns.")
        assert r.rcode() == dns.rcode.SERVFAIL  # 1 of 2 disagrees: detected
        r = await _ask_via(_registry([chain.url, honest2.url, liar.url], addr, quorum=2), "quorum.bdns.")
        assert r.answer[0][0].address == "192.0.2.8"  # honest 2-of-3 majority
        # listed FIRST, the liar is still outvoted by the honest majority (it is never believed,
        # and it cannot take the service down either)
        registry = _registry([liar.url, chain.url, honest2.url], addr, quorum=2)
        r = await _ask_via(registry, "quorum.bdns.")
        assert r.answer[0][0].address == "192.0.2.8"
        assert registry.metrics.value("bdns_header_disagreements_total") >= 1
        assert liar.tampered > 0


async def test_provider_failover_for_headers_and_proofs(chain):
    who = chain.account()
    node, _ = chain.buy(who, "failover")
    chain.set_rrset(who, node, A, _ip("192.0.2.7"))
    addr = chain.reg.address
    dead = f"http://127.0.0.1:{_free_port()}"
    # the first provider is down: the second serves headers and proofs
    r = await _ask_via(RpcRegistry([dead, chain.url], addr, "bdns", timeout=1, header_max_age=0), "failover.bdns.")
    assert r.answer[0][0].address == "192.0.2.7"
    # the first provider returns proofs that do not verify: it is skipped, counted, and the
    # answer still comes from a provider whose proof does verify
    forge = lambda m, res: _forge_storage_hash(m, res)  # noqa: E731
    async with TamperingRpc(chain.url, forge) as bad:
        registry = _registry([bad.url, chain.url], addr)
        r = await _ask_via(registry, "failover.bdns.")
        assert r.answer[0][0].address == "192.0.2.7"
        assert registry.metrics.value("bdns_provider_bad_proofs_total") >= 1 and bad.tampered > 0
        # alone, the same provider still fails closed
        r = await _ask_via(_registry(bad.url, addr), "failover.bdns.")
        assert r.rcode() == dns.rcode.SERVFAIL


async def test_reorg_is_detected_and_cached_answers_are_dropped(chain):
    """A record change lands in a block that is then reorganised away. Without detection the
    resolver would keep serving the abandoned value for the whole TTL (and as a stale answer
    during an outage)."""
    from bdns_resolver import invalidation

    who = chain.account()
    node, _ = chain.buy(who, "reorgtest")
    chain.set_rrset(who, node, A, _ip("192.0.2.50"))
    registry = RpcRegistry(chain.url, chain.reg.address, "bdns", header_max_age=0)
    cache = TTLCache(300, 5)
    resolver = Resolver(registry, cache, "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    try:
        snapshot = chain.w3.provider.make_request("evm_snapshot", [])["result"]
        chain.set_rrset(who, node, A, _ip("192.0.2.51"))  # the block that will be abandoned
        await invalidation.poll_once(registry, cache, first=True)
        r = await _ask(port, "reorgtest.bdns.")
        assert r.answer[0][0].address == "192.0.2.51" and len(cache) == 1  # cached for 300 s

        assert chain.w3.provider.make_request("evm_revert", [snapshot])["result"] is True
        chain.w3.provider.make_request("evm_mine", [])  # a different block at the same height
        assert await invalidation.poll_once(registry, cache) == 1
        assert registry.metrics.value("bdns_reorgs_total") == 1
        r = await _ask(port, "reorgtest.bdns.")
        assert r.answer[0][0].address == "192.0.2.50", "the abandoned block's value must be gone"
    finally:
        transport.close()
        await registry.close()


# ------------------------------------------------- event-driven invalidation


async def test_onchain_update_invalidates_cache_within_2s(chain):
    from bdns_resolver import invalidation

    who = chain.account()
    node, _ = chain.buy(who, "livecache")
    chain.set_rrset(who, node, A, _ip("192.0.2.80"))
    registry = RpcRegistry(chain.url, chain.reg.address, "bdns")
    cache = TTLCache(300, 5)  # a 300 s TTL: only an event can make the change visible fast
    resolver = Resolver(registry, cache, "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    poller = asyncio.create_task(invalidation.run(registry, cache, interval=1.0))
    try:
        await asyncio.sleep(0.2)  # poller's first pass records the head block
        r = await _ask(port, "livecache.bdns.")
        assert r.answer[0][0].address == "192.0.2.80" and r.answer[0].ttl > 2
        chain.set_rrset(who, node, A, _ip("192.0.2.81"))
        start = time.monotonic()
        while True:
            r = await _ask(port, "livecache.bdns.")
            if r.answer and r.answer[0][0].address == "192.0.2.81":
                break
            assert time.monotonic() - start < 2.0, "update not visible within 2 s"
            await asyncio.sleep(0.05)
    finally:
        poller.cancel()
        transport.close()
        await registry.close()


# ----------------------------------------------------------------- the real CLI


async def test_cli_serves_udp_tcp_doh_dnssec_and_metrics(chain, tmp_path):
    """Runs the real CLI entry point (bdns_resolver.__main__.serve) in-process."""
    from bdns_resolver.__main__ import parse_args, serve
    from bdns_resolver.signer import ZoneSigner

    who = chain.account()
    node, _ = chain.buy(who, "clitest")
    chain.set_rrset(who, node, A, _ip("192.0.2.88"))
    key = tmp_path / "zone.pem"
    ZoneSigner.generate_pem(key)
    udp_port, doh_port, metrics_port = _free_port(), _free_port(), _free_port()
    args = parse_args([
        "--rpc-url", chain.url, "--registry", chain.reg.address,
        "--udp-port", str(udp_port), "--doh-port", str(doh_port),
        "--metrics-port", str(metrics_port), "--dnssec-key", str(key),
    ])
    task = asyncio.create_task(serve(args))
    try:
        for _ in range(100):
            await asyncio.sleep(0.05)
            try:
                r = await _ask(udp_port, "clitest.bdns.")
                break
            except Exception:  # server still starting
                continue
        assert r.answer[0][0].address == "192.0.2.88"

        tcp = await dns.asyncquery.tcp(dns.message.make_query("clitest.bdns.", "A"), "127.0.0.1",
                                       port=udp_port, timeout=5)
        assert tcp.answer[0][0].address == "192.0.2.88"

        # DNSSEC: the zone key served by the resolver validates its own signed answer
        keys = (await _ask(udp_port, "bdns.", "DNSKEY", want_dnssec=True)).answer
        dnskey = next(rs for rs in keys if rs.rdtype == dns.rdatatype.DNSKEY)
        signed = await _ask(udp_port, "clitest.bdns.", want_dnssec=True)
        a = next(rs for rs in signed.answer if rs.rdtype == dns.rdatatype.A)
        sig = next(rs for rs in signed.answer if rs.rdtype == dns.rdatatype.RRSIG)
        dns.dnssec.validate(a, sig, {dns.name.from_text("bdns."): dnskey})

        wire = dns.message.make_query("clitest.bdns.", "A", id=0).to_wire()
        param = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
        async with aiohttp.ClientSession() as s:
            async with s.get(f"http://127.0.0.1:{doh_port}/dns-query", params={"dns": param}) as resp:
                assert resp.status == 200
                assert dns.message.from_wire(await resp.read()).answer[0][0].address == "192.0.2.88"
            for _ in range(150):  # the poller marks the resolver healthy after its first pass
                async with s.get(f"http://127.0.0.1:{metrics_port}/healthz") as h:
                    if h.status == 200 and "head block" in await h.text():
                        break
                await asyncio.sleep(0.1)
            assert h.status == 200
            async with s.get(f"http://127.0.0.1:{metrics_port}/metrics") as m:
                text = await m.text()
            assert 'bdns_queries_total{rcode="NOERROR",transport="udp"}' in text
            assert "bdns_rpc_latency_seconds_bucket" in text
        assert (await _ask(udp_port, "example.org.")).rcode() == dns.rcode.REFUSED  # no upstream
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
