"""End-to-end against a real Anvil chain and the real SecureDNSRegistry bytecode.

Needs `anvil` and `forge` on PATH (or ANVIL_BIN / FORGE_BIN). Skipped when missing, unless
REQUIRE_ANVIL=1 (set in CI), which turns a missing toolchain into a failure.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess  # nosec B404 - test harness launches local anvil/forge only
import time
from pathlib import Path

import dns.asyncquery
import dns.message
import dns.rcode
import pytest
from web3 import Web3

from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver
from bdns_resolver.registry import RpcRegistry
from bdns_resolver.udp import start_udp

REPO = Path(__file__).resolve().parents[2]
ANVIL = os.environ.get("ANVIL_BIN") or shutil.which("anvil")
FORGE = os.environ.get("FORGE_BIN") or shutil.which("forge")
DEPOSIT = Web3.to_wei(0.01, "ether")
LEASE = 3600  # MIN_LEASE

if not (ANVIL and FORGE):
    if os.environ.get("REQUIRE_ANVIL") == "1":
        raise RuntimeError("REQUIRE_ANVIL=1 but anvil/forge not found")
    pytest.skip("anvil/forge not installed", allow_module_level=True)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def chain():
    subprocess.run([FORGE, "build", "--skip", "test", "--skip", "script"], cwd=REPO, check=True,
                   capture_output=True)  # nosec B603 - fixed argv, no shell
    art = json.loads((REPO / "out/SecureDNSRegistry.sol/SecureDNSRegistry.json").read_text())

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

    admin, alice = w3.eth.accounts[0], w3.eth.accounts[1]
    factory = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]["object"])
    tx = factory.constructor(admin, DEPOSIT).transact({"from": admin})
    reg = w3.eth.contract(address=w3.eth.wait_for_transaction_receipt(tx).contractAddress,
                          abi=art["abi"])
    yield w3, reg, alice, url
    proc.terminate()
    proc.wait(timeout=10)


def _mine_at(w3: Web3, ts: int) -> None:
    w3.provider.make_request("evm_setNextBlockTimestamp", [ts])
    w3.provider.make_request("evm_mine", [])


def _register(w3: Web3, reg, who: str, name: str, record: str) -> int:
    salt = Web3.keccak(text=f"salt-{name}")
    reg.functions.commit(reg.functions.makeCommitment(name, who, salt).call()).transact(
        {"from": who}
    )
    _mine_at(w3, w3.eth.get_block("latest")["timestamp"] + 60)
    tx = reg.functions.register(name, record, LEASE, salt).transact({"from": who, "value": DEPOSIT})
    w3.eth.wait_for_transaction_receipt(tx)
    return reg.functions.getDomain(Web3.keccak(text=name)).call()[1]  # expiresAt


async def _ask(port: int, name: str, rdtype: str = "A") -> dns.message.Message:
    return await dns.asyncquery.udp(
        dns.message.make_query(name, rdtype), "127.0.0.1", port=port, timeout=3
    )


async def _serve(url: str, address: str, max_ttl: int):
    resolver = Resolver(RpcRegistry(url, address), TTLCache(max_ttl, 0), "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    return transport, transport.get_extra_info("sockname")[1]


async def test_resolves_live_registration_and_expiry_boundary(chain):
    w3, reg, alice, url = chain
    expires_at = _register(w3, reg, alice, "example.bdns", "192.0.2.77")
    transport, port = await _serve(url, reg.address, max_ttl=0)  # no cache: pure chain logic
    try:
        r = await _ask(port, "example.bdns.")
        assert r.rcode() == dns.rcode.NOERROR
        assert r.answer[0][0].address == "192.0.2.77"

        _mine_at(w3, expires_at)  # last active second (block.timestamp == expiresAt)
        r = await _ask(port, "example.bdns.")
        assert r.rcode() == dns.rcode.NOERROR and r.answer[0].ttl == 0

        _mine_at(w3, expires_at + 1)  # first expired second
        r = await _ask(port, "example.bdns.")
        assert r.rcode() == dns.rcode.NXDOMAIN

        r = await _ask(port, "never-registered.bdns.")
        assert r.rcode() == dns.rcode.NXDOMAIN
    finally:
        transport.close()


async def test_answer_ttl_tracks_chain_lease(chain):
    w3, reg, alice, url = chain
    expires_at = _register(w3, reg, alice, "ttl.bdns", "2001:db8::77")
    _mine_at(w3, expires_at - 20)
    transport, port = await _serve(url, reg.address, max_ttl=300)
    try:
        r = await _ask(port, "ttl.bdns.", "AAAA")
        assert r.answer[0][0].address == "2001:db8::77"
        assert r.answer[0].ttl == 20  # min(max_cache_ttl=300, expiresAt - block.timestamp)
    finally:
        transport.close()


async def test_chain_down_is_servfail(chain):
    resolver = Resolver(
        RpcRegistry(f"http://127.0.0.1:{_free_port()}", chain[1].address, timeout=0.5),
        TTLCache(30, 5), "bdns",
    )
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    try:
        r = await _ask(transport.get_extra_info("sockname")[1], "example.bdns.")
        assert r.rcode() == dns.rcode.SERVFAIL
    finally:
        transport.close()


async def test_cli_serves_udp_and_doh_end_to_end(chain):
    """Runs the real CLI entry point (bdns_resolver.__main__.serve) in-process."""
    import asyncio
    import base64

    import aiohttp

    from bdns_resolver.__main__ import parse_args, serve

    w3, reg, alice, url = chain
    _register(w3, reg, alice, "cli.bdns", "192.0.2.88")
    udp_port, doh_port = _free_port(), _free_port()
    args = parse_args([
        "--rpc-url", url, "--registry", reg.address,
        "--udp-port", str(udp_port), "--doh-port", str(doh_port),
    ])
    task = asyncio.create_task(serve(args))
    try:
        for _ in range(50):
            await asyncio.sleep(0.05)
            try:
                r = await _ask(udp_port, "cli.bdns.")
                break
            except Exception:  # server still starting
                continue
        assert r.answer[0][0].address == "192.0.2.88"

        wire = dns.message.make_query("cli.bdns.", "A", id=0).to_wire()
        param = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
        async with aiohttp.ClientSession() as s:
            async with s.get(f"http://127.0.0.1:{doh_port}/dns-query", params={"dns": param}) as resp:
                assert resp.status == 200
                assert dns.message.from_wire(await resp.read()).answer[0][0].address == "192.0.2.88"
        assert (await _ask(udp_port, "example.org.")).rcode() == dns.rcode.REFUSED  # no upstream
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


# ----------------------------------------------------- tampered RPC responses


class TamperingRpc:
    """JSON-RPC proxy in front of Anvil that rewrites selected results (a lying RPC node)."""

    def __init__(self, upstream: str, mutate) -> None:
        self.upstream, self.mutate = upstream, mutate

    async def __aenter__(self) -> str:
        from aiohttp import ClientSession, web

        async def handle(request: web.Request) -> web.Response:
            body = await request.json()
            async with ClientSession() as s, s.post(self.upstream, json=body) as r:
                reply = await r.json()
            if "result" in reply:
                reply["result"] = self.mutate(body["method"], reply["result"])
            return web.json_response(reply)

        app = web.Application()
        app.router.add_post("/", handle)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # noqa: SLF001
        return f"http://127.0.0.1:{port}"

    async def __aexit__(self, *exc) -> None:
        await self._runner.cleanup()


REAL_IP, FORGED_IP = "192.0.2.77", "203.0.11.3"  # same length: RLP structure unchanged


def _swap_ip(text: str) -> str:
    return text.replace(REAL_IP.encode().hex(), FORGED_IP.encode().hex())


def _forge_value(method, result):
    if method == "eth_getProof":
        for item in result["storageProof"]:
            item["value"] = _swap_ip(item["value"])
    return result


def _forge_value_and_proof_nodes(method, result):
    if method == "eth_getProof":
        for item in result["storageProof"]:
            item["value"] = _swap_ip(item["value"])
            item["proof"] = [_swap_ip(n) for n in item["proof"]]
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
    if method == "eth_getBlockByNumber":
        result["stateRoot"] = "0x" + "22" * 32
    return result


async def _ask_via(url: str, address: str, name: str) -> dns.message.Message:
    resolver = Resolver(RpcRegistry(url, address), TTLCache(0, 0), "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    try:
        return await _ask(transport.get_extra_info("sockname")[1], name)
    finally:
        transport.close()


async def test_forged_rpc_responses_always_servfail(chain):
    w3, reg, _alice, url = chain
    _register(w3, reg, w3.eth.accounts[2], "proof.bdns", REAL_IP)

    async with TamperingRpc(url, lambda m, r: r) as honest:  # control: proxy, no tampering
        r = await _ask_via(honest, reg.address, "proof.bdns.")
        assert r.answer[0][0].address == REAL_IP

    for mutate in (
        _forge_value,
        _forge_value_and_proof_nodes,
        _forge_storage_hash,
        _drop_account_proof,
        _forge_state_root,
    ):
        async with TamperingRpc(url, mutate) as lying:
            r = await _ask_via(lying, reg.address, "proof.bdns.")
            assert r.rcode() == dns.rcode.SERVFAIL, mutate.__name__
            assert not r.answer, mutate.__name__


# ------------------------------------------------- event-driven invalidation


async def test_onchain_update_invalidates_cache_within_2s(chain):
    import asyncio

    from bdns_resolver import invalidation

    w3, reg, _alice, url = chain
    owner = w3.eth.accounts[3]
    _register(w3, reg, owner, "live.bdns", "192.0.2.80")
    registry = RpcRegistry(url, reg.address)
    cache = TTLCache(300, 5)  # a 300 s TTL: only an event can make the change visible fast
    resolver = Resolver(registry, cache, "bdns")
    transport, _ = await start_udp(resolver, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    poller = asyncio.create_task(invalidation.run(registry, cache, interval=1.0))
    try:
        await asyncio.sleep(0.2)  # poller's first pass records the head block
        r = await _ask(port, "live.bdns.")
        assert r.answer[0][0].address == "192.0.2.80" and r.answer[0].ttl > 2

        tx = reg.functions.update("live.bdns", "192.0.2.81", LEASE).transact({"from": owner})
        w3.eth.wait_for_transaction_receipt(tx)
        start = time.monotonic()
        while True:
            r = await _ask(port, "live.bdns.")
            if r.answer and r.answer[0][0].address == "192.0.2.81":
                break
            assert time.monotonic() - start < 2.0, "update not visible within 2 s"
            await asyncio.sleep(0.05)
        assert time.monotonic() - start < 2.0
    finally:
        poller.cancel()
        transport.close()
