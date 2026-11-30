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
from bdns_resolver.registry import Web3Registry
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
    resolver = Resolver(Web3Registry(url, address), TTLCache(max_ttl, 0), "bdns")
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
        Web3Registry(f"http://127.0.0.1:{_free_port()}", chain[1].address, timeout=0.5),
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
