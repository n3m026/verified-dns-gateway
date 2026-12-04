#!/usr/bin/env python3
"""Benchmarks for docs/RESEARCH_PAPER.md section 6.4 (experiments E1, E2, E3, E4).

Starts a local Anvil, deploys the v3 contracts from the forge artifacts, seeds N names with A
records through the real registrar, runs the resolver in-process and measures:

  E1  latency of a verified miss (header + 2-3 eth_getProof rounds + MPT verification) vs a
      trusted eth_call of the same record, and cache-hit throughput over UDP
  E1b CPU cost of verify_storage alone, and proof bytes per lookup
  E3  change-to-visibility latency after setRRset (event poller, 1 s interval, 300 s TTL)
  E4  RPC calls caused by (a) 200 concurrent identical misses (single-flight) and
      (b) a random-subdomain flood over TCP with and without the per-client limiter

Results go to bench/results/results.json and are summarised on stdout. These are LOCAL
numbers (Anvil, tiny state trie, loopback): they bound the resolver's own overhead, not the
latency of a public network (see the paper's threats to validity).

    pip install -e "resolver[dev]"   # web3 is a dev dependency
    python bench/run_bench.py [--names 200]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import random
import shutil
import socket
import statistics
import string
import struct
import subprocess  # nosec B404 - launches local anvil/forge only
import sys
import time
from pathlib import Path

import dns.asyncquery
import dns.message
import dns.rcode
from web3 import Web3

from bdns_resolver import invalidation
from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver
from bdns_resolver.metrics import Metrics
from bdns_resolver.proof import verify_storage
from bdns_resolver.registry import RpcRegistry, name_slots, node_of
from bdns_resolver.rrl import ResponseRateLimiter
from bdns_resolver.tcp import start_tcp
from bdns_resolver.udp import start_udp

ROOT = Path(__file__).resolve().parents[1]
ANVIL = os.environ.get("ANVIL_BIN") or shutil.which("anvil")
FORGE = os.environ.get("FORGE_BIN") or shutil.which("forge")
YEAR = 365 * 86400


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def summary(ms: list[float]) -> dict:
    return {"n": len(ms), "p50_ms": round(pct(ms, 50), 3), "p90_ms": round(pct(ms, 90), 3),
            "p99_ms": round(pct(ms, 99), 3), "mean_ms": round(statistics.fmean(ms), 3)}


# ------------------------------------------------------------------ chain setup


def start_chain(n_accounts: int):
    subprocess.run([FORGE, "build", "--skip", "test", "--skip", "script"], cwd=ROOT, check=True,
                   capture_output=True)  # nosec B603
    port = free_port()
    proc = subprocess.Popen([ANVIL, "--port", str(port), "--silent", "--accounts", str(n_accounts)],  # nosec B603
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    w3 = Web3(Web3.HTTPProvider(url))
    for _ in range(100):
        if w3.is_connected():
            break
        time.sleep(0.1)
    return proc, url, w3


def deploy(w3: Web3):
    art = {n: json.loads((ROOT / f"out/{n}.sol/{n}.json").read_text()) for n in ("BdnsRegistry", "BdnsRegistrar")}
    admin = w3.eth.accounts[0]

    def new(name, *args):
        c = w3.eth.contract(abi=art[name]["abi"], bytecode=art[name]["bytecode"]["object"])
        rcpt = w3.eth.wait_for_transaction_receipt(c.constructor(*args).transact({"from": admin}))
        return w3.eth.contract(address=rcpt.contractAddress, abi=art[name]["abi"])

    reg = new("BdnsRegistry", "bdns", admin, admin)
    rar = new("BdnsRegistrar", reg.address, admin, [10**17, 10**16, 10**15], 10**20)
    w3.eth.wait_for_transaction_receipt(reg.functions.setRegistrar(rar.address).transact({"from": admin}))
    return reg, rar


def seed(w3: Web3, reg, rar, n: int) -> list[str]:
    """n names, 5 per account (the registrar's rate limit), each with one A record."""
    labels = [f"name{i:05d}" for i in range(n)]
    owners = [w3.eth.accounts[1 + i // 5] for i in range(n)]
    for label, who in zip(labels, owners):
        rar.functions.commit(rar.functions.makeCommitment(label, who, b"\x01" * 32).call()).transact({"from": who})
    w3.provider.make_request("evm_increaseTime", [61])
    w3.provider.make_request("evm_mine", [])
    price = rar.functions.rentPrice(labels[0], YEAR).call()
    for label, who in zip(labels, owners):
        rar.functions.register(label, YEAR, b"\x01" * 32).transact({"from": who, "value": price})
    for i, (label, who) in enumerate(zip(labels, owners)):
        rd = bytes([0, 4, 198, 51, 100 + (i // 256) % 100, i % 256])  # framed A 198.51.x.y
        reg.functions.setRRset(node_of(f"{label}.bdns"), 1, rd).transact({"from": who})
    w3.eth.wait_for_transaction_receipt(w3.eth.get_block("latest")["transactions"][-1])
    return [f"{label}.bdns" for label in labels]


# --------------------------------------------------------------------- experiments


async def e1_miss_vs_eth_call(url: str, reg, names: list[str]) -> dict:
    """Verified lookup (no cache) vs a trusted eth_call of the same RRset."""
    registry = RpcRegistry(url, reg.address, "bdns", header_max_age=0)
    sizes: list[int] = []
    real_rpc = registry.clients[0].rpc

    async def counting_rpc(method, params):
        result = await real_rpc(method, params)
        if method == "eth_getProof":
            sizes.append(len(json.dumps(result)))
        return result

    registry.clients[0].rpc = counting_rpc  # type: ignore[method-assign]
    verified, trusted = [], []
    for name in names:
        t = time.perf_counter()
        look = await registry.lookup(name, 1)
        verified.append((time.perf_counter() - t) * 1000)
        assert look.exists and look.rrsets[1]
    for name in names:
        data = reg.functions.rrset(node_of(name), 1)._encode_transaction_data()
        t = time.perf_counter()
        await real_rpc("eth_call", [{"to": reg.address, "data": data}, "latest"])
        trusted.append((time.perf_counter() - t) * 1000)
    per_lookup = len(sizes) / len(names)
    await registry.close()
    return {
        "verified_lookup": summary(verified),
        "trusted_eth_call": summary(trusted),
        "eth_getProof_calls_per_lookup": round(per_lookup, 2),
        "proof_json_bytes_per_lookup": round(sum(sizes) / len(names)),
    }


async def e1b_verify_cpu(url: str, reg, name: str) -> dict:
    """CPU time of verify_storage alone on a real proof (no network)."""
    registry = RpcRegistry(url, reg.address, "bdns")
    header = await registry.headers.get()
    slots = list(name_slots(node_of(name)))
    resp = await registry.clients[0].rpc(
        "eth_getProof", [reg.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots], hex(header.number)])
    addr = bytes.fromhex(reg.address[2:])
    n = 2000
    t = time.perf_counter()
    for _ in range(n):
        verify_storage(header.state_root, addr, slots, resp)
    per = (time.perf_counter() - t) / n * 1e6
    await registry.close()
    return {"verify_storage_us_per_call_3_slots": round(per, 1),
            "account_proof_nodes": len(resp["accountProof"]),
            "storage_proof_nodes": [len(p["proof"]) for p in resp["storageProof"]]}


async def e1c_cache_hit_udp(url: str, reg, name: str, queries: int = 5000, concurrency: int = 50) -> dict:
    registry = RpcRegistry(url, reg.address, "bdns")
    res = Resolver(registry, TTLCache(300, 5), "bdns")
    transport, _ = await start_udp(res, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    q = dns.message.make_query(f"{name}.", "A")
    await dns.asyncquery.udp(q, "127.0.0.1", port=port, timeout=3)  # warm the cache
    lat: list[float] = []
    sem = asyncio.Semaphore(concurrency)

    async def one():
        async with sem:
            t = time.perf_counter()
            r = await dns.asyncquery.udp(q, "127.0.0.1", port=port, timeout=3)
            lat.append((time.perf_counter() - t) * 1000)
            assert r.answer

    t0 = time.perf_counter()
    await asyncio.gather(*(one() for _ in range(queries)))
    wall = time.perf_counter() - t0
    transport.close()
    await registry.close()
    return {"queries": queries, "concurrency": concurrency, "qps": round(queries / wall),
            "latency": summary(lat), "note": "client and server in one Python process on loopback"}


async def e3_freshness(w3: Web3, url: str, reg, names: list[str], updates: int = 30) -> dict:
    registry = RpcRegistry(url, reg.address, "bdns")
    cache = TTLCache(300, 5)
    res = Resolver(registry, cache, "bdns")
    transport, _ = await start_udp(res, "127.0.0.1", 0)
    port = transport.get_extra_info("sockname")[1]
    poller = asyncio.create_task(invalidation.run(registry, cache, interval=1.0))
    await asyncio.sleep(0.3)
    lat: list[float] = []
    try:
        for i, name in enumerate(names[:updates]):
            q = dns.message.make_query(f"{name}.", "A")
            await dns.asyncquery.udp(q, "127.0.0.1", port=port, timeout=3)  # cache it (300 s TTL)
            owner = reg.functions.ownerOf(int.from_bytes(node_of(name), "big")).call()
            new_ip = f"203.0.113.{i + 1}"
            rd = bytes([0, 4]) + socket.inet_aton(new_ip)
            tx = reg.functions.setRRset(node_of(name), 1, rd).transact({"from": owner})
            w3.eth.wait_for_transaction_receipt(tx)
            t = time.perf_counter()
            while True:
                r = await dns.asyncquery.udp(q, "127.0.0.1", port=port, timeout=3)
                if r.answer and r.answer[0][0].address == new_ip:
                    break
                if time.perf_counter() - t > 10:
                    raise RuntimeError("change not visible in 10 s")
                await asyncio.sleep(0.01)
            lat.append((time.perf_counter() - t) * 1000)
    finally:
        poller.cancel()
        transport.close()
        await registry.close()
    return {"updates": updates, "poll_interval_s": 1.0, "ttl_s": 300,
            "change_to_visible": summary(lat), "max_ms": round(max(lat), 1)}


async def e4_abuse(url: str, reg, name: str) -> dict:
    # (a) single-flight: 200 concurrent identical misses
    metrics = Metrics()
    registry = RpcRegistry(url, reg.address, "bdns", header_max_age=0, metrics=metrics)
    res = Resolver(registry, TTLCache(30, 5), "bdns", metrics=metrics)
    wire = dns.message.make_query(f"{name}.", "A").to_wire()
    await asyncio.gather(*(res.handle(wire, udp=False) for _ in range(200)))
    rpc_calls = sum(v for (n, _), v in _hist_counts(metrics).items() if n == "bdns_rpc_latency_seconds")
    await registry.close()
    singleflight = {"concurrent_identical_misses": 200, "rpc_calls": int(rpc_calls),
                    "shared": int(metrics.value("bdns_singleflight_shared_total"))}

    # baseline, measured: the same 200 concurrent lookups straight on the registry client, i.e.
    # without the resolver's single-flight (default header reuse, as in production)
    m0 = Metrics()
    plain = RpcRegistry(url, reg.address, "bdns", metrics=m0)
    await asyncio.gather(*(plain.lookup(name, 1) for _ in range(200)))
    baseline_calls = sum(v for (n, _), v in _hist_counts(m0).items() if n == "bdns_rpc_latency_seconds")
    await plain.close()
    singleflight["rpc_calls_without_singleflight"] = int(baseline_calls)

    # (b) random-subdomain flood over TCP: 1000 unique non-existent names from one client
    async def flood(limiter) -> dict:
        m = Metrics()
        reg_ = RpcRegistry(url, reg.address, "bdns", header_max_age=1.0, metrics=m)
        r = Resolver(reg_, TTLCache(30, 5), "bdns", metrics=m)
        srv = await start_tcp(r, "127.0.0.1", 0, limiter=limiter)
        port = srv.sockets[0].getsockname()[1]
        answered = 0
        t0 = time.perf_counter()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            for i in range(1000):
                label = "".join(random.choices(string.ascii_lowercase, k=12))  # nosec B311 - load generator
                q = dns.message.make_query(f"{label}.bdns.", "A", id=i % 65535).to_wire()
                writer.write(struct.pack(">H", len(q)) + q)
                await writer.drain()
                hdr = await asyncio.wait_for(reader.readexactly(2), 5)
                await reader.readexactly(struct.unpack(">H", hdr)[0])
                answered += 1
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
            pass  # the limiter closed the connection
        finally:
            writer.close()
            srv.close()
        wall = time.perf_counter() - t0
        calls = sum(v for (n, _), v in _hist_counts(m).items() if n == "bdns_rpc_latency_seconds")
        await reg_.close()
        return {"queries_sent_until_cut_off": answered, "rpc_calls": int(calls),
                "rpc_calls_per_answered_query": round(calls / max(answered, 1), 2), "wall_s": round(wall, 2)}

    return {
        "singleflight": singleflight,
        "random_subdomain_flood_no_limit": await flood(None),
        "random_subdomain_flood_with_limit_50qps_burst100": await flood(ResponseRateLimiter(rate=50, burst=100, slip=0)),
    }


def _hist_counts(m: Metrics) -> dict:
    out = {}
    for name, series in m.hists.items():
        for labels, h in series.items():
            out[(name, labels)] = h[-1]
    return out


async def main_async(args) -> dict:
    proc, url, w3 = start_chain(n_accounts=2 + args.names // 5)
    try:
        reg, rar = deploy(w3)
        t = time.perf_counter()
        names = seed(w3, reg, rar, args.names)
        seeded = time.perf_counter() - t
        experiments = {
            "E1_miss_vs_eth_call": lambda: e1_miss_vs_eth_call(url, reg, names),
            "E1b_verify_cpu": lambda: e1b_verify_cpu(url, reg, names[0]),
            "E1c_cache_hit_udp": lambda: e1c_cache_hit_udp(url, reg, names[0]),
            "E3_freshness": lambda: e3_freshness(w3, url, reg, names),
            "E4_abuse": lambda: e4_abuse(url, reg, names[1]),
        }
        out = {
            "environment": {
                "platform": platform.platform(), "python": sys.version.split()[0],
                "cpu_count": os.cpu_count(), "chain": "anvil (automine, local)", "names": len(names),
                "seed_seconds": round(seeded, 1),
            },
        }
        for key, run in experiments.items():
            if args.only in (None, key):
                out[key] = await run()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--names", type=int, default=200)
    p.add_argument("--out", default=str(ROOT / "bench/results/results.json"))
    p.add_argument("--only", help="run one experiment (e.g. E4_abuse) and merge it into --out")
    args = p.parse_args()
    if not (ANVIL and FORGE):
        raise SystemExit("anvil and forge must be on PATH (or ANVIL_BIN / FORGE_BIN)")
    random.seed(1)
    out = asyncio.run(main_async(args))
    if args.only and Path(args.out).exists():  # keep the other experiments' recorded results
        previous = json.loads(Path(args.out).read_text())
        out = {**previous, args.only: out[args.only]}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
