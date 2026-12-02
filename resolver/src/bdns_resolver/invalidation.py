"""Event-driven cache invalidation: poll the registry's logs and evict changed names."""

from __future__ import annotations

import asyncio
import logging

from eth_hash.auto import keccak

from .cache import TTLCache
from .registry import RpcRegistry

log = logging.getLogger("bdns_resolver.invalidation")

#: Every SecureDNSRegistry event whose first indexed topic is the nameHash of a changed name.
EVENT_SIGNATURES = (
    "DomainRegistered(bytes32,string,address,string,uint64,uint256)",
    "DomainUpdated(bytes32,string,uint64)",
    "DomainTransferred(bytes32,address,address)",
    "DomainReleased(bytes32,address,uint256)",
    "DomainExpired(bytes32,address,uint256)",
)
TOPICS = ["0x" + keccak(sig.encode()).hex() for sig in EVENT_SIGNATURES]
MAX_RANGE = 1000  # blocks per eth_getLogs call when catching up


async def poll_once(registry: RpcRegistry, cache: TTLCache, *, first: bool = False) -> int:
    """Scan new blocks once; returns how many cache entries were evicted. `first=True` only
    records the current head and drops entries read at older blocks.

    Uses `latest`, not `finalized`: an eviction caused by a block that is later reorged away
    only costs one extra (proof-verified) chain read, while waiting for finality would leave
    changed records cached for minutes.
    """
    head = int(await registry.rpc("eth_blockNumber", []), 16)
    if first:
        cache.min_block = head
        return cache.evict_before(head)  # anything read earlier may have missed events
    evicted = 0
    while cache.min_block < head:
        start = cache.min_block + 1
        end = min(head, cache.min_block + MAX_RANGE)
        logs = await registry.rpc(
            "eth_getLogs",
            [{"address": registry.address, "fromBlock": hex(start), "toBlock": hex(end), "topics": [TOPICS]}],
        )
        for entry in logs:
            topics = entry.get("topics", [])
            if len(topics) > 1 and cache.invalidate_hash(bytes.fromhex(topics[1][2:])):
                evicted += 1
        cache.min_block = end
    return evicted


async def run(registry: RpcRegistry, cache: TTLCache, interval: float = 1.0) -> None:
    """Background task. RPC errors are logged and retried; cached entries still expire by TTL."""
    first = True
    while True:
        try:
            evicted = await poll_once(registry, cache, first=first)
            first = False
            if evicted:
                log.info("evicted %d cache entries after on-chain changes", evicted)
        except Exception:
            log.warning("log poll failed; retrying", exc_info=True)
        await asyncio.sleep(interval)
