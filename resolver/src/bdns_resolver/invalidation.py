"""Event-driven cache invalidation: poll the registry's logs and evict changed names.

Also detects chain reorganisations. The poller remembers the hash of the last block it scanned;
if the chain no longer contains that block, events on the new branch may have been missed and
cached answers may come from abandoned blocks, so the whole cache is flushed.
"""

from __future__ import annotations

import asyncio
import logging
import time

from eth_hash.auto import keccak

from .cache import TTLCache
from .registry import RpcRegistry

log = logging.getLogger("bdns_resolver.invalidation")

#: Every BdnsRegistry event that can change what a name (or its subtree) resolves to. In each,
#: the first indexed topic is the node. ERC-721 Transfer is deliberately absent: ownership does
#: not change DNS answers.
EVENT_SIGNATURES = (
    "NameRegistered(bytes32,string,address,uint64,uint64)",
    "NameRenewed(bytes32,uint64)",
    "NameReclaimed(bytes32,address)",
    "SubnameSet(bytes32,bytes32,string,address,uint64)",
    "NameRemoved(bytes32)",
    "RRsetChanged(bytes32,uint16,bytes)",
)
TOPICS = ["0x" + keccak(sig.encode()).hex() for sig in EVENT_SIGNATURES]
MAX_RANGE = 1000  # blocks per eth_getLogs call when catching up


async def _reorged(registry: RpcRegistry, cache: TTLCache, head: int, head_block: dict) -> bool:
    """Is the last scanned block (cache.min_block, cache.min_block_hash) still on the chain?"""
    if head < cache.min_block:
        return True  # the chain is shorter than what was already scanned
    known = cache.min_block_hash
    head_hash = head_block.get("hash")
    if known is None or head_hash is None:
        return False  # the provider reports no hashes: nothing to compare
    if head == cache.min_block:
        return head_hash != known
    if head == cache.min_block + 1 and head_block.get("parentHash") is not None:
        return head_block["parentHash"] != known
    old = await registry.rpc("eth_getBlockByNumber", [hex(cache.min_block), False])
    return old is None or old.get("hash") != known


async def poll_once(registry: RpcRegistry, cache: TTLCache, *, first: bool = False) -> int:
    """Scan new blocks once; returns how many cache entries were evicted. `first=True` only
    records the current head and drops entries read at older blocks.

    Scans the same block tag the lookups use. With `latest`, short reorganisations are normal:
    they are detected here and answered with a full cache flush. With `safe` or `finalized`
    they should not happen at all.
    """
    head_block = await registry.rpc("eth_getBlockByNumber", [registry.headers.tag, False])
    head = int(head_block["number"], 16)
    metrics = registry.metrics
    if first:
        cache.min_block, cache.min_block_hash = head, head_block.get("hash")
        evicted = cache.evict_before(head)  # anything read earlier may have missed events
    elif await _reorged(registry, cache, head, head_block):
        evicted = cache.clear()
        log.warning(
            "chain reorganisation at or below block %d: flushed %d cached answers",
            cache.min_block, evicted,
        )
        cache.min_block, cache.min_block_hash = head, head_block.get("hash")
        registry.headers.invalidate()
        metrics.inc("bdns_reorgs_total")
    else:
        evicted = 0
        while cache.min_block < head:
            start = cache.min_block + 1
            end = min(head, cache.min_block + MAX_RANGE)
            logs = await registry.rpc(
                "eth_getLogs",
                [{"address": registry.address, "fromBlock": hex(start), "toBlock": hex(end),
                  "topics": [TOPICS]}],
            )
            for entry in logs:
                topics = entry.get("topics", [])
                if len(topics) > 1:
                    evicted += cache.invalidate_hash(bytes.fromhex(topics[1][2:]))
            cache.min_block = end
            cache.min_block_hash = head_block.get("hash") if end == head else None
        if evicted:
            registry.headers.invalidate()  # next lookup re-reads the header past the change
    metrics.inc("bdns_invalidations_total", evicted)
    metrics.set("bdns_head_block", head)
    metrics.set("bdns_last_poll_timestamp_seconds", time.time())
    metrics.set("bdns_cache_entries", len(cache))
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
