"""TTL cache whose positive entries can never outlive the on-chain lease."""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from .registry import Lookup, node_of

#: RFC 8767: how long past its fresh TTL a positive answer may be served while the chain RPC
#: is unreachable (never past the lease end). The RFC suggests 1-3 days.
MAX_STALE = 24 * 3600
#: RFC 8767 section 4: TTL to put on a stale answer.
STALE_TTL = 30

Key = tuple[str, int]  # (lowercase name without trailing dot, qtype)


@dataclass
class _Entry:
    lookup: Lookup
    valid_until: float  # fresh until (local clock)
    stale_until: float  # kept as an outage fallback until (local clock); == valid_until if negative


class TTLCache:
    """
    Entries are keyed by (name, qtype). Positive entries (the name's 2LD is live) are fresh for
    min(max_ttl, expiresAt - chain_now) seconds; negative entries (the 2LD is missing or
    expired) for negative_ttl. `get` never returns an entry at or after its fresh deadline, so an
    expired lease is never served as fresh. Eviction is least-recently-used.

    `invalidate_hash` drops every entry for the changed name AND every name below it (a 2LD's
    expiry, NS records or re-registration affect its whole subtree), including stale copies.
    `get_stale` (RFC 8767) is only for RPC outages and only for positive entries still inside
    their lease.
    """

    def __init__(
        self,
        max_ttl: int,
        negative_ttl: int,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
        name_map: Callable[[str], str] | None = None,
    ) -> None:
        if max_ttl < 0 or negative_ttl < 0 or max_entries < 1:
            raise ValueError("TTLs must be >= 0 and max_entries >= 1")
        self.max_ttl = max_ttl
        self.negative_ttl = negative_ttl
        self.max_entries = max_entries
        self._clock = clock
        #: DNS name -> contract name, when they differ (gateway zone); events carry contract nodes
        self._name_map = name_map or (lambda n: n)
        self._entries: OrderedDict[Key, _Entry] = OrderedDict()
        #: node hash -> name, for every cached name and its ancestors (event topics are hashes)
        self._names: dict[bytes, str] = {}
        #: Highest block the event poller has scanned. A lookup read at an older block may
        #: predate an invalidation the poller already applied, so it is served but not cached.
        self.min_block = 0
        #: Hash of that block, so the poller can tell when the chain no longer contains it.
        self.min_block_hash: str | None = None

    def ttl_for(self, lookup: Lookup) -> int:
        return min(self.max_ttl, lookup.remaining) if lookup.zone_live else self.negative_ttl

    def get(self, key: Key) -> tuple[Lookup, int] | None:
        """Return (lookup, seconds_left) while fresh, else None."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        now = self._clock()
        if now >= entry.stale_until:
            self._entries.pop(key, None)
            return None
        left = entry.valid_until - now
        if left <= 0:
            return None  # kept only as a stale fallback
        self._entries.move_to_end(key)
        return entry.lookup, int(left)

    def get_stale(self, key: Key) -> tuple[Lookup, int] | None:
        """RFC 8767 fallback during an RPC outage: a positive entry past its fresh TTL but
        still inside its lease (and within MAX_STALE). Returns (lookup, ttl <= STALE_TTL)."""
        entry = self._entries.get(key)
        if entry is None or not entry.lookup.zone_live:
            return None
        left = int(entry.stale_until - self._clock())
        if left <= 0:
            return None
        return entry.lookup, min(STALE_TTL, left)

    def put(self, key: Key, lookup: Lookup) -> int:
        """Cache `lookup`; returns the TTL (seconds) clients may cache the answer for."""
        ttl = self.ttl_for(lookup)
        if ttl <= 0 or lookup.block < self.min_block:
            self._entries.pop(key, None)
            return 0  # also tell clients not to cache a possibly superseded read
        if key not in self._entries and len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)  # least recently used
        now = self._clock()
        stale_until = now + min(lookup.remaining, ttl + MAX_STALE) if lookup.zone_live else now + ttl
        self._entries[key] = _Entry(lookup, now + ttl, stale_until)
        self._entries.move_to_end(key)
        labels = key[0].split(".")
        for i in range(len(labels) - 1):  # the name and every ancestor below the TLD
            ancestor = ".".join(labels[i:])
            self._names.setdefault(node_of(self._name_map(ancestor)), ancestor)
        return ttl

    def invalidate_hash(self, nh: bytes) -> int:
        """Drop the name with keccak256 hash `nh` (an event topic) and everything below it.
        Returns how many entries were dropped."""
        name = self._names.get(nh)
        if name is None:
            return 0
        suffix = "." + name
        doomed = [k for k in self._entries if k[0] == name or k[0].endswith(suffix)]
        for k in doomed:
            del self._entries[k]
        return len(doomed)

    def clear(self) -> int:
        """Drop everything, stale fallbacks included (after a chain reorganisation, nothing
        read from the abandoned blocks may be served). Returns how many entries were dropped."""
        n = len(self._entries)
        self._entries.clear()
        self._names.clear()
        return n

    def evict_before(self, block: int) -> int:
        """Drop entries read at a block older than `block`; returns how many."""
        old = [k for k, e in self._entries.items() if e.lookup.block < block]
        for k in old:
            del self._entries[k]
        return len(old)

    def __len__(self) -> int:
        return len(self._entries)
