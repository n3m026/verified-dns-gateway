"""TTL cache whose positive entries can never outlive the on-chain lease."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from .registry import Lookup, name_hash

#: RFC 8767: how long past its fresh TTL a positive answer may be served while the chain RPC
#: is unreachable (never past the lease end). The RFC suggests 1-3 days.
MAX_STALE = 24 * 3600
#: RFC 8767 section 4: TTL to put on a stale answer.
STALE_TTL = 30


@dataclass
class _Entry:
    lookup: Lookup
    valid_until: float  # fresh until (local clock)
    stale_until: float  # kept as an outage fallback until (local clock); == valid_until if negative


class TTLCache:
    """
    Positive entries are fresh for min(max_ttl, expiresAt - chain_now) seconds; negative
    entries (unregistered/expired) for negative_ttl. `get` never returns an entry at or after
    its fresh deadline, so an expired lease is never served as fresh.

    `invalidate_hash` drops an entry immediately (on-chain events), including its stale copy.
    `get_stale` (RFC 8767) is only for RPC outages and only for positive entries still inside
    their lease.
    """

    def __init__(
        self,
        max_ttl: int,
        negative_ttl: int,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_ttl < 0 or negative_ttl < 0 or max_entries < 1:
            raise ValueError("TTLs must be >= 0 and max_entries >= 1")
        self.max_ttl = max_ttl
        self.negative_ttl = negative_ttl
        self.max_entries = max_entries
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._by_hash: dict[bytes, str] = {}
        #: Highest block the event poller has scanned. A lookup read at an older block may
        #: predate an invalidation the poller already applied, so it is served but not cached.
        self.min_block = 0

    def ttl_for(self, lookup: Lookup) -> int:
        return min(self.max_ttl, lookup.remaining) if lookup.active else self.negative_ttl

    def get(self, name: str) -> tuple[Lookup, int] | None:
        """Return (lookup, seconds_left) while fresh, else None."""
        entry = self._entries.get(name)
        if entry is None:
            return None
        now = self._clock()
        if now >= entry.stale_until:
            self._drop(name)
            return None
        left = entry.valid_until - now
        if left <= 0:
            return None  # kept only as a stale fallback
        return entry.lookup, int(left)

    def get_stale(self, name: str) -> tuple[Lookup, int] | None:
        """RFC 8767 fallback during an RPC outage: a positive entry past its fresh TTL but
        still inside its lease (and within MAX_STALE). Returns (lookup, ttl <= STALE_TTL)."""
        entry = self._entries.get(name)
        if entry is None or not entry.lookup.active:
            return None
        left = int(entry.stale_until - self._clock())
        if left <= 0:
            return None
        return entry.lookup, min(STALE_TTL, left)

    def put(self, name: str, lookup: Lookup) -> int:
        """Cache `lookup`; returns the TTL (seconds) clients may cache the answer for."""
        ttl = self.ttl_for(lookup)
        if ttl <= 0 or lookup.block < self.min_block:
            self._drop(name)
            return 0  # also tell clients not to cache a possibly superseded read
        if name not in self._entries and len(self._entries) >= self.max_entries:
            # shortcut: FIFO eviction, not LRU; fine for a bounded local resolver.
            self._drop(next(iter(self._entries)))
        now = self._clock()
        stale_until = now + min(lookup.remaining, ttl + MAX_STALE) if lookup.active else now + ttl
        self._entries[name] = _Entry(lookup, now + ttl, stale_until)
        self._by_hash[name_hash(name)] = name
        return ttl

    def invalidate_hash(self, nh: bytes) -> bool:
        """Drop the entry for the name with keccak256 hash `nh` (from an event topic)."""
        name = self._by_hash.get(nh)
        if name is None:
            return False
        self._drop(name)
        return True

    def evict_before(self, block: int) -> int:
        """Drop entries read at a block older than `block`; returns how many."""
        old = [n for n, e in self._entries.items() if e.lookup.block < block]
        for n in old:
            self._drop(n)
        return len(old)

    def _drop(self, name: str) -> None:
        if self._entries.pop(name, None) is not None:
            self._by_hash.pop(name_hash(name), None)

    def __len__(self) -> int:
        return len(self._entries)
