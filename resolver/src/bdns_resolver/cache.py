"""TTL cache whose positive entries can never outlive the on-chain lease."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from .registry import Lookup


@dataclass
class _Entry:
    lookup: Lookup
    valid_until: float


class TTLCache:
    """
    Positive entries live for min(max_ttl, expiresAt - chain_now) seconds; negative entries
    (unregistered/expired) for negative_ttl. Entries are dropped on the first read at or after
    their deadline, so an expired lease is never served from cache.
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

    def ttl_for(self, lookup: Lookup) -> int:
        return min(self.max_ttl, lookup.remaining) if lookup.active else self.negative_ttl

    def get(self, name: str) -> tuple[Lookup, int] | None:
        """Return (lookup, seconds_left) or None. Expired entries are evicted here."""
        entry = self._entries.get(name)
        if entry is None:
            return None
        left = entry.valid_until - self._clock()
        if left <= 0:
            del self._entries[name]
            return None
        return entry.lookup, int(left)

    def put(self, name: str, lookup: Lookup) -> int:
        """Cache `lookup`; returns the TTL (seconds) clients may cache the answer for."""
        ttl = self.ttl_for(lookup)
        if ttl <= 0:
            self._entries.pop(name, None)
            return 0
        if name not in self._entries and len(self._entries) >= self.max_entries:
            # shortcut: FIFO eviction, not LRU; fine for a bounded local resolver.
            self._entries.pop(next(iter(self._entries)))
        self._entries[name] = _Entry(lookup, self._clock() + ttl)
        return ttl

    def __len__(self) -> int:
        return len(self._entries)
