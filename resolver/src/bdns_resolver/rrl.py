"""Response Rate Limiting for UDP (spoofed-source amplification defence).

Token bucket per client network (/24 for IPv4, /56 for IPv6, as in BIND's RRL defaults).
Over the limit, every `slip`-th reply is a header-only TC=1 response (a real client retries
over TCP, which a spoofed source cannot complete) and the rest are dropped. Memory is bounded
by evicting the least recently seen buckets.
"""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict
from collections.abc import Callable
from enum import Enum


class Verdict(str, Enum):
    ALLOW = "allow"
    SLIP = "slip"
    DROP = "drop"


class ResponseRateLimiter:
    def __init__(
        self,
        rate: float = 20.0,  # sustained responses per second per network
        burst: float = 40.0,
        slip: int = 2,
        max_buckets: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate, self.burst, self.slip, self.max_buckets = rate, burst, slip, max_buckets
        self._clock = clock
        # network -> [tokens, last_refill, limited_count]
        self._buckets: OrderedDict[str, list[float]] = OrderedDict()

    @staticmethod
    def key(ip: str) -> str:
        addr = ipaddress.ip_address(ip)
        prefix = 24 if addr.version == 4 else 56
        return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))

    def check(self, ip: str) -> Verdict:
        k = self.key(ip)
        now = self._clock()
        bucket = self._buckets.get(k)
        if bucket is None:
            bucket = [self.burst, now, 0.0]
            self._buckets[k] = bucket
            if len(self._buckets) > self.max_buckets:
                self._buckets.popitem(last=False)
        else:
            self._buckets.move_to_end(k)
            bucket[0] = min(self.burst, bucket[0] + (now - bucket[1]) * self.rate)
            bucket[1] = now
        if bucket[0] >= 1:
            bucket[0] -= 1
            return Verdict.ALLOW
        bucket[2] += 1
        return Verdict.SLIP if self.slip and bucket[2] % self.slip == 0 else Verdict.DROP

    def __len__(self) -> int:
        return len(self._buckets)
