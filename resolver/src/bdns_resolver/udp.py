"""Plain DNS over UDP."""

from __future__ import annotations

import asyncio
import logging

from .core import MalformedQuery, Resolver
from .rrl import ResponseRateLimiter, Verdict

log = logging.getLogger("bdns_resolver.udp")

#: Bound on concurrently processed datagrams; excess is dropped (UDP is lossy anyway)
#: so a flood cannot exhaust memory with pending tasks.
MAX_IN_FLIGHT = 256


class UdpServer(asyncio.DatagramProtocol):
    def __init__(
        self,
        resolver: Resolver,
        max_in_flight: int = MAX_IN_FLIGHT,
        rrl: ResponseRateLimiter | None = None,
    ) -> None:
        self.resolver = resolver
        self.max_in_flight = max_in_flight
        self.rrl = rrl
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.dropped = 0
        self.rate_limited = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        metrics = self.resolver.metrics
        # Rate-limit before resolving: dropped or slipped queries cost no chain reads. A valid
        # DNS server cookie proves the source address is real, so such clients are exempt.
        if self.rrl is not None:
            verdict = self.rrl.check(addr[0])
            if verdict is not Verdict.ALLOW:
                cookies = self.resolver.cookies
                if not (cookies and cookies.check_wire(data, addr[0])):
                    self.rate_limited += 1
                    metrics.inc("bdns_rate_limited_total", transport="udp", action=verdict.value)
                    tc = Resolver.truncated_for(data) if verdict is Verdict.SLIP else None
                    if tc is not None and self.transport is not None:
                        self.transport.sendto(tc, addr)
                    return
        if len(self._tasks) >= self.max_in_flight:
            self.dropped += 1
            metrics.inc("bdns_dropped_total", transport="udp")
            return
        task = asyncio.get_running_loop().create_task(self._answer(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _answer(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            wire: bytes | None = (
                await self.resolver.handle(data, udp=True, client=addr[0], transport="udp")
            ).wire
        except MalformedQuery as exc:
            log.debug("malformed datagram from %s: %s", addr[0], exc)
            wire = Resolver.formerr_for(data)
        except Exception:
            log.exception("unexpected error answering %s", addr[0])
            wire = Resolver.formerr_for(data)
        if wire is not None and self.transport is not None:
            self.transport.sendto(wire, addr)


async def start_udp(
    resolver: Resolver, host: str, port: int, rrl: ResponseRateLimiter | None = None
) -> tuple[asyncio.DatagramTransport, UdpServer]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: UdpServer(resolver, rrl=rrl), local_addr=(host, port)
    )
    return transport, protocol  # type: ignore[return-value]
