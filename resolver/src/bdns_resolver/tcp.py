"""DNS over TCP (RFC 7766) and DNS over TLS (RFC 7858, the same framing inside TLS).

2-byte big-endian length prefix per message, pipelining allowed. Truncated (TC=1) UDP answers
make clients retry here. Each connection is served sequentially; idle connections are closed.

Abuse limits (G-19): a global connection cap, a per-client-IP connection cap so one client
cannot hold every slot, and a per-client token bucket on queries (over the limit the
connection is closed: TCP sources are not spoofable, so there is nothing to "slip").
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from collections import defaultdict

from .core import MAX_QUERY_BYTES, MalformedQuery, Resolver
from .rrl import ResponseRateLimiter, Verdict

log = logging.getLogger("bdns_resolver.tcp")

IDLE_TIMEOUT = 10.0  # seconds without a complete query before the server closes (RFC 7766 6.2.3)
MAX_CONNECTIONS = 128
MAX_CONNECTIONS_PER_CLIENT = 8


class TcpServer:
    def __init__(
        self,
        resolver: Resolver,
        max_connections: int = MAX_CONNECTIONS,
        max_per_client: int = MAX_CONNECTIONS_PER_CLIENT,
        limiter: ResponseRateLimiter | None = None,
        *,
        transport: str = "tcp",
        encrypted: bool = False,
    ) -> None:
        self.resolver = resolver
        self.max_connections = max_connections
        self.max_per_client = max_per_client
        self.limiter = limiter
        self.transport = transport
        self.encrypted = encrypted
        self.open = 0
        self.per_client: dict[str, int] = defaultdict(int)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else "::1"  # no peer address (e.g. a test transport)
        metrics = self.resolver.metrics
        if self.open >= self.max_connections or self.per_client[ip] >= self.max_per_client:
            metrics.inc("bdns_rate_limited_total", transport=self.transport, action="connection")
            writer.close()
            return
        self.open += 1
        self.per_client[ip] += 1
        try:
            while True:
                length = int.from_bytes(
                    await asyncio.wait_for(reader.readexactly(2), IDLE_TIMEOUT), "big"
                )
                if length == 0 or length > MAX_QUERY_BYTES:
                    break  # oversized or empty frame: drop the connection
                data = await asyncio.wait_for(reader.readexactly(length), IDLE_TIMEOUT)
                if self.limiter is not None and self.limiter.check(ip) is not Verdict.ALLOW:
                    metrics.inc("bdns_rate_limited_total", transport=self.transport, action="close")
                    break
                try:
                    wire: bytes | None = (
                        await self.resolver.handle(
                            data, udp=False, client=ip, transport=self.transport,
                            encrypted=self.encrypted,
                        )
                    ).wire
                except MalformedQuery:
                    wire = Resolver.formerr_for(data)
                if wire is None:
                    break
                writer.write(len(wire).to_bytes(2, "big") + wire)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ssl.SSLError):
            pass  # client closed, stalled, reset, or failed the TLS handshake
        except Exception:
            log.exception("unexpected error on %s connection", self.transport)
        finally:
            self.open -= 1
            self.per_client[ip] -= 1
            if self.per_client[ip] <= 0:
                del self.per_client[ip]
            writer.close()


async def start_tcp(
    resolver: Resolver,
    host: str,
    port: int,
    limiter: ResponseRateLimiter | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> asyncio.Server:
    """Plain TCP, or DNS over TLS when `ssl_context` is given (RFC 7858, port 853)."""
    server = TcpServer(
        resolver,
        limiter=limiter,
        transport="dot" if ssl_context else "tcp",
        encrypted=ssl_context is not None,
    )
    return await asyncio.start_server(server.handle, host, port, ssl=ssl_context)
