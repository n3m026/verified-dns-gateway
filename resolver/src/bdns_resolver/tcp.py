"""DNS over TCP (RFC 7766): 2-byte big-endian length prefix per message, pipelining allowed.

Truncated (TC=1) UDP answers make clients retry here, where the full answer (up to 65535
bytes) is sent. Each connection is served sequentially; idle connections are closed.
"""

from __future__ import annotations

import asyncio
import logging

from .core import MAX_QUERY_BYTES, MalformedQuery, Resolver

log = logging.getLogger("bdns_resolver.tcp")

IDLE_TIMEOUT = 10.0  # seconds without a complete query before the server closes (RFC 7766 6.2.3)
MAX_CONNECTIONS = 128


class TcpServer:
    def __init__(self, resolver: Resolver, max_connections: int = MAX_CONNECTIONS) -> None:
        self.resolver = resolver
        self.max_connections = max_connections
        self.open = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.open >= self.max_connections:
            writer.close()
            return
        self.open += 1
        try:
            while True:
                length = int.from_bytes(
                    await asyncio.wait_for(reader.readexactly(2), IDLE_TIMEOUT), "big"
                )
                if length == 0 or length > MAX_QUERY_BYTES:
                    break  # oversized or empty frame: drop the connection
                data = await asyncio.wait_for(reader.readexactly(length), IDLE_TIMEOUT)
                try:
                    wire: bytes | None = (await self.resolver.handle(data, udp=False)).wire
                except MalformedQuery:
                    wire = Resolver.formerr_for(data)
                if wire is None:
                    break
                writer.write(len(wire).to_bytes(2, "big") + wire)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass  # client closed, stalled, or reset
        except Exception:
            log.exception("unexpected error on TCP connection")
        finally:
            self.open -= 1
            writer.close()


async def start_tcp(resolver: Resolver, host: str, port: int) -> asyncio.Server:
    return await asyncio.start_server(TcpServer(resolver).handle, host, port)
