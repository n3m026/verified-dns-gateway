"""DNS-over-HTTPS endpoint (RFC 8484): GET ?dns=<base64url> and POST application/dns-message.

TLS: pass an ssl.SSLContext to `start_doh`, or terminate TLS in a reverse proxy (which is also
how to get HTTP/2 and HTTP/3: aiohttp serves HTTP/1.1; see docker/doh-proxy). Without either,
this serves plain HTTP and is only suitable on loopback.

Abuse limit (G-19): a token bucket per client network; over it the client gets 429 with
Retry-After, before any chain read happens.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import ssl

from aiohttp import web

from .core import MAX_QUERY_BYTES, MalformedQuery, Resolver
from .rrl import ResponseRateLimiter, Verdict

log = logging.getLogger("bdns_resolver.doh")

DNS_MESSAGE = "application/dns-message"
PATH = "/dns-query"
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
#: base64url (unpadded) length of a MAX_QUERY_BYTES message.
MAX_GET_PARAM = (MAX_QUERY_BYTES * 4 + 2) // 3

RESOLVER_KEY: web.AppKey[Resolver] = web.AppKey("resolver", Resolver)
LIMITER_KEY: web.AppKey[ResponseRateLimiter | None] = web.AppKey("limiter", object)
PROXIES_KEY: web.AppKey[frozenset[str]] = web.AppKey("trusted_proxies", frozenset)


def client_ip(request: web.Request) -> str:
    """The client's address. X-Forwarded-For is honoured only when the connection comes from a
    configured trusted proxy (which must overwrite, not append, the header); otherwise every
    client behind a proxy would share one rate-limit bucket, and anyone could spoof the header."""
    peer = request.remote or "::1"  # no peer address (e.g. a unix socket)
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded and peer in request.app[PROXIES_KEY]:
        return forwarded.split(",")[-1].strip() or peer
    return peer


async def _answer(request: web.Request, wire: bytes) -> web.Response:
    resolver = request.app[RESOLVER_KEY]
    limiter = request.app[LIMITER_KEY]
    client = client_ip(request)
    if limiter is not None and limiter.check(client) is not Verdict.ALLOW:
        resolver.metrics.inc("bdns_rate_limited_total", transport="doh", action="429")
        raise web.HTTPTooManyRequests(text="rate limited", headers={"Retry-After": "1"})
    try:
        answer = await resolver.handle(
            wire, udp=False, client=client, transport="doh", encrypted=request.secure
        )
    except MalformedQuery as exc:
        raise web.HTTPBadRequest(text=f"malformed DNS message: {exc}") from exc
    return web.Response(
        body=answer.wire,
        content_type=DNS_MESSAGE,
        headers={"Cache-Control": f"max-age={answer.min_ttl}"},
    )


async def handle_get(request: web.Request) -> web.Response:
    param = request.query.get("dns")
    if not param:
        raise web.HTTPBadRequest(text="missing 'dns' query parameter")
    if len(param) > MAX_GET_PARAM:
        raise web.HTTPRequestURITooLong(text="'dns' parameter too long")
    if not _B64URL.fullmatch(param):
        raise web.HTTPBadRequest(text="'dns' must be unpadded base64url")
    try:
        wire = base64.urlsafe_b64decode(param + "=" * (-len(param) % 4))
    except (binascii.Error, ValueError) as exc:
        raise web.HTTPBadRequest(text="invalid base64url") from exc
    return await _answer(request, wire)


async def handle_post(request: web.Request) -> web.Response:
    if request.content_type != DNS_MESSAGE:
        raise web.HTTPUnsupportedMediaType(text=f"Content-Type must be {DNS_MESSAGE}")
    if request.content_length is not None and request.content_length > MAX_QUERY_BYTES:
        raise web.HTTPRequestEntityTooLarge(
            max_size=MAX_QUERY_BYTES, actual_size=request.content_length
        )
    wire = await request.read()  # client_max_size also caps chunked bodies
    return await _answer(request, wire)


def make_app(
    resolver: Resolver,
    limiter: ResponseRateLimiter | None = None,
    trusted_proxies: frozenset[str] = frozenset(),
) -> web.Application:
    app = web.Application(client_max_size=MAX_QUERY_BYTES)
    app[RESOLVER_KEY] = resolver
    app[LIMITER_KEY] = limiter
    app[PROXIES_KEY] = trusted_proxies
    app.router.add_get(PATH, handle_get, allow_head=False)
    app.router.add_post(PATH, handle_post)
    return app


async def start_doh(
    resolver: Resolver,
    host: str,
    port: int,
    ssl_context: ssl.SSLContext | None = None,
    limiter: ResponseRateLimiter | None = None,
    trusted_proxies: frozenset[str] = frozenset(),
) -> web.AppRunner:
    runner = web.AppRunner(make_app(resolver, limiter, trusted_proxies), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host, port, ssl_context=ssl_context).start()
    return runner
