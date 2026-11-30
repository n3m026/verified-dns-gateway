"""DNS-over-HTTPS endpoint (RFC 8484): GET ?dns=<base64url> and POST application/dns-message.

TLS: pass an ssl.SSLContext to `start_doh`, or terminate TLS in a reverse proxy. Without
either, this serves plain HTTP and is only suitable on loopback.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import ssl

from aiohttp import web

from .core import MAX_QUERY_BYTES, MalformedQuery, Resolver

log = logging.getLogger("bdns_resolver.doh")

DNS_MESSAGE = "application/dns-message"
PATH = "/dns-query"
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
#: base64url (unpadded) length of a MAX_QUERY_BYTES message.
MAX_GET_PARAM = (MAX_QUERY_BYTES * 4 + 2) // 3

RESOLVER_KEY: web.AppKey[Resolver] = web.AppKey("resolver", Resolver)


async def _answer(request: web.Request, wire: bytes) -> web.Response:
    resolver = request.app[RESOLVER_KEY]
    try:
        answer = await resolver.handle(wire, udp=False)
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


def make_app(resolver: Resolver) -> web.Application:
    app = web.Application(client_max_size=MAX_QUERY_BYTES)
    app[RESOLVER_KEY] = resolver
    app.router.add_get(PATH, handle_get, allow_head=False)
    app.router.add_post(PATH, handle_post)
    return app


async def start_doh(
    resolver: Resolver, host: str, port: int, ssl_context: ssl.SSLContext | None = None
) -> web.AppRunner:
    runner = web.AppRunner(make_app(resolver), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host, port, ssl_context=ssl_context).start()
    return runner
