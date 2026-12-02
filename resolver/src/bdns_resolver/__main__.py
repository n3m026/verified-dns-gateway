"""CLI: python -m bdns_resolver --registry 0x... [options]. Every flag has a BDNS_* env var."""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import logging
import os
import ssl

from .cache import TTLCache
from .core import Resolver, Upstream
from . import invalidation
from .doh import start_doh
from .registry import RpcRegistry
from .rrl import ResponseRateLimiter
from .tcp import start_tcp
from .udp import start_udp

log = logging.getLogger("bdns_resolver")


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(f"BDNS_{name}", default)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="bdns-resolver", description=__doc__)
    p.add_argument("--rpc-url", default=_env("RPC_URL", "http://127.0.0.1:8545"))
    p.add_argument("--registry", default=_env("REGISTRY"), help="SecureDNSRegistry address")
    p.add_argument(
        "--registry-file",
        default=_env("REGISTRY_FILE"),
        help="file containing the address (e.g. written by the compose deployer)",
    )
    p.add_argument("--zone", default=_env("ZONE", "bdns"), help="managed TLD (never forwarded)")
    p.add_argument("--udp-host", default=_env("UDP_HOST", "127.0.0.1"))
    p.add_argument("--udp-port", type=int, default=int(_env("UDP_PORT", "5300") or 5300))
    p.add_argument("--doh-host", default=_env("DOH_HOST", "127.0.0.1"))
    p.add_argument("--doh-port", type=int, default=int(_env("DOH_PORT", "8053") or 8053))
    p.add_argument("--tls-cert", default=_env("TLS_CERT"), help="serve DoH over HTTPS")
    p.add_argument("--tls-key", default=_env("TLS_KEY"))
    p.add_argument("--max-cache-ttl", type=int, default=int(_env("MAX_CACHE_TTL", "30") or 30))
    p.add_argument("--negative-ttl", type=int, default=int(_env("NEGATIVE_TTL", "5") or 5))
    p.add_argument(
        "--upstream",
        default=_env("UPSTREAM"),
        help="host[:port] for non-managed names; unset = REFUSED (default)",
    )
    p.add_argument("--log-level", default=_env("LOG_LEVEL", "INFO"))
    args = p.parse_args(argv)
    if not args.registry and args.registry_file:
        try:
            with open(args.registry_file, encoding="utf-8") as fh:
                args.registry = fh.read().strip()
        except OSError as exc:
            p.error(f"cannot read --registry-file: {exc}")
    if not args.registry:
        p.error("--registry, BDNS_REGISTRY or --registry-file is required")
    return args


def _upstream(spec: str | None) -> Upstream | None:
    if not spec:
        return None
    host, sep, port = spec.rpartition(":")
    if sep and port.isdigit() and ":" not in host:  # "1.1.1.1:53"; bare IPv6 has no port
        return Upstream(host, int(port))
    return Upstream(spec)


def _warn_if_public(kind: str, host: str, upstream: Upstream | None) -> None:
    try:
        public = not ipaddress.ip_address(host).is_loopback
    except ValueError:
        public = host != "localhost"
    if public:
        log.warning(
            "%s bound to non-loopback address %s%s", kind, host,
            " with upstream forwarding: this is an OPEN RESOLVER (amplification risk)"
            if upstream else "",
        )


async def serve(args: argparse.Namespace) -> None:
    upstream = _upstream(args.upstream)
    registry = RpcRegistry(args.rpc_url, args.registry)
    cache = TTLCache(args.max_cache_ttl, args.negative_ttl)
    resolver = Resolver(registry, cache, zone=args.zone, upstream=upstream)
    ctx = None
    if args.tls_cert:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
    _warn_if_public("UDP", args.udp_host, upstream)
    _warn_if_public("DoH", args.doh_host, upstream)
    transport, _ = await start_udp(
        resolver, args.udp_host, args.udp_port, rrl=ResponseRateLimiter()
    )
    tcp = await start_tcp(resolver, args.udp_host, args.udp_port)
    runner = await start_doh(resolver, args.doh_host, args.doh_port, ctx)
    poller = asyncio.create_task(invalidation.run(registry, cache))
    log.info(
        "zone=.%s udp+tcp=%s:%d doh=%s://%s:%d/dns-query upstream=%s",
        args.zone, args.udp_host, args.udp_port, "https" if ctx else "http",
        args.doh_host, args.doh_port, args.upstream or "disabled",
    )
    try:
        await asyncio.Event().wait()
    finally:
        poller.cancel()
        transport.close()
        tcp.close()
        await runner.cleanup()


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
