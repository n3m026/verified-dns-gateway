"""CLI: python -m bdns_resolver --registry 0x... [options]. Every flag has a BDNS_* env var."""

from __future__ import annotations

import warnings

# dnspython registers every DNSSEC algorithm at import, including DSA, which cryptography has
# deprecated. The resolver never uses DSA (zone keys are Ed25519 or P-256).
warnings.filterwarnings("ignore", message="DSA is deprecated")

import argparse  # noqa: E402
import asyncio
import ipaddress
import logging
import os
import ssl
import sys

import dns.name

from . import invalidation
from .cache import TTLCache
from .cookies import Cookies
from .core import Resolver, Upstream
from .doh import start_doh
from .metrics import Health, Metrics, start_metrics
from .registry import RpcRegistry
from .rrl import ResponseRateLimiter
from .signer import ZoneSigner
from .tcp import start_tcp
from .udp import start_udp

log = logging.getLogger("bdns_resolver")


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(f"BDNS_{name}", default)


def _int(name: str, default: int) -> int:
    return int(_env(name, str(default)) or default)


def _read(path: str, what: str, p: argparse.ArgumentParser) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError as exc:
        p.error(f"cannot read {what}: {exc}")
    raise AssertionError("unreachable")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="bdns-resolver", description=__doc__)
    chain = p.add_argument_group("chain")
    chain.add_argument(
        "--rpc-url", action="append",
        help="JSON-RPC URL; repeat (or comma-separate BDNS_RPC_URL) for a header quorum",
    )
    chain.add_argument("--quorum", type=int, default=_int("QUORUM", 1),
                       help="providers that must agree on each block header (default 1)")
    chain.add_argument("--block-tag", default=_env("BLOCK_TAG", "latest"),
                       choices=["latest", "safe", "finalized"],
                       help="block the resolver reads at (safe/finalized resist reorgs)")
    chain.add_argument("--registry", default=_env("REGISTRY"), help="BdnsRegistry address")
    chain.add_argument("--registry-file", default=_env("REGISTRY_FILE"),
                       help="file containing the address (e.g. written by the compose deployer)")
    chain.add_argument("--expected-code-hash", default=_env("EXPECTED_CODE_HASH"),
                       help="reject the registry account unless its code hash matches")
    chain.add_argument("--code-hash-file", default=_env("CODE_HASH_FILE"))
    chain.add_argument("--header-max-age", type=float,
                       default=float(_env("HEADER_MAX_AGE", "1.0") or 1.0))
    chain.add_argument("--rpc-concurrency", type=int, default=_int("RPC_CONCURRENCY", 32))

    net = p.add_argument_group("listeners")
    net.add_argument("--zone", default=_env("ZONE", "bdns"), help="managed zone (never forwarded)")
    net.add_argument("--registry-tld", default=_env("REGISTRY_TLD"),
                     help="the contract's TLD when it differs from --zone (gateway delegation, "
                          "e.g. --zone bdns.example.org --registry-tld bdns)")
    net.add_argument("--udp-host", default=_env("UDP_HOST", "127.0.0.1"))
    net.add_argument("--udp-port", type=int, default=_int("UDP_PORT", 5300))
    net.add_argument("--doh-host", default=_env("DOH_HOST", "127.0.0.1"))
    net.add_argument("--doh-port", type=int, default=_int("DOH_PORT", 8053))
    net.add_argument("--dot-port", type=int, default=_int("DOT_PORT", 0),
                     help="DNS over TLS port (needs --tls-cert); 0 = off")
    net.add_argument("--tls-cert", default=_env("TLS_CERT"), help="serve DoH over HTTPS and DoT")
    net.add_argument("--tls-key", default=_env("TLS_KEY"))
    net.add_argument("--doh-trusted-proxy", action="append",
                     default=[x for x in (_env("DOH_TRUSTED_PROXY") or "").split(",") if x],
                     help="proxy IP whose X-Forwarded-For is trusted (repeat for several)")
    net.add_argument("--metrics-host", default=_env("METRICS_HOST", "127.0.0.1"))
    net.add_argument("--metrics-port", type=int, default=_int("METRICS_PORT", 9153),
                     help="Prometheus /metrics and /healthz; 0 = off")

    dnsopt = p.add_argument_group("dns")
    dnsopt.add_argument("--max-cache-ttl", type=int, default=_int("MAX_CACHE_TTL", 30))
    dnsopt.add_argument("--negative-ttl", type=int, default=_int("NEGATIVE_TTL", 5))
    dnsopt.add_argument("--upstream", default=_env("UPSTREAM"),
                        help="host[:port] for non-managed names; unset = REFUSED (default)")
    dnsopt.add_argument("--dnssec-key", default=_env("DNSSEC_KEY"),
                        help="PEM zone key (Ed25519 or P-256): sign answers for DO queries")
    dnsopt.add_argument("--dnssec-key-create", action="store_true",
                        default=_env("DNSSEC_KEY_CREATE", "") == "1",
                        help="create --dnssec-key (Ed25519) on first start if it does not exist")
    dnsopt.add_argument("--generate-dnssec-key", metavar="PATH",
                        help="write a new Ed25519 zone key to PATH and exit")
    dnsopt.add_argument("--print-ds", action="store_true",
                        help="print the DNSKEY and DS of --dnssec-key and exit")
    dnsopt.add_argument("--no-cookies", action="store_true",
                        default=_env("NO_COOKIES", "") == "1", help="disable DNS cookies")
    dnsopt.add_argument("--client-rate", type=float,
                        default=float(_env("CLIENT_RATE", "50") or 50),
                        help="TCP/DoT/DoH queries per second per client network")
    dnsopt.add_argument("--client-burst", type=float,
                        default=float(_env("CLIENT_BURST", "100") or 100))
    p.add_argument("--log-level", default=_env("LOG_LEVEL", "INFO"))
    args = p.parse_args(argv)

    if args.generate_dnssec_key or args.print_ds:
        return args
    if not args.rpc_url:
        args.rpc_url = (_env("RPC_URL", "http://127.0.0.1:8545") or "").split(",")
    args.rpc_url = [u.strip() for u in args.rpc_url if u.strip()]
    if not args.registry and args.registry_file:
        args.registry = _read(args.registry_file, "--registry-file", p)
    if not args.registry:
        p.error("--registry, BDNS_REGISTRY or --registry-file is required")
    if not args.expected_code_hash and args.code_hash_file:
        args.expected_code_hash = _read(args.code_hash_file, "--code-hash-file", p)
    if not 1 <= args.quorum <= len(args.rpc_url):
        p.error(f"--quorum must be between 1 and the number of RPC URLs ({len(args.rpc_url)})")
    if args.dot_port and not args.tls_cert:
        p.error("--dot-port needs --tls-cert and --tls-key")
    if args.dnssec_key_create and not args.dnssec_key:
        p.error("--dnssec-key-create needs --dnssec-key PATH")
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


def _key_tools(args: argparse.Namespace) -> int:
    if args.generate_dnssec_key:
        ZoneSigner.generate_pem(args.generate_dnssec_key)
        print(f"wrote Ed25519 zone key to {args.generate_dnssec_key}")
    if args.print_ds:
        if not args.dnssec_key:
            print("--print-ds needs --dnssec-key", file=sys.stderr)
            return 2
        signer = ZoneSigner.from_pem(dns.name.from_text(args.zone), args.dnssec_key)
        print(f"{args.zone}. IN DNSKEY {signer.dnskey}")
        print(f"{args.zone}. IN DS {signer.ds()}")
    return 0


async def serve(args: argparse.Namespace) -> None:
    upstream = _upstream(args.upstream)
    metrics = Metrics()
    registry = RpcRegistry(
        args.rpc_url, args.registry, args.zone,
        block_tag=args.block_tag, quorum=args.quorum,
        expected_code_hash=args.expected_code_hash, header_max_age=args.header_max_age,
        max_concurrency=args.rpc_concurrency, metrics=metrics, registry_tld=args.registry_tld,
    )
    cache = TTLCache(args.max_cache_ttl, args.negative_ttl, name_map=registry.to_registry)
    if args.dnssec_key and args.dnssec_key_create and not os.path.exists(args.dnssec_key):
        ZoneSigner.generate_pem(args.dnssec_key)
        log.warning("created a new DNSSEC zone key at %s; publish its DS (--print-ds)", args.dnssec_key)
    signer = (
        ZoneSigner.from_pem(dns.name.from_text(args.zone), args.dnssec_key)
        if args.dnssec_key else None
    )
    if signer is not None:
        log.info("DNSSEC on: %s. IN DS %s", args.zone, signer.ds())
    resolver = Resolver(
        registry, cache, zone=args.zone, upstream=upstream, signer=signer,
        cookies=None if args.no_cookies else Cookies(), metrics=metrics,
    )
    ctx = None
    if args.tls_cert:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)

    def limiter() -> ResponseRateLimiter:
        return ResponseRateLimiter(rate=args.client_rate, burst=args.client_burst, slip=0)

    _warn_if_public("UDP", args.udp_host, upstream)
    _warn_if_public("DoH", args.doh_host, upstream)
    transport, _ = await start_udp(
        resolver, args.udp_host, args.udp_port, rrl=ResponseRateLimiter()
    )
    servers = [await start_tcp(resolver, args.udp_host, args.udp_port, limiter=limiter())]
    if args.dot_port:
        servers.append(
            await start_tcp(resolver, args.udp_host, args.dot_port, limiter=limiter(), ssl_context=ctx)
        )
    runners = [await start_doh(resolver, args.doh_host, args.doh_port, ctx, limiter=limiter(),
                               trusted_proxies=frozenset(args.doh_trusted_proxy))]
    if args.metrics_port:
        runners.append(
            await start_metrics(metrics, Health(metrics), args.metrics_host, args.metrics_port)
        )
    poller = asyncio.create_task(invalidation.run(registry, cache))
    log.info(
        "zone=.%s udp+tcp=%s:%d%s doh=%s://%s:%d/dns-query rpc=%d(quorum %d, tag %s) "
        "dnssec=%s upstream=%s",
        args.zone, args.udp_host, args.udp_port,
        f" dot=:{args.dot_port}" if args.dot_port else "",
        "https" if ctx else "http", args.doh_host, args.doh_port,
        len(args.rpc_url), args.quorum, args.block_tag,
        f"key {signer.key_tag}" if signer else "off", args.upstream or "disabled",
    )
    try:
        await asyncio.Event().wait()
    finally:
        poller.cancel()
        transport.close()
        for s in servers:
            s.close()
        for r in runners:
            await r.cleanup()
        await registry.close()


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.generate_dnssec_key or args.print_ds:
        raise SystemExit(_key_tools(args))
    logging.basicConfig(level=args.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        asyncio.run(serve(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
