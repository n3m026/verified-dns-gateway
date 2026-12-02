"""Transport-independent DNS logic: wire bytes in, wire bytes out."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .cache import TTLCache
from .registry import Lookup, Registry, RegistryError

log = logging.getLogger("bdns_resolver")

#: Largest query accepted on any transport. Real queries are < 300 bytes; 1232 is the
#: DNS Flag Day 2020 EDNS buffer size.
MAX_QUERY_BYTES = 1232
#: Classic UDP limit without EDNS (RFC 1035).
UDP_DEFAULT_PAYLOAD = 512
#: Largest UDP payload we will send even if the client advertises more.
UDP_MAX_PAYLOAD = 1232
#: Stream transports (DoH) are only bound by the DNS message size limit.
STREAM_MAX_PAYLOAD = 65535


class MalformedQuery(Exception):
    """The input is not a DNS query we are willing to answer."""


@dataclass(frozen=True)
class Answer:
    wire: bytes
    #: Smallest TTL in the response (answers + authority); 0 for errors. Used for
    #: Cache-Control on DoH (RFC 8484 section 5.1).
    min_ttl: int


@dataclass(frozen=True)
class Upstream:
    host: str
    port: int = 53
    timeout: float = 2.0


class Resolver:
    """
    Authoritative for `zone` (answers strictly from the registry, never forwarded);
    optional recursive forwarding for every other name.
    """

    def __init__(
        self,
        registry: Registry,
        cache: TTLCache,
        zone: str = "bdns",
        upstream: Upstream | None = None,
    ) -> None:
        self.registry = registry
        self.cache = cache
        self.zone = dns.name.from_text(zone)
        self.upstream = upstream
        self.upstream_queries = 0  # observable for tests/metrics
        neg = cache.negative_ttl
        self._soa = dns.rrset.from_text(
            self.zone,
            neg,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            f"ns.{self.zone} hostmaster.{self.zone} 1 3600 600 86400 {neg}",
        )

    # ------------------------------------------------------------------ public

    async def handle(self, wire: bytes, *, udp: bool) -> Answer:
        """Answer one query. `udp=True` applies UDP size limits (512, or the client's EDNS
        size capped at 1232) and sets TC when the answer does not fit.
        Raises MalformedQuery for input that must not get a DNS answer."""
        query = self._parse(wire)
        response = await self._respond(query)
        if udp:
            client = query.payload if query.edns >= 0 else UDP_DEFAULT_PAYLOAD
            max_payload = max(UDP_DEFAULT_PAYLOAD, min(client, UDP_MAX_PAYLOAD))
        else:
            max_payload = STREAM_MAX_PAYLOAD
        return self._encode(query, response, max_payload)

    @staticmethod
    def formerr_for(wire: bytes) -> bytes | None:
        """Header-only FORMERR echoing the query ID, or None if there is no usable header.
        Never larger than the input (no amplification)."""
        return Resolver._header_only(wire, dns.rcode.FORMERR)

    @staticmethod
    def truncated_for(wire: bytes) -> bytes | None:
        """Header-only reply with TC=1 (RRL "slip"): tells a genuine client to retry over TCP,
        which a spoofed source cannot do. Never larger than the query."""
        return Resolver._header_only(wire, 0, tc=True)

    @staticmethod
    def _header_only(wire: bytes, rcode: int, tc: bool = False) -> bytes | None:
        if len(wire) < 12 or len(wire) > MAX_QUERY_BYTES:
            return None
        if wire[2] & 0x80:  # QR=1: it's a response; never answer it (reflection loops)
            return None
        flags = 0x8000 | (wire[2] & 0x01) << 8 | rcode  # QR | RD(echo) | rcode
        if tc:
            flags |= 0x0200
        return wire[:2] + flags.to_bytes(2, "big") + b"\x00" * 8

    # ----------------------------------------------------------------- parsing

    @staticmethod
    def _parse(wire: bytes) -> dns.message.Message:
        if len(wire) < 12:
            raise MalformedQuery("shorter than a DNS header")
        if len(wire) > MAX_QUERY_BYTES:
            raise MalformedQuery("query too large")
        try:
            query = dns.message.from_wire(wire)
        except Exception as exc:  # dnspython raises many types for hostile input
            raise MalformedQuery(f"unparseable: {type(exc).__name__}") from exc
        if query.flags & dns.flags.QR:
            raise MalformedQuery("message is a response, not a query")
        return query

    # ---------------------------------------------------------------- dispatch

    async def _respond(self, query: dns.message.Message) -> dns.message.Message:
        if query.opcode() != dns.opcode.QUERY:
            return self._error(query, dns.rcode.NOTIMP)
        if len(query.question) != 1:
            return self._error(query, dns.rcode.FORMERR)
        q = query.question[0]
        if q.rdtype == dns.rdatatype.ANY:
            return self._error(query, dns.rcode.REFUSED)  # ANY is the classic amplifier
        if q.name.is_subdomain(self.zone):
            if q.rdclass != dns.rdataclass.IN:
                return self._error(query, dns.rcode.REFUSED)
            return await self._authoritative(query, q.name, q.rdtype)
        return await self._forward(query)

    def _error(self, query: dns.message.Message, rcode: int) -> dns.message.Message:
        r = dns.message.make_response(query, our_payload=UDP_MAX_PAYLOAD)
        r.set_rcode(rcode)
        if self.upstream is None:
            r.flags &= ~dns.flags.RA
        return r

    # ----------------------------------------------------- managed zone (chain)

    async def _authoritative(
        self, query: dns.message.Message, qname: dns.name.Name, qtype: int
    ) -> dns.message.Message:
        r = dns.message.make_response(query, our_payload=UDP_MAX_PAYLOAD)
        r.flags |= dns.flags.AA
        if self.upstream is None:
            r.flags &= ~dns.flags.RA

        if qname == self.zone:  # apex: we only publish the SOA
            if qtype == dns.rdatatype.SOA:
                r.answer.append(self._soa)
            else:
                r.authority.append(self._soa)
            return r

        # DNS is case-insensitive; the contract only stores canonical lowercase names.
        name = qname.to_text(omit_final_dot=True).lower()
        try:
            lookup, ttl = await self._lookup(name)
        except RegistryError:
            # RPC outage only: RFC 8767 serve-stale from a still-leased, proof-verified entry.
            stale = self.cache.get_stale(name)
            if stale is None:
                log.warning("registry unreachable for %s", name, exc_info=True)
                return self._servfail(r)
            log.warning("registry unreachable; serving stale answer for %s", name)
            lookup, ttl = stale
        except Exception:
            # Proof failures and anything unexpected: fail closed, never stale, never upstream.
            log.warning("registry lookup failed for %s", name, exc_info=True)
            return self._servfail(r)

        if not lookup.active:
            r.set_rcode(dns.rcode.NXDOMAIN)
            r.authority.append(self._soa)
            return r

        try:
            ip = ipaddress.ip_address(lookup.record)
        except ValueError:
            log.warning("non-IP record on chain for %s; answering NODATA", name)
            r.authority.append(self._soa)
            return r

        rtype = dns.rdatatype.A if ip.version == 4 else dns.rdatatype.AAAA
        if qtype == rtype:
            r.answer.append(
                dns.rrset.from_text(qname, ttl, dns.rdataclass.IN, rtype, ip.compressed)
            )
        else:
            r.authority.append(self._soa)  # NODATA
        return r

    @staticmethod
    def _servfail(r: dns.message.Message) -> dns.message.Message:
        r.set_rcode(dns.rcode.SERVFAIL)
        r.flags &= ~dns.flags.AA
        return r

    async def _lookup(self, name: str) -> tuple[Lookup, int]:
        hit = self.cache.get(name)
        if hit is not None:
            return hit
        lookup = await self.registry.lookup(name)
        ttl = self.cache.put(name, lookup)
        return lookup, ttl

    # ------------------------------------------------------- other names (upstream)

    async def _forward(self, query: dns.message.Message) -> dns.message.Message:
        if self.upstream is None:
            return self._error(query, dns.rcode.REFUSED)
        up = self.upstream
        self.upstream_queries += 1
        try:
            resp = await dns.asyncquery.udp(query, up.host, port=up.port, timeout=up.timeout)
            if resp.flags & dns.flags.TC:
                resp = await dns.asyncquery.tcp(
                    query, up.host, port=up.port, timeout=up.timeout
                )
        except Exception:
            log.warning("upstream %s:%s failed", up.host, up.port, exc_info=True)
            return self._error(query, dns.rcode.SERVFAIL)
        resp.id = query.id
        return resp

    # ---------------------------------------------------------------- encoding

    @staticmethod
    def _encode(
        query: dns.message.Message, response: dns.message.Message, max_payload: int
    ) -> Answer:
        ttls = [rrset.ttl for rrset in (*response.answer, *response.authority)]
        min_ttl = min(ttls) if ttls else 0
        try:
            return Answer(response.to_wire(max_size=max_payload), min_ttl)
        except dns.exception.TooBig:
            truncated = dns.message.make_response(query, our_payload=UDP_MAX_PAYLOAD)
            truncated.flags = response.flags | dns.flags.TC
            truncated.set_rcode(response.rcode())
            return Answer(truncated.to_wire(max_size=max_payload), 0)
