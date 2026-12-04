"""Transport-independent DNS logic: wire bytes in, wire bytes out."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

import dns.asyncquery
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .cache import Key, TTLCache
from .cookies import CookieError, Cookies
from .metrics import Metrics
from .registry import Lookup, Registry, RegistryError
from .signer import ZoneSigner

log = logging.getLogger("bdns_resolver")

#: Largest query accepted on any transport. Real queries are < 300 bytes; 1232 is the
#: DNS Flag Day 2020 EDNS buffer size.
MAX_QUERY_BYTES = 1232
#: Classic UDP limit without EDNS (RFC 1035).
UDP_DEFAULT_PAYLOAD = 512
#: Largest UDP payload we will send even if the client advertises more.
UDP_MAX_PAYLOAD = 1232
#: Stream transports (TCP, DoT, DoH) are only bound by the DNS message size limit.
STREAM_MAX_PAYLOAD = 65535
#: RFC 8467 recommended block size for padding responses on encrypted transports.
PAD_BLOCK = 468

T_CNAME = dns.rdatatype.CNAME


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
        *,
        signer: ZoneSigner | None = None,
        cookies: Cookies | None = None,
        metrics: Metrics | None = None,
    ) -> None:
        self.registry = registry
        self.cache = cache
        self.zone = dns.name.from_text(zone)
        self.upstream = upstream
        self.signer = signer
        self.cookies = cookies
        self.metrics = metrics or Metrics()
        self.upstream_queries = 0  # observable for tests/metrics
        self._inflight: dict[Key, asyncio.Future] = {}
        neg = cache.negative_ttl
        self._soa = dns.rrset.from_text(
            self.zone,
            neg,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            f"ns.{self.zone} hostmaster.{self.zone} 1 3600 600 86400 {neg}",
        )

    # ------------------------------------------------------------------ public

    async def handle(
        self,
        wire: bytes,
        *,
        udp: bool,
        client: str | None = None,
        transport: str | None = None,
        encrypted: bool = False,
    ) -> Answer:
        """Answer one query. `udp=True` applies UDP size limits (512, or the client's EDNS
        size capped at 1232) and sets TC when the answer does not fit. `client` (IP) enables
        DNS cookies; `encrypted` (DoT, DoH over TLS) enables RFC 8467 padding.
        Raises MalformedQuery for input that must not get a DNS answer."""
        query = self._parse(wire)
        cookie: dns.edns.CookieOption | None = None
        try:
            found = Cookies.extract(query) if (self.cookies and query.edns >= 0) else None
        except CookieError:
            response = self._error(query, dns.rcode.FORMERR)
        else:
            if found and client and self.cookies:
                cookie = dns.edns.CookieOption(found[0], self.cookies.make(found[0], client))
            response = await self._respond(query)
        if query.edns >= 0:
            options: list[dns.edns.Option] = [cookie] if cookie else []
            wants_pad = any(o.otype == dns.edns.OptionType.PADDING for o in query.options)
            response.use_edns(
                0,
                response.ednsflags,
                UDP_MAX_PAYLOAD,
                options=options,
                pad=PAD_BLOCK if (encrypted and wants_pad) else 0,
            )
        if udp:
            client_size = query.payload if query.edns >= 0 else UDP_DEFAULT_PAYLOAD
            max_payload = max(UDP_DEFAULT_PAYLOAD, min(client_size, UDP_MAX_PAYLOAD))
        else:
            max_payload = STREAM_MAX_PAYLOAD
        answer = self._encode(query, response, max_payload)
        self.metrics.inc(
            "bdns_queries_total",
            transport=transport or ("udp" if udp else "stream"),
            rcode=dns.rcode.to_text(response.rcode()),
        )
        return answer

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
        dnssec = self.signer is not None and bool(query.ednsflags & dns.flags.DO)
        if dnssec:
            r.ednsflags |= dns.flags.DO

        if qname == self.zone:  # apex: SOA, and DNSKEY when signing
            if qtype == dns.rdatatype.SOA:
                r.answer.append(self._soa)
            elif qtype == dns.rdatatype.DNSKEY and self.signer is not None:
                r.answer.append(self.signer.dnskey_rrset)
            else:
                present = ["SOA"] + (["DNSKEY"] if self.signer else [])
                self._nodata(r, qname, qtype, present, dnssec)
            return self._signed(r, dnssec)

        # DNS is case-insensitive; the contract only stores canonical lowercase names.
        name = qname.to_text(omit_final_dot=True).lower()
        key: Key = (name, qtype)
        try:
            lookup, ttl = await self._lookup(key)
        except RegistryError:
            # RPC outage only: RFC 8767 serve-stale from a still-leased, proof-verified entry.
            self.metrics.inc("bdns_registry_outages_total")
            stale = self.cache.get_stale(key)
            if stale is None:
                log.warning("registry unreachable for %s", name, exc_info=True)
                return self._servfail(r)
            self.metrics.inc("bdns_cache_total", result="stale")
            log.warning("registry unreachable; serving stale answer for %s", name)
            lookup, ttl = stale
        except Exception:
            # Proof failures and anything unexpected: fail closed, never stale, never upstream.
            self.metrics.inc("bdns_proof_failures_total")
            log.warning("registry lookup failed for %s", name, exc_info=True)
            return self._servfail(r)

        return self._signed(self._build(r, qname, name, qtype, lookup, ttl, dnssec), dnssec)

    def _build(
        self,
        r: dns.message.Message,
        qname: dns.name.Name,
        name: str,
        qtype: int,
        lookup: Lookup,
        ttl: int,
        dnssec: bool,
    ) -> dns.message.Message:
        if not lookup.zone_live:
            return self._nxdomain(r, qname, dnssec)

        # Zone cut: a 2LD with NS records is delegated; everything at or below it is a
        # referral, except the DS RRset, which lives in this (the parent) zone.
        if lookup.delegation and not (name == lookup.zone_cut and qtype == dns.rdatatype.DS):
            cut = dns.name.from_text(lookup.zone_cut)
            ns = self._rrset(cut, ttl, dns.rdatatype.NS, lookup.delegation)
            if ns is not None:
                r.flags &= ~dns.flags.AA
                r.authority.append(ns)
                ds = self._rrset(cut, ttl, dns.rdatatype.DS, lookup.ds)
                if ds is not None:
                    r.authority.append(ds)
                elif dnssec and self.signer is not None:  # signed proof that the cut is insecure
                    r.authority.append(self.signer.nsec(cut, self.cache.negative_ttl, ["NS"], deny=dns.rdatatype.DS))
                return r

        if not lookup.exists:
            return self._nxdomain(r, qname, dnssec)

        cname = lookup.rrsets.get(T_CNAME, ())
        if qtype != T_CNAME and cname:
            rs = self._rrset(qname, ttl, T_CNAME, cname[:1])  # a CNAME RRset has one record
            if rs is not None:
                r.answer.append(rs)
                return r
        rs = self._rrset(qname, ttl, qtype, lookup.rrsets.get(qtype, ()))
        if rs is not None:
            r.answer.append(rs)
            return r
        present = [dns.rdatatype.to_text(t) for t, v in lookup.rrsets.items() if v]
        self._nodata(r, qname, qtype, present, dnssec)
        return r

    @staticmethod
    def _rrset(owner: dns.name.Name, ttl: int, rdtype: int, rdatas: tuple[bytes, ...]):
        rs = dns.rrset.RRset(owner, dns.rdataclass.IN, rdtype)
        for wire in rdatas:
            try:
                rs.add(dns.rdata.from_wire(dns.rdataclass.IN, rdtype, wire, 0, len(wire)), ttl)
            except Exception:  # owner-supplied RDATA: skip what does not parse
                log.warning("malformed %s RDATA on chain for %s; skipped",
                            dns.rdatatype.to_text(rdtype), owner)
        return rs if len(rs) else None

    def _nxdomain(self, r: dns.message.Message, qname: dns.name.Name, dnssec: bool):
        r.authority.append(self._soa)
        if dnssec and self.signer is not None:
            # RFC 9824 compact denial: NOERROR + NSEC(NXNAME) instead of an NXDOMAIN chain.
            r.authority.append(self.signer.nsec(qname, self.cache.negative_ttl, [], nxname=True))
        else:
            r.set_rcode(dns.rcode.NXDOMAIN)
        return r

    def _nodata(self, r, qname, qtype: int, present: list[str], dnssec: bool) -> None:
        r.authority.append(self._soa)
        if dnssec and self.signer is not None:
            r.authority.append(self.signer.nsec(qname, self.cache.negative_ttl, present, deny=qtype))

    def _signed(self, r: dns.message.Message, dnssec: bool) -> dns.message.Message:
        if not dnssec or self.signer is None:
            return r
        for section in (r.answer, r.authority):
            sigs = [
                self.signer.sign(rs)
                for rs in section
                if not (rs.rdtype == dns.rdatatype.NS and rs.name != self.zone)  # cut NS: unsigned
            ]
            section.extend(sigs)
        return r

    @staticmethod
    def _servfail(r: dns.message.Message) -> dns.message.Message:
        r.set_rcode(dns.rcode.SERVFAIL)
        r.flags &= ~dns.flags.AA
        return r

    async def _lookup(self, key: Key) -> tuple[Lookup, int]:
        hit = self.cache.get(key)
        if hit is not None:
            self.metrics.inc("bdns_cache_total", result="hit")
            return hit
        pending = self._inflight.get(key)
        if pending is not None:  # single-flight: share the in-flight chain read
            self.metrics.inc("bdns_singleflight_shared_total")
            return await asyncio.shield(pending)
        self.metrics.inc("bdns_cache_total", result="miss")
        task = asyncio.ensure_future(self._fetch(key))
        self._inflight[key] = task
        try:
            return await asyncio.shield(task)
        finally:
            if self._inflight.get(key) is task:
                del self._inflight[key]

    async def _fetch(self, key: Key) -> tuple[Lookup, int]:
        start = time.monotonic()
        try:
            lookup = await self.registry.lookup(key[0], key[1])
        finally:
            self.metrics.observe("bdns_lookup_latency_seconds", time.monotonic() - start)
        ttl = self.cache.put(key, lookup)
        self.metrics.set("bdns_cache_entries", len(self.cache))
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
