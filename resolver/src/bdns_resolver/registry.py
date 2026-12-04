"""Proof-verified reads of the v3 BdnsRegistry over plain JSON-RPC.

The resolver never trusts `eth_call`. For each lookup it pins one block header, fetches EIP-1186
proofs (`eth_getProof`) for exactly the storage slots it needs at that block, verifies them
against the header's stateRoot (proof.py), and only then decodes names and RRsets.

Header trust (G-01) is configurable:
  - one RPC: the header is trusted (as before);
  - `quorum=k` with several RPC URLs: k providers must report the identical header (hash,
    stateRoot, timestamp) at the same block, so a lying or compromised provider is outvoted
    whichever position it is listed in; with quorum=1 the extra URLs are failover only;
  - a light client (Helios) as the RPC URL: headers are verified by the light client itself.

Lookup = up to three proof rounds against the same header:
  1. the name chain (2LD down to the query name): NameRecord words + generation, so a name
     exists only if every link is the current generation of its parent and the 2LD is unexpired;
  2. RRset header words for the query type, CNAME, and the 2LD's NS/DS (zone cut);
  3. data words of any RRset longer than 31 bytes.
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import time
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

import aiohttp
from eth_hash.auto import keccak

from .metrics import Metrics
from .proof import ProofError, verify_storage

# Storage layout of BdnsRegistry (pinned by test_StorageLayoutPinned in the forge suite).
NAMES_SLOT = 13  # mapping(bytes32 node => NameRecord)
GENERATION_SLOT = 14  # mapping(bytes32 node => uint64)
RRSETS_SLOT = 15  # mapping(bytes32 => mapping(uint64 gen => mapping(uint16 rrtype => bytes)))
# NameRecord: word 0 = expiresAt (bits 0-63) | parentGeneration (64-127) | depth (128-135);
#             word 1 = parent node
MAX_DEPTH = 4
MAX_RRSET_BYTES = 512  # contract-enforced: at most 16 data words

T_NS, T_CNAME, T_DS = 2, 5, 43

log = logging.getLogger("bdns_resolver.registry")

_U64 = (1 << 64) - 1


def node_of(name: str) -> bytes:
    """node = keccak256(canonical lowercase name without the trailing dot)."""
    return keccak(name.encode())


def _slot(key: bytes, slot: int) -> int:
    return int.from_bytes(keccak(key + slot.to_bytes(32, "big")), "big")


def name_slots(node: bytes) -> tuple[int, int, int]:
    """(NameRecord word 0, NameRecord word 1, generation) slots of `node`."""
    base = _slot(node, NAMES_SLOT)
    return base, base + 1, _slot(node, GENERATION_SLOT)


def rrset_slot(node: bytes, gen: int, rrtype: int) -> int:
    l1 = keccak(node + RRSETS_SLOT.to_bytes(32, "big"))
    l2 = keccak(gen.to_bytes(32, "big") + l1)
    return int.from_bytes(keccak(rrtype.to_bytes(32, "big") + l2), "big")


def bytes_length(word: int) -> int:
    """Length of a Solidity `bytes` from its slot word (short or long encoding)."""
    if word & 1 == 0:
        length = (word & 0xFF) // 2
        if length > 31:
            raise ProofError("invalid short-bytes length")
        return length
    length = (word - 1) // 2
    if length < 32 or length > MAX_RRSET_BYTES:
        raise ProofError("RRset longer than the contract allows")
    return length


def data_slots(slot: int, length: int) -> list[int]:
    if length <= 31:
        return []
    first = int.from_bytes(keccak(slot.to_bytes(32, "big")), "big")
    return [first + i for i in range((length + 31) // 32)]


def decode_bytes(word: int, data: list[int]) -> bytes:
    length = bytes_length(word)
    if length <= 31:
        return word.to_bytes(32, "big")[:length]
    return b"".join(w.to_bytes(32, "big") for w in data)[:length]


def split_rrset(encoded: bytes) -> tuple[bytes, ...]:
    """Contract encoding -> RDATA list: repeated (uint16 big-endian length, RDATA)."""
    out, i = [], 0
    while i < len(encoded):
        if i + 2 > len(encoded):
            raise ProofError("truncated RRset framing")
        n = int.from_bytes(encoded[i : i + 2], "big")
        if n == 0 or i + 2 + n > len(encoded):
            raise ProofError("invalid RRset framing")
        out.append(encoded[i + 2 : i + 2 + n])
        i += 2 + n
    return tuple(out)


def name_chain(name: str, zone: str) -> list[str]:
    """['example.bdns', 'www.example.bdns', ...] from the 2LD down to `name` (lowercase,
    no trailing dot). Empty for the zone apex or names outside the zone."""
    name, zone = name.rstrip(".").lower(), zone.rstrip(".").lower()
    if not name.endswith("." + zone):
        return []
    labels = name[: -len(zone) - 1].split(".")
    return [".".join(labels[i:] + [zone]) for i in range(len(labels) - 1, -1, -1)]


@dataclass(frozen=True)
class Header:
    number: int
    hash: str
    state_root: bytes
    timestamp: int
    #: Indices of the providers that vouched for this header (asked first for proofs).
    providers: tuple[int, ...] = ()


@dataclass(frozen=True)
class Lookup:
    """Result of one verified lookup, evaluated at block timestamp `chain_now`."""

    name: str
    zone_live: bool  # the 2LD above `name` exists and is unexpired
    exists: bool  # `name` itself is live in the registry
    rrsets: dict[int, tuple[bytes, ...]] = field(default_factory=dict)  # fetched types only
    delegation: tuple[bytes, ...] = ()  # NS RDATA at the 2LD (zone cut), if any
    ds: tuple[bytes, ...] = ()  # DS RDATA at the 2LD
    zone_cut: str = ""  # the 2LD name
    expires_at: int = 0  # 2LD expiry (all names under it share it)
    chain_now: int = 0
    block: int = 0

    @property
    def active(self) -> bool:
        return self.zone_live

    @property
    def remaining(self) -> int:
        """Seconds of lease left, in chain time. 0 means 'last active second'."""
        return max(0, self.expires_at - self.chain_now) if self.zone_live else 0


class Registry(Protocol):
    async def lookup(self, name: str, qtype: int) -> Lookup: ...


class RegistryError(Exception):
    """Chain unreachable or erroring (an outage). Eligible for RFC 8767 serve-stale."""


class RpcClient:
    """One JSON-RPC endpoint with a pooled HTTP session and a concurrency cap (G-19/G-20)."""

    def __init__(
        self,
        url: str,
        timeout: float = 3.0,
        max_concurrency: int = 32,
        metrics: Metrics | None = None,
    ) -> None:
        self.url = url
        self._timeout = timeout
        self._max = max_concurrency
        self._sem = asyncio.Semaphore(max_concurrency)
        self._session: aiohttp.ClientSession | None = None
        self._ids = itertools.count(1)
        self.metrics = metrics or Metrics()

    async def _client(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self._timeout),
                connector=aiohttp.TCPConnector(limit=self._max),
            )
        return self._session

    async def rpc(self, method: str, params: list[Any]) -> Any:
        """One JSON-RPC call. Transport or RPC errors raise RegistryError (an outage)."""
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}
        start = time.monotonic()
        async with self._sem:
            try:
                session = await self._client()
                async with session.post(self.url, json=body) as resp:
                    reply = await resp.json(content_type=None)
            except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
                self.metrics.inc("bdns_rpc_errors_total", method=method)
                raise RegistryError(f"{method}: {exc!r}") from exc
            finally:
                self.metrics.observe("bdns_rpc_latency_seconds", time.monotonic() - start, method=method)
        if not isinstance(reply, dict) or "error" in reply or "result" not in reply:
            self.metrics.inc("bdns_rpc_errors_total", method=method)
            raise RegistryError(f"{method}: bad reply {reply!r:.200}")
        return reply["result"]

    async def close(self) -> None:
        if self._session is not None:
            await self._session.close()


def _parse_header(block: Any) -> Header:
    try:
        return Header(
            number=int(block["number"], 16),
            hash=str(block["hash"]).lower(),
            state_root=bytes.fromhex(block["stateRoot"][2:]),
            timestamp=int(block["timestamp"], 16),
        )
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise ProofError("block header is malformed") from exc


class HeaderSource:
    """The block header every proof of one lookup is verified against.

    quorum = 1: the first provider that answers is trusted (the others are failover only).

    quorum >= 2: every provider is asked for its view of the configured tag. The block used is
    the highest one that at least `quorum` providers have reached, so a provider that is merely
    a block behind is not mistaken for a liar. Providers are then compared AT that block:
    `quorum` of them must report the identical header (hash, stateRoot, timestamp). It does not
    matter which provider is listed first: a lying or broken one is outvoted, counted in
    `bdns_header_disagreements_total` and logged. If the providers that answered disagree and
    no group reaches the quorum (or two different groups do), that is tampering: ProofError,
    which is SERVFAIL and never stale. If too few providers answer at all, it is an outage:
    RegistryError.

    Independence of the providers is the operator's responsibility: providers that share an
    upstream node will agree with each other even when that upstream lies.

    Headers are reused for `max_age` seconds, which saves a round trip per cache miss.
    """

    def __init__(
        self,
        clients: list[RpcClient],
        tag: str = "latest",
        quorum: int = 1,
        max_age: float = 1.0,
        clock=time.monotonic,
        metrics: Metrics | None = None,
    ) -> None:
        if not clients:
            raise ValueError("at least one RPC client is required")
        if not 1 <= quorum <= len(clients):
            raise ValueError("quorum must be between 1 and the number of RPC URLs")
        self.clients, self.tag, self.quorum, self.max_age = clients, tag, quorum, max_age
        self.metrics = metrics or Metrics()
        self._clock = clock
        self._cached: tuple[float, Header] | None = None
        self._lock = asyncio.Lock()

    async def get(self) -> Header:
        async with self._lock:
            now = self._clock()
            if self._cached and now - self._cached[0] < self.max_age:
                return self._cached[1]
            header = await self._fetch()
            self._cached = (now, header)
            return header

    def invalidate(self) -> None:
        self._cached = None

    async def _ask(self, index: int, block: str) -> Header | None | ProofError:
        """One provider's header for `block`: None if it is unreachable or does not have that
        block (yet); a ProofError value if its reply is present but malformed."""
        try:
            result = await self.clients[index].rpc("eth_getBlockByNumber", [block, False])
        except RegistryError:
            return None
        if result is None:
            return None
        try:
            return _parse_header(result)
        except ProofError as exc:
            return exc

    async def _fetch(self) -> Header:
        n = len(self.clients)
        if self.quorum == 1:
            return await self._first_available()

        views = await asyncio.gather(*(self._ask(i, self.tag) for i in range(n)))
        numbers = sorted((v.number for v in views if isinstance(v, Header)), reverse=True)
        broken = [i for i, v in enumerate(views) if isinstance(v, ProofError)]
        if len(numbers) < self.quorum:
            if broken:
                raise ProofError(
                    f"header quorum failed: {len(numbers)} usable of {n}, {len(broken)} malformed"
                )
            raise RegistryError(f"header quorum unreachable: {len(numbers)} of {self.quorum} answered")
        target = numbers[self.quorum - 1]  # the highest block `quorum` providers have reached

        async def at_target(i: int) -> Header | None | ProofError:
            v = views[i]
            if not isinstance(v, Header):
                return v
            if v.number == target:
                return v
            if v.number < target:
                return None  # a block behind: it has no opinion about `target` yet
            return await self._ask(i, hex(target))

        groups: dict[tuple[str, bytes, int], list[int]] = {}
        dissent = list(broken)
        for i, h in enumerate(await asyncio.gather(*(at_target(i) for i in range(n)))):
            if isinstance(h, ProofError) or (isinstance(h, Header) and h.number != target):
                if i not in dissent:
                    dissent.append(i)  # malformed, or answered with a different block
            elif isinstance(h, Header):
                groups.setdefault((h.hash, h.state_root, h.timestamp), []).append(i)

        winners = [g for g in groups.values() if len(g) >= self.quorum]
        if len(winners) == 1:
            agreed = winners[0]
            others = sorted(set(dissent) | {i for g in groups.values() if g is not agreed for i in g})
            if others:
                self.metrics.inc("bdns_header_disagreements_total", len(others))
                log.warning(
                    "block %d: provider(s) %s disagree with the quorum and were outvoted",
                    target, ", ".join(self.clients[i].url for i in others),
                )
            key = next(k for k, g in groups.items() if g is agreed)
            return Header(target, key[0], key[1], key[2], tuple(agreed))
        if len(winners) > 1:
            raise ProofError(f"header quorum ambiguous at block {target}: {len(winners)} groups reach it")
        if len(groups) > 1 or dissent:
            self.metrics.inc("bdns_header_disagreements_total", sum(len(g) for g in groups.values()))
            raise ProofError(
                f"header quorum failed at block {target}: providers disagree and no "
                f"{self.quorum} of them match"
            )
        have = sum(len(g) for g in groups.values())
        raise RegistryError(f"header quorum unreachable: {have} of {self.quorum} have block {target}")

    async def _first_available(self) -> Header:
        """quorum = 1: trust the first provider that returns a usable header."""
        failure: Exception = RegistryError("no RPC provider answered")
        for i in range(len(self.clients)):
            try:
                result = await self.clients[i].rpc("eth_getBlockByNumber", [self.tag, False])
                return replace(_parse_header(result), providers=(i,))
            except ProofError as exc:
                failure = exc  # malformed header: remember it, try the next provider
            except RegistryError as exc:
                if not isinstance(failure, ProofError):
                    failure = exc
        raise failure


class RpcRegistry:
    def __init__(
        self,
        rpc_url: str | list[str],
        address: str,
        zone: str = "bdns",
        timeout: float = 3.0,
        *,
        block_tag: str = "latest",
        quorum: int = 1,
        expected_code_hash: str | None = None,
        header_max_age: float = 1.0,
        max_concurrency: int = 32,
        metrics: Metrics | None = None,
        registry_tld: str | None = None,
    ) -> None:
        """`zone` is the DNS zone served; `registry_tld` (default: the zone) is the contract's TLD
        label. They differ for a gateway delegation (G-23): zone "bdns.example.org" served from a
        registry whose names end in ".bdns"."""
        urls = [rpc_url] if isinstance(rpc_url, str) else list(rpc_url)
        self.metrics = metrics or Metrics()
        self.clients = [RpcClient(u, timeout, max_concurrency, self.metrics) for u in urls]
        self.headers = HeaderSource(
            self.clients, block_tag, quorum, header_max_age, metrics=self.metrics
        )
        self.address = address
        self.zone = zone.rstrip(".").lower()
        self.tld = (registry_tld or self.zone).rstrip(".").lower()
        self._address_bytes = bytes.fromhex(address.removeprefix("0x"))
        if len(self._address_bytes) != 20:
            raise ValueError("registry address must be 20 bytes")
        self._code_hash = (
            bytes.fromhex(expected_code_hash.removeprefix("0x")) if expected_code_hash else None
        )
        if self._code_hash is not None and len(self._code_hash) != 32:
            raise ValueError("expected code hash must be 32 bytes")
        self._tld_node = int.from_bytes(node_of(self.tld), "big")

    def to_registry(self, name: str) -> str:
        """DNS name under `zone` -> the contract's name under `tld` (identity if they match)."""
        if self.tld == self.zone:
            return name
        return name[: -len(self.zone)] + self.tld

    async def rpc(self, method: str, params: list[Any]) -> Any:
        """A call for the invalidation poller: the first provider that answers. Its results are
        never trusted for answers (they only trigger cache evictions)."""
        failure: RegistryError = RegistryError("no RPC provider configured")
        for client in self.clients:
            try:
                return await client.rpc(method, params)
            except RegistryError as exc:
                failure = exc
        raise failure

    async def close(self) -> None:
        for c in self.clients:
            await c.close()

    async def _prove(self, header: Header, slots: list[int]) -> dict[int, int]:
        """Storage values proven against `header`. Any provider may supply the proof, because it
        is checked against the agreed header: the providers that vouched for the header are
        asked first and the rest are failover. A provider whose proof does not verify is skipped
        and counted; if nobody can prove the data the lookup fails closed (ProofError)."""
        if not slots:
            return {}
        params = [self.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots], hex(header.number)]
        order = list(header.providers) + [i for i in range(len(self.clients)) if i not in header.providers]
        failure: Exception = RegistryError("no RPC provider configured")
        for i in order:
            try:
                response = await self.clients[i].rpc("eth_getProof", params)
                return verify_storage(header.state_root, self._address_bytes, slots, response, self._code_hash)
            except ProofError as exc:
                failure = exc
                self.metrics.inc("bdns_provider_bad_proofs_total")
                log.warning("provider %s returned a proof that does not verify: %s", self.clients[i].url, exc)
            except RegistryError as exc:
                if not isinstance(failure, ProofError):
                    failure = exc
        raise failure

    async def lookup(self, name: str, qtype: int) -> Lookup:
        name = name.rstrip(".").lower()
        header = await self.headers.get()
        chain = name_chain(name, self.zone)
        if not chain:
            raise ValueError(f"{name} is not under .{self.zone}")
        too_deep = len(chain) > MAX_DEPTH
        chain = chain[:MAX_DEPTH]
        nodes = [node_of(self.to_registry(n)) for n in chain]

        # Round 1: the name chain.
        slots = [s for node in nodes for s in name_slots(node)]
        v = await self._prove(header, slots)
        recs = []
        for node in nodes:
            w0_slot, w1_slot, g_slot = name_slots(node)
            w0 = v[w0_slot]
            recs.append(
                {
                    "exp": w0 & _U64,
                    "pgen": (w0 >> 64) & _U64,
                    "depth": (w0 >> 128) & 0xFF,
                    "parent": v[w1_slot],
                    "gen": v[g_slot],
                }
            )
        top = recs[0]
        zone_live = top["depth"] == 1 and top["parent"] == self._tld_node and header.timestamp <= top["exp"]
        base = {
            "name": name,
            "zone_cut": chain[0],
            "expires_at": top["exp"],
            "chain_now": header.timestamp,
            "block": header.number,
        }
        if not zone_live:
            return Lookup(zone_live=False, exists=False, **base)
        exists = not too_deep
        for i in range(1, len(recs)):
            r, parent = recs[i], recs[i - 1]
            ok = (
                r["depth"] == i + 1
                and r["parent"] == int.from_bytes(nodes[i - 1], "big")
                and r["pgen"] == parent["gen"]
            )
            if not ok:
                exists = False
                break

        # Round 2: RRset header words.
        wanted: list[tuple[str, int, bytes, int]] = [
            ("zone", T_NS, nodes[0], top["gen"]),
            ("zone", T_DS, nodes[0], top["gen"]),
        ]
        if exists:
            gen = recs[-1]["gen"]
            types = [qtype] if qtype == T_CNAME else [qtype, T_CNAME]
            wanted += [("name", t, nodes[-1], gen) for t in types if not (len(chain) == 1 and t in (T_NS, T_DS))]
        hdr_slots = [rrset_slot(node, gen, t) for _, t, node, gen in wanted]
        hv = await self._prove(header, hdr_slots)

        # Round 3: data words of long RRsets.
        lengths = {s: bytes_length(hv[s]) for s in hdr_slots}
        long_slots = [d for s in hdr_slots for d in data_slots(s, lengths[s])]
        dv = await self._prove(header, long_slots)

        def rrset_at(s: int) -> tuple[bytes, ...]:
            raw = decode_bytes(hv[s], [dv[d] for d in data_slots(s, lengths[s])])
            return split_rrset(raw)

        rrsets: dict[int, tuple[bytes, ...]] = {}
        delegation: tuple[bytes, ...] = ()
        ds: tuple[bytes, ...] = ()
        for (where, t, _node, _gen), s in zip(wanted, hdr_slots):
            value = rrset_at(s)
            if where == "zone" and t == T_NS:
                delegation = value
            elif where == "zone" and t == T_DS:
                ds = value
            else:
                rrsets[t] = value
        if len(chain) == 1 and exists:  # the 2LD's own NS/DS answer from the zone words
            if qtype == T_NS:
                rrsets[T_NS] = delegation
            if qtype == T_DS:
                rrsets[T_DS] = ds
        return Lookup(
            zone_live=True, exists=exists, rrsets=rrsets, delegation=delegation, ds=ds, **base
        )
