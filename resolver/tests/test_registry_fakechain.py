"""RpcRegistry against a fake JSON-RPC chain that serves REAL Merkle-Patricia proofs over
hand-crafted contract storage. This reaches states the contract never produces in normal use
(a 2LD under a different TLD, a subname from an older parent generation, a depth mismatch), so
the resolver's own chain-of-custody checks are tested directly. Found by mutation testing:
these checks had survived mutants R2 and R3."""

from __future__ import annotations

import dns.rcode
import pytest
import rlp
from aiohttp import web
from aiohttp.test_utils import TestServer
from eth_hash.auto import keccak

from bdns_resolver.cache import TTLCache
from bdns_resolver.core import Resolver
from bdns_resolver.proof import EMPTY_TRIE_ROOT
from bdns_resolver.registry import Lookup, RpcRegistry, name_slots, node_of, rrset_slot

from .conftest import CHAIN_T0, parse, query
from .test_proof import Trie

ADDRESS = "0x" + "5f" * 20
A = 1


class FakeChain:
    def __init__(self) -> None:
        self.storage: dict[int, int] = {}
        self.timestamp = CHAIN_T0

    def name(self, name: str, *, exp: int = 0, pgen: int = 0, depth: int = 1, parent: str | bytes = "bdns",
             gen: int = 1) -> None:
        node = node_of(name)
        w0, w1, g = name_slots(node)
        parent_node = node_of(parent) if isinstance(parent, str) else parent
        self.storage[w0] = exp | (pgen << 64) | (depth << 128)
        self.storage[w1] = int.from_bytes(parent_node, "big")
        self.storage[g] = gen

    def rrset(self, name: str, gen: int, rrtype: int, rdatas: list[bytes]) -> None:
        enc = b"".join(len(r).to_bytes(2, "big") + r for r in rdatas)
        assert len(enc) <= 31, "short encoding only in this fake"
        self.storage[rrset_slot(node_of(name), gen, rrtype)] = int.from_bytes(
            enc.ljust(31, b"\0") + bytes([2 * len(enc)]), "big")

    def world(self):
        items = {s.to_bytes(32, "big"): rlp.encode(v.to_bytes(32, "big").lstrip(b"\0"))
                 for s, v in self.storage.items() if v}
        storage = Trie(items or {b"\x01" * 32: rlp.encode(b"\x01")})
        address = bytes.fromhex(ADDRESS[2:])
        account = rlp.encode([b"\x01", b"", storage.root, keccak(b"code")])
        state = Trie({address: account, b"\0" * 20: rlp.encode([b"", b"", EMPTY_TRIE_ROOT, keccak(b"")])})
        return state, storage, address

    async def handle(self, request: web.Request) -> web.Response:
        body = await request.json()
        state, storage, address = self.world()
        if body["method"] == "eth_getBlockByNumber":
            result = {"number": "0x10", "hash": "0x" + "ab" * 32,
                      "stateRoot": "0x" + state.root.hex(), "timestamp": hex(self.timestamp)}
        elif body["method"] == "eth_getProof":
            _, slots, _ = body["params"]
            result = {
                "accountProof": ["0x" + n.hex() for n in state.proof(address)],
                "storageHash": "0x" + storage.root.hex(),
                "storageProof": [
                    {"key": s, "value": hex(self.storage.get(int(s, 16), 0)),
                     "proof": ["0x" + n.hex() for n in storage.proof(int(s, 16).to_bytes(32, "big"))]}
                    for s in slots
                ],
            }
        else:
            return web.json_response({"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32601}})
        return web.json_response({"jsonrpc": "2.0", "id": body["id"], "result": result})


@pytest.fixture
async def fake():
    chain = FakeChain()
    app = web.Application()
    app.router.add_post("/", chain.handle)
    server = TestServer(app)
    await server.start_server()
    registry = RpcRegistry(str(server.make_url("/")), ADDRESS, "bdns", header_max_age=0)
    yield chain, registry
    await registry.close()
    await server.close()


A_RDATA = [bytes([192, 0, 2, 1])]


async def test_live_2ld_and_subname(fake):
    chain, reg = fake
    chain.name("example.bdns", exp=CHAIN_T0 + 100, gen=3)
    chain.rrset("example.bdns", 3, A, A_RDATA)
    chain.name("www.example.bdns", depth=2, parent="example.bdns", pgen=3, gen=1)
    chain.rrset("www.example.bdns", 1, A, A_RDATA)
    top = await reg.lookup("example.bdns", A)
    assert top.zone_live and top.exists and top.rrsets[A] == tuple(A_RDATA)
    sub = await reg.lookup("www.example.bdns", A)
    assert sub.exists and sub.rrsets[A] == tuple(A_RDATA) and sub.expires_at == CHAIN_T0 + 100


async def test_2ld_must_belong_to_the_configured_tld(fake):
    """A record at node keccak("example.bdns") whose parent is another TLD's node must not be
    served as part of .bdns (mutant R3)."""
    chain, reg = fake
    chain.name("example.bdns", exp=CHAIN_T0 + 100, parent="other")
    chain.rrset("example.bdns", 1, A, A_RDATA)
    look = await reg.lookup("example.bdns", A)
    assert not look.zone_live and not look.exists


async def test_subname_from_older_parent_generation_does_not_exist(fake):
    """The parent was re-registered (generation 3 -> 4); the old subname must vanish (R2)."""
    chain, reg = fake
    chain.name("example.bdns", exp=CHAIN_T0 + 100, gen=4)
    chain.name("www.example.bdns", depth=2, parent="example.bdns", pgen=3, gen=1)
    chain.rrset("www.example.bdns", 1, A, A_RDATA)
    look = await reg.lookup("www.example.bdns", A)
    assert look.zone_live and not look.exists


@pytest.mark.parametrize("depth, parent", [(3, "example.bdns"), (2, "elsewhere.bdns"), (0, "example.bdns")])
async def test_subname_with_wrong_depth_or_parent_does_not_exist(fake, depth, parent):
    chain, reg = fake
    chain.name("example.bdns", exp=CHAIN_T0 + 100, gen=1)
    chain.name("www.example.bdns", depth=depth, parent=parent, pgen=1, gen=1)
    assert not (await reg.lookup("www.example.bdns", A)).exists


async def test_expired_and_deeper_than_max_depth(fake):
    chain, reg = fake
    chain.name("old.bdns", exp=CHAIN_T0 - 1)
    assert not (await reg.lookup("old.bdns", A)).zone_live
    chain.name("example.bdns", exp=CHAIN_T0 + 100)
    deep = await reg.lookup("a.b.c.d.example.bdns", A)  # depth 5: can never exist
    assert deep.zone_live and not deep.exists


async def test_inconsistent_lookup_is_never_answered(clock):
    """Defence in depth in the answer builder: a lookup claiming the name exists while its 2LD
    is not live is still NXDOMAIN (mutant R4)."""

    class Inconsistent:
        async def lookup(self, name, qtype):
            return Lookup(name=name, zone_live=False, exists=True, rrsets={A: tuple(A_RDATA)},
                          zone_cut=name, chain_now=CHAIN_T0)

    res = Resolver(Inconsistent(), TTLCache(30, 5, clock=clock), "bdns")
    r = parse((await res.handle(query("example.bdns."), udp=True)).wire)
    assert r.rcode() == dns.rcode.NXDOMAIN and not r.answer


async def test_gateway_zone_maps_to_the_registry_tld(fake):
    """G-23: serve the registry's ".bdns" names under a delegated real zone. The contract only
    knows "example.bdns"; the resolver answers "example.bdns.example.org"."""
    chain, _ = fake
    reg = RpcRegistry(fake[1].clients[0].url, ADDRESS, "bdns.example.org", header_max_age=0,
                      registry_tld="bdns")
    try:
        chain.name("example.bdns", exp=CHAIN_T0 + 100, gen=1)
        chain.rrset("example.bdns", 1, A, A_RDATA)
        look = await reg.lookup("example.bdns.example.org", A)
        assert look.exists and look.rrsets[A] == tuple(A_RDATA)
        assert look.zone_cut == "example.bdns.example.org"  # names stay in the DNS namespace
        # without the mapping the same registry has nothing under the external zone
        plain = RpcRegistry(fake[1].clients[0].url, ADDRESS, "bdns.example.org", header_max_age=0)
        assert not (await plain.lookup("example.bdns.example.org", A)).zone_live
        await plain.close()
    finally:
        await reg.close()


def test_gateway_cache_invalidates_by_registry_node(clock):
    """Events carry the contract's node (keccak("example.bdns")); the cache must map it back to
    the DNS names it holds (under bdns.example.org) and drop their subtree."""
    from bdns_resolver.registry import node_of as node

    reg = RpcRegistry("http://127.0.0.1:9", ADDRESS, "bdns.example.org", registry_tld="bdns")
    cache = TTLCache(300, 5, clock=clock, name_map=reg.to_registry)
    look = Lookup(name="www.example.bdns.example.org", zone_live=True, exists=True,
                  expires_at=CHAIN_T0 + 3600, chain_now=CHAIN_T0)
    cache.put(("www.example.bdns.example.org", A), look)
    assert cache.invalidate_hash(node("example.bdns")) == 1
    assert reg.to_registry("www.example.bdns.example.org") == "www.example.bdns"
