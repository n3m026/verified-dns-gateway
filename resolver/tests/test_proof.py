"""Merkle-Patricia proof verification on a hand-built trie (no chain needed)."""

from __future__ import annotations

import pytest
import rlp
from eth_hash.auto import keccak

from bdns_resolver.proof import EMPTY_TRIE_ROOT, ProofError, verify_mpt, verify_storage
from bdns_resolver.registry import (
    bytes_length,
    data_slots,
    decode_bytes,
    name_chain,
    name_slots,
    node_of,
    rrset_slot,
    split_rrset,
)


def _leaf_trie(key: bytes, value: bytes) -> tuple[bytes, list[bytes]]:
    """Single-leaf trie: root = keccak(rlp([hp(path, leaf), value])). Returns (root, proof)."""
    path = keccak(key)  # 64 nibbles (even) -> hex-prefix flag 0x20
    node = rlp.encode([b"\x20" + path, value])
    return keccak(node), [node]


def test_valid_leaf_proof_returns_value():
    root, proof = _leaf_trie(b"slot", rlp.encode(b"\x2a"))
    assert rlp.decode(verify_mpt(root, b"slot", proof)) == b"\x2a"


def test_forged_value_breaks_the_hash_chain():
    root, _ = _leaf_trie(b"slot", rlp.encode(b"\x2a"))
    _, forged = _leaf_trie(b"slot", rlp.encode(b"\x66"))  # same key, attacker's value
    with pytest.raises(ProofError, match="hash"):
        verify_mpt(root, b"slot", forged)


def test_diverging_leaf_proves_absence():
    root, proof = _leaf_trie(b"slot", rlp.encode(b"\x2a"))
    assert verify_mpt(root, b"other-slot", proof) is None


def test_empty_trie_and_truncated_proof():
    assert verify_mpt(EMPTY_TRIE_ROOT, b"slot", []) is None
    root, _ = _leaf_trie(b"slot", rlp.encode(b"\x2a"))
    with pytest.raises(ProofError, match="ends"):
        verify_mpt(root, b"slot", [])


def test_garbage_node_rejected():
    garbage = b"\xff" * 40
    with pytest.raises(ProofError):
        verify_mpt(keccak(garbage), b"slot", [garbage])


@pytest.mark.parametrize(
    "response",
    [{}, {"accountProof": [], "storageHash": "nothex", "storageProof": []}, {"accountProof": None}],
)
def test_malformed_get_proof_response(response):
    with pytest.raises(ProofError):
        verify_storage(b"\x11" * 32, b"\x22" * 20, [1], response)


def test_decode_solidity_bytes():
    rd = bytes([0, 4, 192, 0, 2, 10])  # one A record (192.0.2.10), contract framing
    short = int.from_bytes(rd.ljust(31, b"\x00") + bytes([2 * len(rd)]), "big")
    assert decode_bytes(short, []) == rd
    long = bytes(range(40))  # 40 bytes: long layout, data at keccak(slot)
    data = [int.from_bytes(long[:32], "big"), int.from_bytes(long[32:].ljust(32, b"\x00"), "big")]
    assert decode_bytes(2 * len(long) + 1, data) == long
    with pytest.raises(ProofError):
        bytes_length(2 * 513 + 1)  # longer than MAX_RRSET_BYTES
    with pytest.raises(ProofError):
        bytes_length(2 * 40)  # short flag with an impossible length
    with pytest.raises(ProofError):
        bytes_length(2 * 20 + 1)  # long flag with a length that fits inline
    assert data_slots(7, 31) == [] and len(data_slots(7, 512)) == 16


def test_split_rrset_framing():
    assert split_rrset(b"") == ()
    assert split_rrset(b"\x00\x01a\x00\x02bc") == (b"a", b"bc")
    for bad in (b"\x00", b"\x00\x03ab", b"\x00\x00", b"\x00\x01a\x00"):
        with pytest.raises(ProofError):
            split_rrset(bad)


def test_name_chain():
    assert name_chain("www.Example.bdns.", "bdns") == ["example.bdns", "www.example.bdns"]
    assert name_chain("a.b.c.d.e.bdns", "bdns")[0] == "e.bdns"
    assert name_chain("bdns", "bdns") == [] and name_chain("example.bdnsx", "bdns") == []


def test_slot_derivations_match_solidity():
    """Same formulas as test_StorageLayoutPinned (forge): keccak(key . slot) nesting."""
    node = node_of("www.example.bdns")
    base, word1, gen = name_slots(node)
    assert base == int.from_bytes(keccak(node + (13).to_bytes(32, "big")), "big")
    assert word1 == base + 1
    assert gen == int.from_bytes(keccak(node + (14).to_bytes(32, "big")), "big")
    l1 = keccak(node + (15).to_bytes(32, "big"))
    l2 = keccak((1).to_bytes(32, "big") + l1)
    assert rrset_slot(node, 1, 1) == int.from_bytes(keccak((1).to_bytes(32, "big") + l2), "big")


# ----------------------- reference trie builder (exercises branch/extension/inline paths)


def _hp(nibs: list[int], leaf: bool) -> bytes:
    flag = (2 if leaf else 0) + len(nibs) % 2
    nibs = ([flag] if len(nibs) % 2 else [flag, 0]) + nibs
    return bytes(nibs[i] << 4 | nibs[i + 1] for i in range(0, len(nibs), 2))


def _nibs(b: bytes) -> list[int]:
    return [n for x in b for n in (x >> 4, x & 15)]


class Trie:
    """Minimal Merkle-Patricia trie over keccak(key) paths, enough to produce real proofs."""

    def __init__(self, items: dict[bytes, bytes]) -> None:
        self.db: dict[bytes, bytes] = {}
        paths = {tuple(_nibs(keccak(k))): v for k, v in items.items()}
        self.root_node = self._build(paths, 0)
        enc = rlp.encode(self.root_node)
        self.root = keccak(enc)
        self.db[self.root] = enc

    def _ref(self, node):
        enc = rlp.encode(node)
        if len(enc) < 32:
            return node  # inlined in the parent
        self.db[keccak(enc)] = enc
        return keccak(enc)

    def _build(self, paths: dict, depth: int):
        if len(paths) == 1:
            (path, value), = paths.items()
            return [_hp(list(path[depth:]), True), value]
        keys = list(paths)
        cp = 0
        while all(k[depth + cp] == keys[0][depth + cp] for k in keys):
            cp += 1
        if cp:
            return [_hp(list(keys[0][depth : depth + cp]), False), self._ref(self._build(paths, depth + cp))]
        branch: list = [b""] * 17
        for n in range(16):
            sub = {k: v for k, v in paths.items() if k[depth] == n}
            if sub:
                branch[n] = self._ref(self._build(sub, depth + 1))
        return branch

    def proof(self, key: bytes) -> list[bytes]:
        out, node, path = [self.db[self.root]], self.root_node, _nibs(keccak(key))
        while True:
            if len(node) == 17:
                ref, path = node[path[0]], path[1:]
            else:
                rest = _nibs(node[0])[1 if _nibs(node[0])[0] % 2 else 2 :]
                if _nibs(node[0])[0] >= 2 or path[: len(rest)] != rest:
                    return out
                ref, path = node[1], path[len(rest) :]
            if ref == b"":
                return out
            if isinstance(ref, list):
                node = ref
            else:
                out.append(self.db[ref])
                node = rlp.decode(self.db[ref])


def _keys_sharing_prefix(n: int) -> list[bytes]:
    """Keys whose keccak paths share a first nibble, forcing an extension node."""
    first = _nibs(keccak(b"k0"))[0]
    return [k for k in (f"k{i}".encode() for i in range(2000)) if _nibs(keccak(k))[0] == first][:n]


@pytest.mark.parametrize("n", [2, 3, 17, 200])
def test_reference_trie_proofs_verify(n):
    items = {f"key-{i}".encode(): rlp.encode(i.to_bytes(4, "big")) for i in range(n)}
    trie = Trie(items)
    for k, v in items.items():
        assert verify_mpt(trie.root, k, trie.proof(k)) == v
    assert verify_mpt(trie.root, b"absent", trie.proof(b"absent")) is None


def test_extension_and_inline_nodes():
    items = {k: b"\x01" for k in _keys_sharing_prefix(2)}  # tiny values -> inlined leaves
    trie = Trie(items)
    assert len(trie.root_node) == 2  # root is an extension
    for k in items:
        assert verify_mpt(trie.root, k, trie.proof(k)) == b"\x01"


def _world(slots: dict[int, int], account_fields: int = 4):
    """A state trie holding one contract whose storage trie holds `slots`."""
    storage = Trie({s.to_bytes(32, "big"): rlp.encode(v.to_bytes(32, "big").lstrip(b"\0")) for s, v in slots.items()})
    address = b"\x5f" * 20
    account = [b"\x01", b"", storage.root, keccak(b"code")][:account_fields]
    state = Trie({address: rlp.encode(account), b"\x00" * 20: rlp.encode([b"", b"", EMPTY_TRIE_ROOT, keccak(b"")])})
    response = {
        "accountProof": ["0x" + n.hex() for n in state.proof(address)],
        "storageHash": "0x" + storage.root.hex(),
        "storageProof": [
            {"key": hex(s), "value": hex(slots.get(s, 0)), "proof": ["0x" + n.hex() for n in storage.proof(s.to_bytes(32, "big"))]}
            for s in sorted(slots) + [999]
        ],
    }
    return state.root, address, sorted(slots) + [999], response


def test_verify_storage_end_to_end():
    root, address, slots, response = _world({5: 42, 7: 2**200})
    assert verify_storage(root, address, slots, response) == {5: 42, 7: 2**200, 999: 0}


@pytest.mark.parametrize(
    "tamper, match",
    [
        (lambda r, s: r["storageProof"].pop(), "count"),
        (lambda r, s: r["storageProof"][0].update(key="0x6"), "different slot"),
        (lambda r, s: r["storageProof"][0].update(value="0x2b"), "claimed"),
        (lambda r, s: r.update(storageHash="0x" + "00" * 32), "storageHash"),
    ],
)
def test_verify_storage_rejects_tampering(tamper, match):
    root, address, slots, response = _world({5: 42, 7: 1})
    tamper(response, slots)
    with pytest.raises(ProofError, match=match):
        verify_storage(root, address, slots, response)


def test_verify_storage_rejects_missing_or_malformed_account():
    root, address, slots, response = _world({5: 42})
    with pytest.raises(ProofError, match="does not exist"):
        verify_storage(root, b"\x99" * 20, slots, response)
    root, address, slots, response = _world({5: 42}, account_fields=3)
    with pytest.raises(ProofError, match="nonce"):
        verify_storage(root, address, slots, response)


def test_verify_storage_pins_code_hash():
    root, address, slots, response = _world({5: 42})
    assert verify_storage(root, address, slots, response, keccak(b"code"))[5] == 42
    with pytest.raises(ProofError, match="code hash"):
        verify_storage(root, address, slots, response, keccak(b"other code"))


def test_structurally_invalid_nodes():
    bad_hp = rlp.encode([b"\xf0", b"x"])  # hex-prefix flag 0xf
    with pytest.raises(ProofError, match="hex-prefix"):
        verify_mpt(keccak(bad_hp), b"k", [bad_hp])
    three = rlp.encode([b"a", b"b", b"c"])
    with pytest.raises(ProofError, match="neither"):
        verify_mpt(keccak(three), b"k", [three])
    not_list = rlp.encode(b"\x01" * 40)
    with pytest.raises(ProofError, match="not a list"):
        verify_mpt(keccak(not_list), b"k", [not_list])
    bad_ref = rlp.encode([b"\x01\x02"] * 17)  # 2-byte child reference
    with pytest.raises(ProofError, match="reference"):
        verify_mpt(keccak(bad_ref), b"k", [bad_ref])
