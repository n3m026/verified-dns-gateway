"""EIP-1186 (`eth_getProof`) verification: Merkle-Patricia proofs checked against a block's
stateRoot, so storage values are accepted only if they hash up to that root.

Trust anchor: the block header (its `stateRoot`) still comes from the RPC. Proofs stop an RPC
from forging individual values inconsistent with that header; they do not stop an RPC that
serves a fully fabricated header. Anchoring the header (light client, or a second independent
RPC) is out of scope here.
"""

from __future__ import annotations

import rlp
from eth_hash.auto import keccak

EMPTY_TRIE_ROOT = keccak(rlp.encode(b""))


class ProofError(Exception):
    """A proof is missing, malformed, or does not verify. Never served stale; always SERVFAIL."""


def _nibbles(b: bytes) -> list[int]:
    return [n for byte in b for n in (byte >> 4, byte & 0x0F)]


def _hex_prefix(encoded: bytes) -> tuple[list[int], bool]:
    """Decode a leaf/extension path (Ethereum yellow paper, appendix C)."""
    nib = _nibbles(encoded)
    if not nib or nib[0] > 3:
        raise ProofError("bad hex-prefix path")
    is_leaf = nib[0] >= 2
    return (nib[1:] if nib[0] % 2 else nib[2:]), is_leaf


def verify_mpt(root: bytes, key: bytes, proof: list[bytes]) -> bytes | None:
    """Walk `proof` from `root` along keccak(key).

    Returns the RLP-encoded value stored at that key, or None if the proof shows the key is
    absent. Raises ProofError for anything that does not verify.
    """
    if root == EMPTY_TRIE_ROOT:
        return None
    path = _nibbles(keccak(key))
    remaining = iter(proof)
    ref: bytes | list = root
    while True:
        if isinstance(ref, list):  # node < 32 bytes, embedded in its (already hashed) parent
            node = ref
        else:
            if ref == b"":
                return None  # empty branch slot: key absent
            if len(ref) != 32:
                raise ProofError("bad node reference")
            try:
                raw = next(remaining)
            except StopIteration:
                raise ProofError("proof ends before the key's path") from None
            if keccak(raw) != ref:
                raise ProofError("node hash does not match its reference")
            try:
                node = rlp.decode(raw)
            except rlp.exceptions.DecodingError as exc:
                raise ProofError("node is not valid RLP") from exc
        if not isinstance(node, list):
            raise ProofError("node is not a list")
        if len(node) == 17:  # branch
            if not path:
                raise ProofError("path exhausted at a branch")  # keys are fixed 32-byte hashes
            ref, path = node[path[0]], path[1:]
        elif len(node) == 2:  # leaf or extension
            rest, is_leaf = _hex_prefix(node[0])
            if is_leaf:
                return node[1] if rest == path else None  # diverging leaf proves absence
            if path[: len(rest)] != rest:
                return None  # diverging extension proves absence
            ref, path = node[1], path[len(rest):]
        else:
            raise ProofError("node has neither 2 nor 17 items")


def _hex(b: str) -> bytes:
    if not isinstance(b, str) or not b.startswith("0x"):
        raise ProofError("expected 0x-hex string")
    try:
        return bytes.fromhex(b[2:])
    except ValueError as exc:
        raise ProofError("invalid hex") from exc


def verify_storage(
    state_root: bytes,
    address: bytes,
    slots: list[int],
    response: dict,
    expected_code_hash: bytes | None = None,
) -> dict[int, int]:
    """Verify an eth_getProof response for `address` and `slots` against `state_root`.

    Returns {slot: value}. Values claimed by the RPC must equal the proven values; any
    disagreement is treated as tampering. With `expected_code_hash`, the proven account must
    also run exactly that bytecode, so storage is never decoded with the wrong layout (G-03).
    """
    try:
        account_proof = [_hex(n) for n in response["accountProof"]]
        claimed_storage_hash = _hex(response["storageHash"])
        storage = response["storageProof"]
    except (KeyError, TypeError) as exc:
        raise ProofError("eth_getProof response is missing fields") from exc

    account_rlp = verify_mpt(state_root, address, account_proof)
    if account_rlp is None:
        raise ProofError("registry account does not exist at this block")
    account = rlp.decode(account_rlp)
    if not isinstance(account, list) or len(account) != 4:
        raise ProofError("account is not [nonce, balance, storageRoot, codeHash]")
    storage_root = account[2]
    if expected_code_hash is not None and account[3] != expected_code_hash:
        raise ProofError("registry account runs unexpected bytecode (code hash mismatch)")
    if storage_root != claimed_storage_hash:
        raise ProofError("storageHash differs from the proven account's storageRoot")

    if len(storage) != len(slots):
        raise ProofError("storage proof count mismatch")
    values: dict[int, int] = {}
    for slot, item in zip(slots, storage):
        try:
            key = int(item["key"], 16)  # nodes may echo it unpadded; compare as a number
            nodes = [_hex(n) for n in item["proof"]]
            claimed = int(item["value"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            raise ProofError("malformed storage proof entry") from exc
        if key != slot:
            raise ProofError("storage proof is for a different slot")
        encoded = verify_mpt(storage_root, slot.to_bytes(32, "big"), nodes)
        proven = 0 if encoded is None else int.from_bytes(rlp.decode(encoded), "big")
        if proven != claimed:
            raise ProofError("RPC-claimed storage value differs from the proven value")
        values[slot] = proven
    return values
