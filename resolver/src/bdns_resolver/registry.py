"""Proof-verified reads of SecureDNSRegistry storage over plain JSON-RPC.

The resolver never trusts `eth_call` results. For each lookup it pins one block, fetches that
block's header and an EIP-1186 proof (`eth_getProof`) for the domain's storage slots, and
decodes the record only after the Merkle-Patricia proofs verify against the header's
stateRoot (see proof.py for the remaining header trust).
"""

from __future__ import annotations

import asyncio
import itertools
from dataclasses import dataclass
from typing import Any, Protocol

import aiohttp
from eth_hash.auto import keccak

from .proof import ProofError, verify_storage

# Storage layout of SecureDNSRegistry (pinned by test_StorageLayoutPinned in the forge suite).
DOMAINS_SLOT = 5  # mapping(bytes32 nameHash => Domain)
# Domain: base+0 = owner (bytes 0..19) | expiresAt (uint64, bytes 20..27); base+1 = deposit;
#         base+2 = record (Solidity string)
MAX_RECORD_LENGTH = 64  # contract-enforced, so a long record spans at most 2 data slots

_ADDR_MASK = (1 << 160) - 1
_U64_MASK = (1 << 64) - 1


@dataclass(frozen=True)
class Lookup:
    """Result of one verified lookup, evaluated at block timestamp `chain_now`."""

    active: bool
    record: str
    expires_at: int
    chain_now: int
    block: int = 0  # block number the proof was verified at

    @property
    def remaining(self) -> int:
        """Seconds of lease left, in chain time. 0 means 'last active second'."""
        return max(0, self.expires_at - self.chain_now) if self.active else 0


class Registry(Protocol):
    async def lookup(self, name: str) -> Lookup: ...


class RegistryError(Exception):
    """Chain unreachable or erroring (an outage). Eligible for RFC 8767 serve-stale."""


def name_hash(name: str) -> bytes:
    return keccak(name.encode())


def domain_slots(name: str) -> tuple[int, int, int]:
    """(packed owner/expiresAt slot, record slot, first long-string data slot)."""
    base = int.from_bytes(keccak(name_hash(name) + DOMAINS_SLOT.to_bytes(32, "big")), "big")
    record = base + 2
    data = int.from_bytes(keccak(record.to_bytes(32, "big")), "big")
    return base, record, data


def decode_string(word: int, data: list[int]) -> str:
    """Decode a Solidity `string` from its slot word and (for long strings) data slots."""
    if word & 1 == 0:  # short: bytes left-aligned, length * 2 in the lowest byte
        length = (word & 0xFF) // 2
        if length > 31:
            raise ProofError("invalid short-string length")
        raw = word.to_bytes(32, "big")[:length]
    else:  # long: slot holds length * 2 + 1, bytes live at keccak(slot) + i
        length = (word - 1) // 2
        if length > MAX_RECORD_LENGTH:
            raise ProofError("record longer than the contract allows")
        raw = b"".join(w.to_bytes(32, "big") for w in data)[:length]
    try:
        return raw.decode()
    except UnicodeDecodeError as exc:
        raise ProofError("record is not UTF-8") from exc


class RpcRegistry:
    def __init__(self, rpc_url: str, address: str, timeout: float = 3.0) -> None:
        self._url = rpc_url
        self._timeout = timeout
        self.address = address
        self._address_bytes = bytes.fromhex(address.removeprefix("0x"))
        if len(self._address_bytes) != 20:
            raise ValueError("registry address must be 20 bytes")
        self._ids = itertools.count(1)

    async def rpc(self, method: str, params: list[Any]) -> Any:
        """One JSON-RPC call. Transport or RPC errors raise RegistryError (an outage)."""
        body = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}
        try:
            # shortcut: one HTTP session per call (no pooling); fine at local query rates.
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self._timeout)
            ) as session:
                async with session.post(self._url, json=body) as resp:
                    reply = await resp.json(content_type=None)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            raise RegistryError(f"{method}: {exc!r}") from exc
        if not isinstance(reply, dict) or "error" in reply or "result" not in reply:
            raise RegistryError(f"{method}: bad reply {reply!r:.200}")
        return reply["result"]

    async def lookup(self, name: str) -> Lookup:
        block = await self.rpc("eth_getBlockByNumber", ["latest", False])
        try:
            number = block["number"]
            chain_now = int(block["timestamp"], 16)
            state_root = bytes.fromhex(block["stateRoot"][2:])
        except (KeyError, TypeError, ValueError) as exc:
            raise ProofError("block header is malformed") from exc

        base, record_slot, data = domain_slots(name)
        slots = [base, record_slot, data, data + 1]
        response = await self.rpc(
            "eth_getProof", [self.address, ["0x" + s.to_bytes(32, "big").hex() for s in slots], number]
        )
        values = verify_storage(state_root, self._address_bytes, slots, response)

        packed = values[base]
        owner = packed & _ADDR_MASK
        expires_at = (packed >> 160) & _U64_MASK
        active = owner != 0 and chain_now <= expires_at
        record = decode_string(values[record_slot], [values[data], values[data + 1]]) if active else ""
        return Lookup(active, record, expires_at, chain_now, int(number, 16))
