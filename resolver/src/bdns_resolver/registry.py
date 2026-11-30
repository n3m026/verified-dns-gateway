"""Read-only access to SecureDNSRegistry.resolve()."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol

import aiohttp
from web3 import AsyncHTTPProvider, AsyncWeb3

# Only the single view function the resolver needs; keeps this package independent of
# forge build artifacts.
REGISTRY_ABI = [
    {
        "type": "function",
        "name": "resolve",
        "stateMutability": "view",
        "inputs": [{"name": "name", "type": "string"}],
        "outputs": [
            {"name": "active", "type": "bool"},
            {"name": "record", "type": "string"},
            {"name": "expiresAt", "type": "uint64"},
        ],
    }
]


@dataclass(frozen=True)
class Lookup:
    """Result of one on-chain lookup, evaluated at block timestamp `chain_now`."""

    active: bool
    record: str
    expires_at: int
    chain_now: int

    @property
    def remaining(self) -> int:
        """Seconds of lease left, in chain time. 0 means 'last active second'."""
        return max(0, self.expires_at - self.chain_now) if self.active else 0


class Registry(Protocol):
    async def lookup(self, name: str) -> Lookup: ...


class RegistryError(Exception):
    """Chain unreachable or returned something unusable."""


class Web3Registry:
    def __init__(self, rpc_url: str, address: str, timeout: float = 3.0) -> None:
        self._timeout = timeout
        self._w3 = AsyncWeb3(
            AsyncHTTPProvider(
                rpc_url, request_kwargs={"timeout": aiohttp.ClientTimeout(total=timeout)}
            )
        )
        self._contract = self._w3.eth.contract(
            address=AsyncWeb3.to_checksum_address(address), abi=REGISTRY_ABI
        )

    async def lookup(self, name: str) -> Lookup:
        try:
            return await asyncio.wait_for(self._lookup(name), timeout=self._timeout * 2)
        except Exception as exc:  # any RPC/ABI/timeout failure maps to SERVFAIL upstream
            raise RegistryError(str(exc)) from exc

    async def _lookup(self, name: str) -> Lookup:
        # Pin both reads to one block so `active` and `chain_now` are consistent.
        block = await self._w3.eth.get_block("latest")
        active, record, expires_at = await self._contract.functions.resolve(name).call(
            block_identifier=block["number"]
        )
        return Lookup(bool(active), str(record), int(expires_at), int(block["timestamp"]))
