#!/usr/bin/env python3
"""Hand-written mutation check: inject one known bug at a time, run the relevant test suite,
and require it to FAIL (the mutant is "killed"). Every file is restored from memory even if a
run crashes. Exit 1 if any mutant survives or does not apply.

    python scripts/mutation_check.py               # contracts + resolver
    python scripts/mutation_check.py contracts     # v3 Solidity mutants (forge test)
    python scripts/mutation_check.py resolver      # resolver mutants (pytest, incl. Anvil e2e)

Needs forge (and anvil for the resolver suite) on PATH and the resolver installed in the
current Python environment (`pip install -e "resolver[dev]"`).
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
REG = ROOT / "src/v3/BdnsRegistry.sol"
RAR = ROOT / "src/v3/BdnsRegistrar.sol"
RES = ROOT / "resolver/src/bdns_resolver"

CONTRACT_MUTANTS = [
    ("C1 drop generation check in _alive", REG,
     "if (generation[parent] != n.parentGeneration) return false;", ""),
    ("C2 drop authorisation in _requireAuthorized", REG,
     "if (!_isAuthorized(owner_, msg.sender, uint256(node))) revert NotAuthorized();", ""),
    ("C3 register ignores grace (reclaim while owned)", REG,
     "if (_alive(node, GRACE_PERIOD)) revert NameUnavailable();", ""),
    ("C4 setSubname does not bump generation", REG,
     "uint64 gen = ++generation[node];\n        _names[node] = NameRecord({\n            expiresAt: 0,",
     "uint64 gen = generation[node];\n        _names[node] = NameRecord({\n            expiresAt: 0,"),
    ("C5 NS/DS allowed below the 2LD", REG,
     "if ((rrtype == 2 || rrtype == 43) && depth != 1) revert InvalidRRtype();", ""),
    ("C6 commitment does not bind sender", RAR,
     "return keccak256(abi.encode(keccak256(bytes(label)), registrant, salt));",
     "return keccak256(abi.encode(keccak256(bytes(label)), address(0), salt));"),
    ("C7 premium without floor subtraction", RAR,
     "return v > floor ? v - floor : 0;", "return v;"),
    ("C8 price bounds removed", RAR,
     "bool bad = p == 0 || p > cur * MAX_PRICE_FACTOR || p * MAX_PRICE_FACTOR < cur;",
     "bool bad = p == 0 && cur == 0;"),
    ("C9 lapsed names transferable", REG,
     "if (!_alive(bytes32(tokenId), GRACE_PERIOD)) revert NotControllable();\n        }\n        return super._update",
     "\n        }\n        return super._update"),
    ("C10 IDNA hyphen rule dropped", REG,
     'if (len >= 4 && b[2] == "-" && b[3] == "-" && !(b[0] == "x" && b[1] == "n")) {',
     "if (false) {"),
]

RESOLVER_MUTANTS = [
    ("R1 accept RPC-claimed value without comparing to the proof", RES / "proof.py",
     '        if proven != claimed:\n            raise ProofError("RPC-claimed storage value differs from the proven value")',
     "        proven = claimed"),
    ("R2 subname chain ignores parent generation", RES / "registry.py",
     '                and r["pgen"] == parent["gen"]\n', "\n"),
    ("R3 2LD not bound to the configured TLD", RES / "registry.py",
     'zone_live = top["depth"] == 1 and top["parent"] == self._tld_node and',
     'zone_live = top["depth"] == 1 and'),
    ("R4 expired 2LD still answered", RES / "core.py",
     "        if not lookup.zone_live:\n            return self._nxdomain(r, qname, dnssec)\n", ""),
    ("R5 invalidation drops only the exact name, not its subtree", RES / "cache.py",
     "doomed = [k for k in self._entries if k[0] == name or k[0].endswith(suffix)]",
     "doomed = [k for k in self._entries if k[0] == name]"),
    ("R6 header quorum satisfied by a single provider", RES / "registry.py",
     "winners = [g for g in groups.values() if len(g) >= self.quorum]",
     "winners = [g for g in groups.values() if len(g) >= 1]"),
    ("R7 code-hash pin ignored", RES / "proof.py",
     "    if expected_code_hash is not None and account[3] != expected_code_hash:", "    if False:"),
    ("R8 NODATA NSEC also lists the denied type", RES / "signer.py",
     "                types.discard(dns.rdatatype.to_text(deny))", "                pass"),
    ("R9 server cookie not bound to client IP", RES / "cookies.py",
     "        ip_bytes = ipaddress.ip_address(ip).packed", '        ip_bytes = b""'),
    ("R10 no per-client TCP connection cap", RES / "tcp.py",
     "if self.open >= self.max_connections or self.per_client[ip] >= self.max_per_client:",
     "if self.open >= self.max_connections:"),
    ("R11 chain reorganisations not detected", RES / "invalidation.py",
     "    elif await _reorged(registry, cache, head, head_block):", "    elif False:"),
    ("R12 a provider one block behind counts as disagreeing", RES / "registry.py",
     "                return None  # a block behind: it has no opinion about `target` yet",
     "                return v"),
]


def run_suite(suite: str) -> subprocess.CompletedProcess:
    if suite == "contracts":
        return subprocess.run(["forge", "test", "--match-path", "test/v3/*"], cwd=ROOT,
                              capture_output=True, text=True, timeout=1200)
    env = dict(os.environ, REQUIRE_ANVIL="1")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"],
                          cwd=ROOT / "resolver", env=env, capture_output=True, text=True, timeout=1200)


def check(suite: str, mutants) -> list[tuple[str, str]]:
    results = []
    for name, path, old, new in mutants:
        original = path.read_text(encoding="utf-8")
        if old not in original:
            results.append((name, "MUTANT DID NOT APPLY (source changed?)"))
            continue
        try:
            path.write_text(original.replace(old, new, 1), encoding="utf-8", newline="\n")
            p = run_suite(suite)
            lines = (p.stdout + p.stderr).splitlines()
            failed = [ln for ln in lines if ln.startswith(("[FAIL", "FAILED", "ERROR"))]
            if p.returncode != 0 and failed:
                results.append((name, "killed by " + failed[0][:110]))
            elif p.returncode == 0:
                results.append((name, "SURVIVED"))
            else:
                results.append((name, "HARNESS ERROR: " + (lines[-1] if lines else "no output")))
        finally:
            path.write_text(original, encoding="utf-8", newline="\n")
        print(f"{results[-1][0]}: {results[-1][1]}", flush=True)
    return results


def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    results = []
    if which in ("all", "contracts"):
        results += check("contracts", CONTRACT_MUTANTS)
    if which in ("all", "resolver"):
        results += check("resolver", RESOLVER_MUTANTS)
    bad = [r for r in results if not r[1].startswith("killed")]
    print(f"\n{len(results) - len(bad)}/{len(results)} mutants killed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
