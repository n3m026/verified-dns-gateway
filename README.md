# verified-dns-gateway

**Repository:** https://github.com/n3m026/verified-dns-gateway

A DNS registry whose records live in a Solidity contract (`SecureDNSRegistry`), with a
resolver that answers real DNS queries (UDP, TCP and DNS-over-HTTPS, RFC 8484) from that
contract, verifying every record with EIP-1186 Merkle-Patricia proofs, and a read-only
monitoring dashboard. The contract is checked with unit,
exploit, fuzz, stateful-invariant and Halmos symbolic tests and Slither. The whole stack
starts with one command.

> This is a portfolio and research project. The security review is a **self-review, not a
> third-party audit** ([SECURITY_AUDIT.md](SECURITY_AUDIT.md)). The compose stack uses
> Anvil's public test keys and is for local use only.

| Document | Content |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Commit-reveal lifecycle, resolution flow, compose topology, CI jobs (Mermaid) |
| [THREAT_MODEL.md](THREAT_MODEL.md) | STRIDE for contract, resolver, dashboard and supply chain, each mitigation mapped to a test |
| [SECURITY_AUDIT.md](SECURITY_AUDIT.md) | Contract scope, findings fixed, Slither triage, mutation check, limits of the verification |

## Quickstart: one command

Requires Docker with Compose v2.

```bash
git clone --recurse-submodules https://github.com/n3m026/verified-dns-gateway.git
cd verified-dns-gateway
docker compose up --build
```

| Service | Address | What it is |
|---|---|---|
| `anvil` | `http://127.0.0.1:8545` | Local EVM node (chain 31337) |
| `deployer` | one-shot | Deploys the registry, seeds `example.bdns` → `192.0.2.10` and `v6.bdns` → `2001:db8::10` through commit-reveal |
| `resolver` | UDP + TCP `127.0.0.1:5300`, DoH `http://127.0.0.1:8053/dns-query` | Answers `.bdns` from proof-verified contract storage |
| `dashboard` | `http://127.0.0.1:8080` | Live contract health, domain lookup, decoded event log, optional wallet |

```bash
dig @127.0.0.1 -p 5300 example.bdns A +short        # 192.0.2.10
python3 scripts/smoke_test.py                       # 14 end-to-end checks
```

## Verified results

Every number below comes from a real run: local Foundry 1.10.1, and the GitHub Actions
`ubuntu-latest` jobs in `.github/workflows/ci.yml`.

| Layer | Result |
|---|---|
| Forge tests | 52 pass: 23 unit, 28 exploit, 1 invariant suite with 5 properties |
| Fuzzing (CI profile) | 5,000 runs per fuzz test; invariants with 6 actors × 16 names, 1,000 runs × 128 calls = **128,000 calls, 0 violations** |
| Halmos | **10/10** symbolic `check_*` properties; 8 of them over **symbolic storage** (owner, expiry, deposit, both accounting pools, forced ETH) |
| Contract coverage | **100%** lines (142/142), statements (191/191), branches (25/25), functions (28/28) |
| Slither 0.11.6 | **0 findings** at `--fail-low`; intentional ones triaged per call site |
| Mutation check | 8 contract bugs (3 against the symbolic checks), 8 resolver bugs and 1 ABI drift injected by hand; all caught |
| Resolver | **101 pytest pass, 96% branch coverage**, Bandit 0 issues, incl. Anvil end-to-end, forged-proof and invalidation tests |
| Dashboard | 43 vitest tests (incl. ABI-drift check against the forge artifact), ESLint, typecheck, `npm audit` 0 vulnerabilities |
| Containers | Trivy image + filesystem scans fail CI on fixable HIGH/CRITICAL; findings fixed (resolver: libzstd1, setuptools; dashboard: 64 Alpine packages) |
| Compose smoke | **14/14 checks** in CI (incl. RFC 7766 TCP and ANY refusal); resolver, dashboard and anvil verified read-only, `cap_drop: ALL`, `no-new-privileges`, non-root |

### Gas (forge gas report, `SecureDNSRegistry`)

Deployment: 2,381,043 gas (11,324 bytes).

| Function | Min | Median | Max |
|---|---:|---:|---:|
| `commit` | 23,733 | 47,890 | 47,890 |
| `register` | 30,725 | 181,766 | 181,790 |
| `update` | 25,288 | 28,043 | 39,375 |
| `updateWithSig` | 27,316 | 36,593 | 65,942 |
| `transfer` | 27,186 | 27,414 | 32,719 |
| `release` | 29,716 | 29,857 | 57,415 |
| `sweepExpired` | 25,436 | 68,071 | 68,071 |
| `withdrawForfeited` | 29,142 | 31,514 | 43,169 |
| `resolve` (view) | 3,480 | 6,423 | 6,423 |

Minimums are revert paths exercised by the exploit tests. Reproduce with
`forge test --gas-report --no-match-path "test/invariant/*"`.

## Components

### Contract: `src/SecureDNSRegistry.sol`

| Control | Mechanism |
|---|---|
| Front-running | Commit-reveal: `keccak256(abi.encode(keccak256(name), msg.sender, salt))`, reveal 60 s to 24 h after commit |
| Sybil registration | Exact refundable deposit per name (default 0.01 ETH) |
| Flooding | Exact sliding window: 5 registrations per address per rolling hour (ring buffer, O(1) gas) |
| Hijacking | Only the owner can update, transfer or release; expired names can be reclaimed after a 7-day grace period and the old deposit is forfeited |
| Renewal grace | `GRACE_PERIOD = 7 days`: at `expiresAt` the name stops resolving, but until `expiresAt + 7 days` only the owner can renew, transfer or release it |
| Expiry arithmetic | Leases 1 h–365 d; `expiresAt = SafeCast.toUint64(now + lease)` is exact or reverts, never wraps (fuzzed over the top of the `uint64` range) |
| Gasless updates | EIP-712 `updateWithSig`: per-owner nonce, deadline, domain separator bound to chain and contract; low-s enforced |
| Reentrancy | Checks-Effects-Interactions + `nonReentrant` on `register`, `release`, `withdrawForfeited` |
| Fund safety | `receive`/`fallback` revert; `totalActiveDeposits` and `forfeitedWei` tracked; admin withdraws only `forfeitedWei` |
| Name spoofing | Canonical lowercase LDH names only |
| Admin | `Ownable2Step` (renounce disabled), `Pausable`; `release` works while paused |

Accounting invariant: `address(this).balance >= totalActiveDeposits + forfeitedWei`
(`>=` because ETH can be force-sent via `selfdestruct`).

### Resolver: `resolver/`

Answers names under the managed TLD (default `.bdns`) **only** from the contract. They are
never forwarded upstream (`SERVFAIL` instead). Other names get `REFUSED` unless
`--upstream` is set.

**Proof-verified reads (EIP-1186).** The resolver never trusts `eth_call`:
1. It pins the latest block header (`stateRoot`, timestamp).
2. It fetches `eth_getProof` for the domain's storage slots (`_domains` at slot 5, with the
   struct's owner/expiry word, record word and long-string data slots).
3. It verifies the account proof against `stateRoot` and each storage proof against the
   proven `storageRoot` (`proof.py`), and rejects any RPC-claimed value that differs from the
   proven one.
4. Any missing, malformed or failing proof gives `SERVFAIL`.

Tested with a lying RPC proxy that forges values, proof nodes, `storageHash`, the account proof
or `stateRoot`: every case is `SERVFAIL`.

**Caching.** Answer TTL is `min(--max-cache-ttl, expiresAt − block.timestamp)`, so a cached
answer never outlives the lease. A background poller reads `eth_getLogs` every second and evicts
any name changed by `DomainRegistered/Updated/Transferred/Released/Expired`, so on-chain
changes show within 2 s (tested against Anvil with a 300 s TTL). RFC 8767 serve-stale is used
only when the RPC is unreachable, only for proof-verified positive answers still inside their
lease, with TTL ≤ 30 s and at most 1 day; proof failures are never served stale.

**Transports and abuse limits:**
- UDP and TCP (RFC 7766, 2-byte length framing, pipelining, 10 s idle timeout, 128 connections) on `5300`; DoH on `8053`
- binds `127.0.0.1` by default, and warns if it is bound publicly with forwarding on
- `ANY` queries are `REFUSED`
- UDP response rate limiting: token bucket per /24 (IPv4) or /56 (IPv6), 20/s with a burst of 40; over the limit every 2nd reply is a header-only `TC=1` "slip" (a real client retries over TCP), the rest are dropped; 10,000 buckets max
- 1232-byte query cap; UDP answers capped at 512 bytes or the client's EDNS size up to 1232, with `TC` set beyond that
- FORMERR and slip replies are never larger than the query
- at most 256 in-flight datagrams

DoH answers `GET ?dns=` and `POST application/dns-message`, and returns 400/405/413/414/415
on bad input.

```bash
cd resolver && pip install -e ".[dev]"
python -m bdns_resolver --registry <address> --rpc-url http://127.0.0.1:8545
```

### Dashboard: `dashboard/`

Vite + React + TypeScript + viem with no backend:
- reads go straight to the RPC every block
- writes (commit, reveal, update, release) are signed only by the user's own EIP-1193
  wallet; without a wallet the app is fully read-only

Hardening:
- strict CSP with no `unsafe-inline` or `unsafe-eval`
- raw-HTML sinks banned by ESLint and a grep check
- attacker-controlled on-chain strings rendered as text
- non-root nginx on a read-only filesystem

Event names for hash-only events (`DomainUpdated`, `DomainTransferred`, `DomainReleased`,
`DomainExpired`) are recovered from `DomainRegistered`.

## Test suites

| Suite | Content |
|---|---|
| `test/SecureDNSRegistry.t.sol` | Unit tests, plus the four v1.0 `test_KnownDefect_*` tests flipped into `test_Fixed_*` security assertions |
| `test/Exploits.t.sol` | Reentrancy, fuzzed takeover, expiry boundary, EIP-712 replay (cross-chain, cross-contract, high-s, forged), front-running, flood, forced ETH |
| `test/invariant/` | Multi-actor handler with a ghost model: (a) no hijack, (b) solvency, (c) deposit bookkeeping and sliding rate limit |
| `test/halmos/` | Symbolic ownership, expiry, commitment binding and deposit accounting |
| `resolver/tests/` | Anvil end-to-end, forged-RPC proofs, < 2 s invalidation, cache expiry and serve-stale scope, reference-trie proof tests, TCP framing and TC fallback, ANY, RRL, malformed packets, RFC 8484, no upstream leak |
| `dashboard/src/**/*.test.ts(x)` | Name rules, commitment fixture, config validation, panels against a fake chain, hostile strings, ABI drift |
| `scripts/smoke_test.py` | Compose stack end to end (stdlib only) |

## Develop and verify locally

```bash
# contract
forge build && forge test -vv
forge test --profile ci                                   # 5k fuzz, 1000x128 invariants
forge coverage --no-match-coverage "(test|script)/"
pip install slither-analyzer==0.11.6 halmos==0.3.3
slither . --config-file slither.config.json --fail-low
halmos --contract SecureDNSRegistryHalmosTest

# resolver (needs anvil + forge on PATH for the end-to-end tests)
cd resolver && pip install -e ".[dev]" && bandit -r src && REQUIRE_ANVIL=1 pytest --cov

# dashboard
cd dashboard && npm ci && npm run lint && npm run typecheck && npm test && npm run build
```

## Limitations

- **Self-review only.** Halmos checks start from a fixed setup, and the invariant fuzzing
  explores 3 actors × 8 names. Neither is a proof over all states (see
  [SECURITY_AUDIT.md](SECURITY_AUDIT.md#limits-of-this-verification)).
- **Contract:** simplified name rules (no IDNA, 63-byte label limit not enforced); the
  per-address rate limit is bypassable with many addresses (the deposit sets the cost); the
  admin is trusted to pause and set future deposits; a domain owned by a contract that
  rejects ETH cannot `release`. Halmos' symbolic storage covers every state satisfying the
  accounting invariants for one name, not every reachable state of the whole contract.
- **Resolver:**
  - **the block header is still trusted:** proofs stop an RPC from forging values
    inconsistent with the header it serves, not from serving a fully fabricated header and
    world state. Anchoring headers (a light client or a second independent RPC) is not done
  - invalidation polls `latest` (a reorged block costs one extra read); if the poller is
    down, changes fall back to TTL expiry (≤ 30 s by default)
  - serve-stale can return an answer the owner changed during an RPC outage (bounded by
    the lease and 1 day)
  - RRL keys on source address: behind NAT (including Docker port publishing) many clients
    share one bucket
  - TLS setup and the upstream TCP retry are not covered by tests
- **Dashboard:** the wallet flows (connect, chain switch, signing) need a browser wallet and
  are not exercised in CI. The CSP `connect-src` is fixed to the local Anvil RPC.
- **Stack:** the compose deployment uses public Anvil keys, has no TLS, and is meant for
  `127.0.0.1` only. Image scans gate on fixable vulnerabilities; unfixed upstream CVEs are
  not blocked.

## License

MIT
