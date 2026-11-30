# verified-dns-gateway

On-chain DNS registry (Solidity, Foundry) with a UDP + DNS-over-HTTPS resolver (Python):
v2.0 rewrite in progress.

> **Status: M4 of 5.** The contract is verified with tests, invariants, Halmos and Slither;
> the resolver answers live DNS queries from it. This is a self-review, not a third-party
> audit. See [SECURITY_AUDIT.md](SECURITY_AUDIT.md). Do not deploy it outside a local chain.

## What the contract does

`src/SecureDNSRegistry.sol` maps a canonical lowercase name to a short address record
(IPv4/IPv6 text). The [resolver](#resolver) validates the record format.

| Control | Mechanism |
|---|---|
| Front-running | Commit-reveal: `commitment = keccak256(abi.encode(keccak256(name), msg.sender, salt))`, reveal allowed only between 60 s and 24 h after the commit |
| Sybil registration | Exact refundable deposit per name (`registrationDeposit`, default 0.01 ETH) |
| Flooding | Exact sliding window: 5 registrations per address per rolling hour (ring buffer, O(1) gas) |
| Hijacking | Only the active owner can update, transfer or release. Expired names can be re-registered, and the old deposit is forfeited |
| Gasless updates | EIP-712 `updateWithSig`: per-owner nonce, deadline, and a domain separator bound to chainId and contract; low-s signatures enforced (OpenZeppelin ECDSA) |
| Reentrancy | Checks-Effects-Interactions plus `nonReentrant` on `register`, `release`, `withdrawForfeited` |
| Fund safety | `receive`/`fallback` revert. `totalActiveDeposits` and `forfeitedWei` are tracked explicitly. Admin can withdraw only up to `forfeitedWei` |
| Name spoofing | Only `[a-z0-9.-]` names, no empty labels, no leading or trailing `-` or `.` |
| Admin | `Ownable2Step` (renounce disabled), `Pausable`. `release` stays callable while paused |

Accounting invariant: `address(this).balance >= totalActiveDeposits + forfeitedWei`
(`>=` because ETH can be force-sent via `selfdestruct`). Checked by stateful invariants and Halmos.

### Known limitations

- Name validation is simplified LDH. It does no IDNA/punycode handling, and it does not
  enforce the 63-byte label limit.
- There is no grace period: a domain can be re-registered one second after it expires.
- A domain owned by a contract that rejects ETH cannot `release`. Its deposit is forfeited
  at expiry.
- The per-address rate limit can be bypassed with many addresses. The deposit is what
  makes a Sybil flood cost `N × deposit`.
- The admin is trusted to pause and to set the deposit for future registrations. The admin
  cannot touch active deposits.
- Expiry uses `block.timestamp`. Validator skew of a few seconds is small next to the 60 s
  reveal delay and the hour-scale leases.

## Verification

| Layer | Result |
|---|---|
| Unit + exploit tests | 47 pass |
| Stateful invariants | 5 properties, 128,000 handler calls in the CI profile, 0 violations |
| Halmos | 9 symbolic `check_*` properties pass |
| Coverage | 100% lines, statements, branches, functions |
| Slither | 0 findings at `--fail-low` (11 triaged per call site) |
| Mutation check | 5 hand-injected bugs, all caught |

CI (`.github/workflows/ci.yml`, `ubuntu-latest`) runs `forge fmt --check`, `forge build`,
`forge lint --deny warnings`, `forge test --profile ci`, `forge coverage`,
`slither --fail-low`, `halmos`, and for the resolver `bandit` + `pytest` (including Anvil
end-to-end tests) on every push and pull request.

## Tests

| Suite | Content |
|---|---|
| `test/SecureDNSRegistry.t.sol` | Functional unit tests, plus the four v1.0 `test_KnownDefect_*` tests flipped into `test_Fixed_*` security assertions |
| `test/invariant/` | Multi-actor stateful handler with a ghost model: properties (a) no hijack, (b) solvency, (c) deposit bookkeeping and sliding rate limit |
| `test/halmos/` | Symbolic checks for ownership, expiry, commitment binding and deposit accounting |
| `test/Exploits.t.sol` | Reentrant refund and withdraw, non-owner takeover (fuzzed), expiry boundary, EIP-712 replay (same chain, cross-chain, cross-contract, expired, post-transfer, malleable high-s, forged), commit front-running, fixed-bucket vs sliding-window flood, Sybil cost, plain and forced ETH |

## Quickstart (Linux / WSL2)

```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
git clone --recurse-submodules https://github.com/n3m026/verified-dns-gateway.git
cd verified-dns-gateway
forge build
forge test -vv
forge coverage --no-match-coverage "(test|script)/"
forge test --profile ci                         # 5k fuzz runs, 1000x128 invariant runs

pip install slither-analyzer==0.11.6 halmos==0.3.3
slither . --config-file slither.config.json --fail-low
halmos --contract SecureDNSRegistryHalmosTest
```

Local deploy:

```bash
anvil                                   # terminal 1
forge script script/Deploy.s.sol \
  --rpc-url http://127.0.0.1:8545 --broadcast \
  --private-key <anvil account 0 key printed by anvil>
```

## Resolver

`resolver/` is an asyncio service that answers DNS for one managed TLD (default `.bdns`)
straight from `SecureDNSRegistry.resolve()` over JSON-RPC (`web3.py`), on two transports:

- **UDP** on `127.0.0.1:5300`
- **DoH (RFC 8484)** on `http://127.0.0.1:8053/dns-query`, both `GET ?dns=<base64url>` and
  `POST` with `Content-Type: application/dns-message`. Pass `--tls-cert/--tls-key` for HTTPS,
  or terminate TLS in a reverse proxy.

```mermaid
flowchart LR
  C[Client] -->|UDP / DoH| R[Resolver]
  R -->|name under .bdns| K{TTL cache}
  K -->|miss| A[(SecureDNSRegistry on Anvil)]
  R -->|other names, only if --upstream set| U[Upstream DNS]
```

| Behaviour | Detail |
|---|---|
| Managed TLD | Names under `--zone` are answered **only** from the contract and are never forwarded. Unregistered or expired names get `NXDOMAIN` + SOA. Chain errors get `SERVFAIL` |
| Other names | `REFUSED` by default. Forwarded only when `--upstream host[:port]` is set |
| Records | IPv4 record → `A`, IPv6 → `AAAA`, other types → `NODATA`. Lookup is case-insensitive; the contract stores lowercase |
| Answer TTL / cache | `min(--max-cache-ttl, expiresAt − block.timestamp)`, so a cached answer never outlives the lease. Negative answers cached for `--negative-ttl` |
| Consistency | `resolve()` and `block.timestamp` are read at the same pinned block |
| Abuse limits | Binds loopback by default and warns loudly if bound publicly with forwarding (open resolver). Queries capped at 1232 bytes. UDP answers capped at 512 bytes, or the client's EDNS size up to 1232, with `TC` set when too big. At most 256 in-flight datagrams |
| Malformed input | UDP: no header → dropped; bad body → header-only `FORMERR` (never larger than the query; DNS responses are never answered). DoH: `400`; wrong media type `415`; body > 1232 B `413`; `GET` parameter too long `414` |

Run it against the local deploy:

```bash
cd resolver && pip install -e ".[dev]"
python -m bdns_resolver --registry <deployed address> --rpc-url http://127.0.0.1:8545
dig @127.0.0.1 -p 5300 example.bdns A
```

### Resolver tests

59 pytest tests, 97% branch coverage, Bandit: 0 issues.

| File | Covers |
|---|---|
| `tests/test_anvil_integration.py` | Real Anvil chain and contract bytecode: live registration resolves, expiry boundary (`block.timestamp == expiresAt` answers with TTL 0, `+1` gives NXDOMAIN), TTL tracks lease, chain down gives SERVFAIL, full CLI over UDP and DoH |
| `tests/test_cache.py` | TTL math, eviction exactly at deadline, cached answer never outlives the lease, negative caching |
| `tests/test_core.py` | Records, NODATA, NXDOMAIN, case folding, apex SOA, FORMERR/NOTIMP/REFUSED, EDNS, TC truncation, 2,000 random and bit-flipped packets |
| `tests/test_doh.py` | RFC 8484 GET and POST, `Cache-Control: max-age`, 400/405/413/414/415 |
| `tests/test_udp_upstream.py` | Real sockets; **no upstream leak**: with forwarding on, no `.bdns` query (hit, miss, odd case, deep label, apex, lookalike TLD) reaches the upstream spy; overload drop; public-bind warning |

Mutation check: making `.bdns` fall through to upstream, letting the cache TTL ignore the
lease, or skipping the DoH Content-Type check each fails the suite.

Not covered by tests: the TLS context setup (`--tls-cert`) and the upstream TC-bit → TCP
retry.

Known limitations:

- Record changes or releases made before expiry are seen only after the cached entry ages
  out (≤ `--max-cache-ttl`, default 30 s). Event-driven invalidation is not implemented.
- Cache lifetime is measured on the local clock, starting from chain time at fetch. A chain
  whose clock jumps (e.g. `anvil` time travel) can be ahead of a cached entry.
- There is no TCP DNS listener. A truncated UDP answer can be retried over DoH.

## Roadmap

1. **M1** Foundry migration + baseline tests ✅
2. **M2** Contract hardening + unit and exploit tests ✅
3. **M3** Invariant fuzzing, Halmos, Slither, CI ✅
4. **M4** UDP / DoH resolver proxy (Python) ✅
5. **M5** Monochrome dashboard + `docker compose` stack

## License

MIT
