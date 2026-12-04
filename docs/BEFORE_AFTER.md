# Before / after: verified-dns-gateway v2 → v3

> **Before** = commit `5c19991` (v2). Its test counts were re-run locally at the start of the work
> (52 forge, 101 pytest, all green); other v2 figures come from its README and CI run
> `46893858554`. **After** = the current working tree (v3, not committed), measured locally with
> Foundry 1.10.1, Python 3.14 and Node 24. Docker was not available, so the compose stack was
> run natively (anvil → deployer → resolver), not through `docker compose`.

---

## 1. Headline

| | Before (v2) | After (v3) |
|---|---|---|
| Maturity level | **L2** (upper end): verified lab prototype, local only | **L2** (upper end), **unchanged**: levels are reached by deployment, users, external review and operations, and none of those happened. What improved is capability (section 2): most code-level gaps are closed, all tested locally only |
| What would move the level | — | L3: public testnet + resolver serving outside users for weeks. L4: external audit, mainnet, months of monitored uptime |
| Single most serious gap | Anyone could register `login.<someone's name>` (no parent authority) | Closed: only the parent's owner creates subnames; proved with Halmos |
| Resolver trust | One RPC's block header trusted blindly | `k`-of-`n` providers must agree on the header; a lying provider is outvoted; failover; code-hash pin |
| Gaps closed (of 26) | — | 18 closed, 6 partly closed or improved, 2 open (G-04 accepted by design, G-05 dashboard reads) |

---

## 2. Maturity scorecard (0 = absent, 5 = production-grade)

| Dimension | Before | After | Change |
|---|:-:|:-:|---|
| Contract security engineering | 4.0 | **4.5** | Parent authority, generations, bounded and time-locked admin |
| Verification depth | 4.0 | **4.5** | v3 Halmos + invariants, mutation testing in CI, wallet e2e |
| Supply chain and CI | 4.0 | 4.0 | Unchanged (images still unsigned, no SBOM) |
| Resolver trust model | 2.5 | **4.0** | Header quorum, code-hash pin, block tag, chain-of-custody checks |
| DNS protocol completeness | 2.0 | **4.0** | All record types, delegation, DNSSEC, DoT, cookies, padding |
| Naming-system features | 1.5 | **4.0** | Hierarchy, NFTs, rent, premium, renewals |
| Performance and scalability | 1.0 | **2.5** | Measured for the first time; single-flight, LRU, pooling |
| Operability and observability | 1.0 | **3.5** | Metrics, health checks, alert rules, runbooks |
| Real deployment | 1.0 | **1.5** | Timelocked deploy script tested locally; still not deployed |
| Economics and governance | 1.0 | **3.5** | Rent, premium, timelock, bounded admin |
| Documentation | 3.5 | **4.5** | Deployment, operations, security policy; measured paper; drift fixed |

---

## 3. Features

### Contracts

| Capability | Before | After |
|---|---|---|
| Architecture | One contract (`SecureDNSRegistry`) | Registry + replaceable registrar (`src/v3/`); v2 kept as a frozen reference |
| Namespace | Flat; any string with dots | TLD-bound 2LDs; subnames up to depth 4, created only by the parent's owner |
| Ownership | Address in a struct | ERC-721 tokens, with approvals and operators |
| Records | One IPv4/IPv6 string, ≤ 64 bytes | RRsets in DNS wire format, ≤ 512 bytes: A, AAAA, TXT, MX, CNAME, CAA, HTTPS, NS/DS, ... |
| Re-registration safety | Old record overwritten | Generations: a new owner never sees old records or subnames |
| Pricing | Refundable 0.01 ETH deposit; `update` extended the lease for free | Annual rent by label length (3 / 4 / 5+ chars); separate `renew()` anyone can pay; ≤ 5 years ahead |
| Lapsed names | Anyone, the second grace ends | 21-day premium halving daily |
| Name rules | ASCII letters/digits/hyphens; 63-byte labels **not** enforced | 63-byte labels enforced, IDNA hyphen rule, ≥ 3 characters for sale |
| Admin | One key; unbounded pause and deposit | 48 h timelock + multisig; prices ≤ 2x per 30 days; pause ≤ 14 days; renewals and records never paused |
| Upgrade path | Redeploy and lose names | Swap the registrar; names untouched |

### Resolver

| Capability | Before | After |
|---|---|---|
| Proof verification | Domain struct slots against one header | Whole chain TLD → name (depth, parent, generation) + RRsets, in ≤ 3 proof rounds |
| Header trust | Trusted from one RPC | `--quorum k` across providers, or a light client by configuration |
| Wrong contract at address | Decoded silently | `--expected-code-hash` → SERVFAIL |
| Reorgs | Always `latest`; not detected | `--block-tag safe / finalized`; detected, cache flushed |
| Answers | A or AAAA only | Every stored type, CNAME, referrals with DS at delegated names |
| DNSSEC | None | Online Ed25519 signing, RFC 9824 compact denial, `--print-ds` |
| Transports | UDP, TCP, DoH (HTTP/1.1) | + DNS over TLS; HTTP/2 DoH via proxy; cookies; padding |
| Abuse limits | UDP only | + per-client caps and token buckets on TCP/DoT/DoH (429), trusted-proxy IPs, single-flight, RPC concurrency cap |
| Cache | FIFO; one entry per name | LRU per (name, type); subtree invalidation |
| Observability | Counters in memory only | Prometheus `/metrics`, `/healthz`, container healthcheck, alert rules |
| Public reachability | Only clients pointed at it | `--registry-tld` serves names under a delegated real zone |

### Dashboard

| Capability | Before | After |
|---|---|---|
| Wallet actions | commit, reveal, update, release | buy (with price), renew, set any record type, create subnames, transfer, release |
| Failed transactions | Sent anyway; mined as reverted (gas wasted) | Simulated first; the contract's error name is shown, nothing is sent |
| Event log | One request from the deploy block (fails on public RPCs) | Paged in 2,000-block ranges |
| Pending commitments | `sessionStorage` (lost with the tab) | `localStorage` |
| CSP | Hard-coded to localhost Anvil | Built from the deployment's RPC origin |
| Wallet flows tested | No | Yes, end to end against real contracts on Anvil |
| Interface | One page of technical panels; raw error codes | Five tabs, a four-step registration wizard with countdown, one card per task, plain-language errors, keyboard and screen-reader support, light/dark, phone layout |

---

## 4. Verification

| Check | Before | After |
|---|---|---|
| Forge tests | 52 | **112** (v3: 34 registry, 22 registrar, 3 deploy/timelock, invariant suite) |
| Stateful invariants | 128,000 calls, 0 violations (v2) | + **128,000 calls, 0 violations** on v3 (5 properties against a ghost model) |
| Halmos symbolic checks | 10 | **22** (10 v2 + 12 v3) |
| Contract coverage (lines) | 100% (v2) | v2 100%, v3 registrar 100%, registry 99.3% |
| Slither | 0 | 0 |
| Mutation testing | 17 mutants, run by hand | **22 mutants, scripted and in CI**, all killed (hand-chosen by the author; no tool-generated set run) |
| Resolver tests | 101 (96% branch coverage) | **158** (95% branch coverage) |
| Dashboard tests | 43 | **84**, including an end-to-end run of the whole app on Anvil |
| Smoke checks | 14 | **21** (17 resolver-side verified natively; 4 dashboard checks need Docker) |
| `npm audit`, Bandit | 0, 0 | 0, 0 |

### Bugs and test gaps found by the new checks

1. Three resolver safety checks no test exercised (generation, TLD binding, inconsistent lookup), found by mutation testing; now covered.
2. A forged-RPC test passing without its forgery ever applying; the tampering proxy now proves every forgery changes a reply.
3. A mutation harness that reported "survived" because it never ran tests; it now fails loudly.
4. Dashboard sending doomed transactions without reasons; now simulated with decoded errors.
5. DoH behind a proxy putting all clients in one rate-limit bucket; trusted-proxy handling added.
6. Gateway delegation impossible with a single-label TLD; `--registry-tld` mapping added.
7. Two Halmos counterexamples, both spec-level (zero-address caller in OpenZeppelin; premium's intended jump at release).

---

## 5. Performance (new: no numbers existed before)

Local Anvil, loopback, 200 names (`bench/results/results.json`):

| Measurement | After |
|---|---|
| Verified lookup on a cache miss | p50 6.8 ms (p99 7.9 ms) |
| Trusted `eth_call` of the same record | p50 0.30 ms |
| Proof verification CPU / proof data per lookup | 0.21 ms / 22 KB |
| Cache hits over UDP | ~2,200 queries/s |
| On-chain change visible | p50 0.99 s, max 1.0 s |
| 200 identical concurrent misses | 3 RPC calls (402 measured without single-flight) |
| Random-name flood from one client | cut off after 122 queries |

---

## 6. Size of the codebase (lines)

| Area | Before | After |
|---|---:|---:|
| Contracts (`src/`) | 430 | 1,136 |
| Contract tests (`test/`) | 1,740 | 3,470 |
| Resolver source | 1,117 | 2,143 |
| Resolver tests | 1,522 | 2,461 |
| Dashboard (`dashboard/src`) | 1,192 | 1,868 |
| `docs/` | 0 | 1,376 |

---

## 7. What is still not done

| Item | Why |
|---|---|
| Public testnet / mainnet deployment | Needs funded keys and a multisig (operator) |
| Third-party audit, bug bounty | External |
| 30+ days of monitored uptime | Needs a running deployment |
| `docker compose` run and CI run of these changes | No Docker daemon here; nothing pushed |
| DNS over QUIC | Not implemented |
| Proof-verified dashboard reads (G-05) | Dashboard still trusts its RPC |
| Signed images, SBOM | Not implemented |
| Distributed random-name floods | Cost 1 RPC per unique name; limits are per client |
