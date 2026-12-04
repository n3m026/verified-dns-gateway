# Maturity assessment, gap analysis and roadmap

> Scope: sections 1-7 assess the repository **as it was at commit `5c19991`** (v2), and are
> kept unchanged as the "before" snapshot. Section 0 records what the level-4 work changed,
> with evidence from local runs (Foundry 1.10.1, Python 3.14, Node 24 on Windows; Docker was not
> available, so compose itself was not run). Effort figures are estimates for one engineer.

---

## 0. Status after the level-4 work (2026-12-03)

### 0.1 Verdict

**Maturity level: L2, unchanged (upper end of L2, as before the work).** The levels in §3.1
are reached by real-world maturity: public deployment, users, external review and operations.
None of those happened, so the level did not move. Every claim here comes from local runs, and
most of the v3 code has not been reviewed by anyone other than its author.

What did change is **capability**: the per-dimension scores in §0.3 went up, and every
code-level roadmap item through Phase 4 is implemented and tested locally, except
DNS-over-QUIC, proof-verified dashboard reads, and signed images with an SBOM. Having that code
does not make the project L3 or L4. Reaching them needs, in order:

1. **L3:** a public testnet deployment through `script/DeployV3.s.sol` with a multisig behind
   the timelock, and the resolver running publicly against independent providers
   (`--quorum`) or Helios, used by people other than the author, for weeks;
2. **L4:** a third-party audit and bug bounty, mainnet or L2, and months of monitored uptime
   against the SLOs in `docs/OPERATIONS.md`.

The v3 changes have also not yet run through `docker compose` or CI.

### 0.2 Gap closure

| Gap | Status | Evidence |
|---|---|---|
| G-01 header trust | **Closed in code** (quorum; light client by configuration) | `HeaderSource`; `test_header_quorum_detects_a_lying_provider` (Anvil; a liar is outvoted in any position), lag tolerance and failover tests. Assumes independent providers, which the code cannot check |
| G-02 `latest` block | **Closed** | `--block-tag safe/finalized`; reorganisations detected and the cache flushed (`test_reorg_is_detected_and_cached_answers_are_dropped`, on Anvil, not on a public chain) |
| G-03 code hash | **Closed** | `--expected-code-hash`; `test_code_hash_pin` |
| G-04 unverified logs | Open (accepted) | Logs only evict; freshness bound measured (bench E3) |
| G-05 dashboard reads unverified | **Open** | Documented in README and threat model |
| G-06 parent authority | **Closed** | `setSubname` authority + generations; Halmos `check_nonOwnerCannotSetSubname`, `check_orphanedSubnameIsDead` |
| G-07 zone bound on-chain | **Closed** | Registry TLD + resolver TLD-node check (`test_2ld_must_belong_to_the_configured_tld`) |
| G-08 one record | **Closed** | Typed RRsets, multi-record, CNAME, NS/DS delegation |
| G-09 squatting | **Closed** | Rent by length, `renew()`, terms ≤ 5 years |
| G-10 lapsed-name race | **Closed** | 21-day decaying premium |
| G-11 normalisation | **Partly closed** | 63-byte labels, IDNA hyphen rule; no U-label (UTS-46) validation |
| G-12 tokenisation | **Closed** | ERC-721 with operator support |
| G-13 admin | **Closed** | Bounded prices/pause + timelock deploy; `test_TimelockOwnsEverythingAndDelaysAdminActions` |
| G-14 upgrade path | **Closed** | Registry/registrar split, `setRegistrar` |
| G-15 low contract items | **Closed/moot** | No refundable deposits in v3; registry holds no ETH |
| G-16 verification scope | **Improved** | v3 Halmos 12/12, invariants V1-V5, mutation in CI; **no external audit, no formal spec** |
| G-17 DNSSEC | **Closed** | Online Ed25519 signing, RFC 9824 compact denial, validated in tests; proof-carrying DNS remains research |
| G-18 transports | **Mostly closed** | DoT, cookies, padding, HTTP/2 DoH via proxy config; **no DoQ** |
| G-19 abuse | **Closed** (per client) | Per-client caps/buckets on all transports, single-flight, RPC cap; distributed unique-name floods still cost 1 RPC each (bench E4) |
| G-20 performance | **Improved and measured** | Pooled sessions, header reuse, LRU, single-flight; `bench/results/results.json` |
| G-21 observability | **Closed** | `/metrics`, `/healthz`, healthcheck, alert rules, runbooks |
| G-22 namespace collision | **Mitigated** | Configurable zone, `.alt` guidance, gateway mapping |
| G-23 public reachability | **Closed in code** | `--registry-tld` gateway mapping + DS publication runbook; needs a real domain (operator) |
| G-24 dashboard | **Closed** except G-05 | Wallet e2e on Anvil, paged logs, CSP from config, localStorage commitments |
| G-25 doc drift | **Closed** | All listed contradictions fixed; numbers re-measured |
| G-26 release engineering | **Partly** | CHANGELOG; images still unsigned, no SBOM |

### 0.3 Scorecard, before → after

| Dimension | Before | After | What moved it |
|---|:-:|:-:|---|
| Contract security engineering | 4.0 | **4.5** | Parent authority, generations, bounded admin, timelock |
| Verification depth | 4.0 | **4.5** | v3 Halmos + invariants, 20-mutant check in CI, wallet e2e |
| Supply chain and CI | 4.0 | 4.0 | Unchanged (no SBOM/signing) |
| Resolver trust model | 2.5 | **4.0** | Quorum, code-hash pin, block tag, chain-of-custody checks |
| DNS protocol completeness | 2.0 | **4.0** | All RR types, delegation, DNSSEC, DoT, cookies, padding; no DoQ |
| Naming-system features | 1.5 | **4.0** | Hierarchy, ERC-721, rent, premium, renewals |
| Performance and scalability | 1.0 | **2.5** | Measured; single-flight, LRU, pooling (single Python process) |
| Operability and observability | 1.0 | **3.5** | Metrics, health, alerts, runbooks (not yet run in production) |
| Real deployment | 1.0 | **1.5** | Deploy script + timelock tested locally; nothing deployed |
| Economics and governance | 1.0 | **3.5** | Rent, premium, timelock, bounded admin |
| Documentation | 3.5 | **4.5** | Deployment, operations, security policy, measured paper |

---

## 1. Executive summary (v2 snapshot, before the level-4 work)

`verified-dns-gateway` is an on-chain name registry (`SecureDNSRegistry`) plus a DNS
resolver that answers standard UDP, TCP and DoH queries from that registry. The resolver
checks every record with EIP-1186 Merkle-Patricia proofs instead of trusting `eth_call`.

**Overall level: an advanced research prototype (Technology Readiness Level 4, "validated in
a lab environment").**

- **Engineering rigor is well above typical portfolio work.** The contract has layered
  verification: unit and exploit tests, fuzzing, stateful invariants, Halmos symbolic checks
  over symbolic storage, a Slither gate, and hand-run mutation testing. The resolver verifies
  proofs per query, and the supply chain is hardened (actions pinned by SHA, images pinned by
  digest, Trivy, non-root read-only containers).
- **Product scope and deployment are far behind real naming systems.** Specifically:
  - it runs only on a local Anvil chain
  - the namespace is flat
  - each name has one A or AAAA record
  - there is no pricing model
  - the block header is still trusted
  - there is no DNSSEC, no observability, no benchmarks and no deployment beyond `127.0.0.1`

The most important finding: **the resolver's security rests on a trusted block header.**
Until the header is anchored by a light client or a quorum, the proof machinery only protects
against an RPC that lies inconsistently. On Anvil, which has no consensus, this cannot be
fixed at all. A public testnet deployment is therefore the first step toward every higher
level.

The single most dangerous design gap for real use: **the namespace has no parent authority.**
Anyone can register `login.mybank.bdns` even when someone else owns `mybank.bdns` (§4.2,
G-06).

---

## 2. What the system is

| Layer | Implementation | Size |
|---|---|---|
| Registry contract | `src/SecureDNSRegistry.sol`, Solidity 0.8.24, OpenZeppelin 5.7 | 430 lines |
| Contract tests | unit, exploit, invariant handler (6 actors × 16 names), Halmos | ~1,640 lines |
| Resolver | Python 3.12 asyncio, dnspython, aiohttp, `rlp`, `eth-hash` | ~1,000 lines source, ~1,500 lines tests |
| Dashboard | Vite + React 19 + viem, no backend | ~900 lines |
| Stack | Docker Compose: anvil, a one-shot deployer, resolver, dashboard | — |
| CI | 7 jobs: forge, Slither, Halmos, resolver, dashboard, Trivy, compose smoke | `.github/workflows/ci.yml` |

How a query is answered (`resolver/src/bdns_resolver/registry.py:111-132`):

1. Fetch the `latest` header (`stateRoot`, `timestamp`).
2. Compute the four storage slots of `_domains[keccak(name)]`: the slot packing owner and
   expiry, the record slot, and two data slots.
3. Call `eth_getProof` at that block number.
4. Verify the account proof against `stateRoot` and each storage proof against the proven
   `storageRoot` (`proof.py`).
5. Decode the record and answer A, AAAA, NODATA, NXDOMAIN or SERVFAIL.

Answers are cached with `TTL = min(max_cache_ttl, expiresAt − block.timestamp)`, and a log
poller evicts cache entries when the registry emits events.

---

## 3. Maturity level

### 3.1 Maturity ladder used here

| Level | Name | Meaning | Examples |
|---|---|---|---|
| L1 | Prototype | Works on the author's machine | Most hackathon blockchain-DNS projects |
| **L2** | **Verified lab prototype** | Reproducible, CI-gated, security-tested, local only | **This repo (upper end of L2)** |
| L3 | Public pilot | Public testnet or L2, trust anchor in place, observable, benchmarked, external users | Early ENS testnets, Handshake testnet |
| L4 | Production service | Mainnet or L2, third-party audit, governance, SLOs, standard protocol coverage, incident response | Unstoppable Domains, a DNS provider |
| L5 | Ecosystem standard | Multiple implementations, standards documents, wallet and browser integrations, decentralized governance | ENS, ICANN DNS + DNSSEC; Handshake partially |

### 3.2 Scorecard (0 = absent, 5 = production-grade)

| Dimension | Score | Evidence | Main gap |
|---|:-:|---|---|
| Contract security engineering | **4.0** | CEI + `nonReentrant`, bounded admin, commit-reveal, EIP-712 with nonces, SafeCast | Centralized admin; no audit |
| Verification depth | **4.0** | 100% coverage, 128k invariant calls, 10 Halmos checks (8 over symbolic storage), mutation testing | No full-state formal spec; Halmos covers one name |
| Supply chain and CI | **4.0** | SHA-pinned actions, digest-pinned images, Trivy gates, `npm audit`, ABI-drift test | Images not bit-reproducible; no SBOM or signing |
| Resolver trust model | **2.5** | EIP-1186 proofs, fail-closed, forged-RPC tests | Header trusted (G-01); `latest` block (G-02); logs unverified (G-04) |
| DNS protocol completeness | **2.0** | UDP, RFC 7766 TCP, RFC 8484 DoH, EDNS sizing, RRL, serve-stale | No DNSSEC, DoT, DoQ, HTTP/2, cookies or padding; only A and AAAA |
| Naming-system features | **1.5** | Leases, grace period, transfers, gasless updates | Flat namespace, one record, no NFT, no pricing, no auctions, no IDNA |
| Performance and scalability | **1.0** | Bounded queues and caches | Never benchmarked; new HTTP session per RPC; FIFO cache |
| Operability and observability | **1.0** | Log warnings | No metrics, health endpoint, structured logs or resolver healthcheck |
| Real deployment | **1.0** | Compose on `127.0.0.1` with Anvil | No testnet or mainnet, TLS, or key management |
| Economics and governance | **1.0** | Refundable deposit, `Ownable2Step` | Squatting nearly free; single-key admin; no timelock |
| Documentation | **3.5** | README, ARCHITECTURE, THREAT_MODEL, SECURITY_AUDIT, all honest about limits | Several stale or contradictory statements (G-25) |

**Reading the scorecard:** the parts that were built were built to a high standard. What is
missing is breadth (features), reality (a real chain, real users, real load) and the trust
anchor.

### 3.3 Strengths worth keeping as-is

- **Fail-closed resolver semantics.** Proof failures always return SERVFAIL. They are never
  served stale and never forwarded upstream (`core.py:178-192`).
- **TTLs bounded by the lease.** A cached answer can never outlive the on-chain lease
  (`cache.py:55-56`).
- **RFC 8767 serve-stale applies only to proof-verified positive answers still inside their
  lease.** It is applied carefully.
- **Every threat-model mitigation names the test that backs it**, and the docs say plainly
  what is a self-review.
- **Commit-reveal parameters (60 s to 24 h) match ENS's `ETHRegistrarController`**, which
  is a defensible choice that has been proven in production.

---

## 4. Gap register

Severity is judged against the next maturity level (L3, public pilot), not against the
current local-only scope:

- **Critical:** blocks L3
- **High:** must be fixed for L4
- **Medium:** needed for parity with existing products
- **Low:** polish

### 4.1 Trust and verification

#### G-01: The block header is trusted (Critical)
- **Evidence:** `registry.py:112` takes `stateRoot` from `eth_getBlockByNumber` on the same
  RPC; `proof.py` documents this.
- **Impact:** a malicious or compromised RPC that fabricates a *consistent* header plus world
  state can make the resolver return any record. The proofs only defeat inconsistent lies.
  Every RPC-trusting ENS client has the same weakness. This project's proof work only pays
  off once the header is anchored.
- **Fix, in increasing strength:**
  1. **k-of-n RPC quorum:** fetch the block hash for `finalized` from n independent providers
     and require k to agree before using its `stateRoot`. Cheap, but it moves trust to
     "providers don't collude".
  2. **Ethereum light client:** run [Helios](https://github.com/a16z/helios) as a sidecar.
     It verifies sync-committee signatures and serves a verified JSON-RPC, including
     `eth_getProof`. The resolver keeps its own proof checks for defense in depth.
  3. **L2 deployment:** verify the L2 `stateRoot` against the output root posted to L1 (for
     the OP Stack, the dispute-game output root `keccak(version ‖ stateRoot ‖
     messagePasserStorageRoot ‖ blockHash)`), with the L1 header itself anchored by Helios.
- **Acceptance test:** a lying RPC serves a self-consistent fabricated header and state. The
  resolver must return SERVFAIL (quorum mismatch or light-client rejection). Today it would
  answer with the fabricated record.
- **Prerequisite:** a real consensus chain (Sepolia, Hoodi, or an L2 testnet). This cannot be
  shown on Anvil.
- **Effort:** quorum 1 week; Helios sidecar 1–2 weeks; L2 output-root verification 3–4 weeks.

#### G-02: Reads at `latest`, not `safe` or `finalized` (High)
- **Evidence:** `registry.py:112`, `invalidation.py:31-35`.
- **Impact:** a registration or update in a block that is later reorged away can be served
  for up to `max_cache_ttl`. On Ethereum mainnet, `finalized` lags about 13 minutes and
  `safe` about one epoch.
- **Fix:** add `--block-tag {latest,safe,finalized}`, defaulting to `safe` on PoS chains and
  `latest` on Anvil. Document the trade-off between freshness and reorg safety, and measure
  it (paper, RQ2).

#### G-03: No code-hash pinning (Medium)
- **Evidence:** `proof.py:105-113` uses only `account[2]` (storageRoot) and ignores
  `account[3]` (codeHash).
- **Impact:** if the address is misconfigured or points at a different contract, its storage
  is decoded with the wrong layout, and the result is silently wrong but "verified".
- **Fix:** add `--expected-code-hash`. Have the deployer write it next to `registry-address`,
  and have the resolver reject the account if `account[3]` differs. CI computes the hash
  from the forge artifact, alongside the existing `test_StorageLayoutPinned`.

#### G-04: Invalidation logs are unverified (Low)
- **Evidence:** `invalidation.py:43-52` trusts `eth_getLogs`.
- **Impact:** an RPC can withhold events, so stale answers persist for up to the TTL (30 s by
  default). Safety still holds because answers are proof-verified; only freshness suffers.
- **Fix:** verify each log against the block's `receiptsRoot` (receipt proofs), or accept the
  risk and document the bound formally (this is done in the paper, §7).

#### G-05: Dashboard reads are unverified (Medium)
- **Evidence:** `HealthPanel.tsx` and `LookupPanel.tsx` use `readContract` / `eth_call`
  directly.
- **Impact:** the dashboard trusts its RPC fully while the resolver does not. A user could
  see a different record in the dashboard than in DNS.
- **Fix:** point the dashboard at the Helios RPC (G-01), or port `proof.py` to TypeScript
  (viem has `getProof`) and show a "verified at block N" badge.

### 4.2 Registry protocol and contract

#### G-06: Flat namespace with no parent authority (High, security)
- **Evidence:** `_validateName` (`SecureDNSRegistry.sol:405`) checks only characters, so
  `a.b.c.bdns` is just another key.
- **Impact:** anyone can register `login.mybank.bdns` or `www.mybank.bdns` regardless of who
  owns `mybank.bdns`. This enables phishing and makes subdomain delegation impossible. In
  every real naming system (DNS, ENS, Handshake), the parent controls its children.
- **Fix (ENS-style hierarchy):**
  - Public registration through the registrar accepts only a **single label** under the
    configured TLD.
  - Store `node = keccak(parentNode ‖ keccak(label))` (ENS `namehash`, EIP-137).
  - Add `setSubnode(parentNode, label, owner)`, callable only by the parent's owner.
  - Decide and document whether children survive when the parent changes hands. ENS
    NameWrapper "fuses" are one model.
- **Resolver impact:** the slot derivation changes from `keccak(name)` to namehash, and
  `domain_slots` must follow. Pin the derivation with a cross-language test vector.

#### G-07: The zone is not bound on-chain (Medium)
- **Evidence:** `config.ts:7` notes that "the contract has no notion of a TLD".
- **Impact:** the contract accepts `google.com`. A resolver configured with `--zone com`
  would then answer it authoritatively.
- **Fix:** follows from G-06. The registrar stores the TLD node in its constructor and builds
  names as `label.tld`.

#### G-08: One record per name, A and AAAA only (High, for parity)
- **Evidence:** `Domain.record` is a `string` of at most 64 bytes (`SecureDNSRegistry.sol:52`).
  The resolver treats anything that is not an IP as NODATA (`core.py:198-202`).
- **Impact:** there is no TXT, MX, CNAME, CAA, HTTPS/SVCB, NS or DS, and no way to hold both
  A and AAAA for one name. That rules out email, TLS policy, service discovery and
  delegation to existing nameservers.
- **Fix:** add a separate resolver contract (the ENS pattern) holding
  `mapping(bytes32 node => mapping(uint16 rrtype => bytes rrsetWire))`, where each value is
  RFC 1035 wire-format RDATA with a per-RRset cap (for example 512 bytes).
  - The registry stores `resolver` per node, so resolvers can be upgraded without moving
    names.
  - Proof side: a dynamic `bytes` needs its length word plus `ceil(len/32)` data slots.
    Either use two `eth_getProof` round trips (length first, then data), or prove all slots
    up to the cap in one call (17 slots for 512 bytes).
  - Validate RDATA with dnspython before answering.
- **Interop bonus:** an ENS-compatible `dnsRecord(node, name, resource)` interface lets ENS
  tooling read the records.

#### G-09: Squatting is almost free (High, economic)
- **Evidence:** the deposit is refundable (`release`). `update` (`SecureDNSRegistry.sol:194`,
  `_update` at line 354) can extend the lease by up to 365 days at any time **with no fee**.
- **Impact:** one deposit (0.01 ETH by default) holds a name forever, and the only cost is the
  capital tied up. The rate limit is per address, so Sybil addresses bypass it. Commit-reveal
  stops copycats but not pre-emptive squatters (the handbook already notes this).
- **Fix options:**
  - **Rent:** annual fee priced by name length (ENS: $5 a year for 5+ characters, more for
    3–4). Requires a price oracle, or pricing in the native token.
  - **Harberger tax:** the owner self-assesses a value, pays a percentage of it per year, and
    anyone can buy at that value. Strongly anti-squatting, but less usable.
  - **Keep the deposit and add renewal fees:** split `renew()` from record updates so
    `update` no longer extends the lease.
- **Research angle:** model the cost of squatting N names for T years under each scheme
  (paper, RQ5).

#### G-10: Lapsed names have no premium or auction (Medium)
- **Evidence:** at `expiresAt + GRACE_PERIOD` anyone can reclaim the name immediately
  (`register`, lines 172-176).
- **Impact:** valuable lapsed names go to whoever committed first, which favors bots.
- **Fix:** a temporary premium that decays exponentially over about 21 days (ENS), or a
  sealed-bid Vickrey auction (Handshake, Namecoin-style bidding).

#### G-11: Name normalization is incomplete (Medium)
- **Evidence:** `_validateName` accepts ASCII lowercase letters, digits and hyphens (LDH)
  only, and does not enforce the 63-byte label limit (stated in the code comment).
- **Impact:**
  - Names with a label longer than 63 bytes can be registered (and the deposit locked) but
    can never be queried through DNS.
  - Internationalized names (IDNs) are not supported.
- **Fix:**
  - Enforce `label ≤ 63` on-chain (cheap).
  - Accept punycode A-labels (`xn--…`) and validate IDNA2008 / UTS-46 off-chain in the
    dashboard. ENSIP-15 is the reference for confusable handling.

#### G-12: Ownership is not tokenized (Medium)
- **Impact:** names cannot be held by marketplaces, multisigs or vaults through standard
  interfaces; there are no approvals or operators, and wallets cannot display them.
- **Fix:** an ERC-721 registrar where `tokenId = uint256(labelhash)`, as in ENS's
  BaseRegistrar. Transfers go through `safeTransferFrom`.

#### G-13: Admin centralization (High)
- **Evidence:** a single `Ownable2Step` key controls `pause()` (unbounded duration) and
  `setRegistrationDeposit` (unbounded value).
- **Impact:** the admin can freeze or price out new registrations, which is censorship of
  newcomers. Existing names keep working, and `release` cannot be paused.
- **Fix:**
  - Make the owner a Safe multisig behind an OpenZeppelin `TimelockController` (48–72 h).
  - Bound deposit changes, for example to at most 2× per 30 days.
  - Auto-expire pauses, for example `pausedUntil` at most 14 days.
  - Add a Halmos check for each new bound.

#### G-14: No upgrade or migration path (Medium)
- **Impact:** a bug fix means redeploying and losing every registration.
- **Fix:** prefer **separation** over proxies:
  - an immutable core registry (`node → owner, resolver, expiry`)
  - a replaceable registrar (pricing and commit-reveal) that the registry authorizes
  - replaceable resolvers

  This is the ENS architecture, and it keeps the verification story simple. Write a
  migration runbook.

#### G-15: Low-severity contract items (Low)
- Owners that reject ETH cannot `release` (documented). Fix: a pull-payment
  `withdrawRefund()`.
- Unrevealed `commitments` entries are never cleared, which bloats state. Fix: optional
  cleanup with a small gas refund, or accept it.
- Record format is not validated on-chain, so non-IP strings waste storage. G-08 makes this
  moot.

#### G-16: Verification scope (High, for L4)
- **Evidence:** `SECURITY_AUDIT.md § Limits`.
- **Gaps:**
  - The Halmos symbolic storage covers one name.
  - Neither the rate-limit map nor the commitment map is symbolic.
  - There is no whole-contract specification.
  - No third-party audit or bug bounty.
- **Fix:**
  - Write a natural-language and then a formal spec (Certora CVL or Kontrol/K) for the core
    properties A1–C2.
  - Run Halmos `invariant_` mode (stateful symbolic) where it is supported.
  - Get an external audit before any mainnet deployment.
  - Start an Immunefi-style bounty.

### 4.3 Resolver: DNS protocol, abuse controls, performance and operations

#### G-17: No DNSSEC (High, for interoperability)
- **Evidence:** the resolver sets `AA` (`core.py:165`) but publishes no DNSKEY or RRSIG; the
  SOA is synthetic.
- **Impact:** the path between the resolver and the client is unauthenticated over UDP and
  TCP. Validating resolvers cannot chain trust to `.bdns`, because it is not in the root
  anyway.
- **Options:**
  1. **Online signing:** the resolver signs answers with a zone key (ECDSA P-256 or Ed25519),
     and clients configure a trust anchor. Trust moves to the resolver operator's key.
  2. **Proof-carrying DNS (novel research direction):**
     - Attach the header, account proof and storage proofs to the response in an
       experimental EDNS(0) option (code range 65001–65534).
     - A verifying stub (a library or browser extension) checks them against its own
       light-client header.
     - This gives true end-to-end verification without trusting the resolver at all. See
       paper §10.
  3. **Channel security only:** DoH, DoT or DoQ to a trusted resolver. This is the current
     model.

#### G-18: Transport coverage (Medium)
- **Missing:**
  - DoT (RFC 7858)
  - DoQ (RFC 9250)
  - HTTP/2 for DoH. aiohttp serves HTTP/1.1, and RFC 8484 §5.2 names HTTP/2 as the minimum
    recommended version.
  - EDNS padding (RFC 7830 / RFC 8467) for encrypted transports
  - DNS cookies (RFC 7873 / RFC 9018)
  - NSID (RFC 5001)
- **Untested:** the TLS path and the upstream TCP retry (README "Limitations").
- **Fix:**
  - Put DoH behind a reverse proxy that speaks HTTP/2 and HTTP/3 (Caddy or nginx), or
    switch to an ASGI server such as hypercorn.
  - Add DoT with an `asyncio` TLS server on port 853.
  - Add padding when TLS is on.
  - Add tests that use a self-signed CA.

#### G-19: Abuse controls exist only on UDP (High)
- **Evidence:**
  - RRL is attached only to `start_udp` (`__main__.py:99`).
  - TCP caps connections globally at 128 (`tcp.py:27`), so one client can hold all of them.
  - DoH has no limit.
  - Every unique cache miss costs two RPC calls, and there is no cap on concurrent RPC calls.
- **Impact:**
  - A random-subdomain ("water torture") flood of `rand123.bdns` names over DoH or TCP turns
    into an unbounded `eth_getProof` load. That exhausts RPC quota (paid providers) or gets
    the resolver rate-limited by the provider.
  - One client can exhaust the TCP connection pool.
- **Fix:**
  - Per-client token buckets on TCP and DoH, reusing `ResponseRateLimiter`.
  - Per-IP TCP connection cap (for example 8).
  - A global `asyncio.Semaphore` on RPC calls.
  - **Single-flight coalescing**, so concurrent misses for the same name share one lookup.
  - An optional **name index** built from `DomainRegistered` events, used as a *heuristic*
    to deprioritize lookups for never-registered names. This is not an answer source: a
    proof is still required for every answer, so a lying RPC can at worst slow lookups down.
- **Acceptance test:** a load test with 10k unique random names per second over DoH keeps
  RPC calls per second under a configured ceiling, and legitimate names keep resolving.

#### G-20: Performance is unmeasured and the design is not tuned (Medium)
- **Evidence:**
  - A new `aiohttp.ClientSession` is created per RPC call (`registry.py:100`, a "shortcut"
    comment).
  - Two sequential RPCs per miss.
  - FIFO eviction (`cache.py:90`).
  - Single process.
  - The handbook says to "never quote QPS numbers".
- **Fix:**
  - A pooled `ClientSession`.
  - Track the head through a `newHeads` subscription or a 1 s poll that the invalidation
    poller already does, so each miss needs **one** RPC (`eth_getProof` at a known block)
    instead of two.
  - LRU eviction.
  - Optional `uvloop`.
  - `SO_REUSEPORT` multi-process.
- **Measure** with DNS-OARC `dnsperf` and `resperf` (paper §6.4 experiments E1 and E4).
  Publish p50, p99 and QPS for the cache-hit path, the miss path and proof verification.

#### G-21: No observability (High, for L3)
- **Evidence:**
  - Counters exist only as object attributes (`upstream_queries`, `dropped`,
    `rate_limited`).
  - The resolver has no metrics endpoint and no health endpoint.
  - The compose file has no healthcheck for the resolver.
  - Commit `979f6d9` mentions "new metrics", but none are exposed.
- **Fix:** a Prometheus `/metrics` endpoint on a separate loopback port, exposing:
  - `bdns_queries_total{transport,qtype,rcode}`
  - `bdns_cache_{hits,misses,stale_served}_total`
  - `bdns_proof_failures_total{reason}`
  - `bdns_rpc_latency_seconds` (histogram)
  - `bdns_invalidations_total`
  - `bdns_head_lag_blocks`
  - `bdns_rrl_{slipped,dropped}_total`

  Also add a `/healthz` endpoint that fails when the head lags by more than N blocks, JSON
  logs, a compose healthcheck, and a Grafana dashboard JSON in `docker/`.

#### G-22: The `.bdns` namespace can collide with real DNS (Medium)
- **Impact:**
  - `.bdns` is not a reserved name. If it is ever delegated in the ICANN root, users of
    this resolver see different answers from everyone else.
  - RFC 9476 reserves `.alt` for exactly this kind of non-DNS namespace, and ICANN reserved
    `.internal` for private use in 2024.
- **Fix:** make the default zone `bdns.alt`, or document the risk and keep `--zone`
  configurable (it already is). Add the reasoning to `THREAT_MODEL.md`.

#### G-23: Unreachable from the public internet (High, for adoption)
- **Impact:** only clients that point at this resolver can resolve names. ENS solves this
  with gateways (`eth.limo`) and DNSSEC name import; Handshake with `hnsd` and public HNS
  resolvers.
- **Fix:**
  1. **Gateway subdomain:** delegate a real zone such as `bdns.example.org` to this resolver
     (NS + DS records) and serve `name.bdns.example.org` with online DNSSEC signing (G-17).
     Names are then globally resolvable immediately.
  2. **ENS bridge:** expose the registry as an ENS wildcard resolver (ENSIP-10) with
     CCIP-Read (EIP-3668), so every ENS client can read it.

### 4.4 Dashboard

#### G-24: Dashboard gaps (Medium)
- Wallet flows (connect, chain switch, commit, reveal, update, release) are not exercised in
  CI.
  - **Fix:** Playwright with an injected EIP-1193 provider backed by Anvil (viem
    `custom(transport)` with a local account).
- Several contract functions have no UI: `transfer`, `updateWithSig` (gasless relay, which
  needs a relayer), `sweepExpired` and renewal.
- The commit salt lives only in `sessionStorage`; closing the tab between commit and reveal
  loses the deposit window.
  - **Fix:** an "export commitment" download, or `localStorage` with a clear warning.
- CSP `connect-src` is hard-coded to Anvil (`security-headers.conf:3`).
  - **Fix:** render it from `config.json` when the container starts.
- `EventLog.tsx:23` starts from `deployBlock` in a single `getLogs` call. Public RPCs cap the
  block range (often 10k blocks or less), so this fails on real networks.
  - **Fix:** paginate.
- G-05 (unverified reads) also applies to the dashboard.

### 4.5 Process and documentation

#### G-25: Documentation drift (Low, but it hurts credibility)

Statements that contradict the code or each other:

| Location | Says | Reality |
|---|---|---|
| `THREAT_MODEL.md:65` | "There is no grace period after expiry." | `GRACE_PERIOD = 7 days` since `1a8c9e2` |
| `THREAT_MODEL.md:52` | `_requireActiveOwner`, Halmos `check_releaseIffActiveOwner` | Real names: `_requireOwner`, `check_releaseIffOwnerWithinGrace` |
| `THREAT_MODEL.md:21` | Resolver "UDP:5300 / DoH:8053" | TCP on 5300 also exists |
| `ARCHITECTURE.md:115` | `RS -- eth_call --> AN` | The resolver uses `eth_getBlockByNumber` + `eth_getProof` + `eth_getLogs`, never `eth_call` |
| `README.md:193` | Invariant fuzzing "explores 3 actors × 8 names" | 6 actors × 16 names (`Handler.sol:22`, README table) |
| `SECURITY_AUDIT.md:24` vs `:179` | "12 suppressed findings" vs "see the 11 triaged" | One of them is stale |
| Commit `979f6d9` | "...and new metrics" | No metrics are exposed |
| `LOCAL_ENGINEERING_HANDBOOK.md` §5.4 (untracked) | No grace period, no TCP, no event invalidation, "9 Halmos proofs", "48 forge tests" | All superseded |

**Fix:** correct the rows above, then stop the drift from recurring with docs-as-tests:
generate `docs/results.json` in CI (test counts, coverage, gas, Halmos count) and have a
small script fail if the README numbers differ from it.

#### G-26: Release engineering (Low)
- No versioned releases, CHANGELOG, signed images, SBOM (`syft`) or provenance (SLSA,
  `cosign`).
- Images are not bit-reproducible (`apt-get upgrade` and `apk upgrade` at build time).
- `broadcast/` run files are committed even though `.gitignore` excludes
  `broadcast/*/31337/`. They are tracked because they were added before the rule. Remove
  them with `git rm --cached`.

---

## 5. Comparison with existing products

### 5.1 Feature matrix

| Capability | **This project** | **ENS** | **Handshake** | **Namecoin** | **Unstoppable Domains** | **ICANN DNS + DNSSEC** |
|---|---|---|---|---|---|---|
| Root of namespace | One contract, `.bdns` (resolver config) | `.eth` on Ethereum + DNS names imported via DNSSEC | Own PoW chain *is* the root zone | Own merged-mined chain, `.bit` | Company-run TLDs as NFTs | ICANN root |
| Hierarchy / subnames | ✗ flat (G-06) | ✓ parent-controlled, NameWrapper fuses | ✓ TLD owners run their own zones | ✓ via records | ✓ | ✓ delegation |
| Record types | A or AAAA, 1 per name | addr (multi-coin), text, contenthash, ABI, DNS wire records | NS, DS, GLUE, SYNTH, TXT on-chain | JSON value (IP, NS, TLS…) | key/value incl. `dns.A` | All RR types |
| Ownership token | ✗ | ERC-721 / ERC-1155 | UTXO-bound names | UTXO-bound names | ERC-721 | Registrar account (EPP) |
| Front-running defense | Commit-reveal 60 s–24 h | Commit-reveal (same parameters) | Sealed-bid Vickrey auction | `name_new` / `name_firstupdate` commit-reveal | Centralized sale | n/a (first come at registrar) |
| Pricing | Refundable deposit, free renewal | Annual rent by length, USD oracle | Auction + periodic renewal tx | Small fee, renew by tx | One-time purchase | Annual registrar fee |
| Expiry handling | 7-day grace, then anyone | 90-day grace + decaying premium | Expires without renewal tx | Expires after ~36k blocks | No expiry (most TLDs) | Grace + redemption periods |
| Normalization | ASCII LDH only | ENSIP-15 (UTS-46 + confusables) | DNS label rules | DNS label rules | Registrar-enforced | IDNA2008 |
| Normal-client resolution | Point the stub at this resolver | Gateways (eth.limo), browsers, wallets | `hnsd` / HNS-aware resolvers | `ncdns` | API, extensions, partners | Universal |
| Resolver trust model | **Per-query EIP-1186 proofs; header trusted** | Mostly RPC-trusted `eth_call` (Helios optional) | **SPV light client (`hnsd`) verifies Urkel proofs against PoW headers** | SPV (Electrum-NMC) or full node | Trust UD API or RPC | DNSSEC chain from root KSK |
| DNSSEC | ✗ | DNSSEC oracle for importing DNS names | Root zone signed; DS delegation | Via ncdns | ✗ | ✓ |
| Scaling / L2 | ✗ | CCIP-Read off-chain and L2 resolvers; v2 roadmap moves to its own L2 | L1 only | L1 only | Polygon L2 | Anycast infrastructure |
| Governance | One admin key | DAO + token, timelock | Miners + community | Miners | Company | ICANN multistakeholder |
| Assurance | Self-review + formal-ish tooling | Multiple third-party audits, bug bounty | Audited code, years in production | Since 2011 | Audits | Decades of RFCs |

(Product details reflect public documentation as of mid-2026. ENS v2 / L2 status in
particular is still changing; check the current ENS docs before quoting.)

### 5.2 Where this project is **ahead** or distinctive

1. **Verified reads in a plain DNS resolver.** Most ENS integrations trust `eth_call` from a
   provider. Here, every answer is proof-checked. Handshake's `hnsd` is the closest analogue:
   it is in effect *`hnsd` for an EVM registry, minus header verification*. Closing G-01
   would give this project an `hnsd`-level trust model on Ethereum.
2. **Cache semantics bound to the lease.** The TTL bound and the scoped serve-stale rule are
   expressed precisely and tested. Other products do not document anything comparable.
3. **Verification and evidence culture.** Mutation testing against the symbolic checks and a
   threat-model-to-test mapping go beyond what most open naming projects publish.

### 5.3 Where it is **behind**, and the concrete bar to reach

| To match… | Must have | Gaps to close |
|---|---|---|
| **Namecoin (2011-level baseline)** | A real chain, public users, expiry and renewal, multiple record types | G-01 (via testnet + quorum), G-08, G-09 (renewal), G-21 |
| **Handshake resolver experience** | Light-client verified resolution, full DNS record set, DNSSEC delegation, public resolvers | G-01 (light client), G-08, G-17, G-18, G-19, G-20, G-23 |
| **ENS feature parity** | Hierarchy, NFT ownership, rent and premium, rich resolvers, normalization, CCIP-Read interop, DAO governance, audits | G-06, G-07, G-08, G-09, G-10, G-11, G-12, G-13, G-14, G-16, G-23 |
| **Production DNS operator** | DNSSEC, DoT, DoH/2, DoQ, anycast, measured QPS, SLOs, monitoring, incident runbooks | G-17, G-18, G-19, G-20, G-21, plus operational runbooks |

---

## 6. Roadmap: how to move up the levels

Each phase lists deliverables and **exit criteria** that can be checked objectively.

### Phase 0: Hygiene (1 week), staying at L2 but making it honest

- Fix every row of G-25. Add the `docs/results.json` drift check.
- `git rm --cached broadcast/` (G-26).
- Add Prometheus metrics, `/healthz` and a compose healthcheck (G-21).
- Pooled HTTP session, single-flight coalescing, LRU cache (G-20, G-19 partial).
- **Exit:** CI fails if docs disagree with measured numbers; `curl :9153/metrics` works;
  every compose service has a healthcheck.

### Phase 1: Measured prototype (2 weeks), turning the project into research

- Build the benchmark harness: `dnsperf`/`resperf` against the compose stack, with Anvil
  `--block-time 1|12`.
- Run experiments E1–E5 from the paper (`docs/RESEARCH_PAPER.md` §6.4) and publish the raw
  data under `bench/results/`.
- Add `--block-tag` (G-02) and `--expected-code-hash` (G-03).
- Fuzz the DNS parser path with Atheris or Hypothesis (beyond the existing 2,000-packet test).
- **Exit:** the paper's evaluation section contains measured numbers with confidence
  intervals and reproduction scripts.

### Phase 2: Public pilot, reaching L3 (4–6 weeks)

- Deploy to a public testnet (Sepolia, or an OP Stack testnet).
  - Keys come from a hardware wallet or `cast wallet` keystore, never from env.
  - Verify the source on the block explorer.
- **Header anchoring (G-01):**
  - Helios sidecar in compose.
  - k-of-n quorum as a fallback mode.
  - A "fabricated consistent header" test.
- **Per-client limits on every transport (G-19):** TCP per-IP cap, DoH token bucket, RPC
  semaphore.
- Dashboard: Playwright wallet E2E, paginated logs, CSP from config, verified reads (G-05,
  G-24).
- Admin behind a Safe + `TimelockController`; bounded pause and deposit changes (G-13).
- Zone default `bdns.alt` or documented (G-22).
- **Exit:**
  - Public resolver endpoint over DoH with TLS.
  - At least 30 days of uptime metrics.
  - The fabricated-header attack fails.
  - External testers register names.

### Phase 3: Naming-system parity, reaching L3+ (8–12 weeks, a v3 contract)

- Split into a core registry, a registrar and a resolver (G-14).
- Hierarchical namehash nodes and parent-controlled subnames (G-06, G-07).
- ERC-721 registrar (G-12).
- Wire-format RRset resolver supporting A, AAAA, TXT, MX, CNAME, CAA, HTTPS, NS and DS, with
  the multi-slot proofs extended (G-08).
- Rent pricing, a separate `renew()`, and a decaying premium (G-09, G-10).
- 63-byte labels enforced on-chain; punycode supported (G-11).
- Re-run the full verification stack on v3:
  - new invariants (parent authority, rent accounting)
  - Halmos over symbolic nodes
  - mutation testing
- **Exit:** feature matrix rows "Hierarchy", "Record types", "Ownership token", "Pricing" and
  "Expiry" all ✓.

### Phase 4: Production service, reaching L4 (3–6 months, plus external cost)

- DNSSEC online signing, plus a gateway subdomain delegated from a real zone (G-17, G-23).
- DoT, DoH over HTTP/2 or HTTP/3, DoQ, cookies and padding (G-18).
- Multi-region deployment with anycast or GeoDNS in front of DoH; SLOs (for example 99.9%
  availability, p99 under 50 ms on cache hits); on-call runbooks.
- A formal spec (Certora or Kontrol) for properties A1–C2 and the v3 additions (G-16).
- A **third-party audit**, then a bug bounty.
- SBOM, signed images, SLSA provenance (G-26).
- An ENS bridge: ENSIP-10 wildcard + CCIP-Read gateway so ENS clients resolve `.bdns`
  (G-23).
- **Exit:** audit report published with every high and critical finding fixed; public
  status page; ENS clients resolve `.bdns` names.

### Phase 5: Toward L5 (open-ended)

- Proof-carrying DNS (EDNS proof option + a verifying stub library), written as an
  Internet-Draft.
- A second independent resolver implementation (Rust or Go) checked against the same
  proof-verification test vectors.
- Decentralized governance of the admin role and pricing parameters.

### Summary timeline

```
Week   1  | Phase 0  hygiene, metrics, doc-drift gate
Weeks 2-3 | Phase 1  benchmarks + measured paper
Weeks 4-9 | Phase 2  testnet, Helios, abuse limits, timelock      -> L3
Weeks10-21| Phase 3  v3 contract: hierarchy, NFT, RRsets, rent    -> L3+
Months 6-12| Phase 4 DNSSEC, DoT/DoQ, audit, ENS bridge, SLOs     -> L4
```

---

## 7. Prioritized top 10

| # | Gap | Why first |
|---|---|---|
| 1 | G-01 header anchoring (needs a testnet) | Without it the core security claim is conditional |
| 2 | G-06 parent authority | Real phishing vector in the current design |
| 3 | G-25 doc drift | Cheap; reviewers notice contradictions immediately |
| 4 | G-21 observability | Nothing else can be measured or operated without it |
| 5 | G-19 abuse limits on TCP, DoH and RPC | The cheapest way to take a public deployment down |
| 6 | G-20 performance + benchmarks | Turns claims into numbers; feeds the paper |
| 7 | G-09 economics | The anti-squatting story is currently weak |
| 8 | G-08 record types | Needed before anyone can use it for anything but A and AAAA |
| 9 | G-13 admin timelock | Censorship resistance of the registry |
| 10 | G-17 DNSSEC / proof-carrying DNS | Interop, and the most original research direction |
