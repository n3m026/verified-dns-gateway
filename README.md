# verified-dns-gateway

**Repository:** https://github.com/n3m026/verified-dns-gateway

A DNS namespace whose names, owners and records live in smart contracts, served to ordinary
clients by a resolver that **verifies every answer against chain state** with EIP-1186
Merkle-Patricia proofs, signs it with **DNSSEC**, and speaks UDP, TCP, DNS-over-TLS and
DNS-over-HTTPS. A read-only dashboard with non-custodial wallet flows completes the stack, and
one command starts it all.

| Layer | v3 (current) |
|---|---|
| Registry | `src/v3/BdnsRegistry.sol`: ERC-721 names, parent-controlled subnames, typed RRsets (A, AAAA, TXT, MX, CNAME, CAA, HTTPS, NS/DS delegation, ...) |
| Registrar | `src/v3/BdnsRegistrar.sol`: commit-reveal, rent by length, decaying premium for lapsed names, rate limit, bounded admin |
| Governance | `script/DeployV3.s.sol`: both contracts owned by a `TimelockController` (48 h) behind a multisig |
| Resolver | `resolver/`: proof-verified reads, header quorum, code-hash pin, online DNSSEC (RFC 9824 compact denial), cookies, padding, RRL, per-client limits, metrics |
| Dashboard | `dashboard/`: lookup, events, health, buy/renew/records/subnames/transfer with the user's own wallet |

`src/SecureDNSRegistry.sol` (v2) is kept as a frozen, fully tested reference; nothing deploys it.

> This is a research project that has been **self-reviewed, not third-party audited**
> ([SECURITY_AUDIT.md](SECURITY_AUDIT.md), [SECURITY.md](SECURITY.md)). The compose stack uses
> Anvil's public test keys and is for local use only; public deployment is in
> [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

| Document | Content |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Contracts, name lifecycle, resolution pipeline, compose topology, CI |
| [THREAT_MODEL.md](THREAT_MODEL.md) | STRIDE per component, each mitigation mapped to a test |
| [SECURITY_AUDIT.md](SECURITY_AUDIT.md) | Verification results, Slither triage, mutation testing, limits |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Public-network runbook: timelock, quorum/light client, DNSSEC, DoT/DoH2, delegation |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | SLOs, alerts, runbooks, key rotation, incident response |
| [docs/GAP_ANALYSIS_AND_ROADMAP.md](docs/GAP_ANALYSIS_AND_ROADMAP.md) | Maturity assessment, gap register with closure status |
| [docs/RESEARCH_PAPER.md](docs/RESEARCH_PAPER.md) | The system as a research paper, with measured results |
| [CHANGELOG.md](CHANGELOG.md) | What changed from v2 to v3 |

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
| `deployer` | one-shot | Deploys v3, buys `example.bdns` (A, TXT, `www` CNAME) and `ipv6.bdns` (AAAA) through commit-reveal |
| `resolver` | UDP + TCP `127.0.0.1:5300`, DoH `http://127.0.0.1:8053/dns-query`, metrics `http://127.0.0.1:9153` | Proof-verified, DNSSEC-signed answers for `.bdns` |
| `dashboard` | `http://127.0.0.1:8080` | Health, lookup, event log, optional wallet |

```bash
dig @127.0.0.1 -p 5300 example.bdns A +short          # 192.0.2.10
dig @127.0.0.1 -p 5300 www.example.bdns A +dnssec     # CNAME + RRSIG
python3 scripts/smoke_test.py                         # 21 end-to-end checks
```

## Verified results

All numbers come from real runs in this repository's toolchain (Foundry 1.10.1, Python 3.14,
Node 24). **These v3 results were produced locally; the CI workflow has been extended to
reproduce every one of them but has not yet run on these changes.**

| Layer | Result |
|---|---|
| Forge tests | **112 pass** in the CI profile: v3 34 registry + 22 registrar + 3 deploy/timelock + invariant suite; v2 52 |
| Fuzzing | 5,000 runs per fuzz test (premium monotonicity, expiry arithmetic, hijack attempts, ...) |
| Stateful invariants (v3) | 6 actors × 8 names + 8 subnames, 1,000 runs × 128 calls = **128,000 calls, 0 violations** of 5 properties (outcomes match a ghost model; state equals the model; revenue accounting exact; ERC-721 supply; subname liveness) |
| Halmos | **v3 12/12** (authority, parent authority, orphaned subnames, re-registration only after grace, RR-type filter, premium bounds, price and pause bounds, commitment binding) **+ v2 10/10** |
| Coverage | v3 registrar 100% lines, registry 99.3% lines (the one uncovered line is an unreachable loop exit); v2 100% |
| Slither 0.11.6 | **0 findings** at `--fail-low`; suppressions triaged per call site |
| Mutation testing | **22/22 mutants killed** (`scripts/mutation_check.py`: 10 contract, 12 resolver; hand-chosen, see Limitations) |
| Resolver | **158 pytest pass, 95% branch coverage**, Bandit 0, incl. Anvil end-to-end with forged-proof, lying-provider quorum, provider failover, a real reorganisation, code-hash and < 2 s invalidation tests |
| Dashboard | **84 vitest** incl. ABI drift against both artifacts and an end-to-end run of the whole app (look up, register wizard, records, subname, renew, transfer) against real contracts on Anvil; ESLint, typecheck, `npm audit` 0, build |
| Stack | Deployer + resolver run natively against Anvil: **17/17** resolver-side smoke checks (Docker was not available for the 4 dashboard checks) |

### Performance (local Anvil, loopback; `bench/run_bench.py`)

| Measurement | Result |
|---|---|
| Verified cache miss (header + 2 `eth_getProof` + MPT verification) | p50 **6.8 ms**, p99 7.9 ms |
| Trusted `eth_call` of the same record (what most gateways do) | p50 0.30 ms |
| `verify_storage` CPU, 3 slots | 0.21 ms; ~22 KB proof JSON per lookup |
| Cache hits over UDP (client and server in one Python process) | ~2,200 qps, p50 21.8 ms at 50 concurrent |
| On-chain change → visible (1 s poller, 300 s TTL) | p50 0.99 s, max 1.00 s |
| 200 concurrent identical misses | **3 RPC calls** with single-flight; 402 measured without it |
| Random-subdomain flood, 1,000 unique names over TCP | 1 RPC per query; per-client limit cuts the client off after 122 |

These bound the resolver's own overhead on a tiny local trie; on a public network RPC round
trips dominate (see the paper's threats to validity).

### Gas (forge gas report, median)

| v3 operation | Gas |
|---|---:|
| `commit` | 47,890 |
| `register` (buy, incl. ERC-721 mint) | 219,601 |
| `renew` | 49,446 |
| `setRRset` | 33,747 |
| `setSubname` | 133,143 |
| `safeTransferFrom` | 65,965 |
| `release` | 40,266 |

## Components

### Contracts (`src/v3/`)

| Control | Mechanism |
|---|---|
| Parent authority | Only the owner (or ERC-721 operator) of a name creates, replaces or removes its subnames; the registrar sells single labels under the TLD only |
| Orphan safety | Every (re)creation bumps a per-node generation; subnames and records are keyed to it, so a re-registered parent never inherits old subnames or records |
| Records | RRsets in DNS wire format per (node, generation, type), ≤ 512 bytes; SOA, DNSSEC, OPT and meta types rejected; NS/DS only at the 2LD (zone cut) |
| Front-running | Commit-reveal bound to `msg.sender`, 60 s to 24 h |
| Squatting | Annual rent by label length (3, 4, 5+ characters), separate `renew()`, anyone may pay; terms ≤ 5 years |
| Lapsed names | 7-day owner grace, then a premium that halves daily and reaches 0 after 21 days |
| Flooding | 5 registrations per address per rolling hour |
| Admin bounds | Prices move ≤ 2x per 30 days; a pause lasts ≤ 14 days with a 7-day cooldown and never stops renewals, records, transfers or releases; the admin cannot touch names |
| Governance | `TimelockController` owner (48 h) behind a multisig via `DeployV3` |
| Gasless updates | EIP-712 `setRRsetWithSig` with per-owner nonce and deadline |
| Funds | Overpayments refunded in the same transaction; the registry holds no ETH |

### Resolver (`resolver/`)

- **Proof-verified reads.** Every answer comes from storage proven against a block header:
  the name chain (generation and parent checks up to depth 4), then the RRset words. Forged
  values, proof nodes, storage roots, account proofs or state roots all give SERVFAIL.
- **Header trust.** `--rpc-url` repeated with `--quorum k` requires `k` providers to report the
  identical header at the same block. A lying provider is outvoted and counted whichever
  position it is listed in; one that is merely a block behind is not treated as lying; headers
  and proofs fail over between providers (`--quorum 1` with several URLs is failover only).
  Use 2-of-3 or more: 2-of-2 detects a fault but then refuses to answer.
  `--block-tag safe|finalized` avoids reorganised data, and a reorganisation that does happen is
  detected and flushes the cache. `--expected-code-hash` refuses any account that is not the
  deployed bytecode.
- **DNS.** A/AAAA/TXT/MX/CNAME/any type, CNAME answers, referrals with DS at delegated 2LDs,
  NXDOMAIN/NODATA; online DNSSEC (Ed25519) with RFC 9824 compact denial; DNS cookies
  (RFC 7873/9018); EDNS padding on encrypted transports (RFC 8467).
- **Transports.** UDP, TCP (RFC 7766), DoT (RFC 7858), DoH (RFC 8484; HTTP/2 via
  `docker/doh-proxy`), `--registry-tld` gateway mapping for a delegated real zone.
- **Caching.** TTL = min(max, lease left); LRU; single-flight; event-driven subtree invalidation
  (< 2 s); RFC 8767 serve-stale only for verified in-lease answers during RPC outages.
- **Abuse limits.** UDP RRL with TC slip (cookie holders exempt); per-client connection caps and
  token buckets on TCP/DoT/DoH (429); RPC concurrency cap; ANY refused; no amplification.
- **Operations.** Prometheus `/metrics`, `/healthz`, container healthcheck, alert rules.

### Dashboard (`dashboard/`)

A guided interface in five tabs (Look up, Register, Manage, Activity, Status):

- **Register** is a four-step wizard (choose, reserve, wait one minute with a live countdown,
  pay). A reservation survives closing the tab.
- **Manage** has one card per task (records, renew, subnames, transfer, release), each with an
  explanation and example input; releasing needs an explicit confirmation.
- Errors are in plain language ("You are not the owner of this name"), and every status has
  text, not just colour.
- Accessible: keyboard-operable tabs, a skip link, labelled fields, visible focus, live
  announcements, light and dark themes, phone layout. Screenshots are in `docs/ui/`.

No backend: reads go to the RPC, writes are simulated first (a change that would fail is
stopped before anything is signed) and signed only by the user's EIP-1193 wallet. Strict CSP whose
`connect-src` comes from the deployment's RPC origin, no raw-HTML sinks, logs fetched in pages.

## Develop and verify locally

```bash
# contracts
forge build && forge test --profile ci
forge coverage --no-match-coverage "(test|script)/"
slither . --config-file slither.config.json --fail-low
halmos --contract BdnsV3HalmosTest && halmos --contract SecureDNSRegistryHalmosTest

# resolver (anvil + forge on PATH for the end-to-end tests)
cd resolver && pip install -e ".[dev]" && bandit -r src && REQUIRE_ANVIL=1 pytest --cov

# dashboard
cd dashboard && npm ci && npm run lint && npm run typecheck && REQUIRE_ANVIL=1 npm test && npm run build

# mutation testing and benchmarks
python scripts/mutation_check.py
python bench/run_bench.py
```

## Limitations

- **Not audited.** Self-review with tooling only; no bug bounty yet.
- **Not deployed publicly.** Everything above ran on a local Anvil chain. The light-client path
  (Helios) is supported by configuration but not exercised here; the header quorum is.
- **Verification is bounded.** Halmos covers one symbolic name and its subname; the premium's
  monotonicity is fuzzed, not proved (it timed out symbolically); there is no whole-contract
  formal specification.
- **DNS gaps.** No DNS-over-QUIC; no delegation below the 2LD; no empty-non-terminal answers
  (an unregistered name between two registered ones is NXDOMAIN); glue for in-bailiwick
  nameservers is not served.
- **Abuse.** A distributed random-subdomain flood costs one `eth_getProof` per unique name;
  limits are per client.
- **Dashboard reads are unverified** (they trust the RPC, unlike the resolver).
- **Clients still trust the resolver operator.** The chain proofs stop at the resolver. DNSSEC
  signatures are made with a key the operator holds, so a validator that trusts them is
  trusting the operator, not the chain: a malicious or compromised resolver can sign anything.
  The proofs protect the operator from its RPC providers, not clients from the operator.
- **The quorum assumes independent providers.** Providers that share an upstream node (or the
  same node software with the same bug) agree with each other even when wrong, and nothing in
  the code can check independence. Only a light client removes that assumption.
- **Mutants are hand-chosen** by the author of the code and tests, after the tests existed;
  three were killed only by tests added afterwards. The kill rate on a tool-generated random
  set has not been measured.
- **The Merkle proof verifier** is tested against a reference trie by the same author and real
  proofs from Anvil, not against the Ethereum test vectors or other clients' proofs.
- **Stack.** Local compose uses public Anvil keys and no TLS. Image scans gate only fixable
  HIGH/CRITICAL CVEs; images are not signed and no SBOM is published.

## License

MIT
