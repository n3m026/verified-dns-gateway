# Proof-Verified DNS Resolution for Smart-Contract Name Registries

*Research-paper rendering of the `verified-dns-gateway` project. Draft v0.2, December 2026.*

> **Status of claims.** All results are from local runs: the contract and resolver test suites
> (§6.1-§6.3) and the benchmark harness `bench/run_bench.py` on a local Anvil chain (§6.4, raw
> data in `bench/results/results.json`). Nothing has been measured on a public network; §8
> discusses what that means. Security properties are checked by tests, bounded symbolic
> execution, fuzzing and mutation testing, not by a full formal proof.

---

## Abstract

Blockchain name registries promise that ownership changes are public and that only owners can
change records. Ordinary clients, however, reach them through DNS resolvers or gateways that
usually trust a remote RPC provider's `eth_call`, so the provider becomes a single point of
forgery. We present **verified-dns-gateway**, which has two parts:

- **A hierarchical on-chain registry** (ERC-721 names, parent-controlled subnames, typed DNS
  RRsets) with a separate, replaceable registrar (commit-reveal, rent by label length, a
  decaying premium for lapsed names, bounded and time-locked administration). Per-node
  *generations* guarantee that a re-registered name never inherits its predecessor's records or
  subnames.
- **A DNS resolver** (UDP, TCP, DoT, DoH) that accepts registry state only after verifying
  EIP-1186 Merkle-Patricia proofs of every storage word it uses against a block header, checks
  the chain of custody from the TLD down to the queried name, and can require `k` independent
  providers to agree on that header. Answers are signed online with DNSSEC using compact denial
  of existence (RFC 9824).

On a local chain, a verified cache miss costs a median of 6.8 ms (three RPC round trips), against
0.30 ms for a trusted `eth_call`. Merkle verification itself takes about 0.21 ms, and each lookup
moves about 22 KB of proof data. On-chain changes become visible within 1.0 s. A two-of-three
header quorum detected a provider serving a fabricated state root, including when that provider
was the primary.

The contracts pass 112 tests, 128,000-call stateful invariants with 0 violations, and 22 Halmos
properties. All 22 hand-written mutants of the contracts and resolver are killed. Mutation
testing also exposed three resolver checks that the original suite did not exercise.

---

## 1. Introduction

### 1.1 Problem

Classic DNS ownership is administrative: whoever controls the registrar account, the
authoritative server or a resolver on the path controls the answer. On-chain registries
(Namecoin, ENS, Handshake) move ownership into a replicated state machine where every change is
a signed, publicly auditable transaction. The integrity gain is lost at the last mile: the
component that translates JSON-RPC into DNS usually believes whatever its RPC provider returns.

### 1.2 Research questions

- **RQ1 (cost):** What latency, bandwidth and CPU does verifying EIP-1186 proofs on every cache
  miss add, compared with trusting `eth_call`?
- **RQ2 (freshness):** How quickly do on-chain changes become visible through a caching resolver?
- **RQ3 (robustness):** Which RPC misbehaviours are detected under each header-trust model?
- **RQ4 (abuse):** How much can a client amplify the resolver's RPC load, and what bounds it?
- **RQ5 (economics):** What does it cost to hold N names for T years under a refundable deposit
  versus rent?

### 1.3 Contributions

- **C1. A registry design with generation-scoped data.** Every (re)creation of a name
  increments a per-node generation that keys its RRsets and its children's validity. This turns
  "a new owner must not inherit old subnames or records" into one equality check per link, which
  a resolver can prove.
- **C2. Proof-verified resolution with a chain of custody.** The resolver proves, in up to three
  `eth_getProof` rounds against one header:
  1. every link from the TLD to the name (TLD node, depth, parent, generation);
  2. the RRset words it serves;
  3. optionally, the account's code hash.

  No unverified value reaches an answer.
- **C3. Header quorum.** `k` of `n` providers must report an identical header (hash, state root,
  timestamp) at the same block: the newest block that `k` of them have reached, so a provider
  that is merely behind is not mistaken for a liar. A lying provider is outvoted in any
  position. If no `k` providers match, that is reported as tampering, not as an outage. The
  quorum assumes the providers are independent, which the resolver cannot verify.
- **C4. DNS semantics derived from chain state.**
  - TTLs are bounded by the lease.
  - Event-driven invalidation removes the whole subtree of a changed name.
  - Serve-stale is restricted to verified answers that are still inside their lease.
  - Online DNSSEC uses compact denial, so nothing has to be pre-signed.
- **C5. A layered, falsifiable assurance case.** Unit, scenario, fuzz and invariant tests run
  against a ghost model, alongside bounded symbolic execution, static analysis and 22 mutants
  run in CI. Each threat-model mitigation names a test.

---

## 2. Background

**DNS.** Stub clients query over UDP, TCP (RFC 7766) or encrypted transports: DoT (RFC 7858)
and DoH (RFC 8484). Caches respect TTLs, and RFC 8767 allows serving stale answers during
upstream outages. DNSSEC signs RRsets. RFC 9824 lets an online signer deny existence with a
single NSEC record whose next name is the query name's immediate successor.

**EVM storage proofs.** A contract's storage is a Merkle-Patricia trie whose root sits in the
account leaf of the state trie; the state root is in the block header. EIP-1186 `eth_getProof`
returns the account proof and the storage proofs, which can be checked without trusting the node
that served them. Solidity places `mapping(k => v)` at `keccak(k ‖ slot)`. Nested mappings
apply this formula repeatedly. A `bytes` value of 31 bytes or less is stored inline; a longer one
stores its data from `keccak(slot)`.

**Commit-reveal and rent.** Namecoin and ENS stop front-running by committing to `H(name,
sender, salt)` before revealing. ENS charges annual rent by label length and auctions lapsed
names with a premium that decays over 21 days. This design follows the same lineage.

---

## 3. Threat model and goals

| ID | Adversary | Capabilities |
|---|---|---|
| A1 | Front-runner | Sees the mempool |
| A2 | Squatter / flooder | Many addresses; bounded by capital |
| A3 | Hijacker | Any non-owner, incl. reentrant contracts |
| A4 | Lying RPC | Arbitrary JSON-RPC responses, incl. self-consistent fabricated headers |
| A5 | Network client | Arbitrary, malformed or spoofed DNS traffic; floods |
| A6 | Admin | The timelock's proposer |

| Goal | Statement |
|---|---|
| SG1 | A1 cannot use another sender's commitment |
| SG2 | Only a name's owner/operator changes its records, transfers or releases it, and only the parent's owner creates its subnames |
| SG3 | A re-created name never exposes a previous incarnation's records or subnames |
| SG4 | Every answer equals registry state at a header accepted under the configured trust model, or is SERVFAIL |
| SG5 | No answer is cached past its lease |
| SG6 | Managed names are never forwarded upstream |
| SG7 | No amplification; per-client bounds on resolver work |
| SG8 | A6 cannot touch names, and changes to pricing and pauses are bounded and announced in advance |

---

## 4. Design

### 4.1 Registry and registrar

**Names.** `node = keccak(canonical name)`, and the ERC-721 `tokenId` is the node. Each name has a
`NameRecord` holding `expiresAt`, `parentGeneration`, `depth` and `parent`.

- A 2LD (`label.tld`, depth 1) is created and renewed only by the registrar.
- A subname (depth 2 to 4) is created, replaced or removed only by whoever controls its parent.

**Liveness** walks up the chain to the 2LD. A subname is live iff its parent is live and
`generation[parent] == parentGeneration`. *Controllable* is the same test with the 2LD allowed a
7-day grace period after expiry.

**Records** are stored at `rrsets[node][generation[node]][rrtype]`, encoded in DNS wire format
(a uint16 length plus RDATA, repeated, at most 512 bytes).

- Synthetic and meta types are rejected.
- NS and DS are allowed only at depth 1, which is the zone cut.

**Registrar.**

- Commit-reveal window: 60 s to 24 h.
- Rent per year for labels of 3, 4, and 5 or more characters; at most 5 years paid ahead.
- `renew` can be paid by anyone.
- A lapsed name costs `start >> day`, interpolated within each day and shifted so it reaches 0 at
  day 21.
- Rate limit: 5 registrations per address per rolling hour.
- Bounded admin: prices change by at most 2x per 30 days; a pause lasts at most 14 days, then a
  7-day cooldown.
- `DeployV3` puts both contracts under a 48-hour `TimelockController`.

### 4.2 Verification pipeline

```
H   <- header at the configured tag (k-of-n identical, or light client)
R1  <- eth_getProof(registry, {NameRecord words, generation} for 2LD .. qname)
       require 2LD: depth = 1, parent = keccak(tld), H.timestamp <= expiresAt
       require each child i: depth = i + 1, parent = node(i-1), parentGeneration = gen(i-1)
R2  <- eth_getProof(registry, RRset header words for qtype, CNAME, 2LD NS, 2LD DS)
R3  <- eth_getProof(registry, data words of RRsets longer than 31 bytes)
each round: account proof -> stateRoot, (code hash), storage proofs -> storageRoot,
            RPC-claimed values must equal proven values; any failure -> SERVFAIL, never stale
build: zone cut with NS -> referral (+DS); CNAME -> CNAME; qtype RRset -> answer;
       else NODATA; missing link -> NXDOMAIN; DO bit -> RRSIGs + compact-denial NSEC
```

### 4.3 Caching

`TTL = min(T_max, expiresAt(2LD) − t_block)`. Positive answers may be served stale only during an
RPC outage, only while inside the lease, with TTL ≤ 30 s and for at most 1 day.

Every second, a poller reads the registry's six events, each of which has the node as topic 1.
It evicts the cache entries for that node and for every name below it. A read taken at a block
older than the last scanned block is served but not cached.

**Lemma (SG5).** Assume the local and chain clocks advance at the same rate. Then every served
TTL θ satisfies `τ + θ ≤ τ_b + (expiresAt − t_b)`, where `τ` is the local time the answer is
served, `τ_b` the local time of the read, and `t_b` the chain time of the read. The proof is the
same as in v0.1, with expiry taken from the 2LD.

### 4.4 Abuse controls

- **UDP:** response rate limiting per /24 (IPv4) or /56 (IPv6) with a TC "slip". Clients with a
  valid server cookie (RFC 7873/9018) are exempt.
- **TCP, DoT and DoH:** a per-client connection cap, token buckets, and HTTP 429 on DoH.
  Behind a proxy, the client address is taken from the trusted proxy's header.
- **Chain reads:** concurrent identical misses share one lookup (single-flight), and the number
  of concurrent RPC calls is capped.

---

## 5. Implementation

| Component | Stack | Size |
|---|---|---|
| Registry / registrar | Solidity 0.8.24, OpenZeppelin 5.7 | 13,040 / 7,079 bytes runtime |
| Resolver | Python ≥ 3.11, asyncio, dnspython 2.9, aiohttp, cryptography (Ed25519) | ~1,300 statements; own MPT verifier (132 lines) |
| Dashboard | React 19, viem 2.58 | no backend; writes simulated, then signed by the user's wallet |

---

## 6. Evaluation

### 6.1 Contract assurance

| Method | Configuration | Result |
|---|---|---|
| Unit + scenario | v3: 34 registry, 22 registrar, 3 deploy/timelock | pass |
| Fuzz | 5,000 runs per test | 0 failures |
| Stateful invariants | 6 actors, 8 labels + 8 subnames, 1,000 × 128 calls | 5 properties, 0 violations |
| Halmos | 12 v3 checks + 10 v2 | 22/22 |
| Coverage | v3 registrar / registry lines | 100% / 99.3% |
| Slither | `--fail-low` | 0 |
| Mutation | 10 contract mutants | 10/10 killed |

Halmos found two counterexamples. Both are spec-level rather than code-level:

- the zero-address caller quirk in OpenZeppelin's ERC-721;
- the premium's intended jump at release.

It also timed out on premium monotonicity, which is therefore fuzzed instead of proved.

### 6.2 Gas (median)

| Operation | Gas |
|---|---:|
| `commit` | 47,890 |
| `register` (buy) | 219,601 |
| `renew` | 49,446 |
| `setRRset` | 33,747 |
| `setSubname` | 133,143 |
| `safeTransferFrom` | 65,965 |

### 6.3 Robustness (RQ3)

| Misbehaviour | Single RPC | Quorum 2 of 2 | Quorum 2 of 3 |
|---|---|---|---|
| Forged storage value | SERVFAIL | SERVFAIL | SERVFAIL |
| Forged value + proof nodes | SERVFAIL | SERVFAIL | SERVFAIL |
| Forged `storageHash` | SERVFAIL | SERVFAIL | SERVFAIL |
| Missing account proof | SERVFAIL | SERVFAIL | SERVFAIL |
| Forged `stateRoot` (header) from one provider, in any position | **SERVFAIL here; a fully consistent fabricated world state would be accepted** | **detected (SERVFAIL)** | **outvoted (correct answer)** |
| One provider a block behind | n/a | uses the block both have | not treated as disagreement |
| One provider down, or returning proofs that do not verify | SERVFAIL | SERVFAIL | another provider serves; fault counted |
| A scanned block is reorganised away | cache flushed within one poll interval | same | same |
| Wrong contract at the address | answered with the wrong layout, unless `--expected-code-hash` is set (then SERVFAIL) | same | same |
| Record from another TLD / older parent generation | NXDOMAIN (chain-of-custody check) | same | same |

All cases are tested against real contracts on Anvil. The tampering proxy confirms that each
forgery actually changed a reply. The single-RPC "fully consistent fabricated world" case is
argued, not demonstrated. Building such a world requires producing a state trie that matches the
forged root. That is exactly what the quorum and light-client modes are designed to stop.

### 6.4 Measured performance (RQ1, RQ2, RQ4)

Setup: Windows 11, 20 logical CPUs, Python 3.14, Anvil with automine, 200 seeded names, resolver
in-process.

| ID | Measurement | Result |
|---|---|---|
| E1 | Verified miss (header + 2 `eth_getProof` rounds + verification), n = 200 | p50 **6.84 ms**, p90 7.31, p99 7.86 |
| E1 | Trusted `eth_call` of the same RRset, n = 200 | p50 **0.30 ms**, p99 0.53 |
| E1 | Proof JSON per lookup / `eth_getProof` calls | 22.3 KB / 2.0 |
| E1b | `verify_storage` CPU (3 slots), proof depth | 0.21 ms; account proof 3 nodes, storage proofs 4-5 nodes |
| E1c | Cache hits over UDP, 5,000 queries, 50 concurrent | 2,217 qps, p50 21.8 ms (load generator in the same process) |
| E3 | Change → visible, 30 updates, 1 s poller, 300 s TTL | p50 **985 ms**, max 1,002 ms |
| E4a | 200 concurrent identical misses | **3 RPC calls** (199 shared); **402** measured without single-flight |
| E4b | 1,000 unique random names over TCP, no limit | 1,004 RPC calls (1.0 per query) |
| E4c | Same, per-client limit 50/s, burst 100 | client cut off after 122 queries (123 RPC calls) |

**Interpretation.**

- **RQ1.** Verification itself is cheap: 0.21 ms of CPU per round. Most of the 6.8 ms is three
  sequential RPC round trips plus generating and parsing roughly 22 KB of proof JSON.
  - On a public network, latency is dominated by round-trip time × 3.
  - Header reuse (`--header-max-age`, on by default) removes one round trip.
  - Batching R2 and R3 could remove another.
  - Mainnet tries are about 8-10 levels deep rather than 3-5, so proof sizes should grow by
    roughly 2-3x. That is a prediction, not a measurement (E2 below).
- **RQ2.** Visibility is bounded by the poll interval (about 1 s) plus a few milliseconds,
  independent of the TTL, as designed. With `--block-tag safe` it grows by about one epoch.
- **RQ4.** With single-flight, 200 identical concurrent lookups cost 3 RPC calls; the same
  lookups without it cost 402 (measured), about 134 times more. Unique random names cannot be
  cached, so each one costs exactly one proof round (round 1 proves the name does not exist).
  Per-client limits cap a single source. A distributed flood is bounded only by the number of
  sources and by the provider's own rate limit; this remains an open problem.

**Not yet measured:**

- **E2:** proof sizes on a mainnet-sized trie (needs a public RPC).
- **E5** with a light client.

### 6.5 Economics (RQ5)

Squatting cost of holding N names for T years. The v2 refundable deposit D could be renewed for
free, so its only cost is the opportunity cost of capital at rate r:

`C_v2 = N · D · r · T`

v3 charges rent p per name per year:

`C_v3 = N · p · T`

With N = 1,000 names, T = 10 years, D = 0.01 ETH and r = 4% (gas ignored):

| Regime | Cost | Ratio to v2 |
|---|---|---|
| v2 deposit | 4 ETH | 1x |
| v3 rent, 5+ characters (p = 0.005 ETH) | 50 ETH | 12.5x |
| v3 rent, 4 characters (p = 0.1 ETH) | 1,000 ETH | 250x |
| v3 rent, 3 characters (p = 0.5 ETH) | 5,000 ETH | 1,250x |

Rent also makes holding cost grow linearly with time, whereas a deposit costs a one-off amount
of capital that is eventually returned.

---

## 7. Security analysis

| Goal | Argument | Evidence | Residual |
|---|---|---|---|
| SG1 | Sender is a preimage component of the commitment | Halmos `check_commitmentBindsSender`; mutant C6 | Pre-emptive squatting is priced, not prevented |
| SG2 | `_requireAuthorized` on every owner path; `setSubname` checks the parent | Halmos (symbolic owner/expiry/time); invariant V1; mutants C2, C5 | Operators have owner powers by design |
| SG3 | Generations key records and children | Halmos `check_orphanedSubnameIsDead`; invariant V5; mutants C1, C4; resolver R2 | — |
| SG4 | Every served value passed `verify_mpt`; chain-of-custody checks; quorum | §6.3; mutants R1, R3, R6, R7 | With a single provider and no light client, the header is trusted |
| SG5 | §4.3 lemma; lease-bounded TTL | cache tests | Clocks assumed to advance at the same rate |
| SG6 | Zone check before forwarding | `test_no_upstream_leak_for_managed_names` | — |
| SG7 | Header-only errors; RRL; cookies; per-client limits; single-flight | §6.4 E4; mutants R9, R10 | Distributed unique-name floods |
| SG8 | Timelock owner; bounded prices and pause; admin has no path to names | Halmos price/pause checks; deploy test; mutant C8 | Registrar replacement changes rules for new sales after 48 h notice |

---

## 8. Threats to validity

- **Local chain.** Anvil's state trie is tiny and its RPC sits on loopback, so the latency
  figures bound the resolver's own overhead but not public-network latency.
- **Single machine.** The load generator shares a process with the resolver (E1c), so throughput
  figures are lower bounds.
- **Hand-chosen mutants.** The 22 mutants were chosen by the author of the code after the tests
  existed, and three were killed only by tests added afterwards. They show that the suite
  catches these specific defects, not that it is adequate; no tool-generated set has been run.
- **Verifier test vectors.** The Merkle-Patricia verifier is tested against a reference trie by
  the same author and real proofs from Anvil, not against the Ethereum test vectors or other
  clients.
- **Freshness.** The 1 s figure is the resolver's own overhead on a chain that mines instantly.
  With `--block-tag safe` on Ethereum, visibility would be on the order of 6 to 13 minutes
  (unmeasured).
- **Bounded symbolic execution.** Halmos covers one name and its subname with symbolic storage.

---

## 9. Related work

**Namecoin (2011)** introduced blockchain naming with commit-reveal (`name_new` /
`name_firstupdate`).

**ENS (EIP-137)** contributes:

- the registry / registrar / resolver split;
- ERC-721 and ERC-1155 ownership;
- rent with a 90-day grace period and a 21-day decaying premium;
- ENSIP-10 wildcard resolution and EIP-3668 CCIP-Read;
- a DNSSEC oracle.

ENS clients typically trust `eth_call`.

**Handshake** puts the DNS root on a proof-of-work chain. Its `hnsd` resolver is an SPV client
that verifies Urkel-tree proofs against PoW headers. That is the closest analogue to this work's
quorum or light-client mode on an EVM chain.

**Ethereum light clients** (the Altair sync protocol; Helios) remove header trust.

**Standards used by the resolver:**

- RFC 7766, 7858, 8484, 8767, 9824;
- RFC 7873/9018 (cookies);
- RFC 8467 (padding);
- RFC 9476 (`.alt`).

---

## 10. Limitations and future work

1. **Deploy publicly** and repeat E1-E4 against independent providers and Helios, including E2
   on mainnet-sized tries.
2. **Proof-carrying DNS.** Ship the header and proofs in an EDNS(0) option so that a verifying
   stub can drop the resolver from the trusted computing base.
3. **Fewer round trips.** Batch R2 and R3, and prefetch R1 for hot names.
4. **Distributed-flood defence.** A Bloom filter of registered nodes built from events, used as a
   heuristic to deprioritise lookups of names that were never registered.
5. **Protocol coverage.** DoQ (RFC 9250); delegation below the 2LD; empty non-terminals; serving
   glue for in-bailiwick nameservers.
6. **Assurance.** A third-party audit and a whole-system formal specification.

---

## 11. Conclusion

A naming system's integrity has to survive translation back into DNS. In this design the resolver
proves every storage word it serves. It also proves the chain of custody from the TLD to the
name, and can refuse to rely on any single provider for the header, at a measured local cost of
6.8 ms per miss, most of it round trips.

On the contract side, keying data to generations turns a subtle ownership-transition hazard into
a provable equality. Mutation testing showed its value by finding checks the original suite never
exercised. What remains is operational: public deployment, an external audit, and measurements at
network scale.

---

## References

1. P. Mockapetris. RFC 1034 / RFC 1035, *Domain Names*, 1987.
2. J. Dickinson et al. RFC 7766, *DNS Transport over TCP*, 2016.
3. Z. Hu et al. RFC 7858, *DNS over TLS*, 2016.
4. P. Hoffman, P. McManus. RFC 8484, *DNS Queries over HTTPS*, 2018.
5. D. Lawrence, W. Kumari, P. Sood. RFC 8767, *Serving Stale Data*, 2020.
6. RFC 9824, *Compact Denial of Existence in DNSSEC*.
7. D. Eastlake, M. Andrews. RFC 7873, *DNS Cookies*, 2016; O. Surý et al. RFC 9018, *Interoperable DNS Server Cookies*, 2021.
8. A. Mayrhofer. RFC 7830, *The EDNS(0) Padding Option*, 2016; RFC 8467, *Padding Policies*, 2018.
9. W. Kumari, P. Hoffman. RFC 9476, *The .alt Special-Use TLD*, 2023.
10. EIP-1186 (`eth_getProof`); EIP-137 (ENS); EIP-712; EIP-721; EIP-3668 (CCIP-Read).
11. G. Wood. *Ethereum Yellow Paper*, Appendices C/D (hex-prefix encoding, MPT).
12. Handshake project, `hnsd`; Namecoin name operations.
13. a16z, *Helios* light client; Ethereum consensus specs, *Altair light client sync protocol*.
14. a16z, *Halmos*; Trail of Bits, *Slither*.

---

## Appendix A: Reproducing

```bash
git clone --recurse-submodules https://github.com/n3m026/verified-dns-gateway.git
cd verified-dns-gateway
forge test --profile ci && halmos --contract BdnsV3HalmosTest
cd resolver && pip install -e ".[dev]" && REQUIRE_ANVIL=1 pytest && cd ..
python scripts/mutation_check.py
python bench/run_bench.py          # writes bench/results/results.json
```

## Appendix B: Slot derivation used by the resolver

```
node        = keccak256(utf8(name))
base        = keccak256(node ‖ uint256(13))                 # _names
word0       = expiresAt | parentGeneration << 64 | depth << 128
word1       = parent node
gen_slot    = keccak256(node ‖ uint256(14))                 # generation
rrset_slot  = keccak256(uint256(rrtype) ‖ keccak256(uint256(gen) ‖ keccak256(node ‖ uint256(15))))
```
