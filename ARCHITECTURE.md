# Architecture

Three components share one source of truth, the v3 contracts:

| Component | Path | Role |
|---|---|---|
| Registry | `src/v3/BdnsRegistry.sol` | Names (ERC-721), hierarchy, generations, RRsets; holds no ETH, has no pause |
| Registrar | `src/v3/BdnsRegistrar.sol` | Sells 2LDs: commit-reveal, rent, premium, rate limit, bounded admin; replaceable |
| Resolver | `resolver/` | Answers DNS (UDP, TCP, DoT, DoH) for the zone from proof-verified storage; signs with DNSSEC |
| Dashboard | `dashboard/` | Read-only view; optional wallet signing |

`src/SecureDNSRegistry.sol` is the v2 single-contract design, kept as a tested reference.

## 1. Contracts and governance

```mermaid
flowchart LR
  Safe[Safe multisig] -- schedule --> TL[TimelockController<br/>48 h delay]
  TL -- owns --> REG[BdnsRegistry]
  TL -- owns --> RAR[BdnsRegistrar]
  RAR -- register / renew only --> REG
  U[Name owner / operator] -- setRRset, setSubname,<br/>transfer, release --> REG
  B[Buyer] -- commit, register, renew<br/>(pays rent + premium) --> RAR
```

The registry trusts exactly one registrar, which the admin can replace (`setRegistrar`) without
touching any name. The admin cannot change records, take names, or pause the registry.

### Storage the resolver proves (pinned by `test_StorageLayoutPinned`)

| Slot | Content |
|---|---|
| `_names` (13) | `NameRecord`: word 0 = `expiresAt` (bits 0-63) \| `parentGeneration` (64-127) \| `depth` (128-135); word 1 = `parent` node |
| `generation` (14) | per-node counter, incremented on every (re)creation, never reset |
| `_rrsets` (15) | `node → generation → rrtype → bytes` (uint16 length + RDATA, repeated; ≤ 512 bytes) |

`node = keccak256(canonical name)` (e.g. `keccak256("www.example.bdns")`); `tokenId = uint256(node)`.

## 2. Name lifecycle

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> Committed: registrar.commit(H(label, sender, salt))
  Committed --> Active: registrar.register 60 s to 24 h later, pays rent (+ premium)
  Active --> Active: renew (anyone pays) / setRRset / setSubname / transfer
  Active --> Grace: block.timestamp > expiresAt (stops resolving, subtree too)
  Grace --> Active: renew
  Grace --> Lapsed: > expiresAt + 7 days
  Lapsed --> Active: register by anyone, premium halving daily for 21 days;<br/>old token burned, generation + 1 (old records and subnames die)
  Active --> Free: release (generation kept; next owner starts clean)
```

A subname (`depth` 2..4) has no expiry of its own: it resolves while every ancestor is live and
each link's `parentGeneration` equals the parent's current `generation`.

## 3. Resolution pipeline

```mermaid
flowchart TD
  U[UDP :5300] --> RRL{RRL per /24 or /56<br/>valid cookie exempt}
  RRL -- over --> SL[TC slip / drop]
  RRL -- ok --> Q
  T[TCP :5300 / DoT :853] --> LIM{per-client conn cap<br/>+ token bucket}
  D[DoH :8053, via HTTP/2 proxy] --> LIM2{token bucket<br/>429}
  LIM --> Q
  LIM2 --> Q
  Q[Parse, ANY refused, zone check] --> C{cache (name, qtype)<br/>fresh?}
  C -- hit --> B
  C -- miss --> SF{in flight?}
  SF -- yes --> W[share the lookup]
  SF -- no --> H[header at --block-tag<br/>k providers agree; liars outvoted,<br/>laggards ignored, failover]
  H --> R1[eth_getProof: chain words + generations<br/>2LD .. qname]
  R1 --> R2[eth_getProof: RRset words for qtype, CNAME, 2LD NS/DS]
  R2 --> R3[eth_getProof: data words of long RRsets]
  R3 --> V{account proof, code hash,<br/>storage proofs verify?}
  V -- no --> SFAIL[SERVFAIL, never stale]
  V -- yes --> B[build: referral / CNAME / answer / NODATA / NXDOMAIN]
  W --> B
  B --> S{DO bit + zone key?}
  S -- yes --> SIG[RRSIG + compact-denial NSEC]
  S -- no --> E
  SIG --> E[encode: size limits, TC, cookie, padding]
```

Event invalidation: a poller scans `eth_getLogs` for the six registry events (each with the node
as topic 1) every second and drops the node's cache entries **and its whole subtree**. It also
remembers the hash of the last block it scanned: if that block is no longer on the chain (a
reorganisation), it flushes the whole cache, stale copies included.

## 4. Docker Compose topology

```mermaid
flowchart LR
  subgraph host["Host (127.0.0.1 only)"]
    P1[":8545"]
    P2[":5300 udp+tcp, :8053, :9153"]
    P3[":8080"]
  end
  subgraph net["compose network"]
    AN["anvil"]
    DP["deployer (one-shot)<br/>DeployV3 + seed"]
    RS["resolver<br/>uid 10001, read-only"]
    DB["dashboard<br/>nginx uid 101, read-only"]
    V[("shared: registry-address,<br/>registry-codehash, config.json,<br/>csp-origin.conf")]
    K[("resolver-secrets:<br/>zone.pem")]
  end
  AN -- healthy --> DP
  DP -- writes --> V
  V -- ro --> RS & DB
  K -- rw, resolver only --> RS
  RS -- eth_getBlockByNumber, eth_getProof, eth_getLogs --> AN
  P1 --- AN
  P2 --- RS
  P3 --- DB
```

## 5. CI pipeline (`.github/workflows/ci.yml`)

| Job | What it proves |
|---|---|
| Build, lint, test, coverage | `forge fmt/build/lint`, 112 forge tests in the CI profile (incl. 2 × 128,000-call invariant suites) |
| Slither | No unsuppressed Low+ finding |
| Halmos | v2 10/10 and v3 12/12 symbolic properties |
| Resolver | Bandit 0; pytest incl. Anvil end-to-end (missing toolchain fails the job) |
| Dashboard | `npm audit`, ESLint, typecheck, vitest incl. ABI drift and wallet e2e on Anvil, build |
| Mutation | 22 hand-written mutants must all be killed |
| Container images + Trivy | Images build; fixable HIGH/CRITICAL fail |
| Compose smoke | `docker compose up`, 21 end-to-end checks, containers read-only and non-root |
