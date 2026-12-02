# Architecture

Three components share one source of truth, the `SecureDNSRegistry` contract:

| Component | Path | Role |
|---|---|---|
| Registry | `src/SecureDNSRegistry.sol` | Names, owners, leases, deposits; all rules enforced on-chain |
| Resolver | `resolver/` | Answers DNS (UDP, RFC 7766 TCP, RFC 8484 DoH) for `.bdns` from proof-verified contract storage |
| Dashboard | `dashboard/` | Read-only view of the contract; optional wallet signing |

## 1. Commit-reveal registration lifecycle

```mermaid
sequenceDiagram
  autonumber
  actor O as Owner wallet
  participant R as SecureDNSRegistry
  actor F as Front-runner

  O->>O: salt = random 32 bytes
  O->>R: commit(keccak256(nameHash, owner, salt))
  Note over R: commitments[c] = block.timestamp
  Note over O,R: wait ≥ 60 s (MIN_REVEAL_DELAY)
  O->>R: register(name, record, lease, salt) + exact deposit
  F-->>R: register(same name, same salt) from another address
  R-->>F: revert NoCommitment (commitment binds msg.sender)
  R->>R: validate name, record, lease, deposit, window ≤ 24 h
  R->>R: name free, or expired → old deposit moved to forfeitedWei
  R->>R: sliding rate limit (5 per address per hour)
  R-->>O: DomainRegistered(nameHash, name, owner, record, expiresAt, deposit)
```

```mermaid
stateDiagram-v2
  [*] --> Unregistered
  Unregistered --> Committed: commit()
  Committed --> Active: register() 60 s to 24 h later
  Committed --> Unregistered: window passes (commitment stale)
  Active --> Active: update() / updateWithSig() / transfer()
  Active --> Unregistered: release() → deposit refunded
  Active --> Grace: block.timestamp > expiresAt (stops resolving)
  Grace --> Active: update() / updateWithSig() by the owner (renewal)
  Grace --> Unregistered: release() by the owner → deposit refunded
  Grace --> Lapsed: block.timestamp > expiresAt + 7 days
  Lapsed --> Unregistered: sweepExpired() → deposit forfeited
  Lapsed --> Active: register() by anyone → old deposit forfeited
```

Accounting is explicit. `totalActiveDeposits` covers stored domains (active, or expired but
not yet swept). `forfeitedWei` is the only pool the admin can withdraw. The invariant
`balance >= totalActiveDeposits + forfeitedWei` is checked by stateful fuzzing and Halmos.

## 2. UDP / TCP / DoH resolution flow

```mermaid
flowchart TD
  U[UDP :5300] --> RRL{RRL bucket<br/>per /24 or /56}
  RRL -- over limit --> SL[every 2nd: header-only TC=1 slip<br/>rest: dropped]
  RRL -- ok --> Q
  T7766[TCP :5300, 2-byte length framing] --> Q
  DOH[DoH GET/POST :8053] --> Q
  Q[Wire query] --> P{Parse}
  P -- no header / response / >1232 B --> X[UDP: drop or header-only FORMERR<br/>DoH: HTTP 400/413/414/415]
  P -- ok --> O{opcode QUERY,<br/>1 question?}
  O -- no --> E[NOTIMP / FORMERR]
  O -- yes --> AN{QTYPE ANY?}
  AN -- yes --> REFA[REFUSED]
  AN -- no --> Z{name under .bdns?}
  Z -- no --> UPQ{--upstream set?}
  UPQ -- no --> REF[REFUSED]
  UPQ -- yes --> FW[forward UDP, retry TCP on TC]
  Z -- yes --> C{cache hit<br/>and not past deadline?}
  C -- yes --> ANS
  C -- no --> RPC["header (stateRoot, timestamp) + eth_getProof<br/>for the domain slots, same block"]
  RPC --> V{account + storage proofs<br/>verify against stateRoot?}
  V -- no / malformed --> SF[SERVFAIL, never stale, never forwarded]
  RPC -- RPC unreachable --> ST{stale entry still<br/>inside its lease?}
  ST -- yes --> STA[RFC 8767 stale answer, TTL ≤ 30 s]
  ST -- no --> SF
  V -- yes, inactive --> NX[NXDOMAIN + SOA]
  V -- yes, active --> T
  T["TTL = min(max_cache_ttl,<br/>expiresAt − block.timestamp)"] --> ANS{record type}
  ANS -- IPv4 + A --> A[A record]
  ANS -- IPv6 + AAAA --> AAAA[AAAA record]
  ANS -- other --> ND[NODATA + SOA]
  A & AAAA & ND & NX --> ENC[encode: UDP ≤ 512 B or EDNS ≤ 1232 B, else TC]
```

A background task polls `eth_getLogs` every second for the registry's domain events and evicts
the named cache entries (`invalidation.py`), so on-chain changes are visible in < 2 s instead
of waiting for the TTL.

## 3. Docker Compose topology

```mermaid
flowchart LR
  subgraph host["Host (published on 127.0.0.1 only)"]
    P1[":8545"]
    P2[":5300/udp+tcp, :8053"]
    P3[":8080"]
  end
  subgraph net["compose network"]
    AN["anvil<br/>foundry:v1.10.1<br/>read-only, cap_drop ALL"]
    DP["deployer (one-shot)<br/>forge script + seed demo<br/>dev keys, chain 31337 only"]
    RS["resolver<br/>python:3.12-slim, uid 10001<br/>read-only, cap_drop ALL"]
    DB["dashboard<br/>nginx-unprivileged, uid 101<br/>read-only, cap_drop ALL"]
    V[("shared volume<br/>registry-address<br/>config.json")]
  end

  AN -- healthy --> DP
  DP -- writes --> V
  DP -- completed --> RS & DB
  V -- ro --> RS
  V -- ro --> DB
  RS -- eth_call --> AN
  P1 --- AN
  P2 --- RS
  P3 --- DB
  B[Browser] --> P3
  B -- "JSON-RPC (CSP connect-src)" --> P1
```

Startup order: `anvil` becomes healthy, then `deployer` deploys the contract, seeds
`example.bdns` and `v6.bdns` through commit-reveal, and writes the address and dashboard
config atomically. `resolver` and `dashboard` start only after the deployer exits 0.

## 4. CI pipeline

| Job | What it proves |
|---|---|
| Build, lint, test, coverage | `forge fmt/build/lint`, 52 forge tests in the CI profile (5,000 fuzz runs, 128,000 invariant calls over 6 actors × 16 names), coverage summary |
| Slither | No unsuppressed Low+ finding |
| Halmos | 10/10 symbolic properties, 8 over symbolic storage |
| Resolver | Bandit with 0 findings; 101 pytest tests incl. Anvil end-to-end, forged-RPC and < 2 s invalidation (missing toolchain fails the job) |
| Dashboard | `npm audit`, ESLint, typecheck, 43 vitest tests incl. ABI drift, production build |
| Container images + Trivy | Images build; Trivy image and filesystem scans fail on fixable HIGH/CRITICAL |
| Compose smoke | `docker compose up` deploys and seeds; 14 end-to-end checks (incl. TCP and ANY); containers verified read-only and non-root |
