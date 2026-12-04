# Project dossier: verified-dns-gateway

> One document describing the whole project, written so it can be used as the basis for
> deeper research: what the system is, how it is built, how data flows through it, what has
> been shown, what has not, and which questions are open. It describes the working tree as of
> 2026-12-03 (v3, uncommitted). All results are from local runs on one machine; nothing has
> been deployed publicly, audited, or run in CI or Docker in this form.

---

## 1. The problem and the idea

**Problem.** Blockchain naming systems store who owns a name and where it points in a smart
contract, so changes are signed and public. But ordinary programs speak DNS, not blockchain.
The component that translates between the two (a gateway or resolver) usually asks a hosted
RPC provider and believes the answer. Whoever controls that provider can change what a name
points to without touching the chain.

**Idea.** Build a DNS resolver that does not believe its RPC provider. For every answer it
fetches a cryptographic proof that the data is part of the blockchain's state, checks the
proof itself, and refuses to answer if the check fails. Pair it with a registry contract
designed so that everything the resolver must know can be proven from storage.

**Maturity.** Technology Readiness Level 4 (validated in a lab). Level 2 of the project's own
five-step ladder.

---

## 2. Architecture

### 2.1 Components

| Component | Location | Technology | Responsibility |
|---|---|---|---|
| Registry contract | `src/v3/BdnsRegistry.sol` | Solidity 0.8.24, OpenZeppelin 5.7 | Names as ERC-721 tokens, subname hierarchy, DNS records. Holds no money, cannot be paused |
| Registrar contract | `src/v3/BdnsRegistrar.sol` | Solidity | Sells and renews top-level names: commit-reveal, rent, premium, rate limit, bounded admin |
| Governance | `script/DeployV3.s.sol` | OpenZeppelin `TimelockController` | Both contracts owned by a 48-hour timelock behind a multisig |
| Resolver | `resolver/src/bdns_resolver/` | Python 3.11+, asyncio, dnspython, aiohttp | Answers DNS over UDP, TCP, DoT and DoH from proof-verified chain state; signs with DNSSEC |
| Dashboard | `dashboard/` | React 19, viem, Vite | Look up, register and manage names from the user's own wallet; no backend |
| Stack | `docker-compose.yml`, `docker/` | Docker Compose | Local chain, one-shot deployer, resolver, dashboard |
| Reference contract | `src/SecureDNSRegistry.sol` | Solidity | The earlier single-contract design (v2), kept for comparison; not deployed |

### 2.2 System context (block diagram)

```mermaid
flowchart LR
  subgraph Users
    OWN["Name owner<br/>with a wallet"]
    CLI["DNS client<br/>dig, browser, OS"]
  end
  subgraph Chain["EVM blockchain"]
    RAR["BdnsRegistrar<br/>sales and renewals"]
    REG["BdnsRegistry<br/>names, hierarchy, records"]
    TL["Timelock 48 h<br/>behind a multisig"]
  end
  subgraph Providers["RPC providers, untrusted"]
    P1["Provider A"]
    P2["Provider B"]
    P3["Provider C"]
  end
  subgraph Service["Operator's host"]
    RES["Resolver"]
    DASH["Dashboard<br/>static site"]
  end
  OWN -->|"buy, renew"| RAR
  OWN -->|"records, subnames, transfer"| REG
  RAR -->|"register, renew"| REG
  TL -->|"admin, delayed"| RAR
  TL -->|"admin, delayed"| REG
  CLI -->|"DNS query"| RES
  RES -->|"headers, proofs, logs"| P1
  RES --> P2
  RES --> P3
  P1 --- REG
  P2 --- REG
  P3 --- REG
  OWN -->|"uses"| DASH
  DASH -->|"reads, signed writes"| P1
```

### 2.3 Trust boundaries

| Party | Trusted for | Not trusted for |
|---|---|---|
| Blockchain consensus | The true state | Nothing else |
| RPC providers | Nothing, if a quorum of independent providers or a light client is used. With one provider: the block header | Record values (always proven) |
| Resolver operator | **Everything the client sees.** The operator holds the DNSSEC key | — |
| Contract admin (timelock) | Prices within bounds, pausing new sales for at most 14 days, replacing the registrar | Touching names or records (no code path exists) |
| Dashboard | Displaying state honestly (its reads are not proof-checked) | Holding keys (it holds none) |

The most important sentence in this table: **clients trust the resolver operator.** The proofs
protect the operator from its providers; they do not reach the client.

---

## 3. Contracts

### 3.1 Structure (block diagram)

```mermaid
flowchart TB
  subgraph Registrar["BdnsRegistrar"]
    C1["commit"]
    C2["register, payable"]
    C3["renew, payable"]
    C4["rentPrice, premium"]
    C5["setPrices, pause, withdraw<br/>admin, bounded"]
  end
  subgraph Registry["BdnsRegistry, ERC-721"]
    R1["register, renew<br/>registrar only"]
    R2["setSubname<br/>parent's owner only"]
    R3["setRRset, setRRsetWithSig<br/>owner or operator"]
    R4["transfer, release<br/>owner or operator"]
    R5["isLive, controllable, rrset<br/>views"]
    R6["setRegistrar<br/>admin"]
  end
  subgraph Storage["Registry storage, proven by the resolver"]
    S1["_names: node to NameRecord<br/>expiry, parent, depth, parent generation"]
    S2["generation: node to counter"]
    S3["_rrsets: node, generation, type to bytes"]
    S4["ERC-721 owners"]
  end
  C2 --> R1
  C3 --> R1
  R1 --> S1
  R1 --> S2
  R1 --> S4
  R2 --> S1
  R2 --> S2
  R2 --> S4
  R3 --> S3
  R4 --> S4
  R5 --> S1
  R5 --> S2
  R5 --> S3
```

### 3.2 Key rules

| Rule | Value | Where |
|---|---|---|
| Name identifier | `node = keccak256(full lowercase name)`; the token id is the same number | Registry |
| Labels | 1 to 63 of `a-z 0-9 -`; no leading or trailing hyphen; `--` in positions 3 and 4 only for `xn--` | Registry |
| Depth | Top-level name is depth 1; subnames up to depth 4 | Registry |
| Grace period | 7 days after expiry: the name stops resolving but only the owner can act | Registry |
| Record size | At most 512 bytes per record set, in DNS wire format | Registry |
| Forbidden record types | SOA, OPT, DNSSEC types, query types 128 to 255; NS and DS only at depth 1 | Registry |
| Commitment window | Reveal between 60 seconds and 24 hours after committing | Registrar |
| Sale rules | Label of 3 or more characters; 28 days to 5 years; at most 5 years paid ahead | Registrar |
| Rent | Per year by length: 3, 4, or 5 and more characters (0.5, 0.1, 0.005 ETH in the local setup) | Registrar |
| Premium | Starts at a fixed amount when a name leaves grace, halves daily, zero after 21 days | Registrar |
| Rate limit | 5 registrations per address per rolling hour | Registrar |
| Price changes | At most a factor of 2 either way, once per 30 days | Registrar |
| Pause | At most 14 days, then a 7-day cooldown; renewals and records are never paused | Registrar |

### 3.3 The generation mechanism

Every time a name is created or re-created, a counter for that name (its *generation*) goes up
and never resets.

- Records are stored under `(name, generation, type)`. A new owner starts at a new generation,
  so the previous owner's records are unreachable.
- A subname remembers its parent's generation at creation. It is valid only while the parent
  is still at that generation. When a lapsed parent is bought by someone else, every old
  subname dies at once.

This turns "a new owner must not inherit old data" into one equality check per level, which
the resolver can prove from storage.

### 3.4 Name lifecycle (state diagram)

```mermaid
stateDiagram-v2
  [*] --> Free
  Free --> Committed: commit a hidden reservation
  Committed --> Active: reveal and pay, 60 s to 24 h later
  Committed --> Free: reservation expires after 24 h
  Active --> Active: renew, set records, create subnames, transfer
  Active --> Grace: expiry time passes
  Grace --> Active: renew
  Grace --> Lapsed: 7 days pass
  Lapsed --> Active: anyone registers, pays rent plus premium
  Active --> Free: owner releases
  Grace --> Free: owner releases
```

### 3.5 Registering a name (sequence diagram)

```mermaid
sequenceDiagram
  autonumber
  actor U as Owner wallet
  participant G as BdnsRegistrar
  participant R as BdnsRegistry
  actor F as Front-runner
  U->>U: pick a random salt
  U->>G: commit(hash of label, own address, salt)
  Note over U,G: wait at least 60 seconds
  U->>G: register(label, duration, salt) with payment
  F-->>G: copies the same call from the mempool
  G-->>F: rejected, no commitment for that address
  G->>G: check window, price, rate limit
  G->>R: register(label, owner, expiry)
  R->>R: validate label, bump generation, mint token
  R-->>G: node
  G-->>U: refund any overpayment
```

---

## 4. Resolver

### 4.1 Internal structure (block diagram)

```mermaid
flowchart TB
  subgraph Transports
    UDP["UDP 5300<br/>udp.py"]
    TCP["TCP 5300 and DoT 853<br/>tcp.py"]
    DOH["DoH 8053<br/>doh.py"]
  end
  subgraph Limits["Abuse limits"]
    RRL["Rate limiter<br/>rrl.py"]
    CK["DNS cookies<br/>cookies.py"]
  end
  CORE["Query logic<br/>core.py"]
  CACHE["Answer cache<br/>cache.py"]
  SIGN["DNSSEC signer<br/>signer.py"]
  subgraph ChainAccess["Chain access, registry.py"]
    HS["HeaderSource<br/>quorum, failover"]
    RR["RpcRegistry<br/>proof rounds"]
    RC["RpcClient per provider<br/>pooled, concurrency cap"]
  end
  PROOF["Proof verifier<br/>proof.py"]
  POLL["Event and reorg poller<br/>invalidation.py"]
  MET["Metrics and health 9153<br/>metrics.py"]
  UDP --> RRL
  RRL --> CK
  TCP --> RRL
  DOH --> RRL
  CK --> CORE
  RRL --> CORE
  CORE --> CACHE
  CORE --> RR
  CORE --> SIGN
  RR --> HS
  RR --> PROOF
  HS --> RC
  RR --> RC
  POLL --> RC
  POLL --> CACHE
  CORE --> MET
  RR --> MET
  POLL --> MET
```

### 4.2 Answering a query (flowchart)

```mermaid
flowchart TD
  Q["Query arrives"] --> L{"Within rate limit,<br/>or valid cookie?"}
  L -- no --> DROP["Drop, or tiny<br/>retry-over-TCP reply"]
  L -- yes --> P{"Parses, one question,<br/>not type ANY?"}
  P -- no --> ERR["FORMERR, NOTIMP or REFUSED"]
  P -- yes --> Z{"Name under<br/>the managed zone?"}
  Z -- no --> UP{"Upstream<br/>configured?"}
  UP -- no --> REF["REFUSED"]
  UP -- yes --> FWD["Forward to upstream"]
  Z -- yes --> C{"Fresh answer<br/>in cache?"}
  C -- yes --> BUILD
  C -- no --> IF{"Same lookup<br/>already running?"}
  IF -- yes --> WAIT["Share its result"]
  IF -- no --> LOOK["Verified lookup<br/>see 4.4"]
  WAIT --> BUILD
  LOOK -- "proof fails" --> SF["SERVFAIL<br/>never stale"]
  LOOK -- "providers unreachable" --> ST{"Old verified answer<br/>still inside its lease?"}
  ST -- yes --> STALE["Serve it, short TTL"]
  ST -- no --> SF
  LOOK -- ok --> BUILD["Build the answer<br/>see 4.6"]
  BUILD --> DO{"Client asked<br/>for DNSSEC?"}
  DO -- yes --> SIG["Add signatures and<br/>denial records"]
  DO -- no --> ENC
  SIG --> ENC["Encode: size limits,<br/>cookie, padding"]
  ENC --> OUT["Reply"]
```

### 4.3 Choosing the block header (flowchart)

```mermaid
flowchart TD
  A["Need a header"] --> B{"Cached header<br/>younger than 1 s?"}
  B -- yes --> USE["Use it"]
  B -- no --> Q1{"Quorum is 1?"}
  Q1 -- yes --> F["Ask providers in order;<br/>first usable answer wins"]
  F --> USE
  Q1 -- no --> ASK["Ask every provider<br/>for its newest block"]
  ASK --> ENOUGH{"At least k<br/>answered?"}
  ENOUGH -- no --> OUTAGE["Outage"]
  ENOUGH -- yes --> T["Target = newest block that<br/>k providers have reached"]
  T --> AT["Compare all providers<br/>at the target block"]
  AT --> G{"Groups of identical<br/>headers with k members"}
  G -- "exactly one" --> OK["Use that header;<br/>count and log dissenters"]
  G -- "more than one" --> TAMP["Tampering: refuse"]
  G -- "none, providers differ" --> TAMP
  G -- "none, too few have it" --> OUTAGE
  OK --> USE
```

### 4.4 A verified lookup (flowchart)

```mermaid
flowchart TD
  H["Header from 4.3"] --> R1["Round 1: prove the name chain<br/>top-level name down to the queried name"]
  R1 --> V1{"Top-level name: depth 1,<br/>parent is the zone,<br/>not expired?"}
  V1 -- no --> NX["Result: no such zone name"]
  V1 -- yes --> V2{"Each subname: right depth,<br/>right parent, parent generation<br/>matches?"}
  V2 -- no --> NE["Result: name does not exist"]
  V2 -- yes --> R2["Round 2: prove record headers<br/>queried type, CNAME, zone NS and DS"]
  NE --> R2Z["Round 2: prove zone NS and DS only"]
  R2 --> R3["Round 3: prove the data words<br/>of records longer than 31 bytes"]
  R2Z --> R3
  R3 --> DONE["Result: records, delegation,<br/>expiry, block number"]
```

Each round is one `eth_getProof` call. A provider whose proof does not verify is skipped and
counted, and the next provider is asked; if none can prove the data the lookup fails closed.

### 4.5 Verifying one proof (flowchart)

```mermaid
flowchart TD
  S["Proof response for the registry address and a list of slots"] --> A["Walk the account proof<br/>from the header's state root"]
  A --> A1{"Every node hashes<br/>to its reference?"}
  A1 -- no --> FAIL["Reject"]
  A1 -- yes --> A2{"Account found, and its<br/>code hash matches the pin?"}
  A2 -- no --> FAIL
  A2 -- yes --> A3{"Claimed storage root equals<br/>the proven one?"}
  A3 -- no --> FAIL
  A3 -- yes --> B["For each slot: walk its storage proof<br/>from the storage root"]
  B --> B1{"Path valid, and proven value<br/>equals the claimed value?"}
  B1 -- no --> FAIL
  B1 -- yes --> OK["Accept the values"]
```

### 4.6 Building the answer (flowchart)

```mermaid
flowchart TD
  A["Verified result"] --> Z{"Zone name live?"}
  Z -- no --> NX["NXDOMAIN"]
  Z -- yes --> D{"Zone name has NS records,<br/>and this is not its DS query?"}
  D -- yes --> REF["Referral: NS, plus DS if present"]
  D -- no --> E{"Queried name exists?"}
  E -- no --> NX
  E -- yes --> CN{"Has a CNAME, and the query<br/>is for another type?"}
  CN -- yes --> CNA["Answer with the CNAME"]
  CN -- no --> RR{"Records of the<br/>queried type?"}
  RR -- yes --> ANS["Answer with them<br/>TTL = min of 30 s and lease left"]
  RR -- no --> ND["NODATA"]
```

With DNSSEC requested, positive answers get signatures, and NXDOMAIN and NODATA are replaced
by a signed denial record for exactly the queried name (compact denial, RFC 9824).

### 4.7 Keeping the cache fresh (flowchart)

```mermaid
flowchart TD
  T["Every second"] --> H["Fetch the newest block"]
  H --> R{"Is the last scanned block<br/>still on the chain?"}
  R -- no --> FLUSH["Reorganisation: flush the whole cache,<br/>stale copies included"]
  R -- yes --> N{"New blocks?"}
  N -- no --> END["Done"]
  N -- yes --> LOGS["Fetch the registry's events<br/>for the new blocks"]
  LOGS --> EV["For each event: drop the name<br/>and everything below it"]
  EV --> END
  FLUSH --> END
```

### 4.8 Resolver rules at a glance

| Topic | Rule |
|---|---|
| Answer TTL | `min(30 s, time left on the lease)`; negative answers 5 s |
| Serve-stale | Only during a provider outage, only verified positive answers still inside their lease, at most 1 day |
| Proof failure | Always SERVFAIL; never stale; never forwarded upstream |
| UDP rate limit | 20 per second per /24 (IPv4) or /56 (IPv6), burst 40; every second limited reply is a header-only "retry over TCP" |
| TCP and DoT | 128 connections, 8 per client, token bucket per client |
| DoH | Token bucket per client, HTTP 429; client address from a trusted proxy only |
| Sizes | Queries at most 1232 bytes; UDP answers 512 bytes or the client's EDNS size up to 1232 |
| Quorum | Recommended 2 of 3; providers must be independent, which the code cannot check |

---

## 5. Dashboard

```mermaid
flowchart LR
  subgraph Tabs
    T1["Look up"]
    T2["Register<br/>four-step wizard"]
    T3["Manage<br/>records, renew, subnames,<br/>transfer, release"]
    T4["Activity"]
    T5["Status"]
  end
  W["Wallet hook<br/>simulate, sign, wait"]
  PEND["Saved reservations<br/>browser storage"]
  RPC["RPC provider"]
  T1 -->|"free name"| T2
  T1 -->|"taken name"| T3
  T2 -->|"after buying"| T3
  T2 --> W
  T3 --> W
  T2 --- PEND
  W --> RPC
  T1 --> RPC
  T4 --> RPC
  T5 --> RPC
```

Every write is simulated first, so a change that would fail is stopped with a plain-language
reason before anything is signed. The site has no backend and holds no keys.

---

## 6. Deployment

### 6.1 Local stack (block diagram)

```mermaid
flowchart LR
  AN["anvil<br/>local chain 8545"]
  DP["deployer, runs once<br/>deploy and seed demo names"]
  VOL[("shared volume<br/>addresses, code hash,<br/>dashboard config")]
  KEY[("resolver secrets<br/>DNSSEC key")]
  RS["resolver<br/>5300, 8053, 9153"]
  DB["dashboard<br/>8080"]
  AN --> DP
  DP --> VOL
  VOL --> RS
  VOL --> DB
  KEY --> RS
  RS --> AN
  DB --> AN
```

### 6.2 Intended public deployment (not done)

```mermaid
flowchart LR
  SAFE["Multisig"] --> TL["Timelock 48 h"]
  TL --> CON["Contracts on a public chain"]
  subgraph Hosts["Resolver hosts, two or more regions"]
    PX["TLS and HTTP/2 proxy"]
    RS2["Resolver"]
    PX --> RS2
  end
  RS2 --> PA["Provider A"]
  RS2 --> PB["Provider B"]
  RS2 --> PC["Own node or light client"]
  PA --- CON
  PB --- CON
  PC --- CON
  PARENT["Parent DNS zone<br/>NS and DS records"] --> PX
  MON["Prometheus and alerts"] --> RS2
```

---

## 7. What has been shown

All figures are from local runs (Foundry 1.10.1, Python 3.14, Node 24, Windows 11).

| Area | Result |
|---|---|
| Contract tests | 112 pass (v3: 34 registry, 22 registrar, 3 deployment and timelock; v2: 52) |
| Stateful fuzzing | 128,000 calls against a model of the system, 0 violations of 5 properties |
| Symbolic checks (Halmos) | 22 properties hold (12 for v3) |
| Static analysis (Slither) | 0 findings |
| Contract line coverage | Registrar 100%, registry 99.3% |
| Resolver tests | 158 pass, 95% branch coverage, including a real local chain, forged proofs, lying providers, failover and a real reorganisation |
| Dashboard tests | 84 pass, including the whole app end to end on a local chain |
| Mutation testing | 22 hand-chosen mutants, all killed |
| Verified lookup, cache miss | Median 6.8 ms locally, against 0.30 ms for a trusted read |
| Proof verification CPU | 0.21 ms; about 22 KB of proof data per lookup |
| Change becomes visible | Median 0.99 s locally |
| 200 identical concurrent lookups | 3 RPC calls with coalescing, 402 without |

## 8. What has not been shown

- Nothing has run on a public network, in CI, or in Docker in its current form.
- No one but the author has reviewed the v3 code; there is no external audit.
- The mutants were hand-chosen by the author; no tool-generated set has been run.
- The proof verifier has not been tested against other clients' test vectors.
- All performance numbers are from a tiny local chain; proof sizes and latency on a real
  network are unmeasured, as is freshness with the `safe` block tag (estimated 6 to 13 minutes
  on Ethereum).
- The quorum has only met simulated lying providers.
- DNSSEC answers were validated with the same library that signed them, not an independent
  validator.

## 9. Known design weaknesses

1. Clients trust the resolver operator (the DNSSEC key holder).
2. The quorum assumes independent providers; nothing verifies that.
3. Rent is fixed in ETH with no price feed.
4. A distributed flood of made-up names costs one RPC call per name.
5. Dashboard reads are not proof-checked.
6. No DNS over QUIC; no delegation below the top-level name; no empty non-terminals.
7. A lookup already in flight during a reorganisation can be cached for one TTL.

---

## 10. Open research questions

Use these as starting points for deeper research. Each lists what to look for.

| # | Question | What to investigate |
|---|---|---|
| RQ1 | What does per-query proof verification cost on a real network? | Proof size versus state-trie depth; latency per round trip; batching rounds; compare with trusting `eth_call` |
| RQ2 | How fresh can answers be, safely? | Block tags `latest`, `safe`, `finalized`; reorganisation frequency per chain; the freshness versus safety trade-off |
| RQ3 | Which provider misbehaviours does each trust model catch? | Single provider, k-of-n quorum, light client; correlated failure when providers share infrastructure; how to measure provider independence |
| RQ4 | How can a resolver survive a distributed flood of made-up names? | Negative caching without DNSSEC range proofs; a filter of registered names built from events; per-provider budgets |
| RQ5 | When does rent stop deterring squatting? | Expected resale value versus holding cost; evidence from ENS squatting and drop-catching studies; auction and Harberger alternatives |
| RQ6 | Can the client verify answers without trusting the resolver? | Delivering proofs inside DNS responses (an EDNS option); response size versus UDP limits; what header the client anchors to; cost of verifying in a stub |
| RQ7 | Is generation-scoped storage a general fix for record persistence? | Compare with the ENS record persistence attack; other registries; cost in gas and proof size |
| RQ8 | How should a chain-backed zone do DNSSEC? | Online signing risks; key custody; whether signatures could be derived from chain state instead of an operator key |
| RQ9 | How trustworthy is Ethereum's light-client protocol for this use? | Published critiques of sync committees; proposals to change or remove it; alternatives |
| RQ10 | How does this compare with ENS plus CCIP-Read plus a light client? | What ENS already verifies on-chain; where the remaining trust sits in each design |

### Search terms

`blockchain DNS`, `decentralized naming`, `ENS measurement`, `record persistence attack`,
`Namecoin squatting`, `Handshake hnsd SPV`, `eth_getProof`, `Merkle Patricia proof
verification`, `light client sync committee`, `RPC provider trust`, `verifiable RPC`,
`stateless client`, `DNSSEC online signing`, `compact denial of existence`, `DNS cookies`,
`random subdomain attack`, `serve-stale`, `commit-reveal front-running`, `Harberger tax
names`, `drop-catching`, `mutation testing Solidity`, `symbolic execution smart contracts`.

---

## 11. Glossary

| Term | Meaning |
|---|---|
| RPC provider | A service that answers questions about the blockchain over JSON-RPC |
| Block header | A block's summary; contains the state root |
| State root | A hash that commits to the entire blockchain state at one block |
| Storage proof | A chain of hashes showing one stored value is part of the state under a given state root (`eth_getProof`, EIP-1186) |
| Merkle-Patricia trie | The tree structure Ethereum uses for state; proofs are paths through it |
| Quorum | Requiring k of n providers to report the identical header |
| Light client | Software that verifies block headers from consensus signatures without running a full node |
| Reorganisation | The chain replacing recent blocks with different ones |
| Commit-reveal | Publishing a hash first and the real value later, so others cannot copy it in between |
| Generation | A per-name counter that goes up on every re-creation; scopes records and subnames |
| Node | The hash that identifies a name in the contract |
| Zone cut | The point where a name is handed to other DNS servers (NS records) |
| DNSSEC | Signatures on DNS answers |
| Compact denial | Proving a name or type does not exist with one signed record for exactly that name |
| Serve-stale | Answering from an expired cache entry while the source is unreachable |
| Single-flight | Letting concurrent identical lookups share one fetch |
| TRL | Technology Readiness Level, a 1 to 9 scale of how close a technology is to real use |

---

## 12. Where things are

| Path | Contents |
|---|---|
| `src/v3/` | The two contracts |
| `test/v3/` | Unit, invariant and symbolic tests |
| `script/DeployV3.s.sol` | Deployment with the timelock |
| `resolver/src/bdns_resolver/` | The resolver (`core`, `registry`, `proof`, `cache`, `invalidation`, `signer`, `cookies`, `rrl`, `udp`, `tcp`, `doh`, `metrics`) |
| `resolver/tests/` | Resolver tests |
| `dashboard/src/` | The dashboard |
| `scripts/mutation_check.py` | Mutation testing |
| `bench/` | Benchmarks and recorded results |
| `docs/` | This dossier, the literature review, next steps, gap analysis, research paper draft, before/after report, deployment and operations guides |
| `README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY_AUDIT.md` | Overview, architecture, threats, self-review |
