# Threat model (STRIDE)

Scope: the v3 contracts (`src/v3/`), the resolver, the dashboard, the deploy script and the
local compose stack. Each mitigation names the code or test that backs it; a mitigation with no
test is marked **untested**. The v2 contract (`src/SecureDNSRegistry.sol`) is a frozen
reference; its model is in the git history of this file.

## System and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted
    U[Name owner wallet]
    A[Attacker EOA / contract]
    C[DNS client]
    B[Browser]
    RPC[RPC providers]
  end
  subgraph Chain["EVM chain"]
    REG[(BdnsRegistry)]
    RAR[(BdnsRegistrar)]
    TL[(Timelock)]
  end
  subgraph Host["Resolver host"]
    RS[Resolver UDP/TCP :5300, DoT :853, DoH :8053, metrics :9153]
    D[nginx dashboard :8080]
  end
  U & A -- txs --> RAR & REG
  TL -- admin --> REG & RAR
  C -- queries --> RS
  RS -- headers, proofs, logs --> RPC --> REG
  B -- static files + config.json --> D
  B -- eth_call / logs / own-wallet txs --> RPC
```

| Boundary | What crosses it | Trust |
|---|---|---|
| Wallet → contracts | Transactions | Untrusted; the contracts enforce every rule |
| Resolver → RPC | Headers, `eth_getProof`, `eth_getLogs` | Storage accepted only if proofs verify against a header; the header is trusted from one provider, or must be identical at `k` providers (`--quorum`), or comes from a light client. Logs only trigger cache evictions |
| Client → resolver | DNS wire bytes over UDP/TCP/TLS/HTTP | Untrusted, possibly hostile, possibly spoofed (UDP) |
| Browser → dashboard | Static files, `config.json` | `config.json` validated; on-chain strings rendered as text |
| Admin (timelock) | prices, pause, registrar replacement | Bounded by the contracts and delayed by the timelock |

## 1. Contracts (`src/v3/`)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| **S**poofing | Front-runner copies a pending purchase | Commitment = `keccak(keccak(label), msg.sender, salt)`, reveal 60 s to 24 h | `test_CopiedRevealFails`; Halmos `check_commitmentBindsSender`; mutant C6 |
| Spoofing | Replay of an owner's EIP-712 `setRRsetWithSig` (same chain, other chain, other contract, after transfer) | Per-owner nonce, deadline, domain separator with chainId + contract | `test_SetRRsetWithSigRelayAndReplay`, `…CrossChainReplayBlocked`, `…CrossContractReplayBlocked`, `…StaleAfterTransfer` |
| Spoofing | Look-alike names (`EXAMPLE`, `ex--ample`, non-ASCII) | Lowercase LDH labels only, IDNA hyphen rule, ≤ 63 bytes | `test_RevertWhen_InvalidLabels`; mutant C10 |
| **T**ampering | Squatting `login.<someone's name>` (v2 gap G-06) | Only the parent's owner/operator creates subnames; the registrar sells single labels only | `test_OnlyParentAuthorityCreatesSubnames`; Halmos `check_nonOwnerCannotSetSubname` (symbolic owner, expiry, time) |
| Tampering | Old subnames or records reappearing under a new owner | Generations: subnames keyed to the parent's generation, records to the node's | `test_SubnameOrphanedWhenParentLapsesAndIsReRegistered`, `test_ReclaimBurnsLapsedTokenAndClearsRecords`; Halmos `check_orphanedSubnameIsDead`; invariant V5; mutants C1, C4 |
| Tampering | Non-owner changes records, transfers or releases | `_requireAuthorized` (owner or ERC-721 operator, name controllable) | Halmos `check_nonOwnerCannotSetRRset`, `check_nonOwnerCannotTransferOrRelease`; invariant V1/V2; mutant C2 |
| Tampering | Taking a name during its owner's grace | `register` reverts `NameUnavailable` until `expiresAt + 7 days` | `test_CannotBuyOwnedName`; Halmos `check_reRegistrationOnlyAfterGrace`; mutant C3 |
| Tampering | Selling a lapsed name or an orphaned subname | ERC-721 transfers require the name to be controllable | `test_ExpiryAndGraceSemantics`; mutant C9 |
| Tampering | Delegation data below the zone cut / synthetic types | NS/DS only at depth 1; SOA, DNSSEC, OPT, meta types rejected; exact framing | `test_RRtypeRules`, `test_RevertWhen_RRsetFramingInvalid`; Halmos `check_rrtypeFilter` (all 65,536 types); mutant C5 |
| **R**epudiation | Owner denies a change | Every change emits an event with the node indexed (plaintext name at creation) | Event assertions; dashboard event log |
| **I**nfo disclosure | Name revealed by the commitment | Commitment is a hash | By construction |
| **D**enial of service | Squatting for free (v2 gap G-09) | Annual rent by length; `update` no longer extends leases; terms ≤ 5 years | `test_RentTiersAndProRata`, `test_AnyoneCanRenewAndTermIsBounded` |
| DoS | Bots sniping valuable lapsed names (G-10) | Premium halving daily for 21 days | `test_PremiumDecaysToZero`, `testFuzz_PremiumNonIncreasing`; Halmos `check_premiumBounded`; mutant C7 |
| DoS | Registration floods | 5 per address per rolling hour + rent per name | `test_SlidingRateLimit`; invariant model |
| DoS | Reentrancy through refunds | `nonReentrant`, effects before the refund call | `test_ReentrancyFromRefundBlocked` |
| **E**levation of privilege | Admin censors or reprices without notice (G-13) | Timelock owner; prices ≤ 2x per 30 days; pause ≤ 14 days with cooldown; renewals/records never paused | `test_TimelockOwnsEverythingAndDelaysAdminActions`, `test_PriceChangesAreBounded`, `test_PauseIsBoundedAndSparesRenewals`; Halmos `check_priceChangesBounded`, `check_pauseIsBounded`; mutant C8 |
| EoP | Admin takes names or records | Admin has no path to names | `test_AdminCannotTouchNames` |
| EoP | Admin drains user funds | Registrar holds only earned revenue (overpayments refunded in-tx); registry holds none | invariant V3 (balance == revenue − withdrawals); Halmos `check_onlyAdminWithdraws` |

Residual: the admin, after 48 h public notice, can pause new registrations for 14 days, move
prices within bounds, or replace the registrar (whose rules then apply to new sales).
`msg.sender == address(0)` bypasses OpenZeppelin's transfer authorisation; it is unreachable on a
real chain and excluded by assumption (Halmos found it).

## 2. Resolver (`resolver/`)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| Spoofing | Managed names answered by an upstream | Zone names answered only from the contract; errors are SERVFAIL | `test_no_upstream_leak_for_managed_names` |
| Spoofing / Tampering | RPC forges values, proof nodes, `storageHash`, account proof or `stateRoot` | EIP-1186 proofs verified locally; claimed values must equal proven ones | `test_forged_rpc_responses_always_servfail` (each forgery confirmed to apply); `test_proof.py`; mutant R1 |
| Spoofing / Tampering | RPC fabricates a whole consistent header + state (G-01) | `--quorum k` across independent providers: `k` must report the identical header at the same block; a liar is outvoted in any position and counted (`bdns_header_disagreements_total`); or a light client | `test_header_quorum_detects_a_lying_provider`, `test_header_quorum`, `test_liar_cannot_stall_the_quorum_with_a_far_future_block`, `test_two_groups_reaching_a_low_quorum_is_ambiguous`; mutant R6. **Residual:** with one provider and no light client the header is trusted; providers that share an upstream are not independent, and the code cannot check that |
| Availability | One slow or dead provider takes the resolver down, or a provider one block behind is taken for a liar | The quorum uses the newest block `k` providers have reached; headers and proofs fail over between providers; a proof that does not verify is skipped and counted | `test_lagging_provider_is_not_mistaken_for_a_liar`, `test_quorum_one_is_failover`, `test_provider_failover_for_headers_and_proofs`; mutant R12. **Residual:** 2-of-2 refuses to answer when either provider is faulty (use 2-of-3) |
| Tampering | Wrong contract at the configured address | `--expected-code-hash` | `test_code_hash_pin`, `test_verify_storage_pins_code_hash`; mutant R7 |
| Tampering | Records from a different TLD or an older parent generation | 2LD parent must be the TLD node; each link's generation must match | `test_2ld_must_belong_to_the_configured_tld`, `test_subname_from_older_parent_generation_does_not_exist`; mutants R2, R3, R4 |
| Tampering | Data from a reorganised block served | `--block-tag safe/finalized`; the poller tracks the last scanned block's hash and flushes the whole cache (stale copies included) when that block leaves the chain | `test_reorg_is_detected_and_cached_answers_are_dropped` (Anvil snapshot/revert), `test_reorg_flushes_the_whole_cache`, `test_normal_chain_growth_is_not_a_reorg`; mutant R11. **Residual:** detection takes up to one poll interval (1 s), and a lookup already in flight on the abandoned block can be cached for one TTL (30 s) |
| Tampering | Stale answer after a change | Event poller evicts the name and its subtree within ~1 s | `test_onchain_update_invalidates_cache_within_2s`, `test_invalidation_drops_the_whole_subtree`; bench E3; mutant R5 |
| Tampering | Answer outlives the lease | TTL = min(max, lease left); stale only within lease | `test_cached_answer_never_outlives_lease`, `test_stale_never_outlives_lease` |
| Tampering | Answers altered between resolver and client | DNSSEC (Ed25519, compact denial), DoT, DoH over TLS | `test_signed_positive_answer_validates`, `test_compact_denial_for_nonexistent_name`, `test_nodata_nsec_denies_only_the_query_type`, `test_dns_over_tls_end_to_end`; mutant R8 |
| Repudiation | No query log | Queries are not stored | **Accepted** (privacy) |
| Info disclosure | Query sizes reveal names on encrypted transports | RFC 8467 padding (468-byte blocks) on DoT/DoH-over-TLS | `test_padding_only_on_encrypted_transports` |
| DoS | Reflection / amplification | Loopback default; ANY refused; UDP RRL with TC slip; header-only errors never larger than the query; cookies (RFC 7873) exempt real clients | `test_rrl_over_real_udp`, `test_valid_cookie_bypasses_udp_rrl`, `test_server_cookie_is_returned_and_validates`; mutant R9 |
| DoS | One client holds every TCP slot; floods over TCP/DoH (G-19) | Per-client connection cap (8), token buckets, DoH 429, trusted-proxy client IP | `test_tcp_per_client_connection_cap`, `test_tcp_query_rate_limit_closes_connection`, `test_doh_rate_limit_is_429`, `test_doh_client_ip_behind_trusted_proxy_only`; mutant R10 |
| DoS | Many identical misses hammer the RPC | Single-flight + RPC concurrency cap | `test_concurrent_misses_share_one_chain_read`; bench E4 (200 misses → 3 RPC calls; 402 measured without single-flight). **Residual:** unique random names cost 1 RPC each |
| DoS | Malformed packets | 1232-byte cap; parse errors → drop/FORMERR/HTTP 400; malformed cookies rejected | random/bit-flip test; `test_malformed_cookie_is_rejected` |
| Spoofing | The resolver operator (or whoever compromises the resolver) forges answers | **None.** The chain proofs end at the resolver; DNSSEC answers are signed with the operator's key, so validators trust the operator, not the chain | **Accepted residual trust.** Removing it needs proofs delivered to the client (proof-carrying DNS, future work) |
| EoP | Zone key theft | Key in a volume mounted only by the resolver, mode 0600, created on first start | compose config; **untested** in CI (no Docker here) |

## 3. Dashboard (`dashboard/`)

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| Spoofing | Key theft from a backend | No backend, no keys; writes signed by the user's wallet | `wallet.e2e.test.tsx`, "works fully without a wallet" |
| Tampering | XSS from on-chain strings (names, TXT, events) | React text only; ESLint + grep ban HTML sinks; CSP without inline/eval | "renders a hostile record as text"; event test |
| Tampering | User signs a doomed transaction | Every write is simulated first; the contract's error name is shown | wallet e2e (release by non-owner → `NotAuthorized`, nothing mined) |
| Tampering | Malicious `config.json` | Validated scheme, addresses, chain id; `no-store` | `config.test.ts` |
| Tampering | ABI drift | Every ABI item compared with both forge artifacts | `abi.test.ts` |
| Info disclosure | Commit salt leaked | A leaked salt is useless to others (commitment binds the sender) | contract binding |
| DoS | Large log ranges rejected by public RPCs | Paged `getLogs` (2,000 blocks) | EventLog paging test |
| Repudiation | UI shows false state | **Residual:** dashboard reads are not proof-verified (G-05) |

## 4. Supply chain and deployment

| Threat | Mitigation | Evidence |
|---|---|---|
| Compromised action tag | Actions pinned to commit SHAs; `contents: read` | `ci.yml` |
| Vulnerable dependencies / images | Exact pins, digest-pinned bases, Trivy on fixable HIGH/CRITICAL, `npm audit` | CI |
| Single admin key | `DeployV3` puts both contracts under a 48 h timelock with a multisig proposer | `test_TimelockOwnsEverythingAndDelaysAdminActions` |
| Dev keys on a real chain | Local deployer refuses any chain id but 31337 | `deploy.sh` |
| Unsigned images, no SBOM | **Open** (see the gap register) | — |
