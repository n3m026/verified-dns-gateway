# Threat model (STRIDE)

Scope: the `SecureDNSRegistry` contract, the Python UDP/DoH resolver, the read-only
dashboard, and the local `docker compose` stack. Each mitigation names the code or test
that backs it. A mitigation with no test is marked **untested**.

## System and trust boundaries

```mermaid
flowchart LR
  subgraph Untrusted
    U[Domain owner's wallet]
    A[Attacker EOA / contract]
    C[DNS client]
    B[Browser]
  end
  subgraph Chain["EVM chain (Anvil locally)"]
    R[(SecureDNSRegistry)]
  end
  subgraph Host["Local host (127.0.0.1 only)"]
    RS[Resolver UDP:5300 / DoH:8053]
    D[nginx dashboard :8080]
  end
  UP[Upstream DNS, optional]

  U -- signed txs --> R
  A -- txs --> R
  C -- queries --> RS
  RS -- eth_call --> R
  RS -. non-managed names only .-> UP
  B -- static files + config.json --> D
  B -- eth_call / eth_getLogs --> R
  B -- txs signed by own wallet --> R
```

| Boundary | What crosses it | Trust |
|---|---|---|
| Wallet → contract | Transactions | Any sender is untrusted; the contract enforces all rules |
| Resolver → chain | `eth_call` at a pinned block | Chain data is authoritative for `.bdns`; record text is untrusted input |
| Client → resolver | DNS wire bytes over UDP or HTTP | Untrusted, possibly hostile |
| Browser → dashboard | Static files, `config.json` | `config.json` validated as untrusted; on-chain strings rendered as text |
| Admin key | `pause`, deposit, `withdrawForfeited` | Trusted but bounded (cannot touch active deposits or names) |

## 1. Smart contract: `src/SecureDNSRegistry.sol`

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| **S**poofing | Front-runner copies a pending registration | Commit-reveal; commitment = `keccak256(nameHash, msg.sender, salt)`; reveal 60 s to 24 h after commit | `test_Exploit_CopiedRevealFails`, `test_Exploit_LateCommitCannotOvertakeReveal`; Halmos `check_commitmentBindsSender` |
| Spoofing | Replay of an owner's EIP-712 update (same chain, other chain, other contract, after transfer) | Per-owner nonce, deadline, domain separator bound to `chainId` and contract | `test_Exploit_SignatureReplayBlocked`, `…CrossChainReplayBlocked`, `…CrossContractReplayBlocked`, `…StaleSignatureAfterTransferRejected`; invariant A1 (replay handler) |
| Spoofing | Malleable (high-s) or forged signatures | OpenZeppelin `ECDSA.recover` rejects high-s; signer must equal the active owner | `test_Exploit_MalleableHighSSignatureRejected`, `test_Exploit_ForgedSignatureRejected` |
| Spoofing | Look-alike names (`EXAMPLE.dns` vs `example.dns`) | Only canonical lowercase LDH names accepted | `test_Fixed_NonCanonicalNamesRejected` |
| **T**ampering | Non-owner updates, transfers or releases an active name | `_requireActiveOwner` on every owner operation | Fuzzed `testFuzz_Exploit_NonOwnerCannotHijackActiveDomain`; Halmos `check_nonOwnerCannot*`, `check_releaseIffActiveOwner`; invariants A1/A2 |
| Tampering | Re-registering a name before its lease ends | `NameTaken` unless `block.timestamp > expiresAt` | `test_Exploit_ReRegisterAtExactExpiryBoundary`; Halmos `check_noReRegistrationWhileActive` |
| Tampering | Reentrancy during refunds or withdrawals | Checks-Effects-Interactions + `nonReentrant` on `register`, `release`, `withdrawForfeited` | `test_Exploit_ReentrantReleaseBlocked`, `…ReentrantWithdrawForfeitedBlocked` |
| **R**epudiation | Owner denies a change | Every state change emits an event with an indexed `nameHash` (plaintext name at registration) | Events asserted in unit tests; dashboard event log |
| **I**nformation disclosure | Name revealed by the commitment | The commitment is a hash; the name appears only at reveal | By construction |
| **D**enial of service | Sybil flood of registrations | Exact refundable deposit per name; sliding window of 5 registrations per address per hour | `test_Exploit_FloodRateLimitedPerAddress`, `…FloodAcrossHourBoundaryStillBlocked`, `test_SybilFloodCostsDepositPerName`; invariant C2 |
| DoS | Unbounded loops | `sweepExpired` batch ≤ 50; name ≤ 253 bytes; record ≤ 64 bytes | `test_RevertWhen_SweepBatchTooLarge` |
| DoS / accounting | Forced ETH (`selfdestruct`) breaking balance checks | Accounting never uses `address(this).balance`; invariant is `>=`; forced ETH is not withdrawable | `test_Exploit_ForcedETHNotWithdrawable`; invariant B (exact form) |
| **E**levation of privilege | Admin drains active deposits | `withdrawForfeited` bounded by `forfeitedWei`; `Ownable2Step`; renounce disabled | `test_Fixed_ForfeitedWithdrawableByAdminOnly_ActiveDepositsUntouchable`; Halmos `check_withdrawBoundedByForfeited` |
| EoP | Admin pause traps users' deposits | `release` is not pausable | `test_PauseBlocksWritesButNotRelease`; Halmos `check_onlyAdminPauses_releaseAlwaysOpen` |

Residual risk: the admin can pause new writes and raise the deposit for future registrations.
Timestamp skew of a few seconds is tolerated (see `SECURITY_AUDIT.md#timestamp`). There is
no grace period after expiry.

## 2. Resolver: `resolver/`

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| Spoofing | Managed `.bdns` names answered by an upstream (split-horizon leak) | Names under `--zone` are answered only from the contract; registry errors give `SERVFAIL`, never a fallback | `test_no_upstream_leak_for_managed_names` (hit, miss, odd case, deep label, apex); mutation R1 caught |
| Spoofing | Look-alike TLD (`.bdnsx`) treated as managed | `dns.name.is_subdomain` label-wise check | `test_lookalike_tld_is_not_managed` |
| Tampering | Stale cache serving a name after its lease ends | Positive TTL = `min(max_cache_ttl, expiresAt − block.timestamp)`; evicted on first read at deadline | `test_cached_answer_never_outlives_lease`, Anvil `test_resolves_live_registration_and_expiry_boundary`; mutation R2 caught |
| Tampering | Stale answer after an early update or release | Bounded by `--max-cache-ttl` (30 s default) | **Accepted residual risk**: no event-driven invalidation |
| Tampering | Inconsistent read (record from one block, time from another) | `resolve()` and `block.timestamp` read at the same pinned block | `registry.py`; Anvil TTL test |
| Repudiation | No query log | Only warnings are logged; queries are not stored | **Accepted** (privacy over auditability) |
| Info disclosure | Query contents leaked upstream | Upstream disabled by default (`REFUSED`); managed names never forwarded | `test_non_managed_name_refused_when_upstream_disabled` |
| DoS | Open-resolver amplification | Binds `127.0.0.1` by default; loud warning if bound publicly with forwarding; FORMERR never larger than the query; responses are never answered | `test_defaults_bind_loopback_and_disable_upstream`, `test_public_bind_warns_open_resolver`, `test_formerr_echoes_id_and_never_amplifies`, `test_responses_are_never_answered` |
| DoS | Malformed or oversized wire packets | 1232-byte query cap; parse errors map to drop / FORMERR / HTTP 400 | 2,000-packet random and bit-flip test; `test_malformed_packets_raise`; DoH 400/413/414/415 tests |
| DoS | UDP flood exhausting memory | At most 256 in-flight datagrams, excess dropped | `test_overload_drops_instead_of_queueing` |
| DoS | Oversized UDP answers | 512 B, or the client's EDNS size up to 1232 B, then `TC` | `test_udp_answer_truncates_with_tc_when_too_big` |
| EoP | Container escape / privilege | Non-root uid 10001, read-only rootfs, `cap_drop: ALL`, `no-new-privileges` | CI `stack-smoke` asserts `ReadonlyRootfs=true` |

## 3. Dashboard: `dashboard/`

| STRIDE | Threat | Mitigation | Evidence |
|---|---|---|---|
| Spoofing | Key theft from a custodial backend | No backend and no keys: reads use the RPC, writes are signed only by the user's EIP-1193 wallet | `WalletPanel.tsx`; test "works fully without a wallet and holds no keys" |
| Spoofing | Wallet on the wrong chain | Chain ID checked on connect; `switchChain` requested | `WalletPanel.tsx` (**untested** in CI: needs a browser wallet) |
| Tampering | XSS through attacker-controlled on-chain strings (name, record) | React text rendering only; ESLint bans `dangerouslySetInnerHTML` and `style`; `check-no-danger.mjs` greps for HTML sinks; CSP without `unsafe-inline`/`unsafe-eval` | "renders a hostile record as text, not HTML" test; smoke check "CSP present, no unsafe-inline/eval" |
| Tampering | Malicious `config.json` pointing to `javascript:` or a fake registry | `parseConfig` validates URL scheme, address and chain ID; served `no-store` from a read-only volume | `config.test.ts` |
| Tampering | Dashboard ABI drifting from the contract (mis-decoded events) | Every ABI item compared with the forge artifact in CI | `abi.test.ts` (`REQUIRE_ARTIFACT=1`); drift mutation caught |
| Repudiation | UI shows a state the chain does not have | All values read live each block; solvency shown explicitly, `INSOLVENT` if violated | Health panel tests |
| Info disclosure | Commit salt leaked | Salt kept in `sessionStorage` of the tab only; a leaked salt still cannot be used by another sender | `domain.ts`, contract binding |
| DoS | Clickjacking / framing | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | `security-headers.conf`; smoke test |
| EoP | Container compromise | nginx as uid 101, read-only rootfs, `cap_drop: ALL`, GET/HEAD only | CI `stack-smoke` (hardening step, POST → 405) |

## 4. Supply chain and stack

| Threat | Mitigation | Evidence |
|---|---|---|
| Compromised GitHub Action tag | All actions pinned to commit SHAs; token is `contents: read`; Trivy runs from its image pinned by digest (no third-party action) | `.github/workflows/ci.yml` |
| Vulnerable dependencies or base images | Exact-pinned npm and Python deps; base images pinned by digest; Trivy image + filesystem scans fail on fixable HIGH/CRITICAL; `npm audit` | `container-security` job (two real HIGHs found and fixed: libzstd1, setuptools) |
| Dev keys reaching a real chain | Deployer derives Anvil's public keys from the documented mnemonic and refuses any chain id other than 31337 | `docker/deployer/deploy.sh` |
| Services exposed on the LAN | Every compose port publishes on `127.0.0.1` | `docker-compose.yml` |
