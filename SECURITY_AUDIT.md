# Security review: v3 contracts and resolver

> **What this is:** a self-review by the author, backed by automated tooling. It is **not** a
> third-party audit. Every claim below can be reproduced with the commands at the end.

## Scope

| Item | Value |
|---|---|
| Contracts | `src/v3/BdnsRegistry.sol`, `src/v3/BdnsRegistrar.sol`, `script/DeployV3.s.sol` (OpenZeppelin 5.7: ERC721, Ownable2Step, EIP712, Nonces, ReentrancyGuard, SafeCast, TimelockController treated as trusted) |
| Resolver | `resolver/src/bdns_resolver/` (proof verification, header quorum, DNSSEC signer, cookies, transports) |
| Reference | `src/SecureDNSRegistry.sol` (v2): unchanged; its 52 tests, 10 Halmos checks and 100% coverage still pass |
| Toolchain | solc 0.8.24 (cancun, 200 runs) · Foundry 1.10.1 · Slither 0.11.6 · Halmos 0.3.3 · Python 3.14 · Node 24 |

## Verification summary (local runs)

| Layer | Result |
|---|---|
| Unit + scenario tests | v3: 34 registry, 22 registrar, 3 deploy/timelock; v2: 51 |
| Fuzz | 5,000 runs per fuzz test (CI profile) |
| Stateful invariants | v3: 6 actors, 8 labels + 8 subnames, 1,000 × 128 = 128,000 calls, 0 violations; v2: 128,000 calls, 0 violations |
| Symbolic (Halmos) | v3 12/12 (11 over symbolic storage or symbolic inputs at every layer); v2 10/10 |
| Coverage | registrar 100% lines / 96.6% branches; registry 99.3% / 92.1% (uncovered: the unreachable `return false` after the depth-bounded loop, and its branch twins) |
| Slither | 0 unsuppressed findings at `--fail-low` |
| forge lint / fmt | 0 warnings at `--deny warnings`; formatted |
| Mutation | 22/22 hand-written mutants killed (`scripts/mutation_check.py`) |
| Resolver | 158 pytest (95% branch coverage), Bandit 0 |

## Properties

### Stateful invariants (`test/v3/invariant/`)

The handler drives buy, renew, setRRset, setSubname (create/replace/remove), transfer, release,
withdraw and time warps, honestly and adversarially, and predicts every outcome from a ghost
model.

| ID | Property |
|---|---|
| V1 | Every call's outcome matches the model: no unauthorised success **and** no authorised failure |
| V2 | For every name and subname: `isLive`, `controllable`, owner, generation and A records equal the model |
| V3 | Registrar balance == revenue paid − withdrawals (exact); the registry holds no ETH |
| V4 | Sum of ERC-721 balances == number of existing names |
| V5 | A live subname always has a live parent of the generation it was created under |

### Symbolic checks (`test/v3/halmos/`)

| Check | Property |
|---|---|
| `check_nonOwnerCannotSetRRset` | For a symbolic owner, expiry and time, nobody else changes records |
| `check_nonOwnerCannotSetSubname` | Nobody but the parent's owner creates or replaces a subname (parent authority) |
| `check_nonOwnerCannotTransferOrRelease` | Nobody else transfers or releases (assumes `msg.sender != 0`, see below) |
| `check_reRegistrationOnlyAfterGrace` | The registrar hook succeeds **iff** `t > expiresAt + GRACE` |
| `check_orphanedSubnameIsDead` | For any generations that differ, the subname is neither live nor controllable, and its owner cannot write |
| `check_subnameFollowsParent` | With matching generations, subname liveness/control equals the parent's, for any expiry and time |
| `check_rrtypeFilter` | For all 65,536 types: accepted iff not in the forbidden set |
| `check_commitmentBindsSender` | No other address can use a commitment |
| `check_premiumBounded` | Premium ≤ startPremium; 0 while owned and after 21 days |
| `check_priceChangesBounded` | `setPrices` succeeds iff admin, cooldown passed, every price non-zero and within 2x |
| `check_pauseIsBounded` | A pause ends within 14 days |
| `check_onlyAdminWithdraws` | Nobody else moves registrar funds |

## What the verification found (and what was done)

| # | Found by | Finding | Resolution |
|---|---|---|---|
| 1 | Halmos counterexample | `transferFrom` by `msg.sender == address(0)` passes OpenZeppelin's authorisation (it skips the check for a zero `auth`) | Unreachable on a real chain; assumption made explicit in the check, as in v2 |
| 2 | Halmos counterexample | Naive spec "premium never increases" is false: it jumps from 0 to its maximum at release | Spec corrected; this is the intended design |
| 3 | Halmos timeout | Premium monotonicity is nonlinear (symbolic shift × symbolic remainder) | Proved bounds symbolically; monotonicity fuzzed (5,000 runs) instead |
| 4 | Mutation testing | Resolver mutants R2 (generation check), R3 (TLD binding), R4 (inconsistent lookup) survived the suite | Added `test_registry_fakechain.py`: real proofs over hand-crafted storage; all killed |
| 5 | Mutation harness | The first harness ran WSL's bash and reported every mutant as "survived" | Harness now fails loudly unless tests actually ran |
| 6 | Anvil e2e | Forged-RPC test patterns did not apply (leading zeros stripped), so it passed vacuously | The tamper proxy now counts rewrites; each forgery must change a reply |
| 7 | Wallet e2e | The dashboard sent transactions without simulating: reverts were mined (gas wasted) and unexplained | Simulate first; decoded custom-error names shown |
| 8 | Design review | Behind the DoH proxy every client shared one rate-limit bucket; `X-Forwarded-For` would be spoofable | `--doh-trusted-proxy`; header honoured only from configured proxies |
| 9 | Design review | Gateway delegation (G-23) impossible: the registry TLD is one label | `--registry-tld` mapping with mapped cache invalidation |
| 10 | Deployer run | Demo name `v6` violated the new 3-character minimum; a TXT seed had a wrong length prefix | Renamed to `ipv6`; encodings checked against dnspython |
| 11 | Reviewer question | A provider one block behind returned `null` for the newest block and was counted as tampering: spurious SERVFAIL with `latest` and a quorum | The quorum now uses the newest block `k` providers have reached; "not there yet" is not disagreement |
| 12 | Reviewer question | The first provider was a single point of failure: headers were anchored to it and proofs came only from it | Any `k` matching providers form the quorum; headers and proofs fail over; a liar in first position is outvoted |
| 13 | Reviewer question | Reorganisations were not detected: answers from an abandoned block stayed cached for the TTL and could be served stale for up to a day in an outage | The poller tracks the last scanned block's hash and flushes the whole cache when it leaves the chain; tested with a real reorganisation on Anvil |
| 14 | Reviewer question | The coalescing benefit was quoted as two different multipliers, neither measured against a baseline | The baseline is now measured (402 RPC calls without single-flight, 3 with) and the reports state the counts |

## Triaged static-analysis findings (v3)

All suppressions are per call site; no detector is disabled globally.

| Detector | Location | Reason |
|---|---|---|
| `timestamp` | lease, grace, commitment-age, pause, price-cooldown comparisons | The protocol's rules are time-based; validator skew of seconds is negligible next to every threshold (≥ 60 s) |
| `weak-prng` | `premium`: `elapsed % 1 days` | Interpolation within a day, not randomness |
| `incorrect-equality` | `_refund`: `amount == 0` | Plain early return |
| `low-level-calls`, `arbitrary-send-eth` | `_refund`, `withdraw` | `call{value:}` is the recommended ETH transfer; refund goes to the caller, withdraw is owner-only; `nonReentrant` |
| forge lint `unsafe-oz-erc721-mint` | `register`, `setSubname` | `_mint` deliberately: no receiver callback, so no reentrancy; contracts may own names |
| forge lint `reentrancy-events` | registrar events after registry calls | The registry is the immutable, trusted counterpart |
| forge lint `require-revert-in-loop` | label/framing validation, price bounds | Fail fast on bad input; loops bounded (≤ 63, ≤ 512, 3) |

## Trust assumptions and known limitations

- **Admin** (intended: timelock + multisig) can, after the delay, pause new registrations
  (≤ 14 days, cooldown 7 days), move prices within 2x per 30 days, replace the registrar, and
  withdraw revenue. It cannot touch names, records, renewals, transfers or releases.
- **Header trust** in the resolver: proofs are checked against a header that is trusted, voted
  by `k` providers, or verified by a light client, depending on configuration.
- **Label rules** are LDH plus the IDNA hyphen rule; full IDNA2008/UTS-46 validation of
  U-labels happens off-chain (none in this repository).
- **No third-party audit, no formal specification of the whole system.**

## Limits of this verification

- Halmos checks cover one 2LD and one subname with symbolic storage; other names, the
  rate-limit and commitment maps, and multi-transaction sequences are the fuzzer's job.
- The invariant fuzzer explores 6 actors and 16 names; no guarantee outside that space.
- Mutation testing uses 22 hand-chosen mutants, written by the author of the code after the
  tests existed; three were killed only by tests added afterwards. That shows the suite
  catches these defects, not that it is adequate. No tool-generated mutant set has been run.
- The Merkle-Patricia verifier is tested against a reference trie by the same author, hand-made
  malformed proofs and real proofs from Anvil; not against the Ethereum test vectors or proofs
  from geth, reth or other clients.
- The resolver's DNS parser relies on dnspython; random and bit-flip packets are tested, but no
  coverage-guided fuzzing has been done.

## Reproduce

```bash
git submodule update --init --recursive
forge build && forge lint --deny warnings && forge fmt --check
forge test --profile ci -vv
forge coverage --no-match-coverage "(test|script)/"
slither . --config-file slither.config.json --fail-low
halmos --contract BdnsV3HalmosTest && halmos --contract SecureDNSRegistryHalmosTest
cd resolver && pip install -e ".[dev]" && REQUIRE_ANVIL=1 pytest --cov && cd ..
python scripts/mutation_check.py
```
