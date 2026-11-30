# Security review: SecureDNSRegistry

> **What this is:** a self-review by the author, backed by automated tooling. It is **not** a
> third-party audit. Every claim below can be reproduced with the commands at the end.

## Scope

| Item | Value |
|---|---|
| Contract | `src/SecureDNSRegistry.sol` (single contract; OpenZeppelin v5.7.0 dependencies treated as trusted) |
| Compiler | solc 0.8.24, optimizer 200 runs, EVM `cancun` |
| Tooling | Foundry 1.10.1 · Slither 0.11.6 · Halmos 0.3.3 |
| Out of scope | Off-chain resolver and dashboard (covered in [THREAT_MODEL.md](THREAT_MODEL.md) and the README), OpenZeppelin internals |

## Verification summary

| Layer | Result |
|---|---|
| Unit + exploit tests | 47 tests pass (`test/SecureDNSRegistry.t.sol`, `test/Exploits.t.sol`) |
| Fuzz | 2 fuzz tests, 5,000 runs each in the CI profile |
| Stateful invariants | 5 invariants, CI profile 1,000 runs × 128 calls = 128,000 handler calls, 0 violations |
| Symbolic (Halmos) | 9 `check_*` properties pass over symbolic callers, times, salts, amounts |
| Coverage | 100% lines (140/140), statements (188/188), branches (25/25), functions (27/27) |
| Slither | 0 unsuppressed findings at `--fail-low`. 11 suppressed findings, all triaged below |
| forge lint | 0 warnings at `--deny warnings` |

### Do the tests catch real bugs? (mutation check)

Each mutant below was injected by hand, run, and reverted. Every mutant was caught:

| Mutant | Caught by |
|---|---|
| Drop the `NameTaken` guard (register over an active domain) | invariant `A_noUnauthorisedStateChange`; Halmos `check_noReRegistrationWhileActive` |
| `release` forgets `totalActiveDeposits -= refund` | invariants `B_solvency` (exact form), `C_depositBookkeeping` |
| `updateWithSig` does not consume the nonce (replay) | invariants `A_noUnauthorisedStateChange`, `A_stateMatchesModel` |
| `_requireActiveOwner` drops the `owner == caller` check | Halmos `check_nonOwnerCannotUpdateActive`, `check_nonOwnerCannotTransferActive`, `check_releaseIffActiveOwner` |
| Commitment no longer binds `msg.sender` | Halmos `check_commitmentBindsSender` (counterexample: `frontRunner = 0xa11ce`) |

## Properties

### Stateful invariants (`test/invariant/`)

A multi-actor handler (3 actors with keys, 8 names) drives every entry point, both honestly
and adversarially:

- commit and reveal, including a front-runner reusing a victim's salt
- warps past expiry, reclaiming expired names, sweeping
- update, transfer, EIP-712 `updateWithSig` and verbatim replay of an accepted signature
- release
- pause and unpause, by admin and by non-admins
- deposit changes
- `withdrawForfeited`, including over-asks and non-admin callers
- `selfdestruct` forced ETH

The handler keeps a ghost model of what the registry should contain. Any call that succeeds
although the pre-state did not authorise it records a violation.

| ID | Property |
|---|---|
| A1 | No unauthorised state change: owner, expiry, pause, admin role, commitment binding and signature nonce are all respected |
| A2 | On-chain storage equals the ghost model for every name (owner, expiry, deposit, record) |
| B | `balance >= totalActiveDeposits + forfeitedWei`, and exactly `== owed + force-sent ETH` |
| C1 | `totalActiveDeposits` equals the sum of deposits of all stored domains (active, or expired but not yet swept or reclaimed); `forfeitedWei` matches the model |
| C2 | No actor ever completes more than 5 registrations in any rolling 1-hour window |

### Symbolic checks (`test/halmos/`)

| Check | Property (holds for all symbolic inputs in the stated bounds) |
|---|---|
| `check_nonOwnerCannotUpdateActive` | Any caller other than the owner cannot update, at any time in the lease |
| `check_nonOwnerCannotTransferActive` | Same for transfer, to any destination |
| `check_releaseIffActiveOwner` | `release` succeeds **iff** caller is the owner and the lease is active; refund is exact; contract stays solvent |
| `check_noReRegistrationWhileActive` | No caller (including the owner) can re-register an active name, for any salt and any valid reveal time |
| `check_expiredNameReclaimForfeitsDeposit` | Reclaiming an expired name moves exactly the old deposit to `forfeitedWei` |
| `check_commitmentBindsSender` | No other address can use a commitment, whatever salt they observed |
| `check_withdrawBoundedByForfeited` | `withdrawForfeited(amount)` succeeds iff `amount <= forfeitedWei`; active deposits stay backed |
| `check_unsolicitedEthRejected` | Plain ETH of any amount from any sender reverts |
| `check_onlyAdminPauses_releaseAlwaysOpen` | Only the admin can pause; `release` still works while paused |

## Findings fixed

| ID | Severity | Finding | Fix |
|---|---|---|---|
| F-1 | High | v1.0: the off-chain server signed every transaction, so the server owned every domain on-chain | Removed. Users sign their own transactions; EIP-712 lets a relayer submit owner-signed updates |
| F-2 | High | v1.0: registration could be front-run (no commit-reveal); the gas-price guard did not prevent it | Commit-reveal bound to `(nameHash, msg.sender, salt)` with a 60 s to 24 h window |
| F-3 | Medium | v1.0: forfeited and stray ETH locked forever | `receive`/`fallback` revert; `forfeitedWei` tracked; admin withdrawal bounded by it |
| F-4 | Medium | v1.0: expired names could not be re-registered until swept | Reclaim on register; old deposit forfeited |
| F-5 | Medium | v1.0: anyone could emit `SuspiciousActivity` (forged alerts) | Function removed |
| F-6 | Low | v1.0: names not normalised (`EXAMPLE.dns` ≠ `example.dns`) | Only canonical lowercase LDH names accepted |
| F-7 | Low | v1.0: fixed-hour rate window allowed 2× bursts at the boundary | Exact sliding window (ring buffer) |
| F-8 | Low | v1.0: refund event emitted after the external call | CEI ordering + `nonReentrant` |
| F-9 | Informational | v1.0: `string indexed` events made names unreadable off-chain | Plaintext `name` plus indexed `nameHash` |
| F-10 | Gas | Slither `costly-loop`: `sweepExpired` wrote two storage counters per iteration | Summed in memory, written once per batch |

## Triaged static-analysis findings

All suppressions are per call site (`// slither-disable-next-line <detector>`). No detector
is disabled globally in Slither, so any new finding fails CI.

### Timestamp

Slither `timestamp` (Low) ×8: `commit`, `register`, `updateWithSig`, `sweepExpired`,
`resolve`, `_isActive`, `_requireActiveOwner`, `_consumeRateSlot`. It is the same issue as
forge lint `block-timestamp` ×6.

**Accepted.** The protocol's time-based rules cannot be implemented without the timestamp:
leases, the reveal window, signature deadlines and the rate window. Validators can only skew
`block.timestamp` by a few seconds; it must increase monotonically and stay close to wall-clock
time to be accepted. That skew is small next to every threshold:

| Threshold | Value | Worst case of a few seconds of skew |
|---|---|---|
| Minimum reveal delay | 60 s | Reveal lands a few seconds early. Commit-reveal security comes from binding `msg.sender`, not from the delay |
| Reveal window | 24 h | Negligible |
| Lease | ≥ 1 h | A name expires or becomes reclaimable a few seconds early or late |
| Rate window | 1 h | A few seconds of slack on a 5/hour limit |
| Signature deadline | caller-chosen | Signer picks the margin |

forge lint's duplicate `block-timestamp` check is excluded in `foundry.toml` because Slither
enforces the same rule per call site in CI.

### Other suppressions

| Detector | Count | Location | Reason |
|---|---|---|---|
| `low-level-calls` (Informational) | 2 | `release`, `withdrawForfeited` | `call{value:}` is the recommended way to send ETH (`transfer`'s 2300 gas stipend breaks contract wallets). Return value is checked; CEI + `nonReentrant` applied; covered by reentrancy exploit tests |
| `costly-loop` (Informational) | 1 | `delete _domains[nameHash]` in `sweepExpired` | Freeing storage is the purpose of sweeping. The batch is capped at `MAX_SWEEP_BATCH = 50` |
| forge lint `require-revert-in-loop` | 1 | `_validateName` | Fail fast on the first invalid character. Gas is bounded by `MAX_NAME_LENGTH = 253` |

## Trust assumptions and known limitations

- **Admin (`Ownable2Step`)** can pause new writes, set the deposit for future registrations,
  and withdraw only forfeited deposits. The admin cannot touch active deposits, change records
  or seize names. `renounceOwnership` is disabled so `forfeitedWei` can never be stranded.
- **Name rules are simplified LDH.** There is no IDNA/punycode handling and the 63-byte label
  limit is not enforced. Records are length-checked only; the M4 resolver validates IP format.
- **No grace period.** A name can be reclaimed one second after expiry.
- **Contract owners that reject ETH** cannot `release`. Their deposit is forfeited at expiry.
- **Sybil resistance is economic.** The per-address rate limit can be bypassed with many
  addresses; a flood costs `N × registrationDeposit`.
- **`msg.sender == address(0)`** would register a domain whose owner reads as "unregistered".
  This is unreachable on a real chain (no key for the zero address) and is excluded by
  assumption in the Halmos checks.

## Limits of this verification

- Halmos checks are **bounded**: they start from a concrete `setUp` (one or two registered
  names, concrete name strings) and explore symbolic callers, times, salts and amounts from
  there. They are not a proof over all reachable states.
- Invariant fuzzing explores random sequences over 3 actors and 8 names. It finds bugs
  reachable in that space and gives no guarantee outside it.
- No formal specification of the full contract exists, and no third-party audit has been
  done.

## Reproduce

```bash
git submodule update --init --recursive
forge build && forge lint --deny warnings && forge fmt --check
forge test --profile ci -vv                              # unit, exploit, fuzz, invariants
forge coverage --no-match-coverage "(test|script)/"
pip install slither-analyzer==0.11.6 halmos==0.3.3
slither . --config-file slither.config.json --fail-low
slither . --config-file slither.config.json --show-ignored-findings   # see the 11 triaged
halmos --contract SecureDNSRegistryHalmosTest
```
