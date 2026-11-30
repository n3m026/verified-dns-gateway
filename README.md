# verified-dns-gateway

On-chain DNS registry (Solidity, Foundry): v2.0 rewrite in progress.

> **Status: M2 of 5, contract hardened.** Unit and exploit tests pass locally. Invariant
> fuzzing, Halmos, Slither and CI arrive in M3. Until then, treat it as unaudited and do not
> deploy it outside a local chain.

## What the contract does

`src/SecureDNSRegistry.sol` maps a canonical lowercase name to a short address record
(IPv4/IPv6 text). The DNS resolver proxy (M4) validates the record format.

| Control | Mechanism |
|---|---|
| Front-running | Commit-reveal: `commitment = keccak256(abi.encode(keccak256(name), msg.sender, salt))`, reveal allowed only between 60 s and 24 h after the commit |
| Sybil registration | Exact refundable deposit per name (`registrationDeposit`, default 0.01 ETH) |
| Flooding | Exact sliding window: 5 registrations per address per rolling hour (ring buffer, O(1) gas) |
| Hijacking | Only the active owner can update, transfer or release. Expired names can be re-registered, and the old deposit is forfeited |
| Gasless updates | EIP-712 `updateWithSig`: per-owner nonce, deadline, and a domain separator bound to chainId and contract; low-s signatures enforced (OpenZeppelin ECDSA) |
| Reentrancy | Checks-Effects-Interactions plus `nonReentrant` on `register`, `release`, `withdrawForfeited` |
| Fund safety | `receive`/`fallback` revert. `totalActiveDeposits` and `forfeitedWei` are tracked explicitly. Admin can withdraw only up to `forfeitedWei` |
| Name spoofing | Only `[a-z0-9.-]` names, no empty labels, no leading or trailing `-` or `.` |
| Admin | `Ownable2Step` (renounce disabled), `Pausable`. `release` stays callable while paused |

Accounting invariant: `address(this).balance >= totalActiveDeposits + forfeitedWei`
(`>=` because ETH can be force-sent via `selfdestruct`). M3 checks it with stateful fuzzing.

### Known limitations

- Name validation is simplified LDH. It does no IDNA/punycode handling, and it does not
  enforce the 63-byte label limit.
- There is no grace period: a domain can be re-registered one second after it expires.
- A domain owned by a contract that rejects ETH cannot `release`. Its deposit is forfeited
  at expiry.
- The per-address rate limit can be bypassed with many addresses. The deposit is what
  makes a Sybil flood cost `N × deposit`.
- The admin is trusted to pause and to set the deposit for future registrations. The admin
  cannot touch active deposits.
- Expiry uses `block.timestamp`. Validator skew of a few seconds is small next to the 60 s
  reveal delay and the hour-scale leases.

## Tests

| Suite | Content |
|---|---|
| `test/SecureDNSRegistry.t.sol` | Functional unit tests, plus the four v1.0 `test_KnownDefect_*` tests flipped into `test_Fixed_*` security assertions |
| `test/Exploits.t.sol` | Reentrant refund and withdraw, non-owner takeover (fuzzed), expiry boundary, EIP-712 replay (same chain, cross-chain, cross-contract, expired, post-transfer, malleable high-s, forged), commit front-running, fixed-bucket vs sliding-window flood, Sybil cost, plain and forced ETH |

## Quickstart (Linux / WSL2)

```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
git clone --recurse-submodules https://github.com/n3m026/verified-dns-gateway.git
cd verified-dns-gateway
forge build
forge test -vv
forge coverage --no-match-coverage "(test|script)/"
```

Local deploy:

```bash
anvil                                   # terminal 1
forge script script/Deploy.s.sol \
  --rpc-url http://127.0.0.1:8545 --broadcast \
  --private-key <anvil account 0 key printed by anvil>
```

## Roadmap

1. **M1** Foundry migration + baseline tests ✅
2. **M2** Contract hardening + unit and exploit tests ✅
3. **M3** Invariant fuzzing, Halmos, Slither, CI
4. **M4** UDP / DoH resolver proxy (Python)
5. **M5** Monochrome dashboard + `docker compose` stack

## License

MIT
