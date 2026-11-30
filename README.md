# verified-dns-gateway

On-chain DNS registry (Solidity, Foundry) — v2.0 rewrite in progress.

> **Status: M1 of 5 — baseline port.** `src/SecureDNSRegistry.sol` is the v1.0 contract
> ported unchanged from Truffle. It has known defects, each pinned by a
> `test_KnownDefect_*` test. It is **not** hardened yet. Do not deploy it outside a local chain.

## Quickstart (Linux / WSL2)

```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
git clone --recurse-submodules https://github.com/n3m026/verified-dns-gateway.git
cd verified-dns-gateway
forge build
forge test -vv
```

Local deploy:

```bash
anvil                                   # terminal 1
forge script script/Deploy.s.sol \
  --rpc-url http://127.0.0.1:8545 --broadcast \
  --private-key <anvil account 0 key printed by anvil>
```

## Known v1.0 defects (fixed in M2)

| Defect | Test |
|---|---|
| Expired names cannot be re-registered until someone sweeps them | `test_KnownDefect_ExpiredNameBlocksReRegistration` |
| Forfeited deposits are locked in the contract forever | `test_KnownDefect_SweptDepositIsLocked` |
| Anyone can emit `SuspiciousActivity` (forged alerts) | `test_KnownDefect_AnyoneCanForgeSuspiciousActivity` |
| Names are not normalised (`EXAMPLE.dns` ≠ `example.dns`) | `test_KnownDefect_CaseVariantsAreDistinct` |
| Registration is front-runnable (no commit-reveal); the gas-price guard does not prevent it | — (exploit test in M2) |
| Refund event emitted after external call (`forge lint: reentrancy-events`) | — (M2) |

## Roadmap

1. **M1** Foundry migration + baseline tests ✅
2. **M2** Contract hardening + unit and exploit tests
3. **M3** Invariant fuzzing, Halmos, Slither, CI
4. **M4** UDP / DoH resolver proxy (Python)
5. **M5** Monochrome dashboard + `docker compose` stack

## License

MIT
