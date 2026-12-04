# Changelog

## v3.0.0 (unreleased)

The level-4 roadmap in `docs/GAP_ANALYSIS_AND_ROADMAP.md`. Breaking: new contracts, new storage
layout, new resolver interface; v2 is kept as a frozen reference.

### Contracts (`src/v3/`, `script/DeployV3.s.sol`)
- Registry/registrar split: the registrar is replaceable without moving names (G-14).
- Names are ERC-721 tokens; approvals and operators can manage records (G-12).
- Parent authority: only a name's owner creates/replaces/removes its subnames; the registrar
  sells single labels under the TLD only (G-06, G-07).
- Generations: re-created names start with no records; subnames of a previous incarnation die (G-06).
- Typed RRsets in DNS wire format, NS/DS delegation at the 2LD (G-08).
- Annual rent by label length, separate `renew()` that anyone may pay, terms ≤ 5 years (G-09).
- Lapsed names carry a premium halving daily for 21 days (G-10).
- 63-byte labels enforced on-chain; IDNA hyphen rule (G-11).
- Bounded admin: prices ≤ 2x per 30 days, pause ≤ 14 days with cooldown, renewals never paused;
  deployment under a 48 h `TimelockController` (G-13).
- EIP-712 `setRRsetWithSig`.

### Resolver
- Proofs for the v3 layout in up to three rounds against one header; chain-of-custody checks
  (TLD node, depth, parent, generation).
- Header quorum across providers (`--rpc-url ... --quorum k`), `--block-tag`, `--expected-code-hash`
  (G-01, G-02, G-03). Any `k` matching providers form the quorum (a liar is outvoted in any
  position), a provider that is a block behind is not treated as lying, and headers and proofs
  fail over between providers.
- Reorganisation detection: the cache is flushed when the last scanned block leaves the chain.
- Online DNSSEC with RFC 9824 compact denial, `--print-ds`, key auto-creation (G-17).
- DNS over TLS, EDNS padding, DNS cookies; HTTP/2 DoH via `docker/doh-proxy` (G-18).
- Per-client connection caps and token buckets on TCP/DoT/DoH, trusted-proxy client IP,
  single-flight, RPC concurrency cap (G-19).
- Pooled HTTP sessions, header reuse, LRU cache, subtree invalidation (G-20).
- Prometheus `/metrics`, `/healthz`, container healthcheck, alert rules (G-21).
- `--registry-tld` to serve the registry under a delegated real zone (G-23).

### Dashboard
- Guided, accessible interface: five keyboard-operable tabs, a four-step registration wizard
  with a live countdown and resumable reservations, one card per management task, plain-language
  errors, light/dark themes and a phone layout.
- v3 ABIs (drift-checked against both artifacts), RRset codec, buy/renew/records/subnames/transfer.
- Writes simulated before signing; revert reasons decoded by name.
- Paged event log, commitments in `localStorage`, CSP `connect-src` from the deployment (G-24).
- Wallet flows tested end to end against Anvil (G-24).

### Process
- Mutation testing in CI (`scripts/mutation_check.py`), benchmarks (`bench/`), deployment and
  operations runbooks, `SECURITY.md`; documentation drift fixed (G-25).

## v2 (2026-12-02)
`SecureDNSRegistry` with commit-reveal, refundable deposits, grace period; proof-verified
resolver over UDP/TCP/DoH; dashboard; compose stack. See git history.
