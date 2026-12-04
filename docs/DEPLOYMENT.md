# Deploying to a public network

`docker compose up` runs a **local** stack with Anvil's public keys. This runbook covers the
other case: deploying the v3 contracts to a public chain and running the resolver for real
users. Every step below has a code path in this repository; steps that need resources this
repository cannot provide (funded keys, a domain, a certificate, an audit) are marked
**operator**.

> Status: the contracts, deploy script, timelock wiring and every resolver option used here
> are tested locally (forge, pytest, Anvil end-to-end). No public deployment has been made from
> this repository yet, so nothing below has been exercised on a public network.

## 1. Choose the chain and the trust anchor

| Option | Header trust | Resolver flags |
|---|---|---|
| Ethereum L1 / Sepolia / Hoodi + Helios | Light client verifies sync-committee signatures | `--rpc-url http://helios:8545 --block-tag safe` |
| Any EVM chain, several independent providers | `k` of `n` providers must report the identical header at the same block | `--rpc-url A --rpc-url B --rpc-url C --quorum 2 --block-tag safe` |
| Several providers, failover only | The first one that answers is trusted | `--rpc-url A --rpc-url B` (quorum 1) |
| One provider (testing only) | Trusted | `--rpc-url A` |

**Choosing the quorum.** Use at least 2-of-3. With 2-of-2, one faulty provider is detected but
the resolver then refuses to answer. Keep `k` above half of `n`, otherwise two disagreeing
groups can both reach it (the resolver then refuses both). A liar is outvoted wherever it is
listed, a provider that is a block behind is ignored for that block, and headers and proofs
fail over between providers.

**Provider independence is your job.** The quorum only helps if the providers do not share an
upstream node: two resellers of the same infrastructure, or the same node software with the
same bug, agree with each other even when wrong. Pick different companies and different node
software (geth, nethermind, reth, erigon), ideally including a node you run. Nothing in the
resolver can verify this; only a light client removes the assumption.

Proofs always defeat an RPC that lies inconsistently. Only the first two rows defeat an RPC that
fabricates a whole consistent header (gap G-01). The quorum is tested against a lying provider
in `test_header_quorum_detects_a_lying_provider`; Helios is an external component (run it per
its own documentation and point `--rpc-url` at it).

Use `--block-tag safe` (or `finalized`) on proof-of-stake chains: answers then never come from
a block that can be reorganised away, at the cost of ~1 epoch (`safe`) or ~2 epochs
(`finalized`) of extra delay before changes are visible (G-02).

## 2. Keys and governance (operator)

1. Create a Safe multisig (e.g. 2-of-3 hardware wallets). It becomes the **proposer** of
   admin actions.
2. The deployer key only pays for deployment and holds no power afterwards. Use a hardware
   wallet (`--ledger`) or an encrypted keystore (`cast wallet import deployer --interactive`),
   never `--private-key` on a shared machine.

## 3. Deploy

```bash
export TIMELOCK_DELAY=172800              # 48 h between scheduling and executing admin actions
export TIMELOCK_PROPOSER=0xYourSafe       # only the Safe can schedule
export BDNS_TLD=bdns                      # or e.g. a label under .alt (see section 6)
export PRICE_3=500000000000000000 PRICE_4=100000000000000000 PRICE_5=5000000000000000
export START_PREMIUM=100000000000000000000
forge script script/DeployV3.s.sol --rpc-url "$RPC" --broadcast --account deployer --verify
```

`DeployV3` deploys a `TimelockController` (no admin role holder; anyone may execute after the
delay) that owns both contracts from their first block, so no single key can pause, reprice or
replace the registrar without a 48-hour public notice. The bounded admin in the contracts still
applies on top: prices move at most 2x per 30 days and a pause ends by itself within 14 days.

Record from the output: the registry address, the registrar address and the **registry code
hash** (printed by the script; also `cast keccak $(cast code <registry>)`).

## 4. Run the resolver

```bash
bdns-resolver \
  --rpc-url https://provider-a.example --rpc-url https://provider-b.example \
  --rpc-url https://provider-c.example --quorum 2 --block-tag safe \
  --registry 0xRegistry --expected-code-hash 0xCodeHash --zone bdns \
  --udp-host 0.0.0.0 --doh-host 127.0.0.1 --doh-trusted-proxy 127.0.0.1 \
  --dnssec-key /secrets/zone.pem --dnssec-key-create \
  --tls-cert /etc/tls/fullchain.pem --tls-key /etc/tls/privkey.pem --dot-port 853 \
  --metrics-host 127.0.0.1 --metrics-port 9153
```

- `--expected-code-hash` refuses to decode storage of any account that is not exactly the
  deployed registry bytecode (G-03).
- Do **not** set `--upstream` on a public listener: that makes an open resolver. The CLI warns
  if you do.
- UDP gets response-rate-limiting with TC "slip"; TCP, DoT and DoH get per-client connection
  caps and token buckets (`--client-rate`, `--client-burst`).

### Encrypted transports

- **DoT (RFC 7858):** `--dot-port 853` with the certificate above.
- **DoH over HTTP/2 (RFC 8484 §5.2):** run `docker/doh-proxy/nginx.conf` in front of the
  resolver's DoH port; the resolver trusts its `X-Forwarded-For` only because of
  `--doh-trusted-proxy` (tested in `test_doh_client_ip_behind_trusted_proxy_only`).
- **DoQ (RFC 9250):** not implemented (see the gap register).

## 5. DNSSEC

The resolver signs online (Ed25519) and denies existence with RFC 9824 compact denial.

```bash
bdns-resolver --print-ds --dnssec-key /secrets/zone.pem --zone bdns
# bdns. IN DNSKEY 257 3 15 ...
# bdns. IN DS 12345 15 2 ...
```

Back up `/secrets/zone.pem` offline. Losing it means re-publishing a new DS; leaking it lets
someone forge signed answers (rotation: `docs/OPERATIONS.md#zone-key-rotation`).

## 6. Make names resolvable on the public internet (operator)

`.bdns` is not in the ICANN root (and could collide if it is ever delegated; RFC 9476 reserves
`.alt` for non-DNS namespaces). To make names globally resolvable today, serve them under a
domain you control (G-23):

1. Keep the registry TLD (`BDNS_TLD=bdns`) and run the resolver as authoritative for a zone
   under your domain, mapped onto it:
   `--zone bdns.example.org --registry-tld bdns`. A query for `shop.bdns.example.org` is then
   answered from the contract's `shop.bdns` (tested in
   `test_gateway_zone_maps_to_the_registry_tld`; cache invalidation maps event node hashes back
   to the served names, `test_gateway_cache_invalidates_by_registry_node`).
2. In the parent zone `example.org`, publish `NS` records for `bdns.example.org` pointing at
   your resolver hosts, and the `DS` printed by `--print-ds --zone bdns.example.org`.
3. Validating resolvers worldwide then resolve and validate those names with no client changes.

Owners must write CNAME/MX/NS targets as absolute names in the served namespace (e.g.
`shop.bdns.example.org.`): the resolver serves RDATA exactly as stored on chain.

## 7. Before announcing (operator)

- [ ] Third-party audit of `src/v3/` and the resolver's proof code; fix every high/critical.
- [ ] Bug bounty published (`SECURITY.md` has the disclosure policy and scope).
- [ ] Prometheus scraping `docker/observability/prometheus.yml` with `alerts.yml` routed to a pager.
- [ ] Two resolver instances behind anycast or GeoDNS; SLOs in `docs/OPERATIONS.md` tracked.
- [ ] Load test with `bench/run_bench.py`-style traffic against the real providers to size
      `--rpc-concurrency` and provider rate limits.
