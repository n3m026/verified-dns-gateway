# Operations

How to run the resolver as a service: what to measure, what to alert on, and what to do when
an alert fires. Alert rules live in `docker/observability/alerts.yml`; every alert links to a
section here.

## Service level objectives

| SLO | Target | Measured by |
|---|---|---|
| Availability: queries answered with something other than SERVFAIL | 99.9% per 30 days | `bdns_queries_total{rcode}` |
| Freshness: an on-chain change is visible | p99 < 2 s after the block is visible at the configured tag | `bench/run_bench.py` E3 (local: p50 0.99 s, max 1.0 s) |
| Integrity: no answer that fails proof verification is served | 0 (any proof failure pages) | `bdns_proof_failures_total` |
| Cache-hit latency at the server | p99 < 50 ms | client-side probes (`dnsperf`) |

Integrity is not a percentage: a proof failure is either a bug, a misconfiguration, or an
attack, and each is investigated.

## Endpoints

| Endpoint | Meaning |
|---|---|
| `GET :9153/metrics` | Prometheus text format (queries, cache, single-flight, RPC latency, proof failures, rate limiting, head block) |
| `GET :9153/healthz` | 200 while the invalidation poller has succeeded in the last 10 s; 503 otherwise (used by the container `HEALTHCHECK` and load balancers) |

## Runbooks

### resolver-down
1. `docker compose ps resolver` / process supervisor status; check the last 200 log lines.
2. Startup failures are configuration errors (missing registry file, bad key path, port in use);
   they exit with argparse code 2 and a message.
3. If the process is up but `/healthz` is 503, go to [rpc-outage](#rpc-outage).

### rpc-outage
Symptoms: `BdnsChainPollStale`, `bdns_registry_outages_total` rising.
- While the RPC is down the resolver serves verified answers still inside their lease from
  cache (RFC 8767, TTL ≤ 30 s, at most 1 day) and SERVFAIL for everything else. That is by design.
- Check each provider: `cast block-number --rpc-url <url>`.
- With a quorum, losing providers below `--quorum` turns every miss into SERVFAIL: add a
  provider or lower the quorum **only** after confirming the remaining ones are independent.

### proof-failures
Symptoms: `BdnsProofFailures` (any increase).
1. Log lines `registry lookup failed for <name>` carry the exception: `code hash mismatch`
   means the configured registry address or code hash is wrong (or the contract changed);
   `header quorum failed` means the providers disagree and no `k` of them match;
   `header quorum ambiguous` means two groups both reach `k` (raise the quorum above half);
   `node hash does not match` means every provider returned a proof that does not verify.
2. Identify the provider: query each with `eth_getBlockByNumber safe` and compare hashes.
3. Remove the bad provider from `--rpc-url`; open an incident if it is an attack.
4. Never "fix" proof failures by disabling verification or lowering the quorum to 1.

### provider-disagreement
Symptoms: `BdnsProviderDisagreement` (`bdns_header_disagreements_total` or
`bdns_provider_bad_proofs_total` rising) while queries are still answered.
- A provider was outvoted on a header, or returned a proof that did not verify and another
  provider's proof was used instead. Service continues, but one provider is wrong.
- The warning log names the provider URL. Compare it with the others
  (`cast block <n> --rpc-url <url>`); if it is persistently wrong, remove it and add a
  replacement so the quorum keeps its margin.
- A provider that is only a block behind does not raise this alert.

### reorg
`bdns_reorgs_total` rising: the chain replaced a block the resolver had already scanned, and
the whole cache was flushed. With `--block-tag latest` an occasional short reorganisation is
normal. With `safe` or `finalized` it should never happen: treat it as an incident (a provider
serving a wrong chain, or a consensus failure).

### servfail
SERVFAIL above 1%: either an RPC outage (above), proof failures (above), or owners storing
malformed RDATA (those records are skipped and logged as `malformed ... RDATA on chain`; that
gives NODATA, not SERVFAIL). Check `bdns_proof_failures_total` and `bdns_registry_outages_total`
to tell them apart.

### slow-rpc
Raise `--header-max-age` (fewer header round trips), add a closer provider, or lower
`--rpc-concurrency` if the provider is rate-limiting. Measured locally, a verified miss costs
three RPC round trips (header + two proof rounds); see `bench/results/results.json`.

### abuse
Sustained `bdns_rate_limited_total`:
- UDP: RRL slips TC=1 (real clients retry over TCP) and drops the rest; clients with a valid
  DNS cookie are exempt.
- TCP/DoT/DoH: per-client connection cap and token bucket; DoH answers 429.
- A distributed random-subdomain flood costs one `eth_getProof` per unique name
  (`bench` E4); limits are per client, so the provider's rate limit is the backstop. Block
  the sources upstream if needed.

## Zone key rotation
1. `bdns-resolver --generate-dnssec-key /secrets/zone-new.pem`; `--print-ds` for both keys.
2. Publish the new DS in the parent next to the old one; wait the parent DS TTL.
3. Switch `--dnssec-key` to the new key and restart; signatures are made on the fly, so no zone
   re-signing is needed.
4. After the maximum answer TTL plus the DNSKEY TTL (3600 s), remove the old DS.
If the key leaks: do steps 1-3 immediately and remove the old DS at once (validators will
SERVFAIL until caches expire, which is preferable to accepting forged answers).

## Registrar governance actions
All admin actions go through the timelock (48 h by default, see `docs/DEPLOYMENT.md`):
- **Pause new registrations** (e.g. a registrar bug): Safe schedules `pause()`; after the delay
  anyone executes it. It ends by itself after 14 days; renewals, records, transfers and releases
  are never paused.
- **Change prices**: at most 2x either way per 30 days, enforced by the contract.
- **Replace the registrar** (new pricing rules or a bug fix): schedule `setRegistrar(new)` on
  the registry; names, records and owners are untouched.

## Incident response
1. Page the on-call; open an incident channel; note the time and the alert.
2. Stabilise (remove a bad provider, scale out, block a flood) before root-causing.
3. For a suspected contract vulnerability follow `SECURITY.md` (private disclosure first; a
   registrar pause through the timelock takes 48 h, so plan around it).
4. Write a post-incident review within 5 working days: timeline, root cause, what detected it,
   what will prevent it.
