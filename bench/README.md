# Benchmarks

`run_bench.py` reproduces the measurements in `docs/RESEARCH_PAPER.md` §6.4. It starts a
local Anvil, deploys the v3 contracts, seeds 200 names through the real registrar, and runs
the resolver in-process.

```bash
pip install -e "resolver[dev]"        # web3 is a dev dependency
python bench/run_bench.py --names 200 # anvil + forge on PATH (or ANVIL_BIN / FORGE_BIN)
```

| Key in `results/results.json` | Experiment |
|---|---|
| `E1_miss_vs_eth_call` | Verified miss vs trusted `eth_call`; proof bytes and `eth_getProof` calls per lookup |
| `E1b_verify_cpu` | CPU time of `verify_storage` alone; proof depth |
| `E1c_cache_hit_udp` | Cache-hit throughput over UDP (load generator in the same process) |
| `E3_freshness` | On-chain change → visible, with the 1 s event poller and a 300 s TTL |
| `E4_abuse` | Single-flight under 200 identical misses; random-subdomain flood with and without the per-client limiter |

The committed `results/results.json` is one run on Windows 11 (20 logical CPUs, Python 3.14).
These are **local** numbers: a tiny state trie and a loopback RPC. They bound the resolver's own
overhead, not public-network latency.
