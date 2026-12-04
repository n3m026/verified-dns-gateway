"""Prometheus text-format metrics and a health check, served on a separate loopback port.

No client library: counters, gauges and fixed-bucket histograms are a few dictionaries, and
the exposition format (text 0.0.4) is simple enough to render directly.
"""

from __future__ import annotations

import time
from collections import defaultdict

from aiohttp import web

#: Histogram buckets in seconds (RPC and lookup latency).
BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

HELP = {
    "bdns_queries_total": ("counter", "DNS queries answered, by transport and response code"),
    "bdns_cache_total": ("counter", "Cache lookups by result (hit, miss, stale)"),
    "bdns_singleflight_shared_total": ("counter", "Cache misses served by an in-flight lookup"),
    "bdns_proof_failures_total": ("counter", "Lookups that failed proof verification (SERVFAIL)"),
    "bdns_registry_outages_total": ("counter", "Lookups that failed because the RPC was unreachable"),
    "bdns_rpc_errors_total": ("counter", "JSON-RPC calls that failed, by method"),
    "bdns_rpc_latency_seconds": ("histogram", "JSON-RPC call latency, by method"),
    "bdns_lookup_latency_seconds": ("histogram", "Verified registry lookup latency"),
    "bdns_invalidations_total": ("counter", "Cache entries evicted by on-chain events"),
    "bdns_reorgs_total": ("counter", "Chain reorganisations detected (the whole cache was flushed)"),
    "bdns_header_disagreements_total": ("counter", "Providers that disagreed with the header quorum"),
    "bdns_provider_bad_proofs_total": ("counter", "Proofs from a provider that did not verify"),
    "bdns_rate_limited_total": ("counter", "Queries limited, by transport and action"),
    "bdns_dropped_total": ("counter", "Queries dropped because of overload, by transport"),
    "bdns_head_block": ("gauge", "Latest block the invalidation poller scanned"),
    "bdns_last_poll_timestamp_seconds": ("gauge", "Unix time of the last successful log poll"),
    "bdns_cache_entries": ("gauge", "Entries in the answer cache"),
}


def _key(labels: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((k, str(v)) for k, v in labels.items()))


def _fmt_labels(labels: tuple[tuple[str, str], ...], extra: tuple[tuple[str, str], ...] = ()) -> str:
    items = labels + extra
    if not items:
        return ""
    esc = (v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") for _, v in items)
    return "{" + ",".join(f'{k}="{v}"' for (k, _), v in zip(items, esc)) + "}"


class Metrics:
    def __init__(self) -> None:
        self.counters: dict[str, dict[tuple, float]] = defaultdict(lambda: defaultdict(float))
        self.gauges: dict[str, dict[tuple, float]] = defaultdict(dict)
        self.hists: dict[str, dict[tuple, list[float]]] = defaultdict(dict)

    def inc(self, name: str, amount: float = 1.0, **labels: str) -> None:
        self.counters[name][_key(labels)] += amount

    def set(self, name: str, value: float, **labels: str) -> None:
        self.gauges[name][_key(labels)] = value

    def observe(self, name: str, value: float, **labels: str) -> None:
        h = self.hists[name].setdefault(_key(labels), [0.0] * (len(BUCKETS) + 2))
        for i, b in enumerate(BUCKETS):
            if value <= b:
                h[i] += 1
        h[-2] += value  # sum
        h[-1] += 1  # count

    def value(self, name: str, **labels: str) -> float:
        k = _key(labels)
        if name in self.counters:
            return self.counters[name].get(k, 0.0)
        return self.gauges.get(name, {}).get(k, 0.0)

    def render(self) -> str:
        out: list[str] = []
        names = sorted(set(self.counters) | set(self.gauges) | set(self.hists))
        for name in names:
            kind, text = HELP.get(name, ("untyped", name))
            out.append(f"# HELP {name} {text}")
            out.append(f"# TYPE {name} {kind}")
            for labels, v in sorted(self.counters.get(name, {}).items()):
                out.append(f"{name}{_fmt_labels(labels)} {v:g}")
            for labels, v in sorted(self.gauges.get(name, {}).items()):
                out.append(f"{name}{_fmt_labels(labels)} {v:g}")
            for labels, h in sorted(self.hists.get(name, {}).items()):
                for i, b in enumerate(BUCKETS):
                    out.append(f"{name}_bucket{_fmt_labels(labels, (('le', f'{b:g}'),))} {h[i]:g}")
                out.append(f"{name}_bucket{_fmt_labels(labels, (('le', '+Inf'),))} {h[-1]:g}")
                out.append(f"{name}_sum{_fmt_labels(labels)} {h[-2]:g}")
                out.append(f"{name}_count{_fmt_labels(labels)} {h[-1]:g}")
        return "\n".join(out) + "\n"


class Health:
    """Healthy while the invalidation poller has succeeded within `max_poll_age` seconds: that
    proves the RPC is reachable and the cache is being kept fresh."""

    def __init__(self, metrics: Metrics, max_poll_age: float = 10.0, clock=time.time) -> None:
        self.metrics, self.max_poll_age, self._clock = metrics, max_poll_age, clock
        self.started = clock()

    def check(self) -> tuple[bool, str]:
        last = self.metrics.value("bdns_last_poll_timestamp_seconds")
        now = self._clock()
        if last == 0:
            if now - self.started < self.max_poll_age:
                return True, "starting"
            return False, "no successful chain poll yet"
        age = now - last
        if age > self.max_poll_age:
            return False, f"last successful chain poll {age:.0f}s ago"
        return True, f"ok, head block {self.metrics.value('bdns_head_block'):g}"


def make_app(metrics: Metrics, health: Health) -> web.Application:
    async def get_metrics(_: web.Request) -> web.Response:
        return web.Response(text=metrics.render(), content_type="text/plain", charset="utf-8",
                            headers={"Cache-Control": "no-store"})

    async def get_health(_: web.Request) -> web.Response:
        ok, detail = health.check()
        return web.Response(text=detail + "\n", status=200 if ok else 503,
                            headers={"Cache-Control": "no-store"})

    app = web.Application()
    app.router.add_get("/metrics", get_metrics)
    app.router.add_get("/healthz", get_health)
    return app


async def start_metrics(metrics: Metrics, health: Health, host: str, port: int) -> web.AppRunner:
    runner = web.AppRunner(make_app(metrics, health), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, host, port).start()
    return runner
