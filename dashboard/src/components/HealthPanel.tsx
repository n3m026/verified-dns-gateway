import { useEffect, useState } from "react";
import type { Address, PublicClient } from "viem";
import { registrarAbi, registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { fmtEth, fmtTime } from "../lib/domain";

interface Health {
  registryAdmin: Address;
  registrar: Address;
  registrarAdmin: Address;
  revenue: bigint;
  prices: [bigint, bigint, bigint];
  startPremium: bigint;
  paused: boolean;
  pausedUntil: bigint;
}

export function HealthPanel(props: { client: PublicClient; config: DashboardConfig; block?: bigint }) {
  const { client, config, block } = props;
  const [h, setH] = useState<Health>();
  const [err, setErr] = useState<string>();

  useEffect(() => {
    let live = true;
    const reg = { address: config.registry, abi: registryAbi } as const;
    const rar = { address: config.registrar, abi: registrarAbi } as const;
    Promise.all([
      client.readContract({ ...reg, functionName: "owner" }),
      client.readContract({ ...reg, functionName: "registrar" }),
      client.readContract({ ...rar, functionName: "owner" }),
      client.getBalance({ address: config.registrar }),
      client.readContract({ ...rar, functionName: "pricePerYear", args: [0n] }),
      client.readContract({ ...rar, functionName: "pricePerYear", args: [1n] }),
      client.readContract({ ...rar, functionName: "pricePerYear", args: [2n] }),
      client.readContract({ ...rar, functionName: "startPremium" }),
      client.readContract({ ...rar, functionName: "paused" }),
      client.readContract({ ...rar, functionName: "pausedUntil" }),
    ])
      .then(([registryAdmin, registrar, registrarAdmin, revenue, p3, p4, p5, startPremium, paused, pausedUntil]) => {
        if (!live) return;
        setH({
          registryAdmin, registrar, registrarAdmin, revenue, prices: [p3, p4, p5], startPremium, paused,
          pausedUntil: BigInt(pausedUntil),
        });
        setErr(undefined);
      })
      .catch((e: unknown) => live && setErr(errorText(e)));
    return () => {
      live = false;
    };
  }, [client, config.registry, config.registrar, block]);

  const wired = h ? h.registrar.toLowerCase() === config.registrar.toLowerCase() : undefined;
  return (
    <div className="page">
      <section className="card" aria-labelledby="health-h">
        <h2 id="health-h">System status</h2>
        <p className="lead">Live figures read from the contracts on every new block.</p>
        {err && (
          <p className="field-error" role="alert">
            Could not read the contracts: {err}
          </p>
        )}
        {!h && !err && <p className="hint">Loading…</p>}
        {h && (
          <dl className="kv">
            <dt>Registrations</dt>
            <dd>
              {h.paused ? (
                <span className="badge badge-grace">PAUSED until {fmtTime(h.pausedUntil)}</span>
              ) : (
                <span className="badge badge-active">Open</span>
              )}{" "}
              <span className="hint-inline">Renewals and record changes are never paused.</span>
            </dd>
            <dt>Price per year</dt>
            <dd className="mono">
              3 chars {fmtEth(h.prices[0])} · 4 chars {fmtEth(h.prices[1])} · 5+ chars {fmtEth(h.prices[2])}
            </dd>
            <dt>Premium on lapsed names</dt>
            <dd className="mono">{fmtEth(h.startPremium)}, halving daily for 21 days</dd>
            <dt>Zone</dt>
            <dd className="mono">.{config.zone}</dd>
            <dt>Registry contract</dt>
            <dd className="mono">{config.registry}</dd>
            <dt>Registrar contract</dt>
            <dd className="mono">
              {config.registrar}{" "}
              {wired ? (
                <span className="badge badge-active">authorised</span>
              ) : (
                <span className="badge badge-lapsed">NOT the registry's registrar</span>
              )}
            </dd>
            <dt>Admin</dt>
            <dd className="mono">{h.registryAdmin}</dd>
            <dt>Registrar revenue</dt>
            <dd className="mono">{fmtEth(h.revenue)}</dd>
          </dl>
        )}
      </section>
    </div>
  );
}
