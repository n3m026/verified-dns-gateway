import { useEffect, useState } from "react";
import type { Address, PublicClient } from "viem";
import { registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { fmtEth } from "../lib/domain";

interface Health {
  balance: bigint;
  active: bigint;
  forfeited: bigint;
  deposit: bigint;
  paused: boolean;
  owner: Address;
}

export function HealthPanel(props: { client: PublicClient; config: DashboardConfig; block?: bigint }) {
  const { client, config, block } = props;
  const [h, setH] = useState<Health>();
  const [err, setErr] = useState<string>();

  useEffect(() => {
    let live = true;
    const c = { address: config.registry, abi: registryAbi } as const;
    Promise.all([
      client.getBalance({ address: config.registry }),
      client.readContract({ ...c, functionName: "totalActiveDeposits" }),
      client.readContract({ ...c, functionName: "forfeitedWei" }),
      client.readContract({ ...c, functionName: "registrationDeposit" }),
      client.readContract({ ...c, functionName: "paused" }),
      client.readContract({ ...c, functionName: "owner" }),
    ])
      .then(([balance, active, forfeited, deposit, paused, owner]) => {
        if (!live) return;
        setH({ balance, active, forfeited, deposit, paused, owner });
        setErr(undefined);
      })
      .catch((e: unknown) => live && setErr(errorText(e)));
    return () => {
      live = false;
    };
  }, [client, config.registry, block]);

  const solvent = h ? h.balance >= h.active + h.forfeited : undefined;
  return (
    <section className="panel" aria-labelledby="health-h">
      <h2 id="health-h">Contract health</h2>
      {err && <p className="error" role="alert">RPC error: {err}</p>}
      {!h && !err && <p className="muted">loading…</p>}
      {h && (
        <dl className="kv">
          <dt>registry</dt>
          <dd className="mono">{config.registry}</dd>
          <dt>admin</dt>
          <dd className="mono">{h.owner}</dd>
          <dt>state</dt>
          <dd>{h.paused ? <span className="tag tag-warn">PAUSED</span> : <span className="tag">running</span>}</dd>
          <dt>managed zone</dt>
          <dd className="mono">.{config.zone} <span className="muted">(resolver config)</span></dd>
          <dt>balance</dt>
          <dd className="mono">{fmtEth(h.balance)}</dd>
          <dt>totalActiveDeposits</dt>
          <dd className="mono">{fmtEth(h.active)}</dd>
          <dt>forfeitedWei</dt>
          <dd className="mono">{fmtEth(h.forfeited)}</dd>
          <dt>registration deposit</dt>
          <dd className="mono">{fmtEth(h.deposit)}</dd>
          <dt>solvency</dt>
          <dd>
            {solvent ? (
              <span className="tag">balance ≥ active + forfeited</span>
            ) : (
              <span className="tag tag-bad">INSOLVENT</span>
            )}
          </dd>
        </dl>
      )}
    </section>
  );
}
