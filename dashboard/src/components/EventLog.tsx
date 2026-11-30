import { useEffect, useRef, useState } from "react";
import type { PublicClient } from "viem";
import { registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { learnNames, toRows, type DecodedLog, type EventRow } from "../lib/events";

const MAX_ROWS = 100;

export function EventLog(props: { client: PublicClient; config: DashboardConfig; block?: bigint }) {
  const { client, config, block } = props;
  const [rows, setRows] = useState<EventRow[]>([]);
  const [err, setErr] = useState<string>();
  const next = useRef<bigint>(config.deployBlock);
  const names = useRef(new Map<string, string>());
  const busy = useRef(false);

  useEffect(() => {
    if (block === undefined || block < next.current || busy.current) return;
    busy.current = true;
    const from = next.current;
    client
      .getContractEvents({ address: config.registry, abi: registryAbi, fromBlock: from, toBlock: block })
      .then((logs) => {
        const decoded = logs as unknown as DecodedLog[];
        learnNames(decoded, names.current);
        const fresh = toRows(decoded, names.current).reverse();
        setRows((old) => [...fresh, ...old].slice(0, MAX_ROWS));
        next.current = block + 1n;
        setErr(undefined);
      })
      .catch((e: unknown) => setErr(errorText(e)))
      .finally(() => {
        busy.current = false;
      });
  }, [client, config.registry, block]);

  return (
    <section className="panel wide" aria-labelledby="events-h">
      <h2 id="events-h">On-chain events</h2>
      {err && <p className="error" role="alert">RPC error: {err}</p>}
      {rows.length === 0 ? (
        <p className="muted">no events yet</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>block</th>
              <th>event</th>
              <th>name</th>
              <th>detail</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key}>
                <td className="mono">{r.block}</td>
                <td>{r.event}</td>
                <td className="mono">{r.name}</td>
                <td className="mono">{r.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
