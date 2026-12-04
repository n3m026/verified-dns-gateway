import { useEffect, useRef, useState } from "react";
import type { PublicClient } from "viem";
import { registrarAbi, registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { blockRanges, byPosition, learnNames, toRows, type DecodedLog, type EventRow } from "../lib/events";

const MAX_ROWS = 100;

/** Plain-language names for the contracts' events. */
const EVENT_TEXT: Record<string, string> = {
  NameRegistered: "Name registered",
  NamePurchased: "Payment for registration",
  NameRenewed: "Name renewed",
  NameRenewalPaid: "Payment for renewal",
  NameReclaimed: "Lapsed name taken over",
  SubnameSet: "Subname created",
  NameRemoved: "Name removed",
  RRsetChanged: "Records changed",
  Transfer: "Ownership changed",
  Committed: "Reservation made",
  PricesChanged: "Prices changed",
  RegistrarPaused: "Registrations paused",
  RegistrarUnpaused: "Registrations resumed",
  Withdrawn: "Revenue withdrawn",
  RegistrarChanged: "Registrar replaced",
  OwnershipTransferred: "Admin changed",
};

export function EventLog(props: { client: PublicClient; config: DashboardConfig; block?: bigint; step?: bigint }) {
  const { client, config, block, step } = props;
  const [rows, setRows] = useState<EventRow[]>([]);
  const [err, setErr] = useState<string>();
  const next = useRef<bigint>(config.deployBlock);
  const names = useRef(new Map<string, string>());
  const busy = useRef(false);

  useEffect(() => {
    if (block === undefined || block < next.current || busy.current) return;
    busy.current = true;
    (async () => {
      // Page through the range: public RPCs reject large eth_getLogs ranges (G-24).
      for (const [from, to] of blockRanges(next.current, block, step)) {
        const [a, b] = await Promise.all([
          client.getContractEvents({ address: config.registry, abi: registryAbi, fromBlock: from, toBlock: to }),
          client.getContractEvents({ address: config.registrar, abi: registrarAbi, fromBlock: from, toBlock: to }),
        ]);
        const decoded = ([...a, ...b] as unknown as DecodedLog[]).sort(byPosition);
        learnNames(decoded, names.current);
        const fresh = toRows(decoded, names.current).reverse();
        setRows((old) => [...fresh, ...old].slice(0, MAX_ROWS));
        next.current = to + 1n;
      }
    })()
      .then(() => setErr(undefined))
      .catch((e: unknown) => setErr(errorText(e)))
      .finally(() => {
        busy.current = false;
      });
  }, [client, config.registry, config.registrar, block, step]);

  return (
    <div className="page">
      <section className="card" aria-labelledby="events-h">
        <h2 id="events-h">Recent activity</h2>
        <p className="lead">Every change is recorded on the chain. The newest {MAX_ROWS} are shown, latest first.</p>
        {err && (
          <p className="field-error" role="alert">
            Could not load activity: {err}
          </p>
        )}
        {rows.length === 0 ? (
          <p className="hint">Nothing has happened yet.</p>
        ) : (
          <div className="table-wrap" tabIndex={0} role="region" aria-labelledby="events-h">
            <table>
              <thead>
                <tr>
                  <th scope="col">Block</th>
                  <th scope="col">What happened</th>
                  <th scope="col">Name</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.key}>
                    <td className="mono">{r.block}</td>
                    <td>{EVENT_TEXT[r.event] ?? r.event}</td>
                    <td className="mono">{r.name}</td>
                    <td className="mono">{r.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
