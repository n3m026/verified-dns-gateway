import { useEffect, useState, type FormEvent } from "react";
import type { Address, PublicClient } from "viem";
import { registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { domainStatus, fmtEth, fmtTime, isCanonicalName, nameHash, type DomainStatus } from "../lib/domain";

interface Result {
  name: string;
  owner: Address;
  record: string;
  expiresAt: bigint;
  deposit: bigint;
  status: DomainStatus;
}

export function LookupPanel(props: { client: PublicClient; config: DashboardConfig; block?: bigint }) {
  const { client, config, block } = props;
  const [input, setInput] = useState("");
  const [query, setQuery] = useState<string>();
  const [res, setRes] = useState<Result>();
  const [err, setErr] = useState<string>();

  useEffect(() => {
    if (!query) return;
    let live = true;
    Promise.all([
      client.readContract({
        address: config.registry,
        abi: registryAbi,
        functionName: "getDomain",
        args: [nameHash(query)],
      }),
      client.getBlock(),
    ])
      .then(([d, b]) => {
        if (!live) return;
        setRes({
          name: query,
          owner: d.owner,
          record: d.record,
          expiresAt: d.expiresAt,
          deposit: d.deposit,
          status: domainStatus(d.owner, d.expiresAt, b.timestamp),
        });
        setErr(undefined);
      })
      .catch((e: unknown) => live && setErr(errorText(e)));
    return () => {
      live = false;
    };
  }, [client, config.registry, query, block]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const name = input.trim().toLowerCase();
    if (!isCanonicalName(name)) {
      setErr("not a canonical name (a-z, 0-9, '-', '.')");
      setRes(undefined);
      setQuery(undefined);
      return;
    }
    setQuery(name);
  };

  return (
    <section className="panel" aria-labelledby="lookup-h">
      <h2 id="lookup-h">Domain lookup</h2>
      <form onSubmit={onSubmit} className="row">
        <label htmlFor="lookup-name" className="sr-only">name</label>
        <input
          id="lookup-name"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={`example.${config.zone}`}
          spellCheck={false}
          autoComplete="off"
        />
        <button type="submit">look up</button>
      </form>
      {err && <p className="error" role="alert">{err}</p>}
      {res && (
        <dl className="kv">
          <dt>name</dt>
          <dd className="mono">{res.name}</dd>
          <dt>status</dt>
          <dd>
            <span className={`tag ${res.status === "active" ? "" : "tag-warn"}`}>{res.status}</span>
          </dd>
          {res.status !== "unregistered" && (
            <>
              <dt>owner</dt>
              <dd className="mono">{res.owner}</dd>
              <dt>record</dt>
              <dd className="mono">{res.record}</dd>
              <dt>expires</dt>
              <dd className="mono">{fmtTime(res.expiresAt)}</dd>
              <dt>deposit</dt>
              <dd className="mono">{fmtEth(res.deposit)}</dd>
            </>
          )}
        </dl>
      )}
    </section>
  );
}
