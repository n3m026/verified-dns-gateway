import { useEffect, useState, type FormEvent } from "react";
import type { PublicClient } from "viem";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { fmtTime, isCanonicalName, MIN_SALE_LABEL_LENGTH, normaliseName } from "../lib/domain";
import { fetchName, STATUS_TEXT, type NameInfo } from "../lib/names";

export function LookupPanel(props: {
  client: PublicClient;
  config: DashboardConfig;
  block?: bigint;
  onRegister?: (label: string) => void;
  onManage?: (name: string) => void;
}) {
  const { client, config, block, onRegister, onManage } = props;
  const [input, setInput] = useState("");
  const [query, setQuery] = useState<string>();
  const [res, setRes] = useState<NameInfo>();
  const [err, setErr] = useState<string>();

  useEffect(() => {
    if (!query) return;
    let live = true;
    fetchName(client, config, query)
      .then((r) => {
        if (!live) return;
        setRes(r);
        setErr(undefined);
      })
      .catch((e: unknown) => live && setErr(`Could not read the name: ${errorText(e)}`));
    return () => {
      live = false;
    };
  }, [client, config, query, block]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const name = normaliseName(input, config.zone);
    if (!isCanonicalName(name, config.zone)) {
      setErr(`That is not a valid .${config.zone} name. Use letters a-z, digits and hyphens.`);
      setRes(undefined);
      setQuery(undefined);
      return;
    }
    setQuery(name);
  };

  const shown = res && res.name === query ? res : undefined;
  const label = shown ? shown.name.slice(0, -config.zone.length - 1) : "";
  const canBuy =
    shown &&
    (shown.status === "unregistered" || shown.status === "lapsed") &&
    !label.includes(".") &&
    label.length >= MIN_SALE_LABEL_LENGTH;

  return (
    <div className="page">
      <section className="card" aria-labelledby="guide-h">
        <h2 id="guide-h">How it works</h2>
        <ol className="guide">
          <li>
            <strong>Look up a name</strong>
            <span>See whether it is free, who owns it and where it points.</span>
          </li>
          <li>
            <strong>Register it</strong>
            <span>Two short steps, about a minute apart, paid from your own wallet.</span>
          </li>
          <li>
            <strong>Point it somewhere</strong>
            <span>Add an address or other records. They work as ordinary DNS.</span>
          </li>
        </ol>
      </section>

      <section className="card" aria-labelledby="lookup-h">
        <h2 id="lookup-h">Look up a name</h2>
        <form onSubmit={onSubmit} className="form-row" noValidate>
          <div className="field grow">
            <label htmlFor="lookup-name">Name</label>
            <input
              id="lookup-name"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={`example.${config.zone}`}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="none"
              aria-describedby="lookup-hint"
              aria-invalid={err ? true : undefined}
            />
            <p id="lookup-hint" className="hint">
              Type a name with or without the “.{config.zone}” ending.
            </p>
          </div>
          <button type="submit" className="btn btn-primary">
            Look up
          </button>
        </form>
        {err && (
          <p className="field-error" role="alert">
            {err}
          </p>
        )}

        {shown && (
          <div className="result" aria-live="polite">
            <div className="result-head">
              <p className="result-name">{shown.name}</p>
              <span className={`badge badge-${shown.status}`}>{STATUS_TEXT[shown.status].label}</span>
            </div>
            <p className="hint">{STATUS_TEXT[shown.status].help}</p>

            {shown.status !== "unregistered" && (
              <dl className="kv">
                {shown.depth > 1 && (
                  <>
                    <dt>Type</dt>
                    <dd>Subname of {shown.top}</dd>
                  </>
                )}
                <dt>Owner</dt>
                <dd className="mono">{shown.owner ?? "None (lapsed or orphaned)"}</dd>
                <dt>Expires</dt>
                <dd className="mono">{fmtTime(shown.expiresAt)}</dd>
                {shown.records.map(([type, values]) => (
                  <div key={type} className="kv-row">
                    <dt>{type} record</dt>
                    <dd className="mono">
                      {values.map((v, i) => (
                        <div key={i}>{v}</div>
                      ))}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
            {shown.status === "active" && shown.records.length === 0 && (
              <p className="hint">This name has no records yet, so it does not point anywhere.</p>
            )}

            <div className="actions">
              {canBuy && onRegister && (
                <button type="button" className="btn btn-primary" onClick={() => onRegister(label)}>
                  Register this name
                </button>
              )}
              {(shown.status === "active" || shown.status === "grace") && onManage && (
                <button type="button" className="btn" onClick={() => onManage(shown.name)}>
                  Manage this name
                </button>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
