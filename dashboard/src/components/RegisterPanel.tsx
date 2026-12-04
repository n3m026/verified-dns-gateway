import { useEffect, useReducer, useState, type FormEvent } from "react";
import type { PublicClient } from "viem";
import { registrarAbi, registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { computeCommitment, fmtEth, fmtTime, isLabel, MIN_SALE_LABEL_LENGTH, nodeOf, randomSalt, YEAR } from "../lib/domain";
import { listPending, loadPending, removePending, savePending } from "../lib/pending";
import type { WalletApi } from "../lib/wallet";
import { ConnectPrompt } from "./ConnectPrompt";

const MIN_WAIT = 60; // BdnsRegistrar.MIN_COMMITMENT_AGE, seconds
const MAX_WAIT = 24 * 3600; // BdnsRegistrar.MAX_COMMITMENT_AGE
/** If no new block arrives (a quiet local chain), trust the clock after this extra margin. */
const CLOCK_MARGIN = 15;
const STEPS = ["Choose a name", "Reserve it", "Wait one minute", "Pay and register"];

interface Quote {
  label: string;
  years: string;
  available: boolean;
  rent: bigint;
  premium: bigint;
}

const duration = (years: string) => BigInt(years) * YEAR;

export function RegisterPanel(props: {
  client: PublicClient;
  config: DashboardConfig;
  wallet: WalletApi;
  block?: bigint;
  label: string;
  onLabelChange: (label: string) => void;
  onManage?: (name: string) => void;
}) {
  const { client, config, wallet, block, label, onLabelChange, onManage } = props;
  const [years, setYears] = useState("1");
  const [quote, setQuote] = useState<Quote>();
  const [checking, setChecking] = useState(false);
  const [err, setErr] = useState<string>();
  const [done, setDone] = useState<string>();
  const [chain, setChain] = useState<{ ts: number; at: number }>();
  const [now, setNow] = useState(() => Date.now());
  const [, refresh] = useReducer((x: number) => x + 1, 0);

  const rar = { address: config.registrar, abi: registrarAbi } as const;
  const l = label.trim().toLowerCase();
  const fullName = `${l}.${config.zone}`;
  const labelError =
    l === ""
      ? undefined
      : !isLabel(l)
        ? "Use only lowercase letters a-z, digits and hyphens. No dots or spaces."
        : l.length < MIN_SALE_LABEL_LENGTH
          ? `Names must be at least ${MIN_SALE_LABEL_LENGTH} characters long.`
          : undefined;
  const valid = l !== "" && !labelError;
  const pending = wallet.account && valid ? loadPending(wallet.account, l) : undefined;
  const others = wallet.account ? listPending(wallet.account).filter((x) => x !== l) : [];
  const current = quote && quote.label === l && quote.years === (pending?.years ?? years) ? quote : undefined;

  // Chain time: the latest block's timestamp, advanced by the local clock between blocks.
  useEffect(() => {
    let live = true;
    client
      .getBlock()
      .then((b) => live && setChain({ ts: Number(b.timestamp), at: Date.now() }))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [client, block]);

  useEffect(() => {
    if (!pending) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [pending]);

  const estimate = chain ? chain.ts + Math.max(0, Math.floor((now - chain.at) / 1000)) : 0;
  const readyAt = pending ? pending.committedAt + MIN_WAIT : 0;
  const remaining = pending ? Math.max(0, readyAt - estimate) : 0;
  const ready = pending !== undefined && chain !== undefined && (chain.ts >= readyAt || estimate >= readyAt + CLOCK_MARGIN);
  const expired = pending !== undefined && estimate > pending.committedAt + MAX_WAIT;

  const step = done ? 5 : pending ? (ready ? 4 : 3) : current?.available ? 2 : 1;

  const check = async (forLabel: string, forYears: string) => {
    setChecking(true);
    setErr(undefined);
    try {
      const [available, rent, premium] = await Promise.all([
        client.readContract({
          address: config.registry,
          abi: registryAbi,
          functionName: "available",
          args: [nodeOf(`${forLabel}.${config.zone}`)],
        }),
        client.readContract({ ...rar, functionName: "rentPrice", args: [forLabel, duration(forYears)] }),
        client.readContract({ ...rar, functionName: "premium", args: [forLabel] }),
      ]);
      setQuote({ label: forLabel, years: forYears, available, rent, premium });
    } catch (e) {
      setErr(`Could not check the name: ${errorText(e)}`);
    } finally {
      setChecking(false);
    }
  };

  const onCheck = (e: FormEvent) => {
    e.preventDefault();
    setDone(undefined);
    if (!valid) {
      setErr(labelError ?? "Enter the name you want.");
      return;
    }
    void check(l, years);
  };

  const onReserve = async () => {
    if (!wallet.account || !valid) return;
    const salt = randomSalt();
    const commitment = computeCommitment(l, wallet.account, salt);
    const ok = await wallet.run(`Reserve ${fullName}`, { ...rar, functionName: "commit", args: [commitment] });
    if (!ok) return;
    const committedAt = await client.readContract({ ...rar, functionName: "commitments", args: [commitment] });
    savePending(wallet.account, l, { salt, years, committedAt: Number(committedAt) });
    setNow(Date.now());
    refresh();
  };

  const onComplete = async () => {
    if (!wallet.account || !pending) return;
    const d = duration(pending.years);
    let value: bigint;
    try {
      const [rent, premium] = await Promise.all([
        client.readContract({ ...rar, functionName: "rentPrice", args: [l, d] }),
        client.readContract({ ...rar, functionName: "premium", args: [l] }),
      ]);
      value = rent + premium;
    } catch (e) {
      setErr(`Could not read the price: ${errorText(e)}`);
      return;
    }
    const ok = await wallet.run(`Register ${fullName}`, {
      ...rar,
      functionName: "register",
      args: [l, d, pending.salt],
      value,
    });
    if (!ok) return;
    removePending(wallet.account, l);
    setQuote(undefined);
    setDone(fullName);
  };

  const onDiscard = () => {
    if (!wallet.account) return;
    removePending(wallet.account, l);
    refresh();
  };

  const price = current ? current.rent + current.premium : undefined;
  const period = pending?.years ?? years;

  return (
    <div className="page">
      <section className="card" aria-labelledby="register-h">
        <h2 id="register-h">Register a name</h2>
        <p className="lead">
          Registering takes two transactions about a minute apart. The first reserves the name without
          revealing it, so nobody can snatch it while your registration is on its way.
        </p>

        <ol className="steps" aria-label="Registration progress">
          {STEPS.map((title, i) => {
            const n = i + 1;
            const state = n < step ? "done" : n === step ? "current" : "todo";
            return (
              <li key={title} className={`step step-${state}`} aria-current={state === "current" ? "step" : undefined}>
                <span className="step-num" aria-hidden="true">
                  {state === "done" ? "✓" : n}
                </span>
                <span>
                  <span className="sr-only">{state === "done" ? "Completed: " : state === "current" ? "Current: " : ""}</span>
                  {title}
                </span>
              </li>
            );
          })}
        </ol>

        {wallet.account && others.length > 0 && (
          <div className="callout callout-info">
            <p>
              <strong>You have unfinished registrations.</strong> Pick one to continue:
            </p>
            <div className="actions">
              {others.map((o) => (
                <button key={o} type="button" className="btn" onClick={() => onLabelChange(o)}>
                  Continue {o}.{config.zone}
                </button>
              ))}
            </div>
          </div>
        )}

        {done ? (
          <div className="callout callout-ok" role="status">
            <p>
              <strong>{done} is yours.</strong> It does not point anywhere yet. Add an address record so it
              resolves.
            </p>
            <div className="actions">
              {onManage && (
                <button type="button" className="btn btn-primary" onClick={() => onManage(done)}>
                  Add records to {done}
                </button>
              )}
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setDone(undefined);
                  onLabelChange("");
                }}
              >
                Register another name
              </button>
            </div>
          </div>
        ) : (
          <>
            <form onSubmit={onCheck} className="stack" noValidate>
              <div className="form-row">
                <div className="field grow">
                  <label htmlFor="reg-label">Name you want</label>
                  <div className="input-suffix">
                    <input
                      id="reg-label"
                      value={label}
                      onChange={(e) => onLabelChange(e.target.value)}
                      placeholder="mysite"
                      spellCheck={false}
                      autoComplete="off"
                      autoCapitalize="none"
                      disabled={pending !== undefined}
                      aria-describedby="reg-label-hint"
                      aria-invalid={labelError ? true : undefined}
                    />
                    <span className="suffix" aria-hidden="true">
                      .{config.zone}
                    </span>
                  </div>
                  {labelError ? (
                    <p id="reg-label-hint" className="field-error">
                      {labelError}
                    </p>
                  ) : (
                    <p id="reg-label-hint" className="hint">
                      3 to 63 characters: a-z, 0-9 and hyphens. Shorter names cost more.
                    </p>
                  )}
                </div>
                <div className="field">
                  <label htmlFor="reg-years">Registration period</label>
                  <select
                    id="reg-years"
                    value={period}
                    onChange={(e) => setYears(e.target.value)}
                    disabled={pending !== undefined}
                  >
                    {["1", "2", "3", "5"].map((y) => (
                      <option key={y} value={y}>
                        {y} {y === "1" ? "year" : "years"}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              {!pending && (
                <div className="actions">
                  <button type="submit" className="btn btn-primary" disabled={checking}>
                    {checking ? "Checking…" : "Check availability"}
                  </button>
                </div>
              )}
            </form>

            {err && (
              <p className="field-error" role="alert">
                {err}
              </p>
            )}

            {!pending && current && !current.available && (
              <div className="callout callout-warn" role="status">
                <p>
                  <strong>{fullName} is already taken.</strong> Try a different name.
                </p>
              </div>
            )}

            {!pending && current?.available && price !== undefined && (
              <div className="stepbox" role="status">
                <h3>{fullName} is available</h3>
                <dl className="kv">
                  <dt>Price for {current.years} {current.years === "1" ? "year" : "years"}</dt>
                  <dd className="mono">{fmtEth(price)}</dd>
                  {current.premium > 0n && (
                    <>
                      <dt>Includes</dt>
                      <dd>
                        a temporary premium of <span className="mono">{fmtEth(current.premium)}</span> because this
                        name expired recently. It halves every day.
                      </dd>
                    </>
                  )}
                </dl>
                <h3>Step 2: reserve it</h3>
                <p>
                  This sends a hidden reservation. It costs only a small network fee; you pay the price above
                  in the last step.
                </p>
                <ConnectPrompt wallet={wallet} action="reserve this name" />
                {wallet.account && (
                  <button type="button" className="btn btn-primary" onClick={onReserve} disabled={wallet.busy}>
                    Reserve {fullName}
                  </button>
                )}
              </div>
            )}

            {pending && !ready && !expired && (
              <div className="stepbox">
                <h3>Step 3: wait one minute</h3>
                <p>
                  Your reservation for <strong>{fullName}</strong> is in. The network requires a short wait
                  before you can finish, so the reservation cannot be copied.
                </p>
                <label htmlFor="reg-progress">
                  {remaining > 0 ? `You can finish in ${remaining} seconds` : "Waiting for the next block…"}
                </label>
                <progress id="reg-progress" max={MIN_WAIT} value={MIN_WAIT - Math.min(MIN_WAIT, remaining)} />
                <p className="hint">You can close this page. Your reservation is saved in this browser.</p>
              </div>
            )}

            {pending && ready && !expired && (
              <div className="stepbox" role="status">
                <h3>Step 4: pay and register</h3>
                <p>
                  The wait is over. Finish registering <strong>{fullName}</strong> for {pending.years}{" "}
                  {pending.years === "1" ? "year" : "years"}. Your wallet will show the exact price before you
                  approve.
                </p>
                <p className="hint">
                  Finish before {fmtTime(pending.committedAt + MAX_WAIT)}, or the reservation expires.
                </p>
                <ConnectPrompt wallet={wallet} action="finish registering" />
                {wallet.account && (
                  <button type="button" className="btn btn-primary" onClick={onComplete} disabled={wallet.busy}>
                    Pay and register {fullName}
                  </button>
                )}
              </div>
            )}

            {pending && expired && (
              <div className="callout callout-warn" role="status">
                <p>
                  <strong>This reservation expired.</strong> Reservations last 24 hours. Discard it and start
                  again.
                </p>
              </div>
            )}

            {pending && (
              <div className="actions">
                <button type="button" className="btn btn-quiet" onClick={onDiscard} disabled={wallet.busy}>
                  Discard this reservation
                </button>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}
