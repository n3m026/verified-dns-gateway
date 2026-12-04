import { useEffect, useReducer, useRef, useState, type FormEvent } from "react";
import { isAddress, type Address, type Hex, type PublicClient } from "viem";
import { registrarAbi, registryAbi } from "../abi";
import { errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { encodeRRset, fmtEth, fmtTime, isCanonicalName, isLabel, MAX_DEPTH, normaliseName, RR_TYPES, YEAR, type RRType } from "../lib/domain";
import { fetchName, STATUS_TEXT, type NameInfo } from "../lib/names";
import type { WalletApi } from "../lib/wallet";
import { ConnectPrompt } from "./ConnectPrompt";

const RECORD_HELP: Record<RRType, { what: string; example: string }> = {
  A: { what: "IPv4 address the name points to.", example: "192.0.2.10" },
  AAAA: { what: "IPv6 address the name points to.", example: "2001:db8::10" },
  CNAME: { what: "Makes this name an alias of another name. End it with a dot.", example: "example.org." },
  TXT: { what: "Free text, used for verification and email policies.", example: "v=spf1 -all" },
  MX: { what: "Mail server: a priority number, then the server name.", example: "10 mail.example.org." },
  NS: {
    what: "Hands the whole name over to your own DNS servers. Only for top-level names.",
    example: "ns1.example.org.",
  },
};
const RECORD_ORDER: RRType[] = ["A", "AAAA", "CNAME", "TXT", "MX", "NS"];

const valuesFor = (info: NameInfo | undefined, type: RRType) =>
  (info?.records.find(([t]) => t === type)?.[1] ?? []).join("\n");

export function ManagePanel(props: {
  client: PublicClient;
  config: DashboardConfig;
  wallet: WalletApi;
  block?: bigint;
  input: string;
  onInputChange: (value: string) => void;
  /** A name handed over by another page (after registering, or from a lookup): loaded at once. */
  handed?: string;
}) {
  const { client, config, wallet, block, input, onInputChange, handed } = props;
  const [loaded, setLoaded] = useState<string>();
  const [info, setInfo] = useState<NameInfo>();
  const [err, setErr] = useState<string>();
  const [rrtype, setRrtype] = useState<RRType>("A");
  const [values, setValues] = useState("");
  const [recordErr, setRecordErr] = useState<string>();
  const [renewYears, setRenewYears] = useState("1");
  const [renewPrice, setRenewPrice] = useState<bigint>();
  const [subLabel, setSubLabel] = useState("");
  const [subOwner, setSubOwner] = useState("");
  const [subErr, setSubErr] = useState<string>();
  const [transferTo, setTransferTo] = useState("");
  const [transferErr, setTransferErr] = useState<string>();
  const [confirmRelease, setConfirmRelease] = useState(false);
  const [version, reload] = useReducer((x: number) => x + 1, 0);
  const dirty = useRef(false);
  const typeRef = useRef<RRType>("A");

  const reg = { address: config.registry, abi: registryAbi } as const;
  const rar = { address: config.registrar, abi: registrarAbi } as const;
  const target = loaded ?? (handed && isCanonicalName(handed, config.zone) ? handed : undefined);

  useEffect(() => {
    if (!target) return;
    let live = true;
    fetchName(client, config, target)
      .then((i) => {
        if (!live) return;
        setInfo(i);
        setErr(undefined);
        if (!dirty.current) setValues(valuesFor(i, typeRef.current));
      })
      .catch((e: unknown) => live && setErr(`Could not read the name: ${errorText(e)}`));
    return () => {
      live = false;
    };
  }, [client, config, target, block, version]);

  const shown = info && info.name === target ? info : undefined;
  const exists = shown !== undefined && (shown.status === "active" || shown.status === "grace");
  const topLabel = shown ? shown.top.slice(0, -config.zone.length - 1) : "";

  useEffect(() => {
    if (!exists || !topLabel) return;
    let live = true;
    client
      .readContract({ ...rar, functionName: "rentPrice", args: [topLabel, BigInt(renewYears) * YEAR] })
      .then((p) => live && setRenewPrice(p))
      .catch(() => live && setRenewPrice(undefined));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- rar is a stable address + ABI pair
  }, [client, config.registrar, exists, topLabel, renewYears]);

  const isOwner =
    shown?.owner !== undefined && wallet.account !== undefined && shown.owner.toLowerCase() === wallet.account.toLowerCase();
  const canAct = exists && wallet.account !== undefined && !wallet.busy;

  const onLoad = (e: FormEvent) => {
    e.preventDefault();
    const name = normaliseName(input, config.zone);
    if (!isCanonicalName(name, config.zone)) {
      setErr(`That is not a valid .${config.zone} name.`);
      return;
    }
    dirty.current = false;
    setConfirmRelease(false);
    setLoaded(name);
    reload();
  };

  const onType = (t: RRType) => {
    typeRef.current = t;
    dirty.current = false;
    setRrtype(t);
    setRecordErr(undefined);
    setValues(valuesFor(shown, t));
  };

  const after = (ok: boolean) => {
    if (ok) {
      dirty.current = false;
      reload();
    }
  };

  const onSaveRecords = async (e: FormEvent) => {
    e.preventDefault();
    if (!shown) return;
    let rdata: Hex;
    try {
      rdata = encodeRRset(rrtype, values.split("\n"));
    } catch (ex) {
      setRecordErr(`Check the ${rrtype} values (${errorText(ex)}). Example: ${RECORD_HELP[rrtype].example}`);
      return;
    }
    setRecordErr(undefined);
    const what = rdata === "0x" ? `Delete ${rrtype} records of ${shown.name}` : `Save ${rrtype} records of ${shown.name}`;
    after(await wallet.run(what, { ...reg, functionName: "setRRset", args: [shown.node, RR_TYPES[rrtype], rdata] }));
  };

  const onRenew = async (e: FormEvent) => {
    e.preventDefault();
    if (!shown) return;
    const d = BigInt(renewYears) * YEAR;
    const value = await client.readContract({ ...rar, functionName: "rentPrice", args: [topLabel, d] });
    after(await wallet.run(`Renew ${shown.top}`, { ...rar, functionName: "renew", args: [topLabel, d], value }));
  };

  const onSubname = async (e: FormEvent) => {
    e.preventDefault();
    if (!shown || !wallet.account) return;
    const sub = subLabel.trim().toLowerCase();
    if (!isLabel(sub)) return setSubErr("Use only lowercase letters a-z, digits and hyphens for the subname.");
    const owner = subOwner.trim() === "" ? wallet.account : subOwner.trim();
    if (!isAddress(owner)) return setSubErr("The owner must be a wallet address starting with 0x.");
    setSubErr(undefined);
    const ok = await wallet.run(`Create ${sub}.${shown.name}`, {
      ...reg,
      functionName: "setSubname",
      args: [shown.name, sub, owner],
    });
    if (ok) setSubLabel("");
    after(ok);
  };

  const onTransfer = async (e: FormEvent) => {
    e.preventDefault();
    if (!shown || !wallet.account) return;
    const to = transferTo.trim();
    if (!isAddress(to)) return setTransferErr("Enter the new owner's wallet address, starting with 0x.");
    setTransferErr(undefined);
    const ok = await wallet.run(`Transfer ${shown.name}`, {
      ...reg,
      functionName: "safeTransferFrom",
      args: [wallet.account, to as Address, BigInt(shown.node)],
    });
    if (ok) setTransferTo("");
    after(ok);
  };

  const onRelease = async (e: FormEvent) => {
    e.preventDefault();
    if (!shown || !confirmRelease) return;
    const ok = await wallet.run(`Release ${shown.name}`, { ...reg, functionName: "release", args: [shown.node] });
    if (ok) setConfirmRelease(false);
    after(ok);
  };

  return (
    <div className="page">
      <section className="card" aria-labelledby="manage-h">
        <h2 id="manage-h">Manage a name</h2>
        <p className="lead">Load a name you own to change where it points, renew it, or hand it over.</p>
        <form onSubmit={onLoad} className="form-row" noValidate>
          <div className="field grow">
            <label htmlFor="manage-name">Your name</label>
            <input
              id="manage-name"
              value={input}
              onChange={(e) => {
                setLoaded(undefined);
                onInputChange(e.target.value);
              }}
              placeholder={`mysite.${config.zone}`}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="none"
            />
          </div>
          <button type="submit" className="btn btn-primary">
            Load name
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
            {exists && (
              <dl className="kv">
                <dt>Owner</dt>
                <dd className="mono">
                  {shown.owner} {isOwner && <span className="badge badge-active">You</span>}
                </dd>
                <dt>Expires</dt>
                <dd className="mono">{fmtTime(shown.expiresAt)}</dd>
                <dt>Records</dt>
                <dd>
                  {shown.records.length === 0
                    ? "None yet. This name does not point anywhere."
                    : shown.records.map(([t, v]) => `${t}: ${v.join(", ")}`).join(" · ")}
                </dd>
              </dl>
            )}
          </div>
        )}

        {exists && <ConnectPrompt wallet={wallet} action="make changes" />}
        {exists && wallet.account && !isOwner && (
          <div className="callout callout-warn">
            <p>
              <strong>Your connected wallet does not own this name.</strong> Changes will be rejected unless
              the owner has approved your wallet.
            </p>
          </div>
        )}
      </section>

      {exists && shown && (
        <>
          <section className="card" aria-labelledby="records-h">
            <h2 id="records-h">Records</h2>
            <p className="lead">Records say where the name points. Saving replaces all values of the chosen type.</p>
            <form onSubmit={onSaveRecords} className="stack" noValidate>
              <div className="field">
                <label htmlFor="rec-type">Record type</label>
                <select id="rec-type" value={rrtype} onChange={(e) => onType(e.target.value as RRType)}>
                  {RECORD_ORDER.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
                <p className="hint">{RECORD_HELP[rrtype].what}</p>
              </div>
              <div className="field">
                <label htmlFor="rec-values">Values, one per line</label>
                <textarea
                  id="rec-values"
                  rows={3}
                  value={values}
                  onChange={(e) => {
                    dirty.current = true;
                    setValues(e.target.value);
                  }}
                  placeholder={RECORD_HELP[rrtype].example}
                  spellCheck={false}
                  aria-describedby="rec-hint"
                  aria-invalid={recordErr ? true : undefined}
                />
                <p id="rec-hint" className="hint">
                  Example: <span className="mono">{RECORD_HELP[rrtype].example}</span>. Leave empty and save to
                  delete these records.
                </p>
              </div>
              {recordErr && (
                <p className="field-error" role="alert">
                  {recordErr}
                </p>
              )}
              <div className="actions">
                <button type="submit" className="btn btn-primary" disabled={!canAct}>
                  Save records
                </button>
              </div>
            </form>
          </section>

          <section className="card" aria-labelledby="renew-h">
            <h2 id="renew-h">Renew</h2>
            <p className="lead">
              Extends <strong>{shown.top}</strong> past its current expiry
              {shown.depth > 1 ? "; subnames last as long as the name above them" : ""}. Anyone can pay for a
              renewal.
            </p>
            <form onSubmit={onRenew} className="form-row" noValidate>
              <div className="field">
                <label htmlFor="renew-years">Extend by</label>
                <select id="renew-years" value={renewYears} onChange={(e) => setRenewYears(e.target.value)}>
                  {["1", "2", "3"].map((y) => (
                    <option key={y} value={y}>
                      {y} {y === "1" ? "year" : "years"}
                    </option>
                  ))}
                </select>
              </div>
              <p className="price" aria-live="polite">
                {renewPrice !== undefined ? `Cost: ${fmtEth(renewPrice)}` : "Cost: …"}
              </p>
              <button type="submit" className="btn btn-primary" disabled={!canAct}>
                Renew
              </button>
            </form>
          </section>

          {shown.depth < MAX_DEPTH && (
            <section className="card" aria-labelledby="sub-h">
              <h2 id="sub-h">Subnames</h2>
              <p className="lead">
                Create a name under this one, such as <span className="mono">www.{shown.name}</span>. Only you can
                create subnames of your name. Creating one that already exists replaces it.
              </p>
              <form onSubmit={onSubname} className="stack" noValidate>
                <div className="stack">
                  <div className="field">
                    <label htmlFor="sub-label">Subname</label>
                    <div className="input-suffix">
                      <input
                        id="sub-label"
                        value={subLabel}
                        onChange={(e) => setSubLabel(e.target.value)}
                        placeholder="www"
                        spellCheck={false}
                        autoComplete="off"
                        autoCapitalize="none"
                      />
                      <span className="suffix" aria-hidden="true">
                        .{shown.name}
                      </span>
                    </div>
                  </div>
                  <div className="field">
                    <label htmlFor="sub-owner">Owner address (optional)</label>
                    <input
                      id="sub-owner"
                      value={subOwner}
                      onChange={(e) => setSubOwner(e.target.value)}
                      placeholder="Leave empty to own it yourself"
                      spellCheck={false}
                      autoComplete="off"
                    />
                  </div>
                </div>
                {subErr && (
                  <p className="field-error" role="alert">
                    {subErr}
                  </p>
                )}
                <div className="actions">
                  <button type="submit" className="btn btn-primary" disabled={!canAct}>
                    Create subname
                  </button>
                </div>
              </form>
            </section>
          )}

          <section className="card" aria-labelledby="transfer-h">
            <h2 id="transfer-h">Transfer</h2>
            <p className="lead">Give this name to another wallet. Its records stay as they are.</p>
            <form onSubmit={onTransfer} className="form-row" noValidate>
              <div className="field grow">
                <label htmlFor="transfer-to">New owner address</label>
                <input
                  id="transfer-to"
                  value={transferTo}
                  onChange={(e) => setTransferTo(e.target.value)}
                  placeholder="0x…"
                  spellCheck={false}
                  autoComplete="off"
                  aria-invalid={transferErr ? true : undefined}
                />
              </div>
              <button type="submit" className="btn" disabled={!canAct}>
                Transfer name
              </button>
            </form>
            {transferErr && (
              <p className="field-error" role="alert">
                {transferErr}
              </p>
            )}
          </section>

          <section className="card card-danger" aria-labelledby="release-h">
            <h2 id="release-h">Release</h2>
            <p className="lead">
              Give up this name for good. It stops resolving, its subnames stop working, anyone can register
              it, and the rent you paid is not refunded.
            </p>
            <form onSubmit={onRelease} className="stack" noValidate>
              <label className="check">
                <input type="checkbox" checked={confirmRelease} onChange={(e) => setConfirmRelease(e.target.checked)} />
                <span>I understand that releasing {shown.name} cannot be undone.</span>
              </label>
              <div className="actions">
                <button type="submit" className="btn btn-danger" disabled={!canAct || !confirmRelease}>
                  Release name
                </button>
              </div>
            </form>
          </section>
        </>
      )}
    </div>
  );
}
