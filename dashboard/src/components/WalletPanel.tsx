import { useState, type FormEvent } from "react";
import {
  createWalletClient,
  custom,
  type Address,
  type EIP1193Provider,
  type Hex,
  type PublicClient,
  type WalletClient,
} from "viem";
import { registryAbi } from "../abi";
import { chainFor, errorText } from "../lib/chain";
import type { DashboardConfig } from "../lib/config";
import { computeCommitment, isCanonicalName, randomSalt } from "../lib/domain";

interface Pending {
  salt: Hex;
  record: string;
  leaseSeconds: string;
}

/** Pending commit salts live only in this tab (sessionStorage), never on a server. */
const pendingKey = (account: Address, name: string) => `bdns:commit:${account.toLowerCase()}:${name}`;

function loadPending(account: Address, name: string): Pending | undefined {
  const raw = sessionStorage.getItem(pendingKey(account, name));
  return raw ? (JSON.parse(raw) as Pending) : undefined;
}

export function WalletPanel(props: {
  client: PublicClient;
  config: DashboardConfig;
  provider?: EIP1193Provider;
}) {
  const { client, config, provider } = props;
  const [wallet, setWallet] = useState<WalletClient>();
  const [account, setAccount] = useState<Address>();
  const [status, setStatus] = useState<string>();
  const [name, setName] = useState("");
  const [record, setRecord] = useState("");
  const [leaseHours, setLeaseHours] = useState("24");

  if (!provider) {
    return (
      <section className="panel" aria-labelledby="wallet-h">
        <h2 id="wallet-h">Wallet</h2>
        <p className="muted">
          No EIP-1193 wallet detected. The dashboard is read-only. Transactions can only be
          signed by your own wallet; no keys are held here.
        </p>
      </section>
    );
  }

  const chain = chainFor(config);

  const connect = async () => {
    try {
      const w = createWalletClient({ chain, transport: custom(provider) });
      const [addr] = await w.requestAddresses();
      const id = await w.getChainId();
      if (id !== config.chainId) {
        await w.switchChain({ id: config.chainId }).catch(() => undefined);
      }
      setWallet(w);
      setAccount(addr);
      setStatus(id === config.chainId ? undefined : `wallet is on chain ${id}; expected ${config.chainId}`);
    } catch (e) {
      setStatus(errorText(e));
    }
  };

  const send = async (label: string, fn: () => Promise<Hex>) => {
    setStatus(`${label}: waiting for wallet…`);
    try {
      const hash = await fn();
      setStatus(`${label}: submitted ${hash.slice(0, 10)}…`);
      const rcpt = await client.waitForTransactionReceipt({ hash });
      setStatus(`${label}: ${rcpt.status} in block ${rcpt.blockNumber}`);
      return rcpt.status === "success";
    } catch (e) {
      setStatus(`${label} failed: ${errorText(e)}`);
      return false;
    }
  };

  const checked = (): string | undefined => {
    const n = name.trim().toLowerCase();
    if (!isCanonicalName(n)) {
      setStatus("not a canonical name (a-z, 0-9, '-', '.')");
      return undefined;
    }
    return n;
  };

  const leaseSeconds = () => BigInt(Math.round(Number(leaseHours) * 3600));
  const base = { address: config.registry, abi: registryAbi, chain } as const;

  const onCommit = async (e: FormEvent) => {
    e.preventDefault();
    const n = checked();
    if (!n || !wallet || !account) return;
    const salt = randomSalt();
    const commitment = computeCommitment(n, account, salt);
    const ok = await send("commit", () =>
      wallet.writeContract({ ...base, account, functionName: "commit", args: [commitment] }),
    );
    if (ok) {
      const p: Pending = { salt, record, leaseSeconds: leaseSeconds().toString() };
      sessionStorage.setItem(pendingKey(account, n), JSON.stringify(p));
      setStatus("commit mined. Reveal after the minimum delay (60 s).");
    }
  };

  const onReveal = async () => {
    const n = checked();
    if (!n || !wallet || !account) return;
    const p = loadPending(account, n);
    if (!p) return setStatus("no pending commitment for this name in this tab");
    const deposit = await client.readContract({ ...base, functionName: "registrationDeposit" });
    const ok = await send("reveal", () =>
      wallet.writeContract({
        ...base,
        account,
        functionName: "register",
        args: [n, p.record, BigInt(p.leaseSeconds), p.salt],
        value: deposit,
      }),
    );
    if (ok) sessionStorage.removeItem(pendingKey(account, n));
  };

  const onUpdate = async () => {
    const n = checked();
    if (!n || !wallet || !account) return;
    await send("update", () =>
      wallet.writeContract({ ...base, account, functionName: "update", args: [n, record, leaseSeconds()] }),
    );
  };

  const onRelease = async () => {
    const n = checked();
    if (!n || !wallet || !account) return;
    await send("release", () => wallet.writeContract({ ...base, account, functionName: "release", args: [n] }));
  };

  return (
    <section className="panel" aria-labelledby="wallet-h">
      <h2 id="wallet-h">Wallet</h2>
      {!account ? (
        <button type="button" onClick={connect}>connect wallet</button>
      ) : (
        <>
          <p className="mono">{account}</p>
          <form onSubmit={onCommit} className="stack">
            <label>
              name
              <input value={name} onChange={(e) => setName(e.target.value)} placeholder={`mysite.${config.zone}`} spellCheck={false} />
            </label>
            <label>
              record (IPv4/IPv6)
              <input value={record} onChange={(e) => setRecord(e.target.value)} placeholder="192.0.2.10" spellCheck={false} />
            </label>
            <label>
              lease (hours)
              <input value={leaseHours} onChange={(e) => setLeaseHours(e.target.value)} inputMode="decimal" />
            </label>
            <div className="row">
              <button type="submit">1. commit</button>
              <button type="button" onClick={onReveal}>2. reveal + deposit</button>
              <button type="button" onClick={onUpdate}>update</button>
              <button type="button" onClick={onRelease}>release</button>
            </div>
          </form>
        </>
      )}
      {status && <p className="status" role="status">{status}</p>}
    </section>
  );
}
