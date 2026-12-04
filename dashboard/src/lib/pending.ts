import type { Address, Hex } from "viem";

/**
 * A registration that has been reserved (step 1) but not completed (step 2). Kept in
 * localStorage so closing the tab does not lose it. The salt is not a secret worth stealing:
 * the reservation is bound to the wallet that made it, so nobody else can use it.
 */
export interface Pending {
  salt: Hex;
  years: string;
  /** Chain time (seconds) when the reservation was mined. */
  committedAt: number;
}

const PREFIX = "bdns:commit:";
const key = (account: Address, label: string) => `${PREFIX}${account.toLowerCase()}:${label}`;

export function loadPending(account: Address, label: string): Pending | undefined {
  try {
    const raw = localStorage.getItem(key(account, label));
    if (!raw) return undefined;
    const p = JSON.parse(raw) as Partial<Pending>;
    if (typeof p.salt !== "string" || typeof p.years !== "string") return undefined;
    return { salt: p.salt as Hex, years: p.years, committedAt: Number(p.committedAt ?? 0) };
  } catch {
    return undefined;
  }
}

export function savePending(account: Address, label: string, pending: Pending): void {
  localStorage.setItem(key(account, label), JSON.stringify(pending));
}

export function removePending(account: Address, label: string): void {
  localStorage.removeItem(key(account, label));
}

/** Labels this wallet has reserved but not yet registered, in this browser. */
export function listPending(account: Address): string[] {
  const prefix = `${PREFIX}${account.toLowerCase()}:`;
  const out: string[] = [];
  for (let i = 0; i < localStorage.length; i++) {
    const k = localStorage.key(i);
    if (k?.startsWith(prefix)) out.push(k.slice(prefix.length));
  }
  return out.sort();
}
