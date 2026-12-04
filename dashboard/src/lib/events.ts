import type { Hex } from "viem";
import { decodeRRset, fmtEth, fmtTime, shortHex } from "./domain";

/** Minimal shape of a decoded viem log; kept structural so tests need no RPC. */
export interface DecodedLog {
  eventName: string;
  args: Record<string, unknown>;
  blockNumber: bigint | null;
  logIndex: number | null;
  transactionHash: Hex | null;
}

export interface EventRow {
  key: string;
  block: string;
  event: string;
  name: string;
  detail: string;
}

const RR_NAMES: Record<number, string> = { 1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 43: "DS" };

/**
 * NameRegistered and SubnameSet carry the plaintext name; every other event has only the
 * indexed node. Learn node -> name from those so later events can be labelled.
 */
export function learnNames(logs: DecodedLog[], names: Map<string, string>): void {
  for (const l of logs) {
    if ((l.eventName === "NameRegistered" || l.eventName === "SubnameSet") && typeof l.args.name === "string") {
      names.set(String(l.args.node).toLowerCase(), l.args.name);
    }
  }
}

function label(args: Record<string, unknown>, names: Map<string, string>): string {
  if (typeof args.name === "string") return args.name;
  if (typeof args.label === "string") return args.label;
  const node = args.node ?? (typeof args.tokenId === "bigint" ? `0x${args.tokenId.toString(16).padStart(64, "0")}` : undefined);
  if (typeof node === "string") return names.get(node.toLowerCase()) ?? shortHex(node);
  return "";
}

function detail(l: DecodedLog): string {
  const a = l.args;
  switch (l.eventName) {
    case "NameRegistered":
      return `owner ${shortHex(String(a.owner), 4)} until ${fmtTime(a.expiresAt as bigint)} (generation ${String(a.generation)})`;
    case "NamePurchased":
      return `rent ${fmtEth(a.rent as bigint)}, premium ${fmtEth(a.premium as bigint)}`;
    case "NameRenewed":
      return `until ${fmtTime(a.expiresAt as bigint)}`;
    case "NameRenewalPaid":
      return `${fmtEth(a.rent as bigint)} by ${shortHex(String(a.payer), 4)}`;
    case "NameReclaimed":
      return `lapsed; previous owner ${shortHex(String(a.previousOwner), 4)}`;
    case "SubnameSet":
      return `owner ${shortHex(String(a.owner), 4)}`;
    case "NameRemoved":
      return "removed";
    case "RRsetChanged": {
      const t = Number(a.rrtype);
      const values = decodeRRset(t, a.rdata as Hex);
      return `${RR_NAMES[t] ?? `TYPE${t}`} = ${values.length ? values.join(", ") : "(deleted)"}`;
    }
    case "Transfer":
      return `${shortHex(String(a.from), 4)} → ${shortHex(String(a.to), 4)}`;
    case "Committed":
      return `by ${shortHex(String(a.by), 4)} (${shortHex(String(a.commitment))})`;
    case "PricesChanged":
      return `per year: ${(a.pricePerYear as bigint[]).map(fmtEth).join(" / ")}`;
    case "RegistrarPaused":
      return `until ${fmtTime(a.until as bigint)}`;
    case "Withdrawn":
      return `${fmtEth(a.amount as bigint)} to ${shortHex(String(a.to), 4)}`;
    case "RegistrarChanged":
      return `${shortHex(String(a.registrar), 4)}`;
    case "OwnershipTransferred":
      return `${shortHex(String(a.previousOwner), 4)} → ${shortHex(String(a.newOwner), 4)}`;
    default:
      return "";
  }
}

export function toRows(logs: DecodedLog[], names: Map<string, string>): EventRow[] {
  return logs.map((l) => ({
    key: `${l.transactionHash ?? "?"}:${l.logIndex ?? "?"}`,
    block: l.blockNumber === null ? "pending" : l.blockNumber.toString(),
    event: l.eventName,
    name: label(l.args, names),
    detail: detail(l),
  }));
}

/** Oldest-first merge of logs from several contracts. */
export function byPosition(a: DecodedLog, b: DecodedLog): number {
  const ba = a.blockNumber ?? 0n;
  const bb = b.blockNumber ?? 0n;
  if (ba !== bb) return ba < bb ? -1 : 1;
  return (a.logIndex ?? 0) - (b.logIndex ?? 0);
}

/** [from, to] split into inclusive ranges of at most `step` blocks (G-24: public RPCs cap
 *  eth_getLogs ranges, so a dashboard cannot ask for the whole history in one call). */
export function blockRanges(from: bigint, to: bigint, step = 2000n): [bigint, bigint][] {
  const out: [bigint, bigint][] = [];
  for (let s = from; s <= to; s += step) out.push([s, s + step - 1n < to ? s + step - 1n : to]);
  return out;
}
