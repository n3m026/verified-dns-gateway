import type { Hex } from "viem";
import { fmtEth, fmtTime, shortHex } from "./domain";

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

/**
 * Only DomainRegistered carries the plaintext name; every other domain event has just the
 * indexed nameHash. Learn hash -> name from registrations so later events can be labelled.
 */
export function learnNames(logs: DecodedLog[], names: Map<string, string>): void {
  for (const l of logs) {
    if (l.eventName === "DomainRegistered") {
      names.set(String(l.args.nameHash).toLowerCase(), String(l.args.name));
    }
  }
}

function label(args: Record<string, unknown>, names: Map<string, string>): string {
  if (typeof args.name === "string") return args.name;
  if (typeof args.nameHash === "string") {
    return names.get(args.nameHash.toLowerCase()) ?? shortHex(args.nameHash);
  }
  return "";
}

function detail(l: DecodedLog): string {
  const a = l.args;
  switch (l.eventName) {
    case "DomainRegistered":
      return `owner ${shortHex(String(a.owner), 4)} → ${a.record} until ${fmtTime(a.expiresAt as bigint)}, deposit ${fmtEth(a.deposit as bigint)}`;
    case "DomainUpdated":
      return `→ ${a.record} until ${fmtTime(a.expiresAt as bigint)}`;
    case "DomainTransferred":
      return `${shortHex(String(a.from), 4)} → ${shortHex(String(a.to), 4)}`;
    case "DomainReleased":
      return `refund ${fmtEth(a.refund as bigint)} to ${shortHex(String(a.owner), 4)}`;
    case "DomainExpired":
      return `forfeited ${fmtEth(a.forfeited as bigint)} from ${shortHex(String(a.lastOwner), 4)}`;
    case "Committed":
      return `by ${shortHex(String(a.by), 4)} (${shortHex(String(a.commitment))})`;
    case "DepositUpdated":
      return `deposit = ${fmtEth(a.newDeposit as bigint)}`;
    case "ForfeitedWithdrawn":
      return `${fmtEth(a.amount as bigint)} to ${shortHex(String(a.to), 4)}`;
    case "Paused":
    case "Unpaused":
      return `by ${shortHex(String(a.account), 4)}`;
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
