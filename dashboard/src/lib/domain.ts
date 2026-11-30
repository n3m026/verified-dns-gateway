import { encodeAbiParameters, formatEther, keccak256, toBytes, type Address, type Hex } from "viem";

export const MAX_NAME_LENGTH = 253;

/** Mirror of SecureDNSRegistry._validateName (canonical lowercase LDH, simplified). */
export function isCanonicalName(name: string): boolean {
  const len = name.length;
  if (len === 0 || len > MAX_NAME_LENGTH) return false;
  const first = name[0];
  const last = name[len - 1];
  if (first === "." || last === "." || first === "-" || last === "-") return false;
  for (let i = 0; i < len; i++) {
    const c = name[i] as string;
    const prev = name[i - 1];
    const next = name[i + 1];
    const ok =
      (c >= "a" && c <= "z") ||
      (c >= "0" && c <= "9") ||
      (c === "-" && prev !== "." && next !== ".") ||
      (c === "." && prev !== ".");
    if (!ok) return false;
  }
  return true;
}

export function nameHash(name: string): Hex {
  return keccak256(toBytes(name));
}

/** Same encoding as SecureDNSRegistry.makeCommitment. */
export function computeCommitment(name: string, registrant: Address, salt: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "bytes32" }],
      [nameHash(name), registrant, salt],
    ),
  );
}

export function randomSalt(): Hex {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

export function fmtEth(wei: bigint): string {
  return `${formatEther(wei)} ETH`;
}

export function fmtTime(unixSeconds: bigint | number): string {
  const n = Number(unixSeconds);
  if (n === 0) return "-";
  return new Date(n * 1000).toISOString().replace(".000Z", "Z");
}

export function shortHex(h: string, keep = 6): string {
  return h.length <= 2 + keep * 2 ? h : `${h.slice(0, 2 + keep)}…${h.slice(-keep)}`;
}

export type DomainStatus = "active" | "expired" | "unregistered";

export function domainStatus(owner: Address, expiresAt: bigint, chainNow: bigint): DomainStatus {
  if (/^0x0{40}$/i.test(owner)) return "unregistered";
  return chainNow <= expiresAt ? "active" : "expired";
}
