import { encodeAbiParameters, formatEther, keccak256, toBytes, type Address, type Hex } from "viem";

export const MAX_NAME_LENGTH = 253;
export const MAX_LABEL_LENGTH = 63;
export const MIN_SALE_LABEL_LENGTH = 3; // BdnsRegistrar.MIN_LABEL_LENGTH
export const MAX_DEPTH = 4; // BdnsRegistry.MAX_DEPTH (2LD = 1)
export const YEAR = 365n * 24n * 3600n;

/** Mirror of BdnsRegistry._validateLabel: 1-63 of a-z 0-9 '-', no leading/trailing hyphen,
 *  and "--" at positions 3-4 only in IDNA A-labels ("xn--"). */
export function isLabel(label: string): boolean {
  const len = label.length;
  if (len === 0 || len > MAX_LABEL_LENGTH) return false;
  if (!/^[a-z0-9-]+$/.test(label)) return false;
  if (label.startsWith("-") || label.endsWith("-")) return false;
  if (len >= 4 && label[2] === "-" && label[3] === "-" && !label.startsWith("xn")) return false;
  return true;
}

/** A canonical name under `zone`: valid labels, at most MAX_DEPTH labels below the zone. */
export function isCanonicalName(name: string, zone: string): boolean {
  if (name.length > MAX_NAME_LENGTH || !name.endsWith(`.${zone}`)) return false;
  const labels = name.slice(0, -zone.length - 1).split(".");
  return labels.length >= 1 && labels.length <= MAX_DEPTH && labels.every(isLabel);
}

/** "Example" -> "example.bdns"; "www.example.bdns." -> "www.example.bdns". */
export function normaliseName(input: string, zone: string): string {
  const n = input.trim().toLowerCase().replace(/\.$/, "");
  return n.endsWith(`.${zone}`) ? n : `${n}.${zone}`;
}

/** node = keccak256(bytes(name)), as in BdnsRegistry. */
export function nodeOf(name: string): Hex {
  return keccak256(toBytes(name));
}

/** Same encoding as BdnsRegistrar.makeCommitment. */
export function computeCommitment(label: string, registrant: Address, salt: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "bytes32" }],
      [keccak256(toBytes(label)), registrant, salt],
    ),
  );
}

export function randomSalt(): Hex {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return toHex(b);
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

export type NameStatus = "active" | "grace" | "lapsed" | "unregistered";

/** From the registry's own views: isLive (resolves) and controllable (owner can manage). */
export function nameStatus(exists: boolean, live: boolean, controllable: boolean): NameStatus {
  if (!exists) return "unregistered";
  if (live) return "active";
  return controllable ? "grace" : "lapsed";
}

/* ---------------------------------------------------------------- RRsets */

export const RR_TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 } as const;
export type RRType = keyof typeof RR_TYPES;

function toHex(b: Uint8Array): Hex {
  return `0x${Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("")}`;
}

function fromHex(h: Hex): Uint8Array {
  const s = h.slice(2);
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function ipv4(text: string): Uint8Array {
  const parts = text.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    throw new Error(`not an IPv4 address: ${text}`);
  }
  return Uint8Array.from(parts.map(Number));
}

function ipv6(text: string): Uint8Array {
  const halves = text.split("::");
  if (halves.length > 2) throw new Error(`not an IPv6 address: ${text}`);
  const parse = (s: string) => (s ? s.split(":") : []);
  const head = parse(halves[0] ?? "");
  const tail = halves.length === 2 ? parse(halves[1] ?? "") : [];
  const fill = 8 - head.length - tail.length;
  if ((halves.length === 1 && fill !== 0) || fill < 0) throw new Error(`not an IPv6 address: ${text}`);
  const groups = [...head, ...Array<string>(halves.length === 2 ? fill : 0).fill("0"), ...tail];
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) throw new Error(`not an IPv6 address: ${text}`);
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    const v = parseInt(g, 16);
    out[2 * i] = v >> 8;
    out[2 * i + 1] = v & 0xff;
  });
  return out;
}

function wireName(name: string): Uint8Array {
  const labels = name.replace(/\.$/, "").split(".").filter(Boolean);
  const bytes: number[] = [];
  for (const l of labels) {
    const b = new TextEncoder().encode(l);
    if (b.length === 0 || b.length > 63) throw new Error(`bad label in ${name}`);
    bytes.push(b.length, ...b);
  }
  bytes.push(0);
  return Uint8Array.from(bytes);
}

function readName(b: Uint8Array, off: number): [string, number] {
  const labels: string[] = [];
  while (off < b.length) {
    const n = b[off] as number;
    if (n === 0) return [`${labels.join(".")}.`, off + 1];
    labels.push(new TextDecoder().decode(b.slice(off + 1, off + 1 + n)));
    off += 1 + n;
  }
  throw new Error("truncated name");
}

/** One record in presentation form -> RDATA. */
export function encodeRdata(type: RRType, text: string): Uint8Array {
  switch (type) {
    case "A":
      return ipv4(text);
    case "AAAA":
      return ipv6(text);
    case "CNAME":
    case "NS":
      return wireName(text);
    case "MX": {
      const [pref, host] = text.trim().split(/\s+/);
      const p = Number(pref);
      if (!host || !Number.isInteger(p) || p < 0 || p > 65535) throw new Error(`MX needs "pref host": ${text}`);
      return Uint8Array.from([p >> 8, p & 0xff, ...wireName(host)]);
    }
    case "TXT": {
      const raw = new TextEncoder().encode(text);
      const out: number[] = [];
      for (let i = 0; i < raw.length || i === 0; i += 255) {
        const chunk = raw.slice(i, i + 255);
        out.push(chunk.length, ...chunk);
        if (raw.length === 0) break;
      }
      return Uint8Array.from(out);
    }
  }
}

/** Records -> the contract's RRset encoding (uint16 length + RDATA, repeated). */
export function encodeRRset(type: RRType, records: string[]): Hex {
  const parts = records.filter((r) => r.trim() !== "").map((r) => encodeRdata(type, r.trim()));
  const out: number[] = [];
  for (const p of parts) out.push(p.length >> 8, p.length & 0xff, ...p);
  if (out.length > 512) throw new Error("RRset larger than 512 bytes");
  return toHex(Uint8Array.from(out));
}

/** The contract's RRset encoding -> records in presentation form (hex for unknown data). */
export function decodeRRset(type: number, encoded: Hex): string[] {
  const b = fromHex(encoded);
  const out: string[] = [];
  let i = 0;
  while (i + 2 <= b.length) {
    const n = ((b[i] as number) << 8) | (b[i + 1] as number);
    const rd = b.slice(i + 2, i + 2 + n);
    i += 2 + n;
    try {
      if (type === RR_TYPES.A && rd.length === 4) out.push(Array.from(rd).join("."));
      else if (type === RR_TYPES.AAAA && rd.length === 16) {
        const g = Array.from({ length: 8 }, (_, k) => (((rd[2 * k] as number) << 8) | (rd[2 * k + 1] as number)).toString(16));
        out.push(g.join(":").replace(/(^|:)0(:0)+(:|$)/, "::"));
      } else if (type === RR_TYPES.CNAME || type === RR_TYPES.NS) out.push(readName(rd, 0)[0]);
      else if (type === RR_TYPES.MX) out.push(`${((rd[0] as number) << 8) | (rd[1] as number)} ${readName(rd, 2)[0]}`);
      else if (type === RR_TYPES.TXT) {
        const strings: string[] = [];
        for (let k = 0; k < rd.length; ) {
          const len = rd[k] as number;
          strings.push(new TextDecoder().decode(rd.slice(k + 1, k + 1 + len)));
          k += 1 + len;
        }
        out.push(strings.join(""));
      } else out.push(toHex(rd));
    } catch {
      out.push(toHex(rd));
    }
  }
  return out;
}
