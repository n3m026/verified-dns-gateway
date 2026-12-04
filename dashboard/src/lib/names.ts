import type { Address, Hex, PublicClient } from "viem";
import { registryAbi } from "../abi";
import type { DashboardConfig } from "./config";
import { decodeRRset, nameStatus, nodeOf, RR_TYPES, type NameStatus } from "./domain";

export interface NameInfo {
  name: string;
  node: Hex;
  status: NameStatus;
  /** Set only while the name is controllable (active or in its grace period). */
  owner?: Address;
  /** Expiry of the second-level name; subnames share it. */
  expiresAt: bigint;
  depth: number;
  /** The second-level name this name lives under ("example.bdns"). */
  top: string;
  /** Record type → values, for the types the dashboard can show; only non-empty sets. */
  records: [string, string[]][];
}

/** Everything the lookup and manage views show about one name, read from the registry. */
export async function fetchName(client: PublicClient, config: DashboardConfig, name: string): Promise<NameInfo> {
  const reg = { address: config.registry, abi: registryAbi } as const;
  const node = nodeOf(name);
  const types = Object.entries(RR_TYPES);
  const [rec, isLive, controllable] = await Promise.all([
    client.readContract({ ...reg, functionName: "nameRecord", args: [node] }),
    client.readContract({ ...reg, functionName: "isLive", args: [node] }),
    client.readContract({ ...reg, functionName: "controllable", args: [node] }),
  ]);
  // ownerOf reverts for lapsed or orphaned names: that is the answer, not an error
  const owner = controllable
    ? await client.readContract({ ...reg, functionName: "ownerOf", args: [BigInt(node)] })
    : undefined;
  const zoneLabels = config.zone.split(".").length;
  const top = name.split(".").slice(-(zoneLabels + 1)).join(".");
  const topRec =
    rec.depth > 1 ? await client.readContract({ ...reg, functionName: "nameRecord", args: [nodeOf(top)] }) : rec;
  const sets = isLive
    ? await Promise.all(types.map(([, t]) => client.readContract({ ...reg, functionName: "rrset", args: [node, t] })))
    : [];
  const records = types
    .map(([type, t], i): [string, string[]] => [type, sets[i] ? decodeRRset(t, sets[i]) : []])
    .filter(([, v]) => v.length > 0);
  return {
    name,
    node,
    owner,
    top,
    depth: rec.depth,
    expiresAt: topRec.expiresAt,
    records,
    status: nameStatus(rec.depth !== 0, isLive, controllable),
  };
}

export const STATUS_TEXT: Record<NameStatus, { label: string; help: string }> = {
  active: { label: "Active", help: "This name is registered and resolves." },
  grace: {
    label: "Expired (grace period)",
    help: "This name has expired and no longer resolves. Its owner can still renew it for 7 days.",
  },
  lapsed: { label: "Lapsed", help: "This name expired and was not renewed. Anyone can register it again." },
  unregistered: { label: "Not registered", help: "Nobody owns this name." },
};
