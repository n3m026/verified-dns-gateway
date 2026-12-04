import { isAddress, type Address } from "viem";

export interface DashboardConfig {
  rpcUrl: string;
  chainId: number;
  registry: Address;
  registrar: Address;
  /** Resolver-side setting (the contract has no notion of a TLD); shown for context. */
  zone: string;
  deployBlock: bigint;
}

/** Validate the untrusted /config.json document. Throws with a readable message. */
export function parseConfig(raw: unknown): DashboardConfig {
  if (typeof raw !== "object" || raw === null) throw new Error("config.json must be an object");
  const c = raw as Record<string, unknown>;

  const rpcUrl = c.rpcUrl;
  if (typeof rpcUrl !== "string") throw new Error("rpcUrl must be a string");
  let url: URL;
  try {
    url = new URL(rpcUrl);
  } catch {
    throw new Error("rpcUrl is not a valid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("rpcUrl must be http(s)");
  }

  const chainId = c.chainId;
  if (typeof chainId !== "number" || !Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error("chainId must be a positive integer");
  }

  const registry = c.registry;
  if (typeof registry !== "string" || !isAddress(registry)) {
    throw new Error("registry must be a 0x address");
  }

  const registrar = c.registrar;
  if (typeof registrar !== "string" || !isAddress(registrar)) {
    throw new Error("registrar must be a 0x address");
  }

  const zone = c.zone ?? "bdns";
  if (typeof zone !== "string" || !/^[a-z0-9-]+$/.test(zone)) throw new Error("zone must be a label");

  const deployBlock = c.deployBlock ?? 0;
  if (typeof deployBlock !== "number" || !Number.isSafeInteger(deployBlock) || deployBlock < 0) {
    throw new Error("deployBlock must be a non-negative integer");
  }

  return { rpcUrl, chainId, registry, registrar, zone, deployBlock: BigInt(deployBlock) };
}

export async function loadConfig(fetchImpl: typeof fetch = fetch): Promise<DashboardConfig> {
  const res = await fetchImpl("/config.json", { cache: "no-store" });
  if (!res.ok) throw new Error(`config.json: HTTP ${res.status}`);
  return parseConfig(await res.json());
}
