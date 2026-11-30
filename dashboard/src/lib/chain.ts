import { useEffect, useState } from "react";
import { createPublicClient, defineChain, http, type PublicClient } from "viem";
import type { DashboardConfig } from "./config";

export function chainFor(config: DashboardConfig) {
  return defineChain({
    id: config.chainId,
    name: config.chainId === 31337 ? "Anvil (local)" : `chain ${config.chainId}`,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [config.rpcUrl] } },
  });
}

export function makeClient(config: DashboardConfig): PublicClient {
  return createPublicClient({ chain: chainFor(config), transport: http(config.rpcUrl) });
}

/** Latest block number, polled. Every panel refreshes when it changes. */
export function useBlockNumber(client: PublicClient, pollingInterval = 2000): bigint | undefined {
  const [block, setBlock] = useState<bigint>();
  useEffect(
    () =>
      client.watchBlockNumber({
        emitOnBegin: true,
        pollingInterval,
        onBlockNumber: setBlock,
        onError: () => undefined, // RPC hiccups: keep last known block; the header shows staleness
      }),
    [client, pollingInterval],
  );
  return block;
}

export function errorText(e: unknown): string {
  if (typeof e === "object" && e !== null) {
    const any = e as { shortMessage?: string; message?: string };
    return any.shortMessage ?? any.message ?? String(e);
  }
  return String(e);
}
