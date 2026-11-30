import type { EIP1193Provider, PublicClient } from "viem";
import { EventLog } from "./components/EventLog";
import { HealthPanel } from "./components/HealthPanel";
import { LookupPanel } from "./components/LookupPanel";
import { WalletPanel } from "./components/WalletPanel";
import { useBlockNumber } from "./lib/chain";
import type { DashboardConfig } from "./lib/config";

export function App(props: { config: DashboardConfig; client: PublicClient; provider?: EIP1193Provider }) {
  const { config, client, provider } = props;
  const block = useBlockNumber(client);
  return (
    <>
      <header>
        <h1>verified-dns-gateway</h1>
        <p className="mono muted">
          chain {config.chainId} · rpc {config.rpcUrl} · block {block?.toString() ?? "…"} · read-only unless you
          connect a wallet
        </p>
      </header>
      <main className="grid">
        <HealthPanel client={client} config={config} block={block} />
        <LookupPanel client={client} config={config} block={block} />
        <WalletPanel client={client} config={config} provider={provider} />
        <EventLog client={client} config={config} block={block} />
      </main>
    </>
  );
}
