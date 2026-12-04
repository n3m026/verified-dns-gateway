import { useState } from "react";
import type { EIP1193Provider, PublicClient } from "viem";
import { EventLog } from "./components/EventLog";
import { HealthPanel } from "./components/HealthPanel";
import { LookupPanel } from "./components/LookupPanel";
import { ManagePanel } from "./components/ManagePanel";
import { RegisterPanel } from "./components/RegisterPanel";
import { TabPanel, Tabs, type TabDef } from "./components/Tabs";
import { useBlockNumber } from "./lib/chain";
import type { DashboardConfig } from "./lib/config";
import { shortHex } from "./lib/domain";
import { useWallet, type WalletApi } from "./lib/wallet";

type TabId = "lookup" | "register" | "manage" | "activity" | "status";

const TABS: TabDef<TabId>[] = [
  { id: "lookup", label: "Look up" },
  { id: "register", label: "Register" },
  { id: "manage", label: "Manage" },
  { id: "activity", label: "Activity" },
  { id: "status", label: "Status" },
];

function WalletBadge({ wallet }: { wallet: WalletApi }) {
  if (!wallet.available) {
    return (
      <span className="chip" title="No browser wallet found. You can still look names up.">
        Read-only
      </span>
    );
  }
  if (!wallet.account) {
    return (
      <button type="button" className="btn btn-primary" onClick={wallet.connect}>
        Connect wallet
      </button>
    );
  }
  return (
    <span className="chip chip-ok" title={wallet.account}>
      <span aria-hidden="true">●</span> Wallet {shortHex(wallet.account, 4)}
    </span>
  );
}

/** One place for transaction progress, announced to screen readers as it changes. */
function TxBanner({ wallet }: { wallet: WalletApi }) {
  const tx = wallet.tx;
  let cls = "";
  let text = "";
  if (tx.phase === "wallet") {
    cls = "banner-info";
    text = `${tx.label}: confirm it in your wallet…`;
  } else if (tx.phase === "pending") {
    cls = "banner-info";
    text = `${tx.label}: sent, waiting for it to be confirmed…`;
  } else if (tx.phase === "success") {
    cls = "banner-ok";
    text = `Done: ${tx.label} (confirmed in block ${tx.block}).`;
  } else if (tx.phase === "error") {
    cls = "banner-bad";
    text = `${tx.label} did not go through. ${tx.message}`;
  }
  return (
    <div className="banner-slot" role="status" aria-live="polite">
      {tx.phase !== "idle" && (
        <div className={`banner ${cls}`}>
          <p>{text}</p>
          {(tx.phase === "success" || tx.phase === "error") && (
            <button type="button" className="btn btn-quiet" onClick={wallet.clearTx}>
              Dismiss
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export function App(props: { config: DashboardConfig; client: PublicClient; provider?: EIP1193Provider }) {
  const { config, client, provider } = props;
  const block = useBlockNumber(client);
  const wallet = useWallet(client, config, provider);
  const [tab, setTab] = useState<TabId>("lookup");
  const [registerLabel, setRegisterLabel] = useState("");
  const [manageName, setManageName] = useState("");
  const [manageHanded, setManageHanded] = useState<string>();

  /** Switching section clears a finished message, so it does not follow the user around. */
  const openTab = (next: TabId) => {
    if (wallet.tx.phase === "success" || wallet.tx.phase === "error") wallet.clearTx();
    setTab(next);
  };
  const goRegister = (label: string) => {
    setRegisterLabel(label);
    openTab("register");
  };
  const goManage = (name: string) => {
    setManageName(name);
    setManageHanded(name);
    openTab("manage");
  };

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to main content
      </a>
      <header className="site-header">
        <div className="site-header-inner">
          <div>
            <h1>
              .{config.zone} names
            </h1>
            <p className="tagline">Register and manage names that live on the blockchain and work as DNS.</p>
          </div>
          <div className="header-status">
            <span className="chip" title={`RPC ${config.rpcUrl}`}>
              Chain {config.chainId} · block {block?.toString() ?? "…"}
            </span>
            <WalletBadge wallet={wallet} />
          </div>
        </div>
        {wallet.wrongChain !== undefined && (
          <p className="header-warning" role="alert">
            Your wallet is on chain {wallet.wrongChain}. Switch it to chain {config.chainId} to send transactions.
          </p>
        )}
        <nav className="site-nav" aria-label="Main">
          <Tabs tabs={TABS} active={tab} onChange={openTab} />
        </nav>
      </header>

      <main id="main" tabIndex={-1}>
        <TxBanner wallet={wallet} />
        <TabPanel id="lookup" active={tab === "lookup"}>
          <LookupPanel client={client} config={config} block={block} onRegister={goRegister} onManage={goManage} />
        </TabPanel>
        <TabPanel id="register" active={tab === "register"}>
          <RegisterPanel
            client={client}
            config={config}
            wallet={wallet}
            block={block}
            label={registerLabel}
            onLabelChange={setRegisterLabel}
            onManage={goManage}
          />
        </TabPanel>
        <TabPanel id="manage" active={tab === "manage"}>
          <ManagePanel
            client={client}
            config={config}
            wallet={wallet}
            block={block}
            input={manageName}
            onInputChange={(v) => {
              setManageName(v);
              setManageHanded(undefined);
            }}
            handed={manageHanded}
          />
        </TabPanel>
        <TabPanel id="activity" active={tab === "activity"}>
          <EventLog client={client} config={config} block={block} />
        </TabPanel>
        <TabPanel id="status" active={tab === "status"}>
          <HealthPanel client={client} config={config} block={block} />
        </TabPanel>
      </main>

      <footer className="site-footer">
        <p>
          This site holds no keys and has no server of its own. Every change is signed in your own wallet
          and checked before it is sent.
        </p>
      </footer>
    </>
  );
}
