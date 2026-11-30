import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import type { EIP1193Provider } from "viem";
import { App } from "./App";
import { makeClient } from "./lib/chain";
import { loadConfig } from "./lib/config";
import "./styles.css";

declare global {
  interface Window {
    ethereum?: EIP1193Provider;
  }
}

const root = createRoot(document.getElementById("root") as HTMLElement);

loadConfig()
  .then((config) =>
    root.render(
      <StrictMode>
        <App config={config} client={makeClient(config)} provider={window.ethereum} />
      </StrictMode>,
    ),
  )
  .catch((e: unknown) =>
    root.render(
      <main className="grid">
        <section className="panel">
          <h2>Configuration error</h2>
          <p className="error">{e instanceof Error ? e.message : String(e)}</p>
        </section>
      </main>,
    ),
  );
