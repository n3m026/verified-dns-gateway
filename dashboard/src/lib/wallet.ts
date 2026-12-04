import { useCallback, useMemo, useState } from "react";
import {
  createWalletClient,
  custom,
  type Address,
  type EIP1193Provider,
  type PublicClient,
  type WalletClient,
} from "viem";
import { chainFor } from "./chain";
import type { DashboardConfig } from "./config";
import { friendlyError } from "./errors";

/** Progress of the most recent transaction, shown in one place for the whole app. */
export type TxState =
  | { phase: "idle" }
  | { phase: "wallet" | "pending"; label: string }
  | { phase: "success"; label: string; block: bigint }
  | { phase: "error"; label: string; message: string };

export interface WalletApi {
  /** A browser wallet exists (the app is otherwise read-only). */
  available: boolean;
  account?: Address;
  /** Set when the wallet is on a different chain than the app. */
  wrongChain?: number;
  connectError?: string;
  connect: () => Promise<void>;
  tx: TxState;
  clearTx: () => void;
  busy: boolean;
  /** Simulate, ask the wallet to sign, and wait for the receipt. Resolves to success. */
  run: (label: string, call: Record<string, unknown>) => Promise<boolean>;
}

/**
 * The user's own wallet. No keys are ever held here. Every write is simulated first, so a
 * call that would fail is stopped with the contract's reason before anything is signed or
 * any gas is spent.
 */
export function useWallet(client: PublicClient, config: DashboardConfig, provider?: EIP1193Provider): WalletApi {
  const [wallet, setWallet] = useState<WalletClient>();
  const [account, setAccount] = useState<Address>();
  const [wrongChain, setWrongChain] = useState<number>();
  const [connectError, setConnectError] = useState<string>();
  const [tx, setTx] = useState<TxState>({ phase: "idle" });
  const chain = useMemo(() => chainFor(config), [config]);

  const connect = useCallback(async () => {
    if (!provider) return;
    try {
      const w = createWalletClient({ chain, transport: custom(provider) });
      const [addr] = await w.requestAddresses();
      let id = await w.getChainId();
      if (id !== config.chainId) {
        await w.switchChain({ id: config.chainId }).catch(() => undefined);
        id = await w.getChainId();
      }
      setWallet(w);
      setAccount(addr);
      setWrongChain(id === config.chainId ? undefined : id);
      setConnectError(undefined);
    } catch (e) {
      setConnectError(friendlyError(e));
    }
  }, [provider, chain, config.chainId]);

  const run = useCallback(
    async (label: string, call: Record<string, unknown>) => {
      if (!wallet || !account) {
        setTx({ phase: "error", label, message: "Connect your wallet first." });
        return false;
      }
      setTx({ phase: "wallet", label });
      try {
        const { request } = await client.simulateContract({ ...call, account, chain } as never);
        const hash = await wallet.writeContract(request as never);
        setTx({ phase: "pending", label });
        const receipt = await client.waitForTransactionReceipt({ hash });
        if (receipt.status !== "success") {
          setTx({ phase: "error", label, message: "The transaction was mined but failed." });
          return false;
        }
        setTx({ phase: "success", label, block: receipt.blockNumber });
        return true;
      } catch (e) {
        setTx({ phase: "error", label, message: friendlyError(e) });
        return false;
      }
    },
    [wallet, account, client, chain],
  );

  const clearTx = useCallback(() => setTx({ phase: "idle" }), []);

  return {
    available: provider !== undefined,
    account,
    wrongChain,
    connectError,
    connect,
    tx,
    clearTx,
    busy: tx.phase === "wallet" || tx.phase === "pending",
    run,
  };
}
