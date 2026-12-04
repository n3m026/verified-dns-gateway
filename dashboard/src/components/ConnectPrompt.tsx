import type { WalletApi } from "../lib/wallet";

/** Shown wherever an action needs a wallet: says why, and offers the one next step. */
export function ConnectPrompt(props: { wallet: WalletApi; action: string }) {
  const { wallet, action } = props;
  if (wallet.account) return null;
  if (!wallet.available) {
    return (
      <div className="callout callout-info">
        <p>
          <strong>No browser wallet found.</strong> You can look names up, but to {action} you need a
          wallet such as MetaMask installed in this browser.
        </p>
      </div>
    );
  }
  return (
    <div className="callout callout-info">
      <p>
        <strong>Connect your wallet to {action}.</strong> Nothing is sent until you approve it in your
        wallet.
      </p>
      <button type="button" className="btn btn-primary" onClick={wallet.connect}>
        Connect wallet
      </button>
      {wallet.connectError && (
        <p className="field-error" role="alert">
          {wallet.connectError}
        </p>
      )}
    </div>
  );
}
