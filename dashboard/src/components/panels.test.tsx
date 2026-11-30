import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import type { PublicClient } from "viem";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { DashboardConfig } from "../lib/config";
import { nameHash } from "../lib/domain";
import { EventLog } from "./EventLog";
import { HealthPanel } from "./HealthPanel";
import { LookupPanel } from "./LookupPanel";
import { WalletPanel } from "./WalletPanel";

afterEach(cleanup);

const config: DashboardConfig = {
  rpcUrl: "http://127.0.0.1:8545",
  chainId: 31337,
  registry: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  zone: "bdns",
  deployBlock: 0n,
};
const ALICE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const ETH = 10n ** 18n;

/** Fake chain: only the methods the panels call. */
function fakeClient(over: Partial<Record<string, unknown>> = {}) {
  const views: Record<string, unknown> = {
    totalActiveDeposits: ETH / 100n,
    forfeitedWei: ETH / 100n,
    registrationDeposit: ETH / 100n,
    paused: false,
    owner: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    getDomain: { owner: ALICE, expiresAt: 1_700_000_000n, deposit: ETH / 100n, record: "192.0.2.10" },
    ...over,
  };
  return {
    getBalance: vi.fn(async () => (over.balance as bigint | undefined) ?? ETH / 50n),
    readContract: vi.fn(async ({ functionName }: { functionName: string }) => views[functionName]),
    getBlock: vi.fn(async () => ({ timestamp: (over.now as bigint | undefined) ?? 1_600_000_000n })),
    getContractEvents: vi.fn(async () => over.logs ?? []),
    watchBlockNumber: vi.fn(({ onBlockNumber }: { onBlockNumber: (b: bigint) => void }) => {
      onBlockNumber(5n);
      return () => undefined;
    }),
  } as unknown as PublicClient;
}

describe("HealthPanel", () => {
  it("shows live accounting and solvency", async () => {
    render(<HealthPanel client={fakeClient()} config={config} block={1n} />);
    expect(await screen.findByText("0.02 ETH")).toBeTruthy(); // balance
    expect(screen.getAllByText("0.01 ETH")).toHaveLength(3); // active, forfeited, deposit
    expect(screen.getByText("balance ≥ active + forfeited")).toBeTruthy();
    expect(screen.getByText("running")).toBeTruthy();
  });

  it("flags insolvency and pause instead of hiding them", async () => {
    render(<HealthPanel client={fakeClient({ balance: 1n, paused: true })} config={config} block={1n} />);
    expect(await screen.findByText("INSOLVENT")).toBeTruthy();
    expect(screen.getByText("PAUSED")).toBeTruthy();
  });

  it("shows RPC errors", async () => {
    const client = fakeClient();
    (client.getBalance as ReturnType<typeof vi.fn>).mockRejectedValueOnce(new Error("connection refused"));
    render(<HealthPanel client={client} config={config} block={1n} />);
    expect((await screen.findByRole("alert")).textContent).toContain("connection refused");
  });
});

describe("LookupPanel", () => {
  const lookup = async (client: PublicClient, name: string) => {
    render(<LookupPanel client={client} config={config} block={1n} />);
    fireEvent.change(screen.getByLabelText("name"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "look up" }));
  };

  it("shows owner, record, expiry and active status", async () => {
    const client = fakeClient({ now: 1_600_000_000n });
    await lookup(client, "Example.BDNS");
    expect(await screen.findByText("active")).toBeTruthy();
    expect(screen.getByText("example.bdns")).toBeTruthy(); // normalised
    expect(screen.getByText(ALICE)).toBeTruthy();
    expect(screen.getByText("192.0.2.10")).toBeTruthy();
    expect(screen.getByText("2023-11-14T22:13:20Z")).toBeTruthy();
    expect(client.readContract).toHaveBeenCalledWith(
      expect.objectContaining({ functionName: "getDomain", args: [nameHash("example.bdns")] }),
    );
  });

  it("marks expired domains using chain time", async () => {
    await lookup(fakeClient({ now: 1_700_000_001n }), "example.bdns");
    expect(await screen.findByText("expired")).toBeTruthy();
  });

  it("rejects non-canonical input without calling the chain", async () => {
    const client = fakeClient();
    await lookup(client, "bad name");
    expect((await screen.findByRole("alert")).textContent).toContain("canonical");
    expect(client.readContract).not.toHaveBeenCalled();
  });

  it("renders a hostile record as text, not HTML", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    await lookup(
      fakeClient({ getDomain: { owner: ALICE, expiresAt: 2_000_000_000n, deposit: 1n, record: hostile } }),
      "example.bdns",
    );
    expect(await screen.findByText(hostile)).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("EventLog", () => {
  it("decodes events and labels hash-only ones by name", async () => {
    const h = nameHash("example.bdns");
    const logs = [
      { eventName: "DomainRegistered", args: { nameHash: h, name: "example.bdns", owner: ALICE, record: "192.0.2.10", expiresAt: 1n, deposit: 1n }, blockNumber: 2n, logIndex: 0, transactionHash: "0x01" },
      { eventName: "DomainExpired", args: { nameHash: h, lastOwner: ALICE, forfeited: 1n }, blockNumber: 3n, logIndex: 0, transactionHash: "0x02" },
    ];
    render(<EventLog client={fakeClient({ logs })} config={config} block={3n} />);
    expect(await screen.findByText("DomainExpired")).toBeTruthy();
    expect(screen.getAllByText("example.bdns")).toHaveLength(2);
  });
});

describe("read-only operation", () => {
  it("works fully without a wallet and holds no keys", async () => {
    render(<App config={config} client={fakeClient()} />);
    expect(await screen.findByText(/No EIP-1193 wallet detected/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "connect wallet" })).toBeNull();
    expect(await screen.findByText("0.02 ETH")).toBeTruthy();
    expect(screen.getByText(/block 5/)).toBeTruthy();
  });

  it("offers a connect button only when an EIP-1193 provider exists", () => {
    const provider = { request: vi.fn(), on: vi.fn(), removeListener: vi.fn() };
    render(<WalletPanel client={fakeClient()} config={config} provider={provider as never} />);
    expect(screen.getByRole("button", { name: "connect wallet" })).toBeTruthy();
    expect(provider.request).not.toHaveBeenCalled(); // never prompts until the user clicks
  });
});
