import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import type { PublicClient } from "viem";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import type { DashboardConfig } from "../lib/config";
import { encodeRRset, nodeOf } from "../lib/domain";
import { friendlyError } from "../lib/errors";
import { listPending, loadPending, removePending, savePending } from "../lib/pending";
import type { WalletApi } from "../lib/wallet";
import { EventLog } from "./EventLog";
import { HealthPanel } from "./HealthPanel";
import { LookupPanel } from "./LookupPanel";
import { ManagePanel } from "./ManagePanel";
import { RegisterPanel } from "./RegisterPanel";

afterEach(() => {
  cleanup();
  localStorage.clear();
});

const config: DashboardConfig = {
  rpcUrl: "http://127.0.0.1:8545",
  chainId: 31337,
  registry: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  registrar: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
  zone: "bdns",
  deployBlock: 0n,
};
const ALICE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const BOB = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const ADMIN = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
const ETH = 10n ** 18n;
const NOW = 1_600_000_000;

interface FakeName {
  expiresAt: bigint;
  depth: number;
  live: boolean;
  controllable: boolean;
  owner?: string;
  rrsets?: Record<number, `0x${string}`>;
}

/** Fake chain: only the methods the panels call. */
function fakeClient(
  over: { names?: Record<string, FakeName>; paused?: boolean; registrar?: string; logs?: unknown[]; fail?: boolean; premium?: bigint } = {},
) {
  const names = new Map(Object.entries(over.names ?? {}).map(([n, v]) => [nodeOf(n), v]));
  const get = (node: unknown) => names.get(node as `0x${string}`);
  const views: Record<string, (args: readonly unknown[]) => unknown> = {
    owner: () => ADMIN,
    registrar: () => over.registrar ?? config.registrar,
    pricePerYear: ([t]) => [ETH / 2n, ETH / 10n, ETH / 200n][Number(t)],
    startPremium: () => 100n * ETH,
    paused: () => over.paused ?? false,
    pausedUntil: () => (over.paused ? 1_700_000_000n : 0n),
    nameRecord: ([node]) => ({ expiresAt: get(node)?.expiresAt ?? 0n, parentGeneration: 0n, depth: get(node)?.depth ?? 0, parent: "0x" }),
    isLive: ([node]) => get(node)?.live ?? false,
    controllable: ([node]) => get(node)?.controllable ?? false,
    available: ([node]) => !(get(node)?.controllable ?? false),
    ownerOf: ([id]) => get(`0x${(id as bigint).toString(16).padStart(64, "0")}`)?.owner,
    rrset: ([node, t]) => get(node)?.rrsets?.[Number(t)] ?? "0x",
    rentPrice: ([label, d]) => ((label as string).length >= 5 ? ETH / 200n : ETH / 10n) * (d as bigint) / (365n * 86400n),
    premium: () => over.premium ?? 0n,
  };
  return {
    getBalance: vi.fn(async () => {
      if (over.fail) throw new Error("connection refused");
      return ETH / 50n;
    }),
    getBlock: vi.fn(async () => ({ timestamp: BigInt(NOW) })),
    readContract: vi.fn(async ({ functionName, args }: { functionName: string; args?: readonly unknown[] }) =>
      views[functionName]?.(args ?? []),
    ),
    getContractEvents: vi.fn(async ({ address, fromBlock, toBlock }: { address: string; fromBlock: bigint; toBlock: bigint }) =>
      address === config.registry
        ? ((over.logs ?? []) as { blockNumber: bigint }[]).filter((l) => l.blockNumber >= fromBlock && l.blockNumber <= toBlock)
        : [],
    ),
    watchBlockNumber: vi.fn(({ onBlockNumber }: { onBlockNumber: (b: bigint) => void }) => {
      onBlockNumber(5n);
      return () => undefined;
    }),
  } as unknown as PublicClient;
}

function fakeWallet(over: Partial<WalletApi> = {}): WalletApi {
  return {
    available: true,
    account: undefined,
    connect: vi.fn(async () => undefined),
    tx: { phase: "idle" },
    clearTx: vi.fn(),
    busy: false,
    run: vi.fn(async () => true),
    ...over,
  };
}

const active: FakeName = {
  expiresAt: 1_700_000_000n, depth: 1, live: true, controllable: true, owner: ALICE,
  rrsets: { 1: encodeRRset("A", ["192.0.2.10", "192.0.2.11"]), 16: encodeRRset("TXT", ["hello"]) },
};

describe("HealthPanel", () => {
  it("shows registrar wiring, prices and revenue", async () => {
    render(<HealthPanel client={fakeClient()} config={config} block={1n} />);
    expect(await screen.findByText("authorised")).toBeTruthy();
    expect(screen.getByText("0.02 ETH")).toBeTruthy(); // registrar revenue
    expect(screen.getByText(/3 chars 0.5 ETH · 4 chars 0.1 ETH · 5\+ chars 0.005 ETH/)).toBeTruthy();
    expect(screen.getByText("Open")).toBeTruthy();
  });

  it("flags a pause and a registrar the registry does not trust", async () => {
    render(<HealthPanel client={fakeClient({ paused: true, registrar: ADMIN })} config={config} block={1n} />);
    expect(await screen.findByText(/PAUSED until 2023-11-14T22:13:20Z/)).toBeTruthy();
    expect(screen.getByText("NOT the registry's registrar")).toBeTruthy();
  });

  it("shows RPC errors", async () => {
    render(<HealthPanel client={fakeClient({ fail: true })} config={config} block={1n} />);
    expect((await screen.findByRole("alert")).textContent).toContain("connection refused");
  });
});

describe("LookupPanel", () => {
  const lookup = async (client: PublicClient, name: string, extra: Partial<Parameters<typeof LookupPanel>[0]> = {}) => {
    render(<LookupPanel client={client} config={config} block={1n} {...extra} />);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: name } });
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
  };

  it("shows owner, expiry and every record, normalising the input", async () => {
    const client = fakeClient({ names: { "example.bdns": active } });
    await lookup(client, "Example");
    expect(await screen.findByText("Active")).toBeTruthy();
    expect(screen.getByText("example.bdns")).toBeTruthy();
    expect(screen.getByText(ALICE)).toBeTruthy();
    expect(screen.getByText("192.0.2.11")).toBeTruthy();
    expect(screen.getByText("hello")).toBeTruthy();
    expect(screen.getByText("2023-11-14T22:13:20Z")).toBeTruthy();
    expect(client.readContract).toHaveBeenCalledWith(
      expect.objectContaining({ functionName: "nameRecord", args: [nodeOf("example.bdns")] }),
    );
  });

  it("explains grace and lapsed states in words", async () => {
    await lookup(fakeClient({ names: { "example.bdns": { ...active, live: false } } }), "example.bdns");
    expect(await screen.findByText("Expired (grace period)")).toBeTruthy();
    expect(screen.getByText(/owner can still renew it for 7 days/)).toBeTruthy();
    cleanup();
    await lookup(fakeClient({ names: { "example.bdns": { ...active, live: false, controllable: false } } }), "example.bdns");
    expect(await screen.findByText("Lapsed")).toBeTruthy();
    expect(screen.getByText("None (lapsed or orphaned)")).toBeTruthy();
  });

  it("shows a subname with its parent's expiry", async () => {
    const client = fakeClient({
      names: { "example.bdns": active, "www.example.bdns": { ...active, expiresAt: 0n, depth: 2, rrsets: { 5: encodeRRset("CNAME", ["example.bdns."]) } } },
    });
    await lookup(client, "www.example.bdns");
    expect(await screen.findByText("Subname of example.bdns")).toBeTruthy();
    expect(screen.getByText("example.bdns.")).toBeTruthy();
    expect(screen.getByText("2023-11-14T22:13:20Z")).toBeTruthy();
  });

  it("rejects invalid input without calling the chain", async () => {
    const client = fakeClient();
    await lookup(client, "bad name");
    expect((await screen.findByRole("alert")).textContent).toContain("not a valid");
    expect(client.readContract).not.toHaveBeenCalled();
  });

  it("renders a hostile record as text, not HTML", async () => {
    const hostile = "<img src=x onerror=alert(1)>";
    await lookup(fakeClient({ names: { "example.bdns": { ...active, rrsets: { 16: encodeRRset("TXT", [hostile]) } } } }), "example.bdns");
    expect(await screen.findByText(hostile)).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
  });

  it("offers the next step: register a free name, manage a taken one", async () => {
    const onRegister = vi.fn();
    const onManage = vi.fn();
    await lookup(fakeClient(), "freename", { onRegister, onManage });
    fireEvent.click(await screen.findByRole("button", { name: "Register this name" }));
    expect(onRegister).toHaveBeenCalledWith("freename");
    cleanup();
    await lookup(fakeClient({ names: { "example.bdns": active } }), "example", { onRegister, onManage });
    fireEvent.click(await screen.findByRole("button", { name: "Manage this name" }));
    expect(onManage).toHaveBeenCalledWith("example.bdns");
    expect(screen.queryByRole("button", { name: "Register this name" })).toBeNull();
  });
});

describe("RegisterPanel", () => {
  const show = (client: PublicClient, wallet: WalletApi, label: string) =>
    render(<RegisterPanel client={client} config={config} wallet={wallet} block={1n} label={label} onLabelChange={vi.fn()} />);
  const currentStep = () => screen.getByRole("list", { name: "Registration progress" }).querySelector('[aria-current="step"]')?.textContent;

  it("explains what is wrong with a name as you type", () => {
    show(fakeClient(), fakeWallet(), "My Site");
    expect(screen.getByText(/Use only lowercase letters a-z, digits and hyphens/)).toBeTruthy();
    expect(screen.getByLabelText("Name you want").getAttribute("aria-invalid")).toBe("true");
    cleanup();
    show(fakeClient(), fakeWallet(), "ab");
    expect(screen.getByText("Names must be at least 3 characters long.")).toBeTruthy();
  });

  it("shows price and the reserve step for a free name, and asks for a wallet", async () => {
    show(fakeClient(), fakeWallet(), "mysite");
    expect(currentStep()).toContain("Choose a name");
    fireEvent.click(screen.getByRole("button", { name: "Check availability" }));
    expect(await screen.findByRole("heading", { name: "mysite.bdns is available" })).toBeTruthy();
    expect(screen.getByText("0.005 ETH")).toBeTruthy();
    expect(currentStep()).toContain("Reserve it");
    expect(screen.getByText(/Connect your wallet to reserve this name/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Reserve mysite.bdns" })).toBeNull();
  });

  it("says when a name is taken and when a premium applies", async () => {
    show(fakeClient({ names: { "example.bdns": active } }), fakeWallet(), "example");
    fireEvent.click(screen.getByRole("button", { name: "Check availability" }));
    expect(await screen.findByText("example.bdns is already taken.")).toBeTruthy();
    cleanup();
    show(fakeClient({ premium: 3n * ETH }), fakeWallet(), "mysite");
    fireEvent.click(screen.getByRole("button", { name: "Check availability" }));
    expect(await screen.findByText("3.005 ETH")).toBeTruthy(); // rent + premium
    expect(screen.getByText(/temporary premium/)).toBeTruthy();
  });

  it("resumes a saved reservation: countdown first, then the pay step", async () => {
    savePending(ALICE, "mysite", { salt: "0x01", years: "2", committedAt: NOW - 20 });
    show(fakeClient(), fakeWallet({ account: ALICE }), "mysite");
    expect(await screen.findByText("You can finish in 40 seconds")).toBeTruthy();
    expect(currentStep()).toContain("Wait one minute");
    expect((screen.getByLabelText("Name you want") as HTMLInputElement).disabled).toBe(true);
    cleanup();
    savePending(ALICE, "mysite", { salt: "0x01", years: "2", committedAt: NOW - 61 });
    show(fakeClient(), fakeWallet({ account: ALICE }), "mysite");
    expect(await screen.findByRole("button", { name: "Pay and register mysite.bdns" })).toBeTruthy();
    expect(currentStep()).toContain("Pay and register");
  });

  it("lists unfinished registrations and can discard one", async () => {
    savePending(ALICE, "other", { salt: "0x01", years: "1", committedAt: NOW });
    savePending(ALICE, "mysite", { salt: "0x02", years: "1", committedAt: NOW });
    const onLabelChange = vi.fn();
    render(<RegisterPanel client={fakeClient()} config={config} wallet={fakeWallet({ account: ALICE })} block={1n} label="mysite" onLabelChange={onLabelChange} />);
    fireEvent.click(screen.getByRole("button", { name: "Continue other.bdns" }));
    expect(onLabelChange).toHaveBeenCalledWith("other");
    fireEvent.click(screen.getByRole("button", { name: "Discard this reservation" }));
    expect(loadPending(ALICE, "mysite")).toBeUndefined();
    expect(listPending(ALICE)).toEqual(["other"]);
    removePending(ALICE, "other");
  });
});

describe("ManagePanel", () => {
  const show = (client: PublicClient, wallet: WalletApi) =>
    render(<ManagePanel client={client} config={config} wallet={wallet} block={1n} input="example.bdns" onInputChange={vi.fn()} handed="example.bdns" />);

  it("loads a handed-over name and pre-fills its records", async () => {
    show(fakeClient({ names: { "example.bdns": active } }), fakeWallet({ account: ALICE }));
    expect(await screen.findByText("You")).toBeTruthy();
    expect((screen.getByLabelText("Values, one per line") as HTMLTextAreaElement).value).toBe("192.0.2.10\n192.0.2.11");
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "TXT" } });
    expect((screen.getByLabelText("Values, one per line") as HTMLTextAreaElement).value).toBe("hello");
    expect(screen.getByText(/Free text, used for verification/)).toBeTruthy();
    expect(await screen.findByText("Cost: 0.005 ETH")).toBeTruthy(); // renewal price for 1 year
  });

  it("explains a bad record value instead of sending it", async () => {
    const wallet = fakeWallet({ account: ALICE });
    show(fakeClient({ names: { "example.bdns": active } }), wallet);
    await screen.findByText("You");
    fireEvent.change(screen.getByLabelText("Values, one per line"), { target: { value: "not-an-ip" } });
    fireEvent.click(screen.getByRole("button", { name: "Save records" }));
    expect((await screen.findByRole("alert")).textContent).toMatch(/Check the A values.*Example: 192\.0\.2\.10/);
    expect(wallet.run).not.toHaveBeenCalled();
  });

  it("sends the right call for a valid change", async () => {
    const wallet = fakeWallet({ account: ALICE });
    show(fakeClient({ names: { "example.bdns": active } }), wallet);
    await screen.findByText("You");
    fireEvent.change(screen.getByLabelText("Values, one per line"), { target: { value: "192.0.2.99" } });
    fireEvent.click(screen.getByRole("button", { name: "Save records" }));
    expect(wallet.run).toHaveBeenCalledWith(
      "Save A records of example.bdns",
      expect.objectContaining({ functionName: "setRRset", args: [nodeOf("example.bdns"), 1, encodeRRset("A", ["192.0.2.99"])] }),
    );
  });

  it("keeps actions disabled without a wallet and warns a non-owner", async () => {
    show(fakeClient({ names: { "example.bdns": active } }), fakeWallet());
    expect(await screen.findByText(/Connect your wallet to make changes/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Save records" }) as HTMLButtonElement).disabled).toBe(true);
    cleanup();
    show(fakeClient({ names: { "example.bdns": active } }), fakeWallet({ account: BOB }));
    expect(await screen.findByText("Your connected wallet does not own this name.")).toBeTruthy();
  });

  it("requires an explicit confirmation before releasing", async () => {
    const wallet = fakeWallet({ account: ALICE });
    show(fakeClient({ names: { "example.bdns": active } }), wallet);
    await screen.findByText("You");
    const release = screen.getByRole("button", { name: "Release name" }) as HTMLButtonElement;
    expect(release.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/cannot be undone/));
    expect(release.disabled).toBe(false);
    fireEvent.click(release);
    expect(wallet.run).toHaveBeenCalledWith("Release example.bdns", expect.objectContaining({ functionName: "release" }));
  });

  it("offers no actions for a name that does not exist", async () => {
    render(<ManagePanel client={fakeClient()} config={config} wallet={fakeWallet({ account: ALICE })} block={1n} input="nothing.bdns" onInputChange={vi.fn()} handed="nothing.bdns" />);
    expect(await screen.findByText("Not registered")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save records" })).toBeNull();
  });
});

describe("EventLog", () => {
  it("describes events in plain words, labels them by name, and pages the block range", async () => {
    const node = nodeOf("example.bdns");
    const logs = [
      { eventName: "NameRegistered", args: { node, name: "example.bdns", owner: ALICE, expiresAt: 1n, generation: 1n }, blockNumber: 2n, logIndex: 0, transactionHash: "0x01" },
      { eventName: "RRsetChanged", args: { node, rrtype: 1, rdata: "0x0004c000020a" }, blockNumber: 3n, logIndex: 0, transactionHash: "0x02" },
    ];
    const client = fakeClient({ logs });
    render(<EventLog client={client} config={config} block={4999n} step={2000n} />);
    expect(await screen.findByText("A = 192.0.2.10")).toBeTruthy();
    expect(screen.getByText("Records changed")).toBeTruthy();
    expect(screen.getByText("Name registered")).toBeTruthy();
    expect(screen.getAllByText("example.bdns")).toHaveLength(2);
    expect(client.getContractEvents).toHaveBeenCalledTimes(6); // 3 pages x 2 contracts
    expect(client.getContractEvents).toHaveBeenCalledWith(expect.objectContaining({ fromBlock: 4000n, toBlock: 4999n }));
  });
});

describe("App shell", () => {
  it("works read-only without a wallet and says so", async () => {
    render(<App config={config} client={fakeClient()} />);
    expect(screen.getByText("Read-only")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Connect wallet" })).toBeNull();
    expect(screen.getByText(/block 5/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Skip to main content" }).getAttribute("href")).toBe("#main");
  });

  it("offers a connect button only when a wallet exists, and never prompts by itself", () => {
    const provider = { request: vi.fn(), on: vi.fn(), removeListener: vi.fn() };
    render(<App config={config} client={fakeClient()} provider={provider as never} />);
    expect(screen.getByRole("button", { name: "Connect wallet" })).toBeTruthy();
    expect(provider.request).not.toHaveBeenCalled();
  });

  it("has keyboard-operable tabs that show one section at a time", () => {
    render(<App config={config} client={fakeClient()} />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((t) => t.textContent)).toEqual(["Look up", "Register", "Manage", "Activity", "Status"]);
    expect(tabs[0]?.getAttribute("aria-selected")).toBe("true");
    expect(screen.getAllByRole("tabpanel")).toHaveLength(1); // the others are hidden
    fireEvent.keyDown(tabs[0] as HTMLElement, { key: "ArrowRight" });
    expect(tabs[1]?.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(tabs[1]);
    expect(within(screen.getByRole("tabpanel")).getByRole("heading", { name: "Register a name" })).toBeTruthy();
    fireEvent.keyDown(tabs[1] as HTMLElement, { key: "End" });
    expect(within(screen.getByRole("tabpanel")).getByRole("heading", { name: "System status" })).toBeTruthy();
    fireEvent.keyDown(tabs[4] as HTMLElement, { key: "ArrowRight" }); // wraps around
    expect(tabs[0]?.getAttribute("aria-selected")).toBe("true");
  });

  it("carries a looked-up name into the register wizard", async () => {
    render(<App config={config} client={fakeClient()} />);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "freename" } });
    fireEvent.click(screen.getByRole("button", { name: "Look up" }));
    fireEvent.click(await screen.findByRole("button", { name: "Register this name" }));
    expect(screen.getByRole("tab", { name: "Register" }).getAttribute("aria-selected")).toBe("true");
    expect((screen.getByLabelText("Name you want") as HTMLInputElement).value).toBe("freename");
  });
});

describe("friendlyError", () => {
  it("turns contract errors and wallet rejections into plain language", () => {
    expect(friendlyError({ cause: { data: { errorName: "NotAuthorized" } } })).toMatch(/not the owner/);
    expect(friendlyError({ cause: { cause: { data: { errorName: "RateLimited" } } } })).toMatch(/5 names in the last hour/);
    expect(friendlyError(new Error("User rejected the request."))).toMatch(/cancelled the request/);
    expect(friendlyError(new Error("boom"))).toBe("boom");
  });
});
