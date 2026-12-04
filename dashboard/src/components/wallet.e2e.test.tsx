/**
 * The whole app, end to end (G-24): the real UI driven through its tabs, forms and buttons,
 * signing via an EIP-1193 provider that forwards to a real Anvil node (whose dev accounts are
 * unlocked), against the real v3 contracts deployed from the forge artifacts. Skipped without
 * anvil + artifacts unless REQUIRE_ANVIL=1 (CI), which turns a missing toolchain into a failure.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { resolve } from "node:path";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createPublicClient, createWalletClient, getAddress, http, type Abi, type Address, type Hex, type PublicClient } from "viem";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { registryAbi } from "../abi";
import { App } from "../App";
import type { DashboardConfig } from "../lib/config";
import { encodeRRset, nodeOf } from "../lib/domain";

const ROOT = resolve(__dirname, "../../..");
const anvilBin = process.env.ANVIL_BIN ?? "anvil";
const artifacts = ["BdnsRegistry", "BdnsRegistrar"].map((n) => resolve(ROOT, `out/${n}.sol/${n}.json`));
const available = artifacts.every(existsSync);
if (process.env.REQUIRE_ANVIL === "1" && !available) throw new Error("REQUIRE_ANVIL=1 but forge artifacts are missing");

const freePort = () =>
  new Promise<number>((ok) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const { port } = s.address() as { port: number };
      s.close(() => ok(port));
    });
  });

describe.skipIf(!available && process.env.REQUIRE_ANVIL !== "1")("the app against anvil", () => {
  let anvil: ChildProcess;
  let url: string;
  let client: PublicClient;
  let config: DashboardConfig;
  let accounts: Address[];

  const rpc = async (method: string, params: unknown[] = []) => {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const j = (await r.json()) as { result?: unknown; error?: { message: string } };
    if (j.error) throw new Error(j.error.message);
    return j.result;
  };

  beforeAll(async () => {
    const port = await freePort();
    url = `http://127.0.0.1:${port}`;
    anvil = spawn(anvilBin, ["--port", String(port), "--silent"], { stdio: "ignore" });
    for (let i = 0; ; i++) {
      try {
        await rpc("eth_chainId");
        break;
      } catch {
        if (i > 100) throw new Error("anvil did not start");
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    accounts = ((await rpc("eth_accounts")) as string[]).map((a) => getAddress(a));
    client = createPublicClient({ transport: http(url), pollingInterval: 250 });
    const admin = createWalletClient({ account: accounts[0] as Address, transport: http(url) });
    const art = artifacts.map((a) => JSON.parse(readFileSync(a, "utf8")) as { abi: Abi; bytecode: { object: Hex } });
    const deploy = async (i: number, args: unknown[]) => {
      const hash = await admin.deployContract({ abi: art[i]!.abi, bytecode: art[i]!.bytecode.object, args, chain: null });
      return (await client.waitForTransactionReceipt({ hash })).contractAddress as Address;
    };
    const registry = await deploy(0, ["bdns", accounts[0], accounts[0]]);
    const registrar = await deploy(1, [registry, accounts[0], [10n ** 17n, 10n ** 16n, 10n ** 15n], 10n ** 20n]);
    await client.waitForTransactionReceipt({
      hash: await admin.writeContract({ address: registry, abi: art[0]!.abi, functionName: "setRegistrar", args: [registrar], chain: null }),
    });
    config = { rpcUrl: url, chainId: 31337, registry, registrar, zone: "bdns", deployBlock: 0n };
  }, 30_000);

  afterAll(() => {
    cleanup();
    anvil?.kill();
  });

  /** EIP-1193 provider for accounts[1]: everything goes to anvil, which signs for dev accounts. */
  const provider = () => ({
    request: async ({ method, params }: { method: string; params?: unknown[] }) =>
      method === "eth_requestAccounts" || method === "eth_accounts" ? [accounts[1]] : rpc(method, params ?? []),
    on: () => undefined,
    removeListener: () => undefined,
  });

  const field = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
  const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
  const wait = { timeout: 15_000 };
  const done = (what: string) => screen.findByText(new RegExp(`^Done: ${what.replace(/\./g, "\\.")} \\(confirmed`), undefined, wait);
  const read = (functionName: string, args: unknown[]) =>
    client.readContract({ address: config.registry, abi: registryAbi, functionName: functionName as never, args: args as never });

  it("guides a user from search to a registered, configured, renewed and transferred name", async () => {
    render(<App config={config} client={client} provider={provider() as never} />);

    // 1. look the name up: it is free, and the result offers the next step
    field("Name", "wallettest");
    click("Look up");
    await screen.findByText("Not registered", undefined, wait);
    click("Register this name");

    // 2. the wizard: check, connect, reserve, wait, pay
    expect((screen.getByLabelText("Name you want") as HTMLInputElement).value).toBe("wallettest");
    click("Check availability");
    await screen.findByRole("heading", { name: "wallettest.bdns is available" }, wait);
    expect(screen.getByText("0.001 ETH")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Connect wallet" })[0] as HTMLElement);
    await screen.findByText(/^Wallet 0x7099/, undefined, wait);
    click("Reserve wallettest.bdns");
    await done("Reserve wallettest.bdns");
    await screen.findByText(/You can finish in \d+ seconds/, undefined, wait);
    expect(localStorage.length).toBe(1); // the reservation survives closing the tab

    await rpc("evm_increaseTime", [61]);
    await rpc("evm_mine");
    fireEvent.click(await screen.findByRole("button", { name: "Pay and register wallettest.bdns" }, wait));
    await screen.findByText("wallettest.bdns is yours.", undefined, wait);
    const node = nodeOf("wallettest.bdns");
    expect(await read("ownerOf", [BigInt(node)])).toBe(accounts[1]);
    expect(localStorage.length).toBe(0);

    // 3. straight on to managing it
    click("Add records to wallettest.bdns");
    await screen.findByText("You", undefined, wait);
    field("Values, one per line", "192.0.2.123\n192.0.2.124");
    click("Save records");
    await done("Save A records of wallettest.bdns");
    expect(await read("rrset", [node, 1])).toBe(encodeRRset("A", ["192.0.2.123", "192.0.2.124"]));

    field("Subname", "www");
    click("Create subname");
    await done("Create www.wallettest.bdns");
    expect(await read("ownerOf", [BigInt(nodeOf("www.wallettest.bdns"))])).toBe(accounts[1]);

    const before = ((await read("nameRecord", [node])) as { expiresAt: bigint }).expiresAt;
    click("Renew");
    await done("Renew wallettest.bdns");
    const after = ((await read("nameRecord", [node])) as { expiresAt: bigint }).expiresAt;
    expect(after - before).toBe(365n * 86400n);

    field("New owner address", accounts[2] as string);
    click("Transfer name");
    await done("Transfer wallettest.bdns");
    expect(await read("ownerOf", [BigInt(node)])).toBe(accounts[2]);
    await screen.findByText("Your connected wallet does not own this name.", undefined, wait);

    // 4. no longer the owner: the change is stopped before it is sent, with a reason in words
    fireEvent.click(screen.getByLabelText(/cannot be undone/));
    click("Release name");
    await screen.findByText(/Release wallettest\.bdns did not go through\. You are not the owner/, undefined, wait);
    expect(await read("ownerOf", [BigInt(node)])).toBe(accounts[2]); // nothing was mined
  }, 90_000);
});
