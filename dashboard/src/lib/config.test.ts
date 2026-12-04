import { describe, expect, it } from "vitest";
import { loadConfig, parseConfig } from "./config";

const good = {
  rpcUrl: "http://127.0.0.1:8545",
  chainId: 31337,
  registry: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  registrar: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
  zone: "bdns",
  deployBlock: 1,
};

describe("parseConfig", () => {
  it("accepts a valid config", () => {
    expect(parseConfig(good)).toMatchObject({ chainId: 31337, deployBlock: 1n, zone: "bdns" });
  });
  it.each([
    [null, "object"],
    [{ ...good, rpcUrl: "javascript:alert(1)" }, "http"],
    [{ ...good, rpcUrl: "not a url" }, "valid URL"],
    [{ ...good, chainId: -1 }, "chainId"],
    [{ ...good, registry: "0x1234" }, "registry"],
    [{ ...good, registrar: undefined }, "registrar"],
    [{ ...good, zone: "BDNS<script>" }, "zone"],
    [{ ...good, deployBlock: 1.5 }, "deployBlock"],
  ])("rejects %j", (cfg, msg) => {
    expect(() => parseConfig(cfg)).toThrow(msg);
  });
});

describe("loadConfig", () => {
  it("fetches /config.json without cache", async () => {
    let seen: RequestInit | undefined;
    const fake = (async (_u: string, init?: RequestInit) => {
      seen = init;
      return new Response(JSON.stringify(good));
    }) as unknown as typeof fetch;
    await expect(loadConfig(fake)).resolves.toMatchObject({ chainId: 31337 });
    expect(seen?.cache).toBe("no-store");
  });
  it("surfaces HTTP errors", async () => {
    const fake = (async () => new Response("", { status: 404 })) as unknown as typeof fetch;
    await expect(loadConfig(fake)).rejects.toThrow("HTTP 404");
  });
});
