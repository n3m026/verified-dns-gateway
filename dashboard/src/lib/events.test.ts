import { describe, expect, it } from "vitest";
import { nodeOf } from "./domain";
import { blockRanges, byPosition, learnNames, toRows, type DecodedLog } from "./events";

const node = nodeOf("example.bdns");
const ALICE = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const log = (eventName: string, args: Record<string, unknown>, block: bigint, logIndex = 0): DecodedLog => ({
  eventName,
  args,
  blockNumber: block,
  logIndex,
  transactionHash: `0x${block.toString(16).padStart(64, "0")}`,
});

describe("event decoding", () => {
  it("labels node-only events with the name learned from NameRegistered / SubnameSet", () => {
    const sub = nodeOf("www.example.bdns");
    const logs = [
      log("NameRegistered", { node, name: "example.bdns", owner: ALICE, expiresAt: 1_700_003_660n, generation: 1n }, 2n),
      log("RRsetChanged", { node, rrtype: 1, rdata: "0x0004c000020a" }, 3n),
      log("SubnameSet", { node: sub, parent: node, name: "www.example.bdns", owner: ALICE, generation: 1n }, 4n),
      log("RRsetChanged", { node: sub, rrtype: 5, rdata: "0x000e076578616d706c650462646e7300" }, 5n),
      log("NameRemoved", { node }, 6n),
    ];
    const names = new Map<string, string>();
    learnNames(logs, names);
    const rows = toRows(logs, names);
    expect(rows.map((r) => r.name)).toEqual([
      "example.bdns", "example.bdns", "www.example.bdns", "www.example.bdns", "example.bdns",
    ]);
    expect(rows[1]?.detail).toBe("A = 192.0.2.10");
    expect(rows[3]?.detail).toBe("CNAME = example.bdns.");
  });

  it("labels ERC-721 transfers by token id", () => {
    const names = new Map([[node, "example.bdns"]]);
    const rows = toRows([log("Transfer", { from: ALICE, to: ALICE, tokenId: BigInt(node) }, 1n)], names);
    expect(rows[0]?.name).toBe("example.bdns");
  });

  it("falls back to a shortened hash for names it has not seen", () => {
    const rows = toRows([log("NameRenewed", { node, expiresAt: 1n }, 9n)], new Map());
    expect(rows[0]?.name).toMatch(/^0x[0-9a-f]{6}…[0-9a-f]{6}$/);
  });

  it("keeps attacker-controlled record text as plain data", () => {
    const txt = new TextEncoder().encode("<img src=x onerror=alert(1)>");
    const hex = `0x${(txt.length + 1).toString(16).padStart(4, "0")}${txt.length.toString(16).padStart(2, "0")}${Array.from(txt, (b) => b.toString(16).padStart(2, "0")).join("")}`;
    const rows = toRows([log("RRsetChanged", { node, rrtype: 16, rdata: hex }, 1n)], new Map());
    expect(rows[0]?.detail).toContain("<img"); // rendered by React as text, never as HTML
  });

  it("shows registrar payments", () => {
    const rows = toRows([log("NamePurchased", { node, label: "example", owner: ALICE, rent: 10n ** 16n, premium: 0n }, 1n)], new Map());
    expect(rows[0]?.name).toBe("example");
    expect(rows[0]?.detail).toBe("rent 0.01 ETH, premium 0 ETH");
  });
});

describe("paging and ordering", () => {
  it("splits a block range into capped pages", () => {
    expect(blockRanges(0n, 4999n, 2000n)).toEqual([[0n, 1999n], [2000n, 3999n], [4000n, 4999n]]);
    expect(blockRanges(5n, 5n)).toEqual([[5n, 5n]]);
    expect(blockRanges(6n, 5n)).toEqual([]);
  });
  it("merges logs from two contracts in chain order", () => {
    const a = log("A", {}, 2n, 1);
    const b = log("B", {}, 2n, 0);
    const c = log("C", {}, 1n, 5);
    expect([a, b, c].sort(byPosition).map((l) => l.eventName)).toEqual(["C", "B", "A"]);
  });
});
