import { describe, expect, it } from "vitest";
import { nameHash } from "./domain";
import { learnNames, toRows, type DecodedLog } from "./events";

const h = nameHash("example.bdns");
const log = (eventName: string, args: Record<string, unknown>, block: bigint): DecodedLog => ({
  eventName,
  args,
  blockNumber: block,
  logIndex: 0,
  transactionHash: `0x${block.toString(16).padStart(64, "0")}`,
});

describe("event decoding", () => {
  it("labels hash-only events with the name learned from DomainRegistered", () => {
    const logs = [
      log("DomainRegistered", {
        nameHash: h, name: "example.bdns", owner: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        record: "192.0.2.10", expiresAt: 1_700_003_660n, deposit: 10n ** 16n,
      }, 2n),
      log("DomainUpdated", { nameHash: h, record: "192.0.2.11", expiresAt: 1_700_007_200n }, 3n),
      log("DomainReleased", { nameHash: h, owner: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", refund: 10n ** 16n }, 4n),
    ];
    const names = new Map<string, string>();
    learnNames(logs, names);
    const rows = toRows(logs, names);
    expect(rows.map((r) => r.name)).toEqual(["example.bdns", "example.bdns", "example.bdns"]);
    expect(rows[1]?.detail).toContain("192.0.2.11");
    expect(rows[2]?.detail).toContain("0.01 ETH");
  });

  it("falls back to a shortened hash for names it has not seen", () => {
    const rows = toRows([log("DomainExpired", { nameHash: h, lastOwner: "0x0000000000000000000000000000000000000001", forfeited: 1n }, 9n)], new Map());
    expect(rows[0]?.name).toMatch(/^0x[0-9a-f]{6}…[0-9a-f]{6}$/);
  });

  it("keeps attacker-controlled record text as plain data", () => {
    const rows = toRows([log("DomainUpdated", { nameHash: h, record: "<img src=x onerror=alert(1)>", expiresAt: 0n }, 1n)], new Map());
    expect(rows[0]?.detail).toContain("<img"); // rendered by React as text, never as HTML
  });
});
