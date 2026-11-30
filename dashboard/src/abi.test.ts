import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { formatAbiItem, type Abi } from "abitype";
import { describe, expect, it } from "vitest";
import { registryAbi } from "./abi";

const artifact = resolve(__dirname, "../../out/SecureDNSRegistry.sol/SecureDNSRegistry.json");
const required = process.env.REQUIRE_ARTIFACT === "1";

describe("dashboard ABI matches the compiled contract", () => {
  it.skipIf(!required && !existsSync(artifact))("every item exists with the same signature", () => {
    // Full human-readable signatures: names, `indexed`, mutability and return types all count.
    const compiled = (JSON.parse(readFileSync(artifact, "utf8")).abi as Abi[number][]).filter((i) =>
      ["function", "event", "error"].includes(i.type),
    );
    const sigs = new Set(compiled.map((i) => formatAbiItem(i)));
    const missing = registryAbi.map((i) => formatAbiItem(i)).filter((sig) => !sigs.has(sig));
    expect(missing).toEqual([]);
  });
});
