import { describe, expect, it } from "vitest";
import {
  computeCommitment,
  decodeRRset,
  encodeRRset,
  isCanonicalName,
  isLabel,
  nameStatus,
  nodeOf,
  normaliseName,
  randomSalt,
  RR_TYPES,
} from "./domain";

describe("isLabel (mirror of BdnsRegistry._validateLabel)", () => {
  // Same accept/reject sets as test_ValidLabels / test_RevertWhen_InvalidLabels in Solidity.
  it.each(["abc", "a-b", "xn--bcher-kva", "123", "a", "a".repeat(63)])("accepts %s", (l) => {
    expect(isLabel(l)).toBe(true);
  });
  it.each(["", "-ab", "ab-", "Abc", "a.b", "ab--c", "a_b", "ab c", "exämple", "a".repeat(64), "xy--abc"])(
    "rejects %j",
    (l) => {
      expect(isLabel(l)).toBe(false);
    },
  );
});

describe("isCanonicalName", () => {
  it("accepts names under the zone up to depth 4", () => {
    expect(isCanonicalName("example.bdns", "bdns")).toBe(true);
    expect(isCanonicalName("a.b.c.example.bdns", "bdns")).toBe(true);
  });
  it.each(["example.com", "bdns", "a.b.c.d.e.bdns", "EXAMPLE.bdns", "a..b.bdns", `${"a".repeat(250)}.bdns`])(
    "rejects %j",
    (n) => {
      expect(isCanonicalName(n, "bdns")).toBe(false);
    },
  );
  it("normalises user input", () => {
    expect(normaliseName(" Example ", "bdns")).toBe("example.bdns");
    expect(normaliseName("www.example.bdns.", "bdns")).toBe("www.example.bdns");
  });
});

describe("computeCommitment", () => {
  it("matches BdnsRegistrar.makeCommitment (fixture from `cast`)", () => {
    // cast keccak $(cast abi-encode 'f(bytes32,address,bytes32)' $(cast keccak example) <addr> 0x..01)
    expect(
      computeCommitment(
        "example",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
      ),
    ).toBe("0x915ddf08c4185ff2da3bb829d7a996f6e5eaddeda9f468e670a090bd98c229ff");
  });
  it("binds the registrant", () => {
    const salt = randomSalt();
    expect(computeCommitment("abc", "0x0000000000000000000000000000000000000001", salt)).not.toBe(
      computeCommitment("abc", "0x0000000000000000000000000000000000000002", salt),
    );
  });
  it("node is keccak256 of the full name (fixture from `cast keccak example.bdns`)", () => {
    expect(nodeOf("example.bdns")).toBe("0x79d7c2e4382520a9ef1e5cdd3f5231a7113fad5b86d08fe6d4d04616c8e8f8a4");
  });
});

describe("RRset codec", () => {
  // Expected encodings computed with dnspython (rdata.to_wire), the resolver's own parser.
  it.each([
    ["A", ["192.0.2.10"], "0x0004c000020a"],
    ["AAAA", ["2001:db8::10"], "0x001020010db8000000000000000000000010"],
    ["TXT", ["hello from bdns"], "0x00100f68656c6c6f2066726f6d2062646e73"],
    ["CNAME", ["example.bdns."], "0x000e076578616d706c650462646e7300"],
  ] as const)("encodes %s like the deployer seed", (type, values, hex) => {
    expect(encodeRRset(type, [...values])).toBe(hex);
  });

  it("round-trips every editable type, multi-record", () => {
    const cases: [keyof typeof RR_TYPES, string[]][] = [
      ["A", ["192.0.2.10", "192.0.2.11"]],
      ["AAAA", ["2001:db8::10", "::1"]],
      ["CNAME", ["example.bdns."]],
      ["NS", ["ns1.example.net.", "ns2.example.net."]],
      ["MX", ["10 mail.example.bdns."]],
      ["TXT", ["v=spf1 -all", "x".repeat(300)]],
    ];
    for (const [type, values] of cases) {
      expect(decodeRRset(RR_TYPES[type], encodeRRset(type, values))).toEqual(values);
    }
  });

  it("rejects malformed input and oversized RRsets", () => {
    expect(() => encodeRRset("A", ["300.1.1.1"])).toThrow();
    expect(() => encodeRRset("AAAA", ["2001:db8::1::2"])).toThrow();
    expect(() => encodeRRset("MX", ["mail.example."])).toThrow();
    expect(() => encodeRRset("TXT", ["x".repeat(600)])).toThrow("512");
  });

  it("shows unknown or malformed RDATA as hex instead of failing", () => {
    expect(decodeRRset(99, "0x0002abcd")).toEqual(["0xabcd"]);
    expect(decodeRRset(1, "0x0003010203")).toEqual(["0x010203"]);
  });

  it("empty lines are ignored and an empty RRset deletes", () => {
    expect(encodeRRset("A", ["", "  "])).toBe("0x");
  });
});

describe("nameStatus", () => {
  it("follows the registry's isLive / controllable views", () => {
    expect(nameStatus(false, false, false)).toBe("unregistered");
    expect(nameStatus(true, true, true)).toBe("active");
    expect(nameStatus(true, false, true)).toBe("grace");
    expect(nameStatus(true, false, false)).toBe("lapsed");
  });
});
