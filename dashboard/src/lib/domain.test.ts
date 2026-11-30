import { describe, expect, it } from "vitest";
import { computeCommitment, domainStatus, isCanonicalName, nameHash, randomSalt } from "./domain";

describe("isCanonicalName (mirror of SecureDNSRegistry._validateName)", () => {
  it.each(["a.dns", "my-site.example9.dns", "x", "example.bdns"])("accepts %s", (n) => {
    expect(isCanonicalName(n)).toBe(true);
  });
  // Same rejection set as test_Fixed_NonCanonicalNamesRejected in the Solidity suite.
  it.each(["EXAMPLE.dns", "", "ex ample.dns", ".example", "example.", "a..b", "-a.dns", "a-.dns", "a.-b"])(
    "rejects %j",
    (n) => {
      expect(isCanonicalName(n)).toBe(false);
    },
  );
  it("rejects names longer than 253 bytes", () => {
    expect(isCanonicalName("a".repeat(254))).toBe(false);
  });
});

describe("computeCommitment", () => {
  it("matches the contract encoding (fixture from `cast`)", () => {
    // cast keccak $(cast abi-encode 'f(bytes32,address,bytes32)' $(cast keccak example.bdns) <addr> 0x..01)
    expect(
      computeCommitment(
        "example.bdns",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
      ),
    ).toBe("0x1aa7cb56b24981ef12554b10c1d6e2f99b54131e1e7d9cbc0f1da7c6fbd445ca");
  });
  it("binds the registrant", () => {
    const salt = randomSalt();
    expect(computeCommitment("a.bdns", "0x0000000000000000000000000000000000000001", salt)).not.toBe(
      computeCommitment("a.bdns", "0x0000000000000000000000000000000000000002", salt),
    );
  });
});

describe("randomSalt", () => {
  it("is 32 random bytes", () => {
    const a = randomSalt();
    expect(a).toMatch(/^0x[0-9a-f]{64}$/);
    expect(randomSalt()).not.toBe(a);
  });
});

describe("domainStatus", () => {
  const owner = "0x0000000000000000000000000000000000000abc";
  it("uses the contract's inclusive expiry (active while now <= expiresAt)", () => {
    expect(domainStatus(owner, 100n, 100n)).toBe("active");
    expect(domainStatus(owner, 100n, 101n)).toBe("expired");
    expect(domainStatus("0x0000000000000000000000000000000000000000", 100n, 1n)).toBe("unregistered");
  });
  it("nameHash is keccak256 of the UTF-8 name", () => {
    expect(nameHash("example.bdns")).toMatch(/^0x[0-9a-f]{64}$/);
  });
});
