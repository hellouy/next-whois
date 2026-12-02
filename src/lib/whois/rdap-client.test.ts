import { describe, it, expect } from "vitest";
import { hasRdapServerForTld } from "./rdap_client";

describe("rdap_client.hasRdapServerForTld", () => {
  it("returns true for gTLDs in the embedded IANA bootstrap", () => {
    expect(hasRdapServerForTld("com")).toBe(true);
  });

  it("returns true for ccTLDs with a direct RDAP override", () => {
    expect(hasRdapServerForTld("si")).toBe(true);
  });

  it("returns false for TLDs with no known RDAP endpoint", () => {
    expect(hasRdapServerForTld("zz")).toBe(false);
  });
});
