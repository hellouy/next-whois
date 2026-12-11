import { describe, it, expect } from "vitest";
import { isDefinitiveNoServer, isRegistryNotFound } from "./lookup-verdict";

describe("isDefinitiveNoServer", () => {
  it("matches no-registry answers only", () => {
    expect(isDefinitiveNoServer("WHOIS/RDAP not available for this TLD")).toBe(
      true,
    );
    expect(isDefinitiveNoServer("no whois/rdap server available")).toBe(true);
    // Preserved from the page's original regex: bare "no rdap server" also
    // matches (a TLD whose RDAP is unconfigured is treated as no-registry).
    expect(isDefinitiveNoServer("No RDAP server found for .xyz")).toBe(true);
    expect(isDefinitiveNoServer("Domain not found")).toBe(false);
    expect(isDefinitiveNoServer(undefined)).toBe(false);
  });
});

describe("isRegistryNotFound", () => {
  it("matches an authoritative registry not-found verdict", () => {
    expect(isRegistryNotFound("domain", "Domain not found")).toBe(true);
    expect(
      isRegistryNotFound("domain", "Domain not found or not registered"),
    ).toBe(true);
    expect(isRegistryNotFound("domain", "No match for domain")).toBe(true);
  });

  it("rejects a DNS contradiction — that error is not an unregistered verdict", () => {
    expect(
      isRegistryNotFound(
        "domain",
        "Registry reported unregistered but DNS confirms the name is registered",
      ),
    ).toBe(false);
  });

  it("rejects technical failures and reachability errors", () => {
    expect(
      isRegistryNotFound("domain", "WHOIS query timed out after 8000ms"),
    ).toBe(false);
    expect(isRegistryNotFound("domain", "Empty WHOIS response")).toBe(false);
    expect(isRegistryNotFound("domain", "could not resolve host")).toBe(false);
    expect(isRegistryNotFound("domain", "host not found")).toBe(false);
    expect(isRegistryNotFound("domain", "NXDOMAIN from whois server")).toBe(
      false,
    );
    expect(
      isRegistryNotFound("domain", "ENOTFOUND: registry unreachable"),
    ).toBe(false);
    expect(isRegistryNotFound("domain", "rate limited")).toBe(false);
    expect(isRegistryNotFound("domain", undefined)).toBe(false);
  });

  it("only applies to domain queries", () => {
    expect(isRegistryNotFound("ip", "Domain not found")).toBe(false);
    expect(isRegistryNotFound("asn", "No match")).toBe(false);
  });
});
