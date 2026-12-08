import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock network-boundary modules BEFORE importing lookup.ts.
vi.mock("@/lib/server/redis", () => ({
  getJsonRedisValueWithTtl: vi.fn().mockResolvedValue(null),
  setJsonRedisValue: vi.fn().mockResolvedValue(undefined),
  isRedisAvailable: vi.fn().mockReturnValue(false),
  getWhoisDbCache: vi.fn().mockResolvedValue(null),
  setWhoisDbCache: vi.fn().mockResolvedValue(undefined),
  setWhoisRateLimit: vi.fn().mockResolvedValue(undefined),
  checkWhoisRateLimit: vi.fn().mockResolvedValue(false),
}));

vi.mock("@/lib/server/premium-check", () => ({
  checkDomainPremium: vi.fn().mockResolvedValue(null),
}));

vi.mock("@/lib/pricing/client", () => ({
  getDomainPricing: vi.fn().mockResolvedValue(null),
  getDomainTransferNegotiable: vi.fn().mockResolvedValue(null),
}));

vi.mock("@/lib/whois/dns-check", async () => {
  const actual = await vi.importActual<typeof import("./dns-check")>("./dns-check");
  return {
    ...actual,
    probeDomain: vi.fn().mockResolvedValue(undefined),
    probeDomainFast: vi.fn(),
  };
});

vi.mock("@/lib/whois/dns-resolver", () => ({
  warmupDnsCache: vi.fn(),
}));

vi.mock("@/lib/db", () => ({
  recordTldLookupFailure: vi.fn().mockResolvedValue(undefined),
  getTldApiSource: vi.fn().mockResolvedValue(null),
  clearTldFailureStats: vi.fn().mockResolvedValue(undefined),
}));

vi.mock("@/lib/whois/whois-generic", async () => {
  const actual = await vi.importActual<typeof import("./whois-generic")>("./whois-generic");
  return {
    ...actual,
    tryGenericWhoisForDomain: vi.fn().mockResolvedValue(null),
    lookupIpOrAsn: vi.fn().mockResolvedValue(null),
  };
});

vi.mock("@/lib/whois/custom-servers", async () => {
  const actual = await vi.importActual<typeof import("./custom-servers")>("./custom-servers");
  return {
    ...actual,
    queryManualServerRacing: vi.fn().mockResolvedValue(null),
  };
});

vi.mock("@/lib/whois/rdap_client", async () => {
  const actual = await vi.importActual<typeof import("./rdap_client")>("./rdap_client");
  return {
    ...actual,
    lookupRdap: vi.fn().mockRejectedValue(new Error("No RDAP server found")),
  };
});

vi.mock("./third-party-api", () => ({
  lookupViaThirdPartyApi: vi.fn().mockResolvedValue({ status: false }),
}));

const { lookupWhoisWithCache } = await import("./lookup");
const dnsCheck = await import("./dns-check");
const thirdParty = await import("./third-party-api");

beforeEach(() => {
  vi.clearAllMocks();
  // .bb is a built-in scraper (bb_web); an available .bb name makes the
  // registry authoritatively reply "not found".
  (thirdParty.lookupViaThirdPartyApi as ReturnType<typeof vi.fn>).mockResolvedValue({
    status: false,
    error: "Domain not found",
    time: 0.1,
  });
});

describe("lookupWhoisWithCache — authoritative third-party 'not found' (.bb etc.)", () => {
  it("presents the available card even when the DNS probe is inconclusive", async () => {
    (dnsCheck.probeDomain as ReturnType<typeof vi.fn>).mockResolvedValue({
      domain: "fresh-name.bb",
      registrationStatus: "unknown",
      confidence: "low",
      signals: [],
      nameservers: [],
      ipv4: [],
      ipv6: [],
      mx: [],
      hasSsl: null,
    });
    const r = await lookupWhoisWithCache("fresh-name.bb");
    // The registry verdict is a fact: the page must render the available card,
    // NOT "查询失败" with an "该域名未被注册" message underneath (a contradiction).
    expect(r.status).toBe(false);
    expect(r.error).toBe("Domain not found");
    expect(r.dnsProbe?.registrationStatus).toBe("unregistered");
  });

  it("carries a real DNS NXDOMAIN probe into the available card", async () => {
    (dnsCheck.probeDomain as ReturnType<typeof vi.fn>).mockResolvedValue({
      domain: "fresh2.bb",
      registrationStatus: "unregistered",
      confidence: "medium",
      signals: [],
      nameservers: [],
      ipv4: [],
      ipv6: [],
      mx: [],
      hasSsl: null,
    });
    const r = await lookupWhoisWithCache("fresh2.bb");
    expect(r.dnsProbe?.registrationStatus).toBe("unregistered");
    expect(r.dnsProbe?.confidence).toBe("medium");
  });

  it("surfaces a contradiction (not available) when DNS resolves the name", async () => {
    (dnsCheck.probeDomain as ReturnType<typeof vi.fn>).mockResolvedValue({
      domain: "taken.bb",
      registrationStatus: "registered",
      confidence: "high",
      signals: [{ type: "NS", value: "ns1.taken.bb", label: "NS: ns1.taken.bb" }],
      nameservers: ["ns1.taken.bb"],
      ipv4: [],
      ipv6: [],
      mx: [],
      hasSsl: null,
    });
    const r = await lookupWhoisWithCache("taken.bb");
    expect(r.status).toBe(false);
    expect(r.error).toContain("DNS confirms the name is registered");
    expect(r.dnsProbe?.registrationStatus).toBe("registered");
  });
});
