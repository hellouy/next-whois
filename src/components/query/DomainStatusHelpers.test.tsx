import { describe, it, expect } from "vitest";
import { getDomainRegistrationStatus } from "./DomainStatusHelpers";
import { initialWhoisAnalyzeResult, type WhoisAnalyzeResult } from "@/lib/whois/types";

function makeResult(overrides: Partial<WhoisAnalyzeResult>): WhoisAnalyzeResult {
  return {
    ...initialWhoisAnalyzeResult,
    domain: "china.tn",
    ...overrides,
  };
}

describe("getDomainRegistrationStatus", () => {
  it("treats a domain with registrar + creation date (no expiry) as registered", () => {
    const r = makeResult({
      registrar: "SAFOZI",
      creationDate: "2023-01-25T17:42:02.000Z",
      expirationDate: "Unknown",
      status: [{ status: "TRANSFER_PROHIBITED", url: "" }],
      rawWhoisContent: "Domain Name: china.tn\nRegistrar: SAFOZI\nCreation Date: 2023-01-25",
    });

    const s = getDomainRegistrationStatus(r, "zh");
    expect(s.type).toBe("registered");
  });

  it("treats a domain with only name servers as registered even when raw text mentions reserved", () => {
    const r = makeResult({
      registrar: "Unknown",
      creationDate: "Unknown",
      expirationDate: "Unknown",
      nameServers: ["ns1.example.com", "ns2.example.com"],
      status: [{ status: "registry-reserved", url: "" }],
      rawWhoisContent: "Domain Name: foo.ro\nThis domain is reserved by the registry",
    });

    const s = getDomainRegistrationStatus(r, "en");
    expect(s.type).toBe("registered");
  });

  it("keeps reserved when registrar exists but registry-reserved status is present without dates or name servers", () => {
    const r = makeResult({
      registrar: "GM-NIC (CYPDOM) — Gambia ccTLD Registry",
      creationDate: "Unknown",
      expirationDate: "Unknown",
      nameServers: [],
      status: [{ status: "registry-reserved", url: "" }],
      rawWhoisContent: "Domain Name: china.gm\nStatus: registry-reserved\n>>> Source: nic.gm web WHOIS <<<",
    });

    const s = getDomainRegistrationStatus(r, "zh");
    expect(s.type).toBe("reserved");
  });

  it("keeps reserved when there is no registration evidence at all", () => {
    const r = makeResult({
      registrar: "Unknown",
      creationDate: "Unknown",
      expirationDate: "Unknown",
      nameServers: [],
      status: [{ status: "registry-reserved", url: "" }],
      rawWhoisContent: "Domain Name: china.gm\nThis domain is reserved by the registry",
    });

    const s = getDomainRegistrationStatus(r, "zh");
    expect(s.type).toBe("reserved");
  });

  it("keeps prohibited when there is no registration evidence at all", () => {
    const r = makeResult({
      registrar: "Unknown",
      creationDate: "Unknown",
      expirationDate: "Unknown",
      nameServers: [],
      status: [{ status: "prohibited", url: "" }],
      rawWhoisContent: "Domain Name: blocked.tld\nDomain not available for registration",
    });

    const s = getDomainRegistrationStatus(r, "zh");
    expect(s.type).toBe("prohibited");
  });

  it("does not flag a registry copyright notice containing 'legal action' as a dispute (.aw)", () => {
    const r = makeResult({
      domain: "org.aw",
      registrar: "SETAR N.V.",
      creationDate: "2016-03-24",
      expirationDate: "Unknown",
      updatedDate: "2019-05-09",
      nameServers: ["daisy.ns.cloudflare.com", "sid.ns.cloudflare.com"],
      status: [{ status: "active", url: "" }],
      rawWhoisContent:
        "Domain name: org.aw\nStatus: active\n\nRegistrar:\n   SETAR N.V.\n\nDomain nameservers:\n   daisy.ns.cloudflare.com\n   sid.ns.cloudflare.com\n\nCreation Date: 2016-03-24\n\nCopyright notice: No part of this publication may be reproduced,\npublished, stored in a retrieval system, or transmitted, in any form\nor by any means, electronic, mechanical, recording, or otherwise,\nwithout prior permission of Setar. Any use of this material for\nadvertising, targeting commercial offers or similar activities is\nexplicitly forbidden and liable to result in legal action.",
    });

    const s = getDomainRegistrationStatus(r, "zh");
    expect(s.type).toBe("registered");
  });

  it("still flags an explicit UDRP/dispute status after narrowing the generic legal phrases", () => {
    const r = makeResult({
      registrar: "Example Registrar",
      creationDate: "2020-01-01",
      expirationDate: "2027-01-01",
      nameServers: ["ns1.example.com"],
      status: [{ status: "pending udrp", url: "" }],
      rawWhoisContent:
        "Domain Name: disputed.example\nStatus: pending udrp\nRegistrar: Example Registrar\nCreation Date: 2020-01-01",
    });

    const s = getDomainRegistrationStatus(r, "en");
    expect(s.type).toBe("dispute");
  });

  it("still flags a 'status: in dispute' line after narrowing the generic legal phrases", () => {
    const r = makeResult({
      registrar: "Example Registrar",
      creationDate: "2020-01-01",
      expirationDate: "Unknown",
      nameServers: [],
      status: [{ status: "in dispute", url: "" }],
      rawWhoisContent: "Domain Name: disputed2.example\nStatus: in dispute\nRegistrar: Example Registrar",
    });

    const s = getDomainRegistrationStatus(r, "en");
    expect(s.type).toBe("dispute");
  });
});
