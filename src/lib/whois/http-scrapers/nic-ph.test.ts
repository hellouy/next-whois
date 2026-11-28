import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { lookupNicPh } from "./nic-ph";

const REGISTERED_HTML = `<!DOCTYPE html><html><body>
<div id="alert-message"></div>
<div id="result-whois"><pre>
Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Registrant Name: John Doe
Registrant Organization: Example Org
Name Server: NS1.EXAMPLE.COM
Name Server: NS2.EXAMPLE.COM
Status: clientTransferProhibited
Creation Date:
Expiration Date:
Updated Date:
WHOIS Info for example.com
</pre></div>
<script>var createDate = moment('2016-08-16T07:43:22Z').format('ll');</script>
<script>var expiryDate = moment('2027-08-15T07:43:22Z').format('ll');</script>
<script>var updateDate = moment('2025-01-02T03:04:05Z').format('ll');</script>
</body></html>`;

describe("lookupNicPh", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockFetch(html: string, status = 200) {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(html, { status })));
  }

  it("extracts fields and injects script-sourced dates for a registered domain", async () => {
    mockFetch(REGISTERED_HTML);

    const r = await lookupNicPh("example.com");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.domain).toBe("example.com");
    expect(r.registrar).toBe("Example Registrar, Inc.");
    expect(r.registrant).toBe("John Doe");
    expect(r.registrantOrg).toBe("Example Org");
    expect(r.nameservers).toEqual(["NS1.EXAMPLE.COM", "NS2.EXAMPLE.COM"]);
    expect(r.status).toContain("clientTransferProhibited");
    expect(r.createdDate).toBe("2016-08-16T07:43:22Z");
    expect(r.expiresDate).toBe("2027-08-15T07:43:22Z");
    expect(r.updatedDate).toBe("2025-01-02T03:04:05Z");
    expect(r.rawWhoisContent).toContain("Domain Name: EXAMPLE.COM");
    expect(r.rawWhoisContent).toContain("Creation Date: 2016-08-16T07:43:22Z");
    expect(r.rawWhoisContent).not.toContain("WHOIS Info for");
  });

  it("hits the whois.dot.ph search endpoint with a cleaned lower-case domain", async () => {
    mockFetch(REGISTERED_HTML);

    await lookupNicPh("https://EXAMPLE.COM/");

    const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;
    const url = String(fetchMock.mock.calls[0][0]);
    expect(url).toBe("https://whois.dot.ph/whois?search=example.com");
  });

  it("reports an available domain as not found", async () => {
    mockFetch(`<!DOCTYPE html><html><body><div id="alert-message">Domain is available.</div></body></html>`);

    const r = await lookupNicPh("zz9qq7x3nope.com");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("not found");
  });

  it("treats a CAPTCHA page as blocked", async () => {
    mockFetch(`<!DOCTYPE html><html><body>Please complete the captcha to continue</body></html>`);

    const r = await lookupNicPh("example.com");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
    expect(r.reason).toContain("CAPTCHA");
  });

  it("treats 403 responses as blocked", async () => {
    mockFetch(REGISTERED_HTML, 403);

    const r = await lookupNicPh("example.com");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
    expect(r.reason).toContain("HTTP 403");
  });

  it("reports the HTTP status when a non-2xx body has no WHOIS block", async () => {
    mockFetch(`<!DOCTYPE html><html><body><div id="alert-message"></div></body></html>`, 500);

    const r = await lookupNicPh("example.com");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("HTTP 500");
  });

  it("fails when the WHOIS block has no parseable fields", async () => {
    mockFetch(`<!DOCTYPE html><html><body><div id="alert-message"></div>
<div id="result-whois"><pre>Domain Name: EXAMPLE.COM</pre></div></body></html>`);

    const r = await lookupNicPh("example.com");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("Could not parse");
  });
});
