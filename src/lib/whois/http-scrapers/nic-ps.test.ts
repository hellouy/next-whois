import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { lookupNicPs } from "./nic-ps";

const REGISTERED_HTML = `<!DOCTYPE html><html><body>
<div id="whois-pretty"><dl class="row"><dt>Domain Name</dt><dd>EXAMPLE.PS</dd></dl></div>
<div id="whois-raw"><pre>Domain Name: EXAMPLE.PS
Creation Date: 2020-01-01T00:00:00Z
Registry Expiry Date: 2027-01-01T00:00:00Z
Domain Status: Active
Name Server: NS1.EXAMPLE.COM
Registrar: Example Registrar
</pre></div>
</body></html>`;

const AVAILABLE_HTML = `<!DOCTYPE html><html><body>
<div id="whois-pretty"><dl class="row"><dt>Status</dt><dd>Not Found</dd></dl></div>
<div id="whois-raw"><pre>No matching domain found.</pre></div>
</body></html>`;

describe("lookupNicPs", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockFetch(html: string, status = 200, headers: Record<string, string> = {}) {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(html, { status, headers })));
  }

  it("returns the raw WHOIS pre text for a registered domain", async () => {
    mockFetch(REGISTERED_HTML);

    const r = await lookupNicPs("example.ps");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.rawWhoisContent).toContain("Domain Name: EXAMPLE.PS");
    expect(r.rawWhoisContent).toContain("Registry Expiry Date: 2027-01-01T00:00:00Z");
  });

  it("reports a domain without a Domain Name line as not found", async () => {
    mockFetch(AVAILABLE_HTML);

    const r = await lookupNicPs("zz9qq7x3nope.ps");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("not found");
  });

  it("treats a Cloudflare challenge page as blocked", async () => {
    mockFetch(`<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><form id="challenge-form"></form></body></html>`);

    const r = await lookupNicPs("example.ps");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
    expect(r.reason).toContain("Cloudflare");
  });

  it("treats 403 responses as blocked", async () => {
    mockFetch(REGISTERED_HTML, 403);

    const r = await lookupNicPs("example.ps");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
    expect(r.reason).toContain("HTTP 403");
  });

  it("reports the HTTP status when a non-2xx page has no WHOIS block", async () => {
    mockFetch(`<!DOCTYPE html><html><body>Gateway error</body></html>`, 503);

    const r = await lookupNicPs("example.ps");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("HTTP 503");
  });

  it("hits the pnina.ps whois endpoint with a cleaned lower-case domain", async () => {
    mockFetch(REGISTERED_HTML);

    await lookupNicPs("https://EXAMPLE.PS/");

    const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;
    const url = String(fetchMock.mock.calls[0][0]);
    expect(url).toBe("https://www.pnina.ps/whois/?domain=example.ps");
  });
});
