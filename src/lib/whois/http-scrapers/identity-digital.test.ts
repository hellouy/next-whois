import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { lookupIdentityDigitalWebWhois, hasIdentityDigitalWebWhois } from "./identity-digital";

const FORM_HTML = `<!DOCTYPE html><html><body>
<form action="/" method="post">
  <input name="Query" type="text" />
  <input name="__RequestVerificationToken" type="hidden" value="TOKEN123" />
</form>
</body></html>`;

const RESULT_HTML = `<html><body>
<pre class="whoisContent">Domain Name: google.ac&#xA;Registry Domain ID: REDACTED&#xA;Registry Expiry Date: 2027-04-03T13:38:02Z&#xA;Registrar: MarkMonitor Inc.&#xA;Name Server: ns1.google.com&#xA;&#x2B;1.2083895740&#xA;</pre>
</body></html>`;

describe("identity-digital web WHOIS", () => {
  beforeEach(() => vi.restoreAllMocks());
  afterEach(() => vi.unstubAllGlobals());

  function mockFetchSequence(handlers: Array<() => Response>) {
    let i = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() => Promise.resolve(handlers[Math.min(i++, handlers.length - 1)]())),
    );
  }

  it("detects .ac/.ag TLDs", () => {
    expect(hasIdentityDigitalWebWhois("ac")).toBe(true);
    expect(hasIdentityDigitalWebWhois(".ag")).toBe(true);
    expect(hasIdentityDigitalWebWhois("com")).toBe(false);
    expect(hasIdentityDigitalWebWhois("")).toBe(false);
  });

  it("performs the GET-token → POST-query flow and decodes the WHOIS <pre>", async () => {
    mockFetchSequence([
      () => new Response(FORM_HTML, { status: 200, headers: { "set-cookie": "ASP.NET_SessionId=abc123" } }),
      () => new Response(RESULT_HTML, { status: 200 }),
    ]);

    const r = await lookupIdentityDigitalWebWhois("google.ac");
    expect(r.success).toBe(true);
    if (r.success) {
      expect(r.rawWhoisContent).toContain("Domain Name: google.ac");
      expect(r.rawWhoisContent).toContain("Registry Expiry Date: 2027-04-03T13:38:02Z");
      expect(r.rawWhoisContent).toContain("Name Server: ns1.google.com");
      expect(r.rawWhoisContent).toContain("+1.2083895740");
    }
  });

  it("fails cleanly when the anti-forgery token is absent", async () => {
    mockFetchSequence([
      () => new Response("<html><body><form></form></body></html>", { status: 200 }),
    ]);

    const r = await lookupIdentityDigitalWebWhois("google.ac");
    expect(r.success).toBe(false);
  });

  it("fails cleanly when the WHOIS <pre> block is missing", async () => {
    mockFetchSequence([
      () => new Response(FORM_HTML, { status: 200 }),
      () => new Response("<html><body><p>No match</p></body></html>", { status: 200 }),
    ]);

    const r = await lookupIdentityDigitalWebWhois("google.ac");
    expect(r.success).toBe(false);
  });
});
