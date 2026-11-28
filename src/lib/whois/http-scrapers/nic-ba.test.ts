import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { lookupNicBa, buildNicBaUrl } from "./nic-ba";

const NIC_BA_SEARCH = "https://www.nic.ba/?culture=en&handler=DomainSearch";

const GET_HTML = `<!DOCTYPE html><html><body>
<form action="/?culture=en&amp;handler=DomainSearch" method="post">
<input name="__RequestVerificationToken" type="hidden" value="CSRF-TOKEN-123" />
<input id="Input_DomainName" name="Input.DomainName" type="text" />
</form>
</body></html>`;

const TAKEN_HTML = `<!DOCTYPE html><html><body>
<div>example.ba is already registered</div>
<div>Registrar: <span>Example Registrar Inc</span></div>
<div>ns1.example.ba</div>
<div>ns2.example.ba</div>
</body></html>`;

const AVAILABLE_HTML = `<!DOCTYPE html><html><body>
<div>example.ba is available</div>
</body></html>`;

const CAPTCHA_HTML = `<!DOCTYPE html><html><body>
<div>error validating recaptcha</div>
</body></html>`;

describe("lookupNicBa", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockBaFlow(getHtml: string, postHtml: string, options: { getStatus?: number; postStatus?: number; cookie?: string | null } = {}) {
    const { getStatus = 200, postStatus = 200, cookie = ".AspNetCore.Antiforgery.CfDJ8test=abc123; path=/; httponly" } = options;
    const headers: Record<string, string> = {};
    if (cookie !== null) headers["set-cookie"] = cookie;
    const getResp = new Response(getHtml, { status: getStatus, headers });
    const postResp = new Response(postHtml, { status: postStatus });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValueOnce(getResp).mockResolvedValueOnce(postResp));
  }

  it("extracts registrar, status and nameservers for a registered domain", async () => {
    mockBaFlow(GET_HTML, TAKEN_HTML);

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.status).toBe("Registered");
    expect(r.registrar).toBe("Example Registrar Inc");
    expect(r.nameservers).toContain("ns1.example.ba");
    expect(r.nameservers).toContain("ns2.example.ba");
    expect(r.raw).toContain("Domain Name: example.ba");
    expect(r.raw).toContain("Registry: UTIC (.ba)");
  });

  it("reports an available domain with status Available", async () => {
    mockBaFlow(GET_HTML, AVAILABLE_HTML);

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.status).toBe("Available");
  });

  it("treats a reCAPTCHA validation failure as blocked", async () => {
    mockBaFlow(GET_HTML, CAPTCHA_HTML);

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
    expect(r.reason).toContain("CAPTCHA");
  });

  it("treats an unrecognizable result page as blocked", async () => {
    mockBaFlow(GET_HTML, "<html><body>Unknown page</body></html>");

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
  });

  it("reports a failed GET request with the HTTP status", async () => {
    mockBaFlow(GET_HTML, TAKEN_HTML, { getStatus: 500 });

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("GET request failed with HTTP 500");
  });

  it("reports a failed POST request with the HTTP status", async () => {
    mockBaFlow(GET_HTML, TAKEN_HTML, { postStatus: 500 });

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("POST request failed with HTTP 500");
  });

  it("fails when the CSRF token is missing from the search page", async () => {
    mockBaFlow("<html><body><form></form></body></html>", TAKEN_HTML);

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("CSRF token");
  });

  it("fails when the anti-forgery cookie is missing", async () => {
    mockBaFlow(GET_HTML, TAKEN_HTML, { cookie: null });

    const r = await lookupNicBa("example.ba");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("anti-forgery cookie");
  });

  it("submits the parsed domain name and extension with the CSRF token and cookie", async () => {
    mockBaFlow(GET_HTML, TAKEN_HTML);

    await lookupNicBa("example.com.ba");

    const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;
    expect(fetchMock.mock.calls).toHaveLength(2);
    expect(String(fetchMock.mock.calls[0][0])).toBe(NIC_BA_SEARCH);
    const [postUrl, postInit] = fetchMock.mock.calls[1];
    expect(String(postUrl)).toBe(NIC_BA_SEARCH);
    expect(postInit.method).toBe("POST");
    expect(String(postInit.body)).toContain("Input.DomainName=example");
    expect(String(postInit.body)).toContain("Input.DomainExtension=.com.ba");
    expect(String(postInit.body)).toContain("__RequestVerificationToken=CSRF-TOKEN-123");
    expect(String(postInit.headers.Cookie)).toContain(".AspNetCore.Antiforgery");

    mockBaFlow(GET_HTML, TAKEN_HTML);
    await lookupNicBa("example.ba");
    const secondFetch = fetch as unknown as ReturnType<typeof vi.fn>;
    expect(String(secondFetch.mock.calls[1][1].body)).toContain("Input.DomainExtension=.ba");
  });

  it("buildNicBaUrl returns the search page URL", () => {
    expect(buildNicBaUrl("example.ba")).toBe(NIC_BA_SEARCH);
  });
});
