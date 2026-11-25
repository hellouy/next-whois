import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { lookupNicGw } from "./nic-gw";

// Captured from the live registry (2026-11): registar.nic.gw renders the
// whois article and THEN dies with a PHP fatal, so registered lookups come
// back as HTTP 500 with the full payload in the body, followed by the
// WordPress error page. The commented-out Technical Contact fieldset must
// be ignored by the parser.
const REGISTERED_500_HTML = `<!DOCTYPE html>
<html lang="en-US">
<head><title>nic.gw | nic.gw - O dominio da internet na Guiné Bissau</title></head>
<body>
<header class="title">
  <div class="row">
    <div class="col-12">
      <h2>nic.gw</h2>
    </div>
  </div>
</header>

<article class="post">
  <div class="row white">
    <div class="col-12">
      <fieldset>
        <span>General data</span>

        <label>Submission Date:</label>
        29/07/2014
        <label>Expiration Date:</label>
        27/07/2028
        <label>Status:</label>
        ACTIVE
      </fieldset>

      <fieldset>
        <span>Registrant</span>
        <label>Name:</label>
        ARN – Autoridade Reguladora Nacional
        <label>Address:</label>
        Av. Domingos Ramos / Praça Cheguevara, Caixa Postal: 1372, Guiné-Bissau
        <label>Phone:</label>
        (+245) 3204874
        <label>E-mail:</label>
        <a href="info@arn.gw">info@arn.gw</a>
      </fieldset>

      <fieldset>
        <span>Administrative Contact</span>
        <label>Name:</label>
        ARN – Autoridade Reguladora Nacional
        <label>Address:</label>
        Av. Domingos Ramos / Praça Cheguevara, Caixa Postal: 1372, Guiné-Bissau
        <label>Phone:</label>
        (+245) 3204874
        <label>E-mail:</label>
        <a href="info@arn.gw">info@arn.gw</a>
      </fieldset>

      <!-- Tentativa de adicionar um formulario de contact anonimo
        <fieldset>
          <span>Technical Contact</span>
          <label>Confidential</label>
        -->

<!DOCTYPE html>
<html>
<head><title>WordPress &rsaquo; Error</title></head>
<body>
<div id="error-page"><div class="wp-die-message"><p>Ocorreu um erro crítico neste site.</p></div></div>
</body>
</html>
`;

const UNREGISTERED_404_HTML = `<!DOCTYPE html>
<html><head><title>Page not found | nic.gw</title></head>
<body><h1>Page not found</h1><p>The page you requested does not exist.</p></body></html>`;

const WP_DIE_ONLY_500_HTML = `<!DOCTYPE html>
<html><head><title>WordPress &rsaquo; Error</title></head>
<body><div id="error-page"><div class="wp-die-message"><p>Ocorreu um erro crítico neste site.</p></div></div></body></html>`;

function mockFetch(status: number, body: string) {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(new Response(body, { status })),
  );
}

function lastFetchUrl(): string {
  const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;
  return String(fetchMock.mock.calls[fetchMock.mock.calls.length - 1][0]);
}

describe("lookupNicGw", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("parses WHOIS data from a 500 response (registry fatals after rendering the article)", async () => {
    mockFetch(500, REGISTERED_500_HTML);

    const r = await lookupNicGw("nic.gw");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.rawWhoisContent).toContain("Domain Name: nic.gw");
    expect(r.rawWhoisContent).toContain("Creation Date: 2014-07-29");
    expect(r.rawWhoisContent).toContain("Registry Expiry Date: 2028-07-27");
    expect(r.rawWhoisContent).toContain("Status: ACTIVE");
    expect(r.rawWhoisContent).toContain(
      "Registrar: ARN - Autoridade Reguladora Nacional (.gw Registry)",
    );
    expect(r.rawWhoisContent).toContain(
      "Registrant Name: ARN – Autoridade Reguladora Nacional",
    );
    expect(r.rawWhoisContent).toContain("Registrant Phone: (+245) 3204874");
    expect(r.rawWhoisContent).toContain("Registrant Email: info@arn.gw");
    expect(r.rawWhoisContent).toContain("Admin Name: ARN – Autoridade Reguladora Nacional");
    expect(r.rawWhoisContent).toContain(">>> Source: registar.nic.gw web WHOIS <<<");
  });

  it("queries the canonical /en/whois/ URL with a hyphenated slug", async () => {
    mockFetch(500, REGISTERED_500_HTML);

    await lookupNicGw("nic.gw");

    expect(lastFetchUrl()).toBe("https://registar.nic.gw/en/whois/nic-gw/");
  });

  it("ignores the commented-out Technical Contact fieldset", async () => {
    mockFetch(500, REGISTERED_500_HTML);

    const r = await lookupNicGw("nic.gw");

    expect(r.success).toBe(true);
    if (!r.success) return;
    expect(r.rawWhoisContent).not.toContain("Technical Contact");
    expect(r.rawWhoisContent).not.toContain("Confidential");
  });

  it("reports unregistered domains (HTTP 404)", async () => {
    mockFetch(404, UNREGISTERED_404_HTML);

    const r = await lookupNicGw("zzqxxwlkjhg.gw");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("not found");
  });

  it("fails with the HTTP status when a 500 body contains no fieldsets", async () => {
    mockFetch(500, WP_DIE_ONLY_500_HTML);

    const r = await lookupNicGw("nic.gw");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("HTTP 500");
  });

  it("flags 429 as blocked (rate limiting)", async () => {
    mockFetch(429, "");

    const r = await lookupNicGw("nic.gw");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(true);
  });

  it("returns a non-blocked failure on network errors", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("fetch failed")));

    const r = await lookupNicGw("nic.gw");

    expect(r.success).toBe(false);
    if (r.success) return;
    expect(r.blocked).toBe(false);
    expect(r.reason).toContain("fetch failed");
  });

  it("normalizes protocol/www/case input before building the slug", async () => {
    mockFetch(500, REGISTERED_500_HTML);

    await lookupNicGw("HTTPS://WWW.NIC.GW/");

    expect(lastFetchUrl()).toBe("https://registar.nic.gw/en/whois/www-nic-gw/");
  });
});
