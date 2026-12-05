import { describe, it, expect, vi, afterEach } from "vitest";
import { lookupViaThirdPartyApi } from "./third-party-api";

const AVAILABLE_HTML = `<!DOCTYPE html><html><body>
<pre>--
The Data in the Barbados BB ccTLD Registrar WHOIS database is provided to
you by the Telecommunications Unit ...
</pre></body></html>`;

describe("lookupViaThirdPartyApi bb_web", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("maps the registry's explicit available verdict to a 'not found' error", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(AVAILABLE_HTML, { status: 200 })));

    const r = await lookupViaThirdPartyApi("zz9qq7x3nope.bb", "bb_web");

    expect(r.status).toBe(false);
    expect(r.error).toBe("Domain not found");
  });

  it("does not treat a DNS resolution failure containing 'not found' as available", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new Error("getaddrinfo ENOTFOUND www.whois.telecoms.gov.bb")),
    );

    const r = await lookupViaThirdPartyApi("nic.bb", "bb_web");

    expect(r.status).toBe(false);
    expect(r.error).not.toBe("Domain not found");
    expect(r.error).toContain("BB 注册局查询失败");
  });
});
