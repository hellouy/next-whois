/**
 * HTTP WHOIS fallback for Identity Digital registries (.ac, .ag).
 *
 * Technical situation:
 * - TCP WHOIS (port 43) to whois.nic.ac / whois.nic.ag is throttled or blocked
 *   from many cloud IP ranges (the registry rate-limits datacenter traffic).
 * - RDAP: no public RDAP endpoint in the IANA bootstrap for these ccTLDs.
 * - The registry's web WHOIS is an ASP.NET anti-forgery form:
 *     1. GET  <base>  → returns __RequestVerificationToken + session cookie
 *     2. POST <base>  → Query=<domain>&QueryType=Domain&token (+ cookie)
 *   → the WHOIS text is inside <pre class="whoisContent"> (HTML-encoded).
 * - HTTPS is deliberately avoided: the registry's TLS certificate is broken;
 *   the plain HTTP endpoint works.
 */

import { safeFetchWithRedirectGuard } from "@/lib/ssrf-guard";

const TIMEOUT_MS = 9_000;

const BASE_BY_TLD: Record<string, string> = {
  ac: "http://whois.nic.ac",
  ag: "http://whois.nic.ag",
};

export function hasIdentityDigitalWebWhois(tld: string): boolean {
  return tld.toLowerCase().replace(/^\./, "") in BASE_BY_TLD;
}

export type IdentityDigitalResult =
  | { success: true; rawWhoisContent: string }
  | { success: false; blocked: boolean; reason: string };

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&#x([0-9a-fA-F]{1,6});/g, (_, h) => {
      const code = parseInt(h, 16);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#(\d{1,6});/g, (_, n) => {
      const code = parseInt(n, 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&mdash;/g, "—")
    .replace(/&ndash;/g, "–");
}

function makeSignal(): AbortSignal {
  if (typeof AbortSignal !== "undefined" && "timeout" in AbortSignal) {
    return (AbortSignal as any).timeout(TIMEOUT_MS);
  }
  const ac = new AbortController();
  setTimeout(() => ac.abort(), TIMEOUT_MS);
  return ac.signal;
}

function getSetCookies(res: Response): string[] {
  if (typeof res.headers.getSetCookie === "function") return res.headers.getSetCookie();
  const v = res.headers.get("set-cookie");
  return v ? [v] : [];
}

/** Extract the WHOIS text from a <pre class="whoisContent"> block. */
function extractWhoisPre(html: string): string | null {
  const m = /<pre[^>]*class="[^"]*whoisContent[^"]*"[^>]*>([\s\S]*?)<\/pre>/i.exec(html);
  if (!m) return null;
  const decoded = decodeHtmlEntities(m[1]);
  const lines = decoded.split(/\r?\n/).map((l) => l.replace(/[ \t]+/g, " ").trim());
  return lines.filter(Boolean).join("\n");
}

export async function lookupIdentityDigitalWebWhois(
  domain: string,
): Promise<IdentityDigitalResult> {
  const tld = domain.split(".").pop()?.toLowerCase() ?? "";
  const base = BASE_BY_TLD[tld];
  if (!base) return { success: false, blocked: false, reason: `no web WHOIS for .${tld}` };

  try {
    // Step 1 — fetch the form to obtain the anti-forgery token + session cookie.
    const getRes = await safeFetchWithRedirectGuard(base, { signal: makeSignal() });
    if (!getRes.ok) {
      return { success: false, blocked: false, reason: `form fetch returned ${getRes.status}` };
    }
    const formHtml = await getRes.text();
    const tokenMatch =
      /<input[^>]*name="__RequestVerificationToken"[^>]*value="([^"]*)"/i.exec(formHtml);
    if (!tokenMatch) {
      return { success: false, blocked: false, reason: "anti-forgery token not found" };
    }
    const cookies = getSetCookies(getRes);

    // Step 2 — submit the query and read the WHOIS <pre> block.
    const postInit: RequestInit = {
      method: "POST",
      signal: makeSignal(),
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        ...(cookies.length > 0 ? { Cookie: cookies.join("; ") } : {}),
      },
      body: new URLSearchParams({
        Query: domain,
        QueryType: "Domain",
        __RequestVerificationToken: tokenMatch[1],
      }).toString(),
    };
    const postRes = await safeFetchWithRedirectGuard(base, postInit);
    const postHtml = await postRes.text();
    const whoisText = extractWhoisPre(postHtml);

    if (whoisText && whoisText.trim().length > 0) {
      return { success: true, rawWhoisContent: whoisText };
    }
    return { success: false, blocked: false, reason: "WHOIS <pre> block not found" };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const blocked = /rate|thrott|blocked|429|timeout/i.test(msg);
    return { success: false, blocked, reason: msg };
  }
}
