import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import React from "react";
import { toast } from "sonner";
import { parse } from "tldts";
import { getSpecialDomain } from "@/lib/whois/lib";
import { useTranslation } from "@/lib/i18n";
import { createLogger } from "@/lib/logger";

const logger = createLogger("utils");

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function isEnter(e: React.KeyboardEvent) {
  // compatible with MacOS
  return e.key === "Enter" && e.keyCode !== 229;
}

export function saveAsFile(filename: string, content: string) {
  /**
   * Save text as file
   * @param filename Filename
   * @param content File content
   * @example
   * saveAsFile("hello.txt", "Hello world!");
   * @see https://developer.mozilla.org/en-US/docs/Web/API/Blob
   */

  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content]));
  a.download = filename;
  a.click();
}

async function copyClipboard(text: string) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return await navigator.clipboard.writeText(text);
  }

  const el = document.createElement("textarea");
  el.value = text;
  // android may require editable
  el.style.position = "absolute";
  el.style.left = "-9999px";
  document.body.appendChild(el);
  el.focus();
  el.select();
  el.setSelectionRange(0, text.length);
  document.execCommand("copy");
  document.body.removeChild(el);
}

export function useClipboard() {
  /**
   * Use clipboard
   * @example
   * const copy = useClipboard();
   * copy("Hello world!");
   */
  const { t } = useTranslation();

  return async (text: string) => {
    try {
      await copyClipboard(text);
      toast.success(t("toast.copied"));
    } catch (e) {
      logger.error("copy failed", e);

      const err = e as Error;
      toast.error(t("toast.copy_failed", { message: err.message }));
    }
  };
}

export function useSaver() {
  const { t } = useTranslation();

  return (filename: string, content: string) => {
    try {
      saveAsFile(filename, content);
      toast.success(t("toast.saved"));
    } catch (e) {
      logger.error("save failed", e);

      toast.error(t("toast.save_failed", { message: toErrorMessage(e) }));
    }
  };
}

export function toSearchURI(query: string | undefined | null) {
  if (!query) return "/";
  const q = query.trim();
  return q ? `/${encodeURIComponent(q)}` : "/";
}

export function includeArgs(from: string, ...args: string[]): boolean {
  return args.some((arg) => from.toLowerCase().includes(arg.toLowerCase()));
}

/**
 * Placeholder values that carry no real information and must not be rendered.
 * Only whole-value matches are filtered, so names like "Na Li" survive.
 */
const INVALID_FIELD_VALUES = new Set([
  "unknown", "n/a", "na", "none", "null", "undefined", "-", "--",
  "redacted for privacy", "not disclosed", "withheld for privacy",
]);

/**
 * True when a parsed WHOIS/RDAP field value is worth displaying.
 *
 * Shared by the result table, registrar card and the section-visibility
 * checks on the query page so a section is never shown with every row
 * filtered out (e.g. a registrant whose only value is "Redacted for
 * Privacy").
 */
export function isValidField(v: string | null | undefined): boolean {
  if (!v || !v.trim()) return false;
  const lower = v.trim().toLowerCase();
  if (INVALID_FIELD_VALUES.has(lower)) return false;
  // "n/a" variants with a trailing dot ("n/a.") are placeholders too.
  if (/^n\/?a\.?$/i.test(lower)) return false;
  return true;
}

export function toErrorMessage(e: any): string {
  return e.message || "Unknown error";
}

export function extractDomain(url: string): string | null {
  try {
    const result = parse(getSpecialDomain(url), {
      allowPrivateDomains: false,
    });

    return result.domain ?? null;
  } catch {
    return null;
  }
}

/**
 * Detect an IPv6 literal (unbracketed or bracketed). IPv6 contains multiple
 * colons that must not be mistaken for scheme (`fe80:` vs `https:`) or port
 * separators, so callers short-circuit to an untouched return.
 */
function looksLikeIpv6(s: string): boolean {
  const t = s.replace(/^\[|\]$/g, "");
  return t.includes("::") || /^[0-9a-fA-F]{1,4}(:[0-9a-fA-F]{1,4}){3,7}$/.test(t);
}

/**
 * Strip a trailing `:port` from a host string without mangling IPv6 literals.
 * Unbracketed IPv6 (e.g. `2001:db8::1`) contains multiple colons, so a bare
 * `host:port` split is ambiguous; leave those untouched. Bracketed IPv6
 * (`[2001:db8::1]:443`) is handled explicitly.
 */
function stripPortFromHost(s: string): string {
  const lastColon = s.lastIndexOf(":");
  if (lastColon < 0) return s;
  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close !== -1) {
      return /^:\d+$/.test(s.substring(close + 1))
        ? s.substring(0, close + 1)
        : s;
    }
  }
  const host = s.substring(0, lastColon);
  const port = s.substring(lastColon + 1);
  if ((host.match(/:/g) || []).length > 0) return s;
  return /^\d+$/.test(port) ? host : s;
}

export function stripUrlToHostname(input: string): string {
  let s = input.trim();
  // IPv6 literals must bypass protocol/port/auth stripping entirely.
  if (looksLikeIpv6(s.replace(/^\[|\]$/g, ""))) {
    const open = s.indexOf("[");
    const close = s.indexOf("]");
    if (open === 0 && close !== -1) return s.slice(open + 1, close);
    return s;
  }
  // Strip full protocol (scheme://) first
  const hadFullProtocol = /^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//.test(s);
  s = s.replace(/^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//i, "");
  // Only strip partial protocol artifacts ("https:/" or "https:") when the full
  // "scheme://" form was NOT present. A bare "host:port" (e.g. example.com:8080)
  // must be preserved — the colon there is a port separator, not a scheme, so
  // only strip when what follows the colon is not purely a port number.
  if (!hadFullProtocol) {
    const partial = s.match(/^([a-zA-Z][a-zA-Z0-9+\-.]*):(\/?)(.*)$/);
    if (partial && !/^\d+$/.test(partial[3])) {
      s = s.replace(/^[a-zA-Z][a-zA-Z0-9+\-.]*:\/?/i, "");
    }
  }
  // Strip any leading slashes remaining
  s = s.replace(/^\/+/, "");
  const slashIdx = s.indexOf("/");
  if (slashIdx !== -1) s = s.substring(0, slashIdx);
  const qIdx = s.indexOf("?");
  if (qIdx !== -1) s = s.substring(0, qIdx);
  const atIdx = s.indexOf("@");
  if (atIdx !== -1) s = s.substring(atIdx + 1);
  s = stripPortFromHost(s);
  return s;
}

/**
 * Sanitise raw search input: strip protocol, path, port, auth — leaving only
 * the hostname / domain / IP portion. Does NOT validate; call
 * validateAndSanitizeInput for full validation.
 */
export function sanitizeInput(raw: string): string {
  let s = raw.trim();
  // 0. Remove all whitespace (e.g. "x .com" → "x.com", "https:// x.com" → "https://x.com")
  s = s.replace(/\s+/g, "");
  // IPv6 literals must bypass protocol/port/auth stripping entirely.
  if (looksLikeIpv6(s.replace(/^\[|\]$/g, ""))) {
    const open = s.indexOf("[");
    const close = s.indexOf("]");
    if (open === 0 && close !== -1) return s.slice(open + 1, close);
    return s;
  }
  // 1. Strip full protocol (https://, http://, ftp://, //, …)
  s = s.replace(/^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//i, "");
  s = s.replace(/^\/\//, "");
  // 2. Strip partial protocol artifacts left by single-slash URLs (https:/X),
  //    but never eat a bare "host:port" (colon followed by digits only).
  {
    const partial = s.match(/^([a-zA-Z][a-zA-Z0-9+\-.]*):(\/?)(.*)$/);
    if (partial && !/^\d+$/.test(partial[3])) {
      s = s.replace(/^[a-zA-Z][a-zA-Z0-9+\-.]*:\/?/i, "");
    }
  }
  // 3. Strip leading slashes
  s = s.replace(/^\/+/, "");
  // 4. Truncate at first path / query / fragment separator
  const sepIdx = s.search(/[/?#]/);
  if (sepIdx !== -1) s = s.substring(0, sepIdx);
  // 5. Strip port number (e.g. example.com:8080, [2001:db8::1]:443)
  s = stripPortFromHost(s);
  // 6. Strip auth prefix (user:pass@host → host)
  const atIdx = s.indexOf("@");
  if (atIdx !== -1 && atIdx < s.length - 1) s = s.substring(atIdx + 1);
  // 7. Remove characters that are never valid in a domain, IP, or ASN.
  //    Covers common typos like "w,.com" → "w.com", "w;.com" → "w.com".
  //    Preserves: letters, digits, dot, hyphen, colon (IPv6), brackets (IPv6
  //    literal), plus non-ASCII bytes (IDN / unicode domains).
  s = s.replace(/[,;`'"!$%^&*()+=<>{}|\\~]/g, "");
  // 8. Collapse consecutive dots and strip leading/trailing dots.
  //    e.g. "..com" → "com", "w..com" → "w.com", "w.com." → "w.com"
  s = s.replace(/\.{2,}/g, ".");
  s = s.replace(/^\.+/, "").replace(/\.+$/, "");
  return s.trim();
}

export type SearchValidationResult = {
  valid: boolean;
  cleaned: string;
  errorKey?: string;
  errorArgs?: Record<string, string>;
};

/**
 * Clean raw user input then validate it.
 * Strategy: be lenient — clean first, validate after.
 * Returns { valid, cleaned } on success or { valid: false, errorKey } on failure.
 */
const MAX_VALIDATED_LENGTH = 300;

export function validateAndSanitizeInput(raw: string): SearchValidationResult {
  const cleaned = sanitizeInput(raw);

  if (!cleaned) {
    return { valid: false, cleaned: "", errorKey: "validation.empty" };
  }

  // Universal length guard (matches the server-side MAX_QUERY_LENGTH = 300)
  if (cleaned.length > MAX_VALIDATED_LENGTH) {
    return { valid: false, cleaned, errorKey: "validation.too_long", errorArgs: { max: String(MAX_VALIDATED_LENGTH) } };
  }

  // ASN
  if (/^AS\d+$/i.test(cleaned)) return { valid: true, cleaned };

  // IPv4 CIDR
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(cleaned)) return { valid: true, cleaned };

  // IPv6 CIDR
  if (/^([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4}\/\d{1,3}$/.test(cleaned)) return { valid: true, cleaned };

  // IPv4
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned)) return { valid: true, cleaned };

  // IPv6
  if (/^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/.test(cleaned)) return { valid: true, cleaned };

  // ── Domain validation ──────────────────────────────────────────────────────

  // Must contain at least one dot
  if (!cleaned.includes(".")) {
    return { valid: false, cleaned, errorKey: "validation.no_dot" };
  }

  // Total length limit per RFC 1035
  if (cleaned.length > 253) {
    return { valid: false, cleaned, errorKey: "validation.too_long" };
  }

  const labels = cleaned.split(".");

  for (const label of labels) {
    if (label.length === 0) {
      return { valid: false, cleaned, errorKey: "validation.invalid_domain" };
    }
    if (label.length > 63) {
      return { valid: false, cleaned, errorKey: "validation.label_too_long" };
    }
    // For ASCII labels, enforce valid characters and hyphen placement
    const isAscii = !/[^\x00-\x7F]/.test(label);
    if (isAscii) {
      if (!/^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$|^[a-zA-Z0-9]$/.test(label)) {
        return { valid: false, cleaned, errorKey: "validation.invalid_chars" };
      }
    }
    // Non-ASCII labels (IDN/unicode): pass through — lenient for internationalised domains
  }

  // TLD must be at least 2 characters
  const tld = labels[labels.length - 1];
  if (tld.length < 2) {
    return { valid: false, cleaned, errorKey: "validation.invalid_tld", errorArgs: { tld: `.${tld}` } };
  }

  // TLD must not be purely numeric — no real ICANN TLD consists only of digits
  // e.g. "555.55", "example.123" are not valid domains
  if (/^\d+$/.test(tld)) {
    return { valid: false, cleaned, errorKey: "validation.invalid_tld", errorArgs: { tld: `.${tld}` } };
  }

  // Validate TLD against the ICANN Public Suffix List via tldts
  // tldts always returns a publicSuffix, must check isIcann for real TLD
  const parsed = parse(cleaned, { allowPrivateDomains: false });
  const hasNonAsciiTld = /[^\x00-\x7F]/.test(tld); // IDN TLD — be lenient
  if (!parsed.isIcann && !hasNonAsciiTld) {
    // Hard rejection: unknown TLD is invalid input. Find best similar TLD
    // suggestion using Levenshtein distance for a smarter error message.
    const suggestion = findClosestTld(tld);
    const errorKey = suggestion
      ? "validation.unknown_tld_suggest"
      : "validation.unknown_tld_gibberish";
    return {
      valid: false,
      cleaned,
      errorKey,
      errorArgs: suggestion
        ? { tld: `.${tld}`, suggestion: `.${suggestion}` }
        : { tld: `.${tld}` },
    };
  }

  return { valid: true, cleaned };
}

// ── TLD suggestion helpers ──────────────────────────────────────────────────

/**
 * A compact list of the most common ICANN TLDs used for closest-match
 * suggestions when the user enters an unknown TLD.
 */
const COMMON_TLDS = [
  "com","net","org","io","dev","app","ai","co","xyz","online","site","tech",
  "info","biz","mobi","pro","name","me","cc","tv","us","uk","ca","au","de",
  "fr","jp","cn","ru","br","in","it","es","nl","se","no","fi","dk","pl","cz",
  "at","ch","be","pt","ie","nz","sg","hk","tw","kr","th","my","id","ph","vn",
  "tr","za","mx","ar","cl","eu","edu","gov","mil","int","museum","blog","live",
  "life","world","today","inc","ltd","group","agency","studio","cloud","code",
  "sh","so","run","link","click","one","moe","fun","space","vip","top","gg",
];

function levenshtein(a: string, b: string): number {
  const m = a.length, n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

/**
 * Find the closest known TLD to the input. Returns the suggestion string
 * (without dot) if distance <= 2, or null if nothing is close enough.
 */
function findClosestTld(input: string): string | null {
  const lower = input.toLowerCase();
  let best: string | null = null;
  let bestDist = Infinity;
  for (const tld of COMMON_TLDS) {
    const dist = levenshtein(lower, tld);
    if (dist < bestDist) {
      bestDist = dist;
      best = tld;
    }
  }
  // Only suggest if reasonably close (distance ≤ 2)
  return bestDist <= 2 ? best : null;
}

export function smartCleanDomain(input: string): string {
  const trimmed = input.trim();
  const hasProtocol = /^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//.test(trimmed);
  const hasPath = !hasProtocol && trimmed.includes("/");

  if (!hasProtocol && !hasPath) {
    const parsed = parse(trimmed, { allowPrivateDomains: false });
    if (parsed.domain) return parsed.domain;
    return trimmed;
  }

  const hostname = stripUrlToHostname(trimmed);
  const parsed = parse(hostname, { allowPrivateDomains: false });
  if (parsed.domain) return parsed.domain;
  return hostname;
}

export function isLikelyUrl(input: string): boolean {
  const s = input.trim();
  return (
    /^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//.test(s) ||
    /^www\.[a-zA-Z0-9]/.test(s) ||
    (s.includes("/") && !s.startsWith("AS") && !/^[\d.:]+\//.test(s))
  );
}

export function extractDomainTld(domain: string): string {
  const parts = domain.split(".");
  return parts.length > 1 ? "." + parts[parts.length - 1] : "";
}

export function isValidDomainTld(domain: string): boolean {
  if (!domain.includes(".")) return true;
  if (/^AS\d+$/i.test(domain)) return true;
  if (/^(\d{1,3}\.){3}\d{1,3}(:\d+|\/\d{1,2})?$/.test(domain)) return true;
  if (/^([0-9a-fA-F]{0,4}:){1,7}/.test(domain)) return true;
  const parts = domain.split(".");
  const tld = parts[parts.length - 1];
  // ICANN minimum TLD length is 2 — single-char "TLDs" like "3" in "2.3" are never valid.
  if (tld.length < 2) return false;
  const hasNonAsciiTld = /[^\x00-\x7F]/.test(tld); // IDN TLD — be lenient
  if (hasNonAsciiTld) return true;
  const parsed = parse(domain, { allowPrivateDomains: false });
  return parsed.isIcann === true;
}

export function cleanDomain(domain: string): string {
  const ipv4CidrMatch = domain.match(/^((\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/);
  if (ipv4CidrMatch) {
    return ipv4CidrMatch[0];
  }

  const ipv6CidrMatch = domain.match(
    /^(([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4})\/(\d{1,3})$/,
  );
  if (ipv6CidrMatch) {
    return ipv6CidrMatch[0];
  }

  const ipMatch = domain.match(
    /^(https?:\/\/)?((\d{1,3}\.){3}\d{1,3})(:\d+)?(\/.*)?$/,
  );
  if (ipMatch) {
    return ipMatch[2];
  }

  const hasProtocol = /^[a-zA-Z][a-zA-Z0-9+\-.]*:\/\//.test(domain);
  const hasPath = !hasProtocol && domain.includes("/");

  if (hasProtocol || hasPath) {
    const hostname = stripUrlToHostname(domain);
    const parsed = parse(hostname, { allowPrivateDomains: false });
    if (parsed.domain) return parsed.domain;
    const fallback = extractDomain(hostname);
    if (fallback) return fallback;
    return hostname;
  }

  const hostname = extractDomain(domain);
  if (hostname) {
    return hostname;
  }

  return domain;
}

export function getWindowHref(): string {
  // if in server side, return empty string
  if (typeof window === "undefined") return "";

  return window.location.href;
}

const STATIC_PAGE_PREFIXES = [
  "/", "/docs", "/tools", "/directory", "/tlds", "/whois-servers",
  "/stamp", "/remind", "/api",
  "/login", "/register", "/dashboard",
  "/dns", "/ssl", "/ip", "/icp", "/http",
  "/about", "/sponsor", "/links", "/changelog",
  "/admin", "/feedback",
  "/og-card", "/404", "/500",
  "/guide", "/nav", "/payment",
  "/forgot-password", "/reset-password", "/sitemap",
  "/faq", "/privacy", "/terms",
];

/**
 * Returns true only when `url` is a WHOIS/RDAP search result route,
 * i.e. it does NOT match any known static page prefix.
 * Used by both the home page and the [...query] results page to decide
 * whether a routeChangeStart should show a loading spinner on the search button.
 */
export function isSearchRoute(url: string): boolean {
  const clean = url.split("?")[0].replace(/^\/(en|zh|zh-tw|de|ru|ja|fr|ko)(\/|$)/, "/");
  return !STATIC_PAGE_PREFIXES.some((p) => clean === p || clean.startsWith(p + "/"));
}

export const CURRENCY_SYMBOL: Record<string, string> = {
  CNY: "¥", USD: "$", EUR: "€", HKD: "HK$", GBP: "£", JPY: "¥",
};
