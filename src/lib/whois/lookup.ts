import { MAX_WHOIS_FOLLOW, LOOKUP_TIMEOUT } from "@/lib/env";
import { WhoisResult, WhoisRawResult, WhoisAnalyzeResult, PremiumCheckResult } from "@/lib/whois/types";
import { getDomainPricing, getDomainTransferNegotiable } from "@/lib/pricing/client";
import {
  getJsonRedisValueWithTtl,
  setJsonRedisValue,
  isRedisAvailable,
  getWhoisDbCache,
  setWhoisDbCache,
  setWhoisRateLimit,
  checkWhoisRateLimit,
} from "@/lib/server/redis";
import { analyzeWhois } from "@/lib/whois/common_parser";
import { extractDomain } from "@/lib/utils";
import { lookupRdap, convertRdapToWhoisResult, RdapResponse, RDAP_OUTER_TIMEOUT_MS, hasRdapServerForTld } from "@/lib/whois/rdap_client";
import { getCnReservedSldInfo } from "@/lib/whois/cn-reserved-sld";
import { probeDomain, probeDomainFast, FastProbeResult } from "@/lib/whois/dns-check";
import { checkDomainPremium } from "@/lib/server/premium-check";
import { warmupDnsCache } from "@/lib/whois/dns-resolver";
import { enrichDomainInfo } from "@/lib/server/domain-enrichment";
import { fetchDsRecords } from "@/lib/server/dns-ds";
import { saveEnrichment, readEnrichment } from "@/lib/server/domain-enrichment-db";
import {
  isWhoisRateLimited,
  isNotRegisteredWhoisResponse,
  isIanaFallback,
  detectWhoisError,
  isEmptyResult,
  isPolicyBannerOnly,
  isIPAddress,
  isASNumber,
  toAsciiDomain,
} from "@/lib/whois/whois-patterns";
import { ScraperRequiredError, queryManualServerRacing } from "@/lib/whois/custom-servers";
import { lookupIpOrAsn, tryGenericWhoisForDomain, mergeResults, pickStr } from "@/lib/whois/whois-generic";
import { initialWhoisAnalyzeResult } from "@/lib/whois/types";
import { recordTldLookupFailure, getTldApiSource, clearTldFailureStats } from "@/lib/db";
import { lookupViaThirdPartyApi, ThirdPartyApiSource } from "./third-party-api";

// ── Built-in HTTP-scraper fallbacks ─────────────────────────────────────────
// TLDs listed here have a known HTTP scraper and will automatically use it
// even without admin configuration in the database.  This covers ccTLDs whose
// native TCP WHOIS/RDAP always times out from cloud IPs.
const BUILTIN_SCRAPERS: Record<string, ThirdPartyApiSource> = {
  ph: "ph_web", // whois.dot.ph — TCP:43 times out; RDAP not available
  tt: "tt_web", // nic.tt — no TCP WHOIS; RDAP ENOTFOUND; web WHOIS at nic.tt/cgi-bin/search.pl
  gm: "gm_web", // nic.gm — TCP:43 silent; whois.nic.gm unresolvable; no RDAP; tri-state web WHOIS
  bb: "bb_web", // .bb — no TCP WHOIS/RDAP; web WHOIS at whois.telecoms.gov.bb/status/<domain>
};

warmupDnsCache([
  // gTLD / IANA / RIR
  "whois.verisign-grs.com", "whois.pir.org", "whois.iana.org",
  "whois.afilias.net", "whois.apnic.net",
  "whois.arin.net", "whois.ripe.net", "whois.lacnic.net", "whois.afrinic.net",
  // Popular gTLD registry WHOIS
  "whois.centralnic.com", "whois.donuts.co", "whois.afilias-grs.info",
  "whois.nic.google", "whois.godaddy.com", "whois.uniregistry.net",
  "whois.publicinterestregistry.org",
  // High-traffic ccTLD WHOIS servers
  "whois.nic.hu", "whois.jprs.jp", "whois.registro.br",
  "whois.nic.fr", "whois.denic.de", "whois.nic.uk",
  "whois.cnnic.cn", "whois.nic.it", "whois.tcinet.ru",
  "whois.dns.pl", "whois.dnsbelgium.be", "whois.domreg.lt",
  "whois.nic.au", "whois.srs.net.nz", "whois.teleinfo.cn",
  // Additional ccTLD servers
  "whois.nic.es", "whois.nic.se", "whois.norid.no",
  "whois.nic.fi", "whois.dk-hostmaster.dk", "whois.domain.fi",
  "whois.nic.ch", "whois.switch.ch", "whois.nic.at",
  "whois.nic.cz", "whois.sk-nic.sk", "whois.nic.ro",
  "whois.registry.net.za", "whois.nic.ng", "whois.rnids.rs",
  "whois.nic.co.uk", "whois.nominet.org.uk",
  "whois.nic.kr", "whois.twnic.net.tw", "whois.pandi.or.id",
  "whois.vnnic.vn", "whois.thnic.co.th", "whois.nic.ir",
  "whois.nic.tr", "whois.pknic.net.pk", "whois.nic.mx",
]);

// ── L1 in-process cache (60 s / 2 000 entries, LRU eviction) ─────────────────
// Increased from 30 s / 500 to absorb more repeated queries between Redis
// round-trips while keeping memory bounded.  LRU eviction keeps hot domains
// alive longer, evicting cold entries first.
const L1_TTL_MS = 60_000;
const L1_MAX = 2_000;
type MemEntry = { value: WhoisResult; expiresAt: number };
const _memCache = new Map<string, MemEntry>();

function l1Get(key: string): WhoisResult | null {
  const entry = _memCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) { _memCache.delete(key); return null; }
  // LRU: re-insert to move to Map end (most-recently-used position).
  _memCache.delete(key);
  _memCache.set(key, entry);
  return entry.value;
}

// ── In-flight deduplication ───────────────────────────────────────────────────
// Prevents thundering-herd on cache misses: if N requests arrive simultaneously
// for the same uncached domain, only the first spawns a real lookup; the rest
// await the shared Promise and get the result for free.
const _inflight = new Map<string, Promise<WhoisResult>>();

/**
 * Compute approximate remaining TTL (seconds) from the stored result's
 * cachedAt + cacheTtl timestamps — no Redis round-trip needed.
 * Used in place of getRemainingTtl() on L1 cache hits to save one network call.
 */
function l1ComputeRemainingTtl(r: WhoisResult): number | null {
  if (!r.cacheTtl || !r.cachedAt) return null;
  const ageS = (Date.now() - r.cachedAt) / 1000;
  return Math.max(0, Math.round(r.cacheTtl - ageS));
}

function l1Set(key: string, value: WhoisResult) {
  // Remove first so existing keys are moved to MRU position (LRU Map semantics).
  if (_memCache.has(key)) _memCache.delete(key);
  if (_memCache.size >= L1_MAX) {
    // Evict the LRU entry (first/oldest key in insertion order).
    const oldest = _memCache.keys().next().value;
    if (oldest) _memCache.delete(oldest);
  }
  _memCache.set(key, { value, expiresAt: Date.now() + L1_TTL_MS });
}

// ── Stale-While-Revalidate ────────────────────────────────────────────────────
// When a cached result has less than SWR_THRESHOLD of its TTL remaining, the
// current request is served the stale (but valid) result immediately, while a
// background refresh is triggered to repopulate the cache.  Hot domains never
// stall users at cache-miss time — they always get a fast cached response.
const SWR_THRESHOLD = 0.10; // Refresh when <10% of TTL remains

/**
 * Kick off a background cache refresh for a domain.
 * Uses the in-flight map to avoid spawning duplicate refreshes when multiple
 * requests see a stale entry within the same SWR window.
 */
function triggerBackgroundRefresh(domain: string): void {
  const key = `whois:${toAsciiDomain(domain) || domain}`;
  if (_inflight.has(key)) return;
  const refreshPromise = lookupWhois(domain).then(async (result) => {
    if (result.status) {
      const ttl = computeSmartTtl(result);
      const now = Date.now();
      const toStore: WhoisResult = { ...result, cachedAt: now, cacheTtl: ttl };
      l1Set(key, toStore);
      if (ttl > 0) {
        if (isRedisAvailable()) {
          setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
        } else {
          setWhoisDbCache(key, JSON.stringify(toStore), ttl).catch(() => {});
        }
      }
    }
    return result;
  });
  _inflight.set(key, refreshPromise);
  refreshPromise.catch(() => {}).finally(() => {
    if (_inflight.get(key) === refreshPromise) _inflight.delete(key);
  });
}

/**
 * Evicts all L1 in-memory lookup results whose domain ends with `.{tld}`.
 * Called by the admin server-save/delete flow so the next query hits the
 * freshly configured server rather than returning a stale cached result.
 * Returns the number of entries evicted.
 */
export function invalidateLookupCacheForTld(tld: string): number {
  const suffix = `.${tld.toLowerCase().replace(/^\./, "")}`;
  let count = 0;
  for (const key of [..._memCache.keys()]) {
    const domain = key.startsWith("whois:") ? key.slice(6) : key;
    if (domain === tld || domain.endsWith(suffix)) {
      _memCache.delete(key);
      count++;
    }
  }
  return count;
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timeout")), ms);
    promise.then(
      (v) => { clearTimeout(timer); resolve(v); },
      (e) => { clearTimeout(timer); reject(e); },
    );
  });
}

/**
 * Race `promise` against a timer that resolves `fallback` after `ms` ms.
 * Unlike `withTimeout` (which rejects on timeout), the timer here produces a
 * value so the caller gets a non-throwing "give up" answer. The timer is
 * cleared when `promise` settles first — otherwise each race leaks a live
 * timer until it fires, which piles up on long-running (self-hosted) processes.
 */
function raceWithFallback<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(fallback), ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

// Build the DNS probe for an authoritative registry "not found"/no-match verdict.
// The registry verdict is the fact; DNS is enrichment. If DNS contradicts it (the
// name resolves — registrationStatus === "registered"), the registry "not found"
// is a server misconfiguration or the wrong server: callers must surface that as
// a lookup-failed rather than a false "available". Otherwise present a synthetic
// "unregistered" probe carrying whatever real DNS signals were collected.
function buildUnregisteredProbe(
  domain: string,
  probe: import("@/lib/whois/dns-check").DnsProbeResult | undefined,
): { contradiction: boolean; probe: import("@/lib/whois/dns-check").DnsProbeResult } {
  if (probe && probe.registrationStatus === "registered") {
    return { contradiction: true, probe };
  }
  return {
    contradiction: false,
    probe: {
      domain,
      registrationStatus: "unregistered",
      confidence: probe?.confidence ?? "high",
      signals: probe?.signals ?? [],
      nameservers: probe?.nameservers ?? [],
      ipv4: probe?.ipv4 ?? [],
      ipv6: probe?.ipv6 ?? [],
      mx: probe?.mx ?? [],
      hasSsl: probe?.hasSsl ?? null,
    },
  };
}

// ── Transient-failure detection ───────────────────────────────────────────────
// Returns true when a failed lookup result is worth retrying (network blip,
// empty response, timeout) vs. a definitive failure that retrying cannot fix.
function isTransientLookupFailure(result: WhoisResult): boolean {
  if (result.status) return false;
  const err = (result.error ?? "").toLowerCase();
  // Definitive: IANA fallback ("No WHOIS/RDAP server available for this TLD")
  if (err.includes("no whois") && err.includes("available")) return false;
  // Definitive: server reports TLD not supported ("WHOIS/RDAP not available for this TLD")
  if (err.includes("not available for this tld") || err.includes("not supported")) return false;
  // Definitive: DNS confirmed the domain is unregistered
  if (result.dnsProbe?.registrationStatus === "unregistered") return false;
  // Definitive: RDAP authoritatively said the domain does not exist (HTTP 404)
  if (err.includes("domain not found")) return false;
  // Everything else (timeout, connection reset, empty response, rate-limited)
  // is potentially transient — worth one automatic retry.
  return true;
}

// ── Smart cache TTL ───────────────────────────────────────────────────────────
export function computeSmartTtl(result: WhoisResult): number {
  if (!result.status || !result.result) return 0;
  const r = result.result;

  const isIpQuery =
    (r.cidr    && r.cidr    !== "Unknown") ||
    (r.inetNum && r.inetNum !== "Unknown") ||
    (r.inet6Num && r.inet6Num !== "Unknown") ||
    (r.originAS && r.originAS !== "Unknown") ||
    (r.netRange && r.netRange !== "Unknown");
  if (isIpQuery) return 86_400;

  const statuses = (r.status || []).map((s) => s.status?.toLowerCase() ?? "");
  if (statuses.some((s) => s.includes("registry-reserved") || s.includes("pending"))) return 43_200;

  const isRegistered = !!(
    (r.registrar && r.registrar !== "Unknown") ||
    (r.expirationDate && r.expirationDate !== "Unknown") ||
    (r.creationDate && r.creationDate !== "Unknown") ||
    (r.nameServers && r.nameServers.length > 0)
  );
  if (!isRegistered) return 300;

  const remaining = r.remainingDays;
  if (remaining !== null && remaining !== undefined) {
    if (remaining <= 0)   return 600;
    if (remaining <= 7)   return 1_800;
    if (remaining <= 60)  return 3_600;
    if (remaining <= 180) return 21_600;
  }
  return 43_200;
}

// ── Cache-aware public entry point ────────────────────────────────────────────
export async function lookupWhoisWithCache(
  domain: string,
  options: { nocache?: boolean; cacheOnly?: boolean } = {},
): Promise<WhoisResult> {
  const cnReserved = getCnReservedSldInfo(domain);
  if (cnReserved) {
    return {
      time: 0, status: true, cached: false, cacheTtl: 43_200, source: "whois",
      result: {
        ...initialWhoisAnalyzeResult,
        domain,
        status: [{ status: "registry-reserved", url: "" }],
        rawWhoisContent: `[CN Reserved] ${cnReserved.descZh}`,
      },
    };
  }

  // T001: Normalize IDN domains to ACE/punycode before computing the cache key.
  // This ensures e.g. "münchen.de" and "xn--mnchen-3ya.de" share the same
  // cache entry, preventing duplicate lookups for identical domains.
  const key = `whois:${toAsciiDomain(domain) || domain}`;

  // T008: When a cache hit's result predates the domain-info enrichment feature
  // (missing the optional enrichment fields), hydrate it from the
  // domain_enrichments store so repeat visitors still see parking / NS
  // attribution data without a fresh registry round-trip.
  const supplementFromEnrichment = async (r: WhoisResult): Promise<void> => {
    if (!r.result || !r.result.domain) return;
    const res = r.result;
    if (res.parkingProvider !== undefined || res.nsAttributions !== undefined) return; // already enriched
    const hit = await readEnrichment(res.domain).catch(() => null);
    if (!hit || hit.stale) return;
    const e = hit.row;
    if (e.parkingProvider) res.parkingProvider = e.parkingProvider;
    if (e.parkingKind) res.parkingKind = e.parkingKind;
    if (e.nsAttributions) res.nsAttributions = e.nsAttributions;
    if (e.whoisServerAttribution) res.whoisServerAttribution = e.whoisServerAttribution;
    if (e.forSale !== null) res.forSale = e.forSale;
    if (e.forSaleSource) res.forSaleSource = e.forSaleSource;
    if (e.dateSanity) res.dateSanity = e.dateSanity;
    if (e.registrantPrivacy !== null) res.registrantPrivacy = e.registrantPrivacy;
    if (e.registrarIanaId) {
      res.registrarIanaId = e.registrarIanaId;
      if (res.ianaId === "N/A") res.ianaId = e.registrarIanaId;
    }
  };

  if (!options.nocache) {
    // L1 — in-process memory (fastest, no network)
    const l1Hit = l1Get(key);
    if (l1Hit) {
      // Compute remaining TTL locally — avoids an extra Redis round-trip on every
      // L1 cache hit. The result is accurate to within the L1 TTL window.
      const remainingTtl = l1ComputeRemainingTtl(l1Hit);
      // T003 SWR: if this entry is within the stale window, refresh in the background
      // so the *next* request gets a fresh result without blocking this one.
      if (remainingTtl !== null && l1Hit.cacheTtl && remainingTtl < l1Hit.cacheTtl * SWR_THRESHOLD) {
        triggerBackgroundRefresh(domain);
      }
      const r1 = { ...l1Hit, time: 0, cached: true, cachedAt: l1Hit.cachedAt, cacheTtl: remainingTtl ?? l1Hit.cacheTtl };
      if (r1.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) void enrichWithPremium(r1, domain, key);
      await supplementFromEnrichment(r1);
      return r1;
    }
    // L2 — Redis (Upstash HTTP preferred, ioredis TCP standby)
    if (isRedisAvailable()) {
      const l2 = await getJsonRedisValueWithTtl<WhoisResult>(key);
      if (l2) {
        l1Set(key, l2.value);
        // T003 SWR: check stale condition from remaining Redis TTL
        if (l2.remainingTtl !== null && l2.value.cacheTtl && l2.remainingTtl < l2.value.cacheTtl * SWR_THRESHOLD) {
          triggerBackgroundRefresh(domain);
        }
        const r2 = { ...l2.value, time: 0, cached: true, cachedAt: l2.value.cachedAt, cacheTtl: l2.remainingTtl ?? l2.value.cacheTtl };
        if (r2.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) void enrichWithPremium(r2, domain, key);
        await supplementFromEnrichment(r2);
        return r2;
      }
    }
    // L3 — PostgreSQL fallback (used when both Redis tiers are unavailable)
    if (!isRedisAvailable()) {
      const l3Raw = await getWhoisDbCache(key);
      if (l3Raw) {
        try {
          const l3 = JSON.parse(l3Raw) as WhoisResult;
          l1Set(key, l3);
          // T003 SWR (DB tier): mirror the L1/L2 stale-window refresh so the
          // next request gets a fresh result without blocking this one.
          if (l3.cacheTtl && l3.cachedAt) {
            const remainingTtl = l3.cacheTtl - (Date.now() - l3.cachedAt) / 1000;
            if (remainingTtl < l3.cacheTtl * SWR_THRESHOLD) triggerBackgroundRefresh(domain);
          }
          const r3 = { ...l3, time: 0, cached: true };
          if (r3.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) void enrichWithPremium(r3, domain, key);
          await supplementFromEnrichment(r3);
          return r3;
        } catch { /* corrupted — fall through to fresh lookup */ }
      }
    }
    // In-flight deduplication: piggyback on a concurrent lookup for the same domain.
    const inflight = _inflight.get(key);
    if (inflight) return inflight;
  }

  if (options.cacheOnly) return { time: 0, status: false, cached: false };

  // ── Per-TLD third-party API override ────────────────────────────────────────
  // If the admin has configured a third-party API source for this TLD, use it
  // for ALL queries (skips local WHOIS/RDAP entirely).
  // BUILTIN_SCRAPERS provides automatic fallbacks for TLDs with known HTTP scrapers.
  if (!isIPAddress(domain) && !isASNumber(domain)) {
    const parts = domain.toLowerCase().split(".");
    const tld = parts.length >= 2 ? parts[parts.length - 1] : "";
    if (tld) {
      const apiSrc = BUILTIN_SCRAPERS[tld] ?? (await getTldApiSource(tld).catch(() => null)) ?? null;
      if (apiSrc) {
        const r = await lookupViaThirdPartyApi(domain, apiSrc as ThirdPartyApiSource);
        if (r.status) {
          const ttl = 3600; // 1-hour TTL for third-party results
          const now = Date.now();
          const toStore: WhoisResult = { ...r, cachedAt: now, cacheTtl: ttl };
          l1Set(key, toStore);
          if (isRedisAvailable()) {
            setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
          }
          // Third-party API proved it can handle this TLD — auto-remove the
          // failure stats record so it disappears from the admin failures list.
          clearTldFailureStats(tld).catch(() => {});
          return { ...r, cached: false, cachedAt: now, cacheTtl: ttl };
        }
        // Third-party was explicitly configured by the admin for this TLD —
        // it means the native WHOIS/RDAP stack doesn't work here (.ba/.bb etc.).
        // Return the third-party error directly instead of falling through to a
        // guaranteed-to-fail (and slow) native lookup.
        // BUT: an authoritative "not found"/no-match verdict IS a fact — present
        // it as the available card (with a DNS probe) instead of a bare error,
        // which the page would render as "查询失败" + "该域名未被注册" (a
        // contradiction, and a false impression for unregistered .bb names).
        if (r.error && isNotRegisteredWhoisResponse(r.error)) {
          const probe = await raceWithFallback(
            probeDomain(domain).catch(() => undefined), 500, undefined,
          );
          const built = buildUnregisteredProbe(domain, probe);
          if (built.contradiction) {
            return {
              ...r, cached: false,
              error: "Registry reported unregistered but DNS confirms the name is registered",
              dnsProbe: built.probe,
            };
          }
          return { ...r, cached: false, dnsProbe: built.probe };
        }
        return { ...r, cached: false };
      }
    }
  }

  const doLookup = async (): Promise<WhoisResult> => {
    let result = await lookupWhois(domain);
    // Retry once on transient failures (e.g., intermittent connectivity to
    // fast-failing WHOIS servers). Use jitter (400–800ms) to avoid thundering
    // herd on concurrent retries.
    if (isTransientLookupFailure(result)) {
      // Only retry fast failures. A result that already burned its whole
      // timeout budget (elapsed ≥ 5 s — slow/unreachable registry, packet-loss
      // network) rarely succeeds on a second full pass, and the retry doubles
      // the user's wait (e.g. 77 s nic.bn lookups: slow WHOIS timeout + full
      // retry + premium cap). Quick failures (instant ENOTFOUND/ECONNREFUSED,
      // empty reply) are genuine transient blips where one retry pays off.
      if ((result.time ?? 0) < 5) {
        const jitter = 400 + Math.floor(Math.random() * 400);
        await new Promise((r) => setTimeout(r, jitter));
        const retried = await lookupWhois(domain);
        if (retried.status) result = retried;
      }
    }
    // Attach registry premium detection (Netim → Porkbun) to every answer —
    // registered or not — so the UI can surface premium pricing (e.g. li.life).
    // lookupWhois already attaches it on the unregistered paths; this covers the
    // success/error paths that don't. Bounded by a 4s race + 24h cache.
    result = await ensurePremium(result, domain);
    if (result.status) {
      const ttl = computeSmartTtl(result);
      const now = Date.now();
      const toStore: WhoisResult = { ...result, cachedAt: now, cacheTtl: ttl };
      l1Set(key, toStore);
      if (ttl > 0) {
        if (isRedisAvailable()) {
          setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
        } else {
          // Both Redis tiers unavailable — persist to PostgreSQL L3.
          setWhoisDbCache(key, JSON.stringify(toStore), ttl).catch(() => {});
        }
      }
      return { ...result, cached: false, cachedAt: now, cacheTtl: ttl };
    }
    return { ...result, cached: false };
  };

  if (options.nocache) return doLookup();

  // Register in-flight promise so concurrent identical requests share this lookup.
  const promise = doLookup();
  _inflight.set(key, promise);
  try {
    return await promise;
  } finally {
    _inflight.delete(key);
  }
}

function intEnv(name: string, def: number): number {
  const n = parseInt(process.env[name] ?? "", 10);
  return isNaN(n) ? def : n;
}

// ── Core lookup: custom server → RDAP → generic WHOIS → merge/error ──────────
// Timeouts: RDAP_TIMEOUT_MS (default 4.0 s), WHOIS_TIMEOUT_MS (default 8 s).
// RDAP: bumped 2500 → 4000 ms — some ccTLD RDAP servers (e.g. .rw, .tz, .ke)
// respond in 2-3.5 s from cloud infra; the old cap triggered needless retries.
// WHOIS: 8000 ms (restored; was briefly reduced, broke slow servers like .nic.hu).
const RDAP_TIMEOUT  = intEnv("RDAP_TIMEOUT_MS",  4_000);
const WHOIS_TIMEOUT = intEnv("WHOIS_TIMEOUT_MS", 8_000);

/**
 * Per-TLD WHOIS timeout overrides (milliseconds).
 * Used for registries whose WHOIS servers consistently respond slowly.
 * When set, the inner TCP timeout AND the outer withTimeout wrapper are
 * both extended beyond the global WHOIS_TIMEOUT for that TLD.
 */
const SLOW_WHOIS_TLDS: Readonly<Record<string, number>> = {
  // Known slow ccTLD WHOIS servers (anecdotally 4-10 s from global infra)
  hu: 12_000,  // whois.nic.hu — 4-8 s typical
  jp:  9_000,  // whois.jprs.jp — 3-6 s typical
  br:  9_000,  // whois.registro.br — 3-6 s typical
  ar: 12_000,  // whois.nic.ar — 5-10 s typical
  kr:  9_000,  // whois.kr — 3-6 s typical
  au:  9_000,  // whois.auda.org.au — 3-6 s typical
  nz:  9_000,  // whois.srs.net.nz — 3-5 s typical
  tw:  9_000,  // whois.twnic.net.tw — 3-6 s typical
  id:  9_000,  // whois.pandi.or.id — variable
  vn:  9_000,  // whois.vnnic.vn — variable
  ir: 10_000,  // whois.nic.ir — slow
  pk:  9_000,  // whois.pknic.net.pk — slow
  pl:  9_000,  // whois.dns.pl — 3-6 s typical
  za: 10_000,  // whois.registry.net.za — 4-8 s typical
  mx:  9_000,  // whois.nic.mx — 3-6 s typical
  th:  9_000,  // whois.thnic.co.th — 3-6 s typical
};
/**
 * TLDs that have no publicly accessible WHOIS or RDAP server at all.
 * Queries for these TLDs skip the full WHOIS/RDAP timeout cycle (saves up to
 * 20 s of guaranteed waiting) and go straight to DNS probe for availability.
 * When DNS is also unreachable for these TLDs, we treat the domain as
 * "likely unregistered" with low confidence rather than hard "LOOKUP FAILED".
 */
export const NO_SERVER_TLDS = new Set<string>([
  // Each entry cross-checked against live IANA whois data (whois.iana.org:43)
  // and direct TCP-43 probes on 2026-09-18.
  // Batch: IANA queried all 1436 delegated TLDs on 2026-09-18; entries below
  // are the ccTLDs whose IANA whois: field is EMPTY (no WHOIS service
  // registered with IANA) — verified against the batch results file.  These
  // skip the WHOIS/RDAP timeout cycle and go straight to DNS-probe fast path.
  // hm: IANA lists whois.registry.hm but both of its A records
  //     (148.135.127.5, 185.10.123.5) close the connection with 0 bytes /
  //     hang forever on TCP 43 — the service is not actually reachable, so the
  //     TLD keeps the fast-fail (DNS-probe-only) path.
  "hm",  // Heard Island & McDonald Islands — IANA lists WHOIS but host is unresponsive
  // uy: IANA lists whois.nic.org.uy but it accepts the TCP connection, never
  //     sends a single data byte, and only closes after ~10-11s — for both
  //     registered domains and non-existent ones. The service delivers no WHOIS
  //     data from cloud/datacenter egress, so queries go straight to the
  //     DNS-probe fast path instead of stalling for the WHOIS timeout.
  "uy",  // Uruguay — IANA lists WHOIS but the server is silent (0 bytes, ~10s hang)
  "aq",  // Antarctica — IANA managed, no public WHOIS/RDAP
  "bv",  // Bouvet Island — no public WHOIS/RDAP (IANA whois: field empty)
  "sj",  // Svalbard & Jan Mayen — no public WHOIS/RDAP
  "eh",  // Western Sahara — no public WHOIS/RDAP
  // ── ccTLDs with empty IANA whois: field (batch scan 2026-09-18) ────────
  "al",  // Albania — no WHOIS/RDAP registered with IANA
  "ao",  // Angola — no WHOIS/RDAP registered with IANA
  "bd",  // Bangladesh — no WHOIS/RDAP registered with IANA
  "bs",  // Bahamas — no WHOIS/RDAP registered with IANA
  "bt",  // Bhutan — no WHOIS/RDAP registered with IANA
  "cg",  // Congo (Brazzaville) — no WHOIS/RDAP registered with IANA
  "cu",  // Cuba — no WHOIS/RDAP registered with IANA
  "cw",  // Curaçao — no WHOIS/RDAP registered with IANA
  "dj",  // Djibouti — no WHOIS/RDAP registered with IANA
  "er",  // Eritrea — no WHOIS/RDAP registered with IANA
  "fk",  // Falkland Islands — no WHOIS/RDAP registered with IANA
  "ga",  // Gabon — no WHOIS/RDAP registered with IANA
  "gb",  // United Kingdom (ccTLD) — reserved, no WHOIS/RDAP registered with IANA
  "gm",  // Gambia — no WHOIS/RDAP registered with IANA
  "gt",  // Guatemala — no WHOIS/RDAP registered with IANA
  "gu",  // Guam — no WHOIS/RDAP registered with IANA
  "jm",  // Jamaica — no WHOIS/RDAP registered with IANA
  "kh",  // Cambodia — no WHOIS/RDAP registered with IANA
  "km",  // Comoros — no WHOIS/RDAP registered with IANA
  "kp",  // North Korea — no WHOIS/RDAP registered with IANA
  "lr",  // Liberia — no WHOIS/RDAP registered with IANA
  "mh",  // Marshall Islands — no WHOIS/RDAP registered with IANA
  "mp",  // Northern Mariana Islands — no WHOIS/RDAP registered with IANA
  "mv",  // Maldives — no WHOIS/RDAP registered with IANA
  "ne",  // Niger — no WHOIS/RDAP registered with IANA
  "ni",  // Nicaragua — no WHOIS/RDAP registered with IANA
  "np",  // Nepal — no WHOIS/RDAP registered with IANA
  "nr",  // Nauru — no WHOIS/RDAP registered with IANA
  "pa",  // Panama — no WHOIS/RDAP registered with IANA
  "py",  // Paraguay — no WHOIS/RDAP registered with IANA
  "sv",  // El Salvador — no WHOIS/RDAP registered with IANA
  "sz",  // Eswatini — no WHOIS/RDAP registered with IANA
  "tj",  // Tajikistan — no WHOIS/RDAP registered with IANA
  "tt",  // Trinidad & Tobago — no WHOIS/RDAP registered with IANA
  "va",  // Vatican City — no WHOIS/RDAP registered with IANA
  "zw",  // Zimbabwe — no WHOIS/RDAP registered with IANA
  "xn--54b7fta0cc",  // .বাংলা (Bangla, Bangladesh) — IANA whois: field empty
]);

type RdapResult = RdapResponse | { errorCode: number; title?: string };

/**
 * lookupWhoisWithCache variant that supports streaming partial results.
 * When RDAP returns before WHOIS, `onPartialResult` is called immediately
 * so callers can stream RDAP-only data to the client before WHOIS enrichment
 * completes. The returned Promise resolves with the fully merged result.
 */
export async function lookupWhoisCacheStreaming(
  domain: string,
  options: { nocache?: boolean } = {},
  onPartialResult?: (partial: WhoisResult) => void,
  onEnriched?: (enriched: WhoisResult) => void,
): Promise<WhoisResult> {
  const cnReserved = getCnReservedSldInfo(domain);
  if (cnReserved) {
    const r: WhoisResult = {
      time: 0, status: true, cached: false, cacheTtl: 43_200, source: "whois",
      result: {
        ...initialWhoisAnalyzeResult,
        domain,
        status: [{ status: "registry-reserved", url: "" }],
        rawWhoisContent: `[CN Reserved] ${cnReserved.descZh}`,
      },
    };
    onPartialResult?.(r);
    return r;
  }

  // T001: Normalize IDN domains to ACE/punycode for stable cache key (see lookupWhoisWithCache).
  const key = `whois:${toAsciiDomain(domain) || domain}`;

  if (!options.nocache) {
    // L1 — in-process memory (fastest, no network)
    const l1Hit = l1Get(key);
    if (l1Hit) {
      const remainingTtl = l1ComputeRemainingTtl(l1Hit);
      // T003 SWR: trigger background refresh for stale entries without blocking.
      if (remainingTtl !== null && l1Hit.cacheTtl && remainingTtl < l1Hit.cacheTtl * SWR_THRESHOLD) {
        triggerBackgroundRefresh(domain);
      }
      const r1 = { ...l1Hit, time: 0, cached: true, cacheTtl: remainingTtl ?? l1Hit.cacheTtl };
      if (r1.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) {
        void enrichWithPremium(r1, domain, key).then((enr) => {
          if (enr !== r1) onEnriched?.({ ...enr, cached: true, cacheTtl: r1.cacheTtl });
        });
      }
      // Cache hits are already complete — do NOT call onPartialResult here.
      // Emitting a partial chunk for a cache hit would cause the streaming
      // endpoint to send partial:true followed by partial:false with identical
      // data, producing a false "refreshing" flash in the UI.
      return r1;
    }
    // L2 — Redis (Upstash HTTP preferred, ioredis TCP standby)
    if (isRedisAvailable()) {
      const l2 = await getJsonRedisValueWithTtl<WhoisResult>(key);
      if (l2) {
        l1Set(key, l2.value);
        // T003 SWR: same stale check using remaining Redis TTL.
        if (l2.remainingTtl !== null && l2.value.cacheTtl && l2.remainingTtl < l2.value.cacheTtl * SWR_THRESHOLD) {
          triggerBackgroundRefresh(domain);
        }
        const r2 = { ...l2.value, time: 0, cached: true, cacheTtl: l2.remainingTtl ?? l2.value.cacheTtl };
        if (r2.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) {
          void enrichWithPremium(r2, domain, key).then((enr) => {
            if (enr !== r2) onEnriched?.({ ...enr, cached: true, cacheTtl: r2.cacheTtl });
          });
        }
        return r2;
      }
    }
    // L3 — PostgreSQL fallback (used when both Redis tiers are unavailable)
    if (!isRedisAvailable()) {
      const l3Raw = await getWhoisDbCache(key);
      if (l3Raw) {
        try {
          const l3 = JSON.parse(l3Raw) as WhoisResult;
          l1Set(key, l3);
          const r3 = { ...l3, time: 0, cached: true };
          if (r3.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) {
            void enrichWithPremium(r3, domain, key).then((enr) => {
              if (enr !== r3) onEnriched?.({ ...enr, cached: true });
            });
          }
          return r3;
        } catch { /* corrupted — fall through to fresh lookup */ }
      }
    }
    // In-flight deduplication: piggyback on a concurrent identical lookup.
    // Note: the secondary request won't receive streaming partials (the first
    // request owns the onPartialResult callback), but it avoids a duplicate
    // WHOIS query — it receives the final result as soon as the first completes.
    const inflight = _inflight.get(key);
    if (inflight) return inflight;
  }

  // ── Per-TLD third-party API override (mirrors lookupWhoisWithCache) ──────────
  if (!isIPAddress(domain) && !isASNumber(domain)) {
    const parts = domain.toLowerCase().split(".");
    const tld = parts.length >= 2 ? parts[parts.length - 1] : "";
    if (tld) {
      const apiSrc = BUILTIN_SCRAPERS[tld] ?? (await getTldApiSource(tld).catch(() => null)) ?? null;
      if (apiSrc) {
        const r = await lookupViaThirdPartyApi(domain, apiSrc as ThirdPartyApiSource);
        if (r.status) {
          const ttl = 3600;
          const now = Date.now();
          const toStore: WhoisResult = { ...r, cachedAt: now, cacheTtl: ttl };
          l1Set(key, toStore);
          if (isRedisAvailable()) {
            setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
          }
          clearTldFailureStats(tld).catch(() => {});
          onPartialResult?.({ ...r, cached: false, cachedAt: now, cacheTtl: ttl });
          return { ...r, cached: false, cachedAt: now, cacheTtl: ttl };
        }
        // Admin explicitly configured this TLD for third-party — native lookup
        // won't work here.  Return the third-party error directly so the caller
        // gets an immediate response with no wasted WHOIS/RDAP timeout.
        // BUT: an authoritative "not found"/no-match verdict IS a fact — present
        // it as the available card (with a DNS probe) instead of a bare error
        // (mirrors the early path above for built-in scrapers).
        let out: WhoisResult = { ...r, cached: false };
        if (r.error && isNotRegisteredWhoisResponse(r.error)) {
          const probe = await raceWithFallback(
            probeDomain(domain).catch(() => undefined), 500, undefined,
          );
          const built = buildUnregisteredProbe(domain, probe);
          if (built.contradiction) {
            out = {
              ...r, cached: false,
              error: "Registry reported unregistered but DNS confirms the name is registered",
              dnsProbe: built.probe,
            };
          } else {
            out = { ...r, cached: false, dnsProbe: built.probe };
          }
        }
        onPartialResult?.(out);
        return out;
      }
    }
  }

  const doLookup = async (): Promise<WhoisResult> => {
    let result = await lookupWhois(domain, onPartialResult);
    // Retry once on transient failures (same logic as lookupWhoisWithCache).
    // Pass onPartialResult to the retry so that if RDAP succeeds on the second
    // attempt the partial result is streamed immediately (clears the loading
    // skeleton at ~RDAP_TIMEOUT rather than waiting the full retry duration).
    if (isTransientLookupFailure(result)) {
      const jitter = 400 + Math.floor(Math.random() * 400);
      await new Promise((r) => setTimeout(r, jitter));
      const retried = await lookupWhois(domain, onPartialResult);
      if (retried.status) result = retried;
    }
    // Persist the answer immediately instead of blocking on registry-premium
    // detection. A cold Netim/Porkbun call can take ~4 s; by the time the user
    // reads the result an onEnriched chunk carrying the premium flag arrives
    // and is merged into the UI — fastest page render wins.
    if (result.premium === undefined && !isIPAddress(domain) && !isASNumber(domain)) {
      void ensurePremium(result, domain)
        .then((enriched) => {
          if (enriched === result) return;
          if (result.status) {
            const ttl = computeSmartTtl(enriched);
            const now = Date.now();
            const toStore: WhoisResult = { ...enriched, cachedAt: now, cacheTtl: ttl };
            l1Set(key, toStore);
            if (ttl > 0) {
              if (isRedisAvailable()) {
                setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
              } else {
                // Both Redis tiers unavailable — persist to PostgreSQL L3.
                setWhoisDbCache(key, JSON.stringify(toStore), ttl).catch(() => {});
              }
            }
          }
          onEnriched?.({ ...enriched, cached: result.cached, cachedAt: result.cachedAt, cacheTtl: result.cacheTtl });
        })
        .catch(() => {});
    }
    if (result.status) {
      const ttl = computeSmartTtl(result);
      const now = Date.now();
      const toStore: WhoisResult = { ...result, cachedAt: now, cacheTtl: ttl };
      l1Set(key, toStore);
      if (ttl > 0) {
        if (isRedisAvailable()) {
          setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
        } else {
          // Both Redis tiers unavailable — persist to PostgreSQL L3.
          setWhoisDbCache(key, JSON.stringify(toStore), ttl).catch(() => {});
        }
      }
      return { ...result, cached: false, cachedAt: now, cacheTtl: ttl };
    }
    return { ...result, cached: false };
  };

  if (options.nocache) return doLookup();

  // Register in-flight promise so concurrent identical requests share this lookup.
  const promise = doLookup();
  _inflight.set(key, promise);
  try {
    return await promise;
  } finally {
    _inflight.delete(key);
  }
}

// Start premium detection without awaiting it. The lookup's other phases
// (WHOIS/RDAP + DNS) typically take longer than a single Netim/Porkbun call
// (≤4 s), so starting it up front hides its latency entirely. In-flight dedup
// inside checkDomainPremium means parallel callers share one request.
function startPremiumCheck(domain: string): Promise<PremiumCheckResult | null> | null {
  if (isIPAddress(domain) || isASNumber(domain)) return null;
  return raceWithFallback(checkDomainPremium(domain), 4000, null).catch(() => null);
}

// Pre-warm the TLD pricing cache (nazhumi/miqingju/tianhu) in parallel with the
// lookup. applyParams reads the same cachedValue keys, which now deduplicate
// in-flight fetches, so the WHOIS result path never waits on pricing APIs.
function prewarmPricing(domain: string): void {
  void Promise.all([
    getDomainPricing(domain, "new").catch(() => null),
    getDomainPricing(domain, "renew").catch(() => null),
    getDomainTransferNegotiable(domain).catch(() => null),
  ]);
}

async function ensurePremium(result: WhoisResult, domain: string): Promise<WhoisResult> {
  if (result.premium !== undefined) return result;
  if (isIPAddress(domain) || isASNumber(domain)) return result;
  const premium = await raceWithFallback(checkDomainPremium(domain), 4000, null);
  return { ...result, premium };
}

// Cache entries created before premium detection existed lack the `premium`
// field. Refresh them in the background and write the enriched copy back to
// every cache tier, so stale answers eventually carry the same premium signal
// as fresh lookups — without blocking the response.
async function enrichWithPremium(r: WhoisResult, domain: string, key: string): Promise<WhoisResult> {
  if (r.premium !== undefined) return r;
  if (isIPAddress(domain) || isASNumber(domain)) return r;
  const enriched = await ensurePremium(r, domain);
  if (enriched !== r) {
    const ttl = r.cacheTtl ?? computeSmartTtl(enriched);
    const toStore: WhoisResult = { ...enriched, cachedAt: Date.now(), cacheTtl: ttl };
    l1Set(key, toStore);
    if (ttl > 0) {
      if (isRedisAvailable()) {
        setJsonRedisValue<WhoisResult>(key, toStore, ttl).catch(() => {});
      } else {
        setWhoisDbCache(key, JSON.stringify(toStore), ttl).catch(() => {});
      }
    }
  }
  return enriched;
}

export async function lookupWhois(domain: string, onPartialResult?: (partial: WhoisResult) => void): Promise<WhoisResult> {
  const startTime = performance.now();
  const elapsed = () => (performance.now() - startTime) / 1000;
  const isDomainQuery = !isIPAddress(domain) && !isASNumber(domain);

  // T004: Start DNS probe unconditionally in parallel for domain queries.
  // By the time RDAP/WHOIS completes (1-12 s), DNS should already be done
  // (<500 ms), allowing us to include it in the success response for free —
  // saving the client a separate DNS round-trip.
  const unconditionalDnsProbe: Promise<import("@/lib/whois/dns-check").DnsProbeResult | undefined> | null =
    isDomainQuery ? probeDomain(domain).catch(() => undefined) : null;

  // T009: For TLDs with no known RDAP endpoint, the WHOIS query is the only data
  // source and can take several seconds. When a streaming consumer is attached,
  // run a lightweight DNS-only probe (no SSL) in parallel so we can stream a
  // sub-second partial (registered/unregistered + NS + parking) the moment RDAP
  // proves unavailable, instead of leaving the user on a spinner until WHOIS ends.
  const fastDnsProbe: Promise<FastProbeResult | undefined> | null =
    isDomainQuery && onPartialResult && !hasRdapServerForTld(domain.split(".").pop()?.toLowerCase() ?? "")
      ? probeDomainFast(domain).catch(() => undefined)
      : null;

  // T005: Start premium detection and pricing pre-warm in parallel with the
  // lookup itself. lookupWhois is the hot path every query goes through (cold
  // misses), so enrichment must never run serially after RDAP/WHOIS completes.
  const premiumPromise = isDomainQuery ? startPremiumCheck(domain) : null;
  if (premiumPromise) prewarmPricing(domain);

  async function failWithDns(error: string, registryUrl?: string): Promise<WhoisResult> {
    // Cap DNS probe wait at 500 ms — same as getProbeForSuccess() on the success path.
    // Without this cap, checkSsl() (4 s timeout) can delay error responses by up to
    // 4 s when the failed domain still has A/AAAA records in DNS.
    const dnsProbe = isDomainQuery
      ? await raceWithFallback(
          (unconditionalDnsProbe ?? probeDomain(domain)).catch(() => undefined),
          500,
          undefined,
        )
      : undefined;
    return { time: elapsed(), status: false, cached: false, error, dnsProbe, registryUrl };
  }

  // Shared "domain is unregistered" result: fills the DNS probe and runs the
  // premium check (Netim → Porkbun) so the UI can show a premium price when the
  // registry holds the name at a premium fee. Capped at 4 s and cached 24 h so
  // it can never meaningfully delay an unregistered-domain answer.
  async function unregisteredResult(error: string, confidence: "high" | "low"): Promise<WhoisResult> {
    const dnsProbe = isDomainQuery
      ? await raceWithFallback(
          (unconditionalDnsProbe ?? probeDomain(domain)).catch(() => undefined),
          500,
          undefined,
        )
      : undefined;
    // Cross-check: a registry "not found"/unregistered verdict is only
    // trustworthy when DNS does not contradict it. If DNS resolves the name
    // (registrationStatus === "registered"), the WHOIS/RDAP "not found" is a
    // server misconfiguration or the wrong server (e.g. .gp mapped to the .mq
    // AFNIC server that returns NOT FOUND for every .gp name). Presenting that
    // as "available to register" would be a false positive — surface it as a
    // registry-lookup failure and let the DNS-registered card take over.
    if (dnsProbe && dnsProbe.registrationStatus === "registered") {
      return {
        time: elapsed(),
        status: false,
        cached: false,
        error: "Registry reported unregistered but DNS confirms the name is registered",
        dnsProbe,
      };
    }
    // The registry AUTHORITATIVELY returned "not found"/no match — that verdict
    // is the fact. Present it as unregistered (the available card) even when the
    // DNS probe was inconclusive (registrationStatus === "unknown", i.e. all DNS
    // lookups timed out): a DNS timeout is NOT evidence the domain is registered,
    // and showing "查询失败" with an "未注册" message underneath would be a
    // contradiction. Preserve any real DNS signals for the detail card.
    // Premium is NOT awaited here: return the answer immediately with premium
    // left undefined, then let the caller's background enrichment push it as a
    // premiumUpdate chunk (see doLookup) so a cold Netim/Porkbun call (~4 s) can
    // never delay an unregistered-domain verdict.
    return {
      time: elapsed(), status: false, cached: false, error,
      dnsProbe: {
        ...buildUnregisteredProbe(domain, dnsProbe).probe,
        confidence,
      },
    };
  }

  // ── IP / ASN path ─────────────────────────────────────────────────────────
  // T002: Run RDAP and WHOIS in parallel. RDAP gives well-structured JSON;
  // WHOIS gives raw text for the "Raw WHOIS" tab and fills gaps RDAP omits.
  if (!isDomainQuery) {
    const [rdapSettled, whoisSettled] = await Promise.allSettled([
      withTimeout(lookupRdap(domain), RDAP_OUTER_TIMEOUT_MS),
      withTimeout(lookupIpOrAsn(domain), WHOIS_TIMEOUT),
    ]);

    const rdapData: RdapResponse | null =
      rdapSettled.status === "fulfilled" &&
      rdapSettled.value !== null &&
      !("errorCode" in (rdapSettled.value as object))
        ? (rdapSettled.value as RdapResponse)
        : null;
    const whoisData: WhoisRawResult | null =
      whoisSettled.status === "fulfilled" ? whoisSettled.value : null;
    const whoisErr =
      whoisSettled.status === "rejected" ? whoisSettled.reason : null;

    if (rdapData) {
      try {
        const result = await convertRdapToWhoisResult(rdapData, domain);
        // Supplement with raw WHOIS text when available (fills in registrar details
        // that RDAP/ARIN omit, and populates the "Raw WHOIS" tab).
        if (whoisData?.raw) result.rawWhoisContent = whoisData.raw;
        result.rawRdapContent = JSON.stringify(rdapData, null, 2);
        return { time: elapsed(), status: true, cached: false, source: "rdap", result };
      } catch { /* fall through to WHOIS-only */ }
    }

    if (whoisData?.raw) {
      try {
        const result = await analyzeWhois(whoisData.raw);
        return { time: elapsed(), status: true, cached: false, source: "whois", result };
      } catch (e: unknown) {
        return failWithDns(e instanceof Error ? e.message : "Failed to parse response");
      }
    }
    return failWithDns(whoisErr instanceof Error ? whoisErr.message : "Unknown error occurred");
  }

  // ── Domain lookup ─────────────────────────────────────────────────────────
  const rawExtracted = extractDomain(domain) || domain;
  const domainToQuery = toAsciiDomain(rawExtracted);
  const tld = domainToQuery.split(".").slice(1).join(".");
  const tldSuffix = domainToQuery.split(".").pop() || "";

  function recordFailure(
    reason: "no_server" | "timeout" | "parse_error" | "rate_limited" | "iana_fallback",
    errorMsg?: string,
  ) {
    recordTldLookupFailure(tldSuffix, reason, domainToQuery, errorMsg).catch(() => {});
  }

  /**
   * Enrich a successful result with derived domain intelligence and persist it
   * to the domain_enrichments table (best-effort). Persisting is fire-and-forget
   * so a slow DB never delays the response; enrichment itself is synchronous.
   */
  const enrichAndPersist = (res: WhoisAnalyzeResult): WhoisAnalyzeResult => {
    try {
      enrichDomainInfo(res);
    } catch { /* enrichment must never fail a successful lookup */ }
    // Only persist for domain queries with a resolvable name.
    if (isDomainQuery && res.domain) {
      const dsRecordsPromise = fetchDsRecords(res.domain).catch(() => []);
      void dsRecordsPromise.then((dsRecords) =>
        saveEnrichment(res.domain, {
          registrar: res.registrar === "Unknown" ? null : res.registrar,
          registrarIanaId: res.registrarIanaId ?? null,
          whoisServer: res.whoisServer === "Unknown" ? null : res.whoisServer,
          whoisServerAttribution: res.whoisServerAttribution ?? null,
          parkingProvider: res.parkingProvider ?? null,
          parkingKind: res.parkingKind ?? null,
          forSale: res.forSale ?? null,
          forSaleSource: res.forSaleSource ?? null,
          dateSanity: res.dateSanity ?? null,
          registrantPrivacy: res.registrantPrivacy ?? null,
          nsAttributions: res.nsAttributions ?? null,
          dnssec: res.dnssec || null,
          dsRecords: dsRecords.length > 0 ? dsRecords : null,
        }).catch(() => {}),
      );
    }
    return res;
  };
  const baseInnerTimeout = Math.min(LOOKUP_TIMEOUT, WHOIS_TIMEOUT - 300);
  // Per-TLD extended timeout for known-slow WHOIS servers.
  // Both the inner TCP timeout and the outer withTimeout wrapper are extended.
  const tldExtraMs = SLOW_WHOIS_TLDS[tldSuffix] ?? 0;
  const innerTimeout = Math.max(baseInnerTimeout, tldExtraMs);
  const effectiveWhoisTimeout = innerTimeout > WHOIS_TIMEOUT ? innerTimeout + 300 : WHOIS_TIMEOUT;
  const follow = Math.min(Math.max(MAX_WHOIS_FOLLOW, 1), 2) as 1 | 2;

  // ── Fast-fail for TLDs with no public WHOIS/RDAP server ──────────────────
  // Skip the full timeout cycle and go straight to DNS probe.
  // When DNS is also unreachable (allTimedOut → "unknown") we keep that state
  // so the UI shows "查询失败" instead of a false "available": a timeout is NOT
  // evidence the domain is unregistered (the batch-availability path already
  // follows this rule — DNS unknown never becomes "available").
  if (NO_SERVER_TLDS.has(tldSuffix)) {
    recordFailure("no_server", `No public WHOIS/RDAP server for .${tldSuffix}`);
    const rawDns = await probeDomain(domain).catch(() => undefined);
    const dnsProbe: Awaited<ReturnType<typeof probeDomain>> =
      rawDns ?? { domain, registrationStatus: "unknown", confidence: "low", signals: [], nameservers: [], ipv4: [], ipv6: [], mx: [], hasSsl: null };
    return {
      time: elapsed(), status: false, cached: false,
      error: "WHOIS/RDAP not available for this TLD",
      dnsProbe,
    };
  }

  // Grace period (ms) WHOIS gets to complete after RDAP already succeeded.
  // Reduced 1200 → 900 → 400 ms: WHOIS for most TLDs responds within 300 ms
  // of RDAP, so 400 ms still captures the enrichment while returning the final
  // result ~500 ms sooner than the old 900 ms cap.
  const RDAP_WIN_WHOIS_GRACE_MS = 400;

  // Grace period (ms) RDAP gets to complete after WHOIS already succeeded.
  // Previously we called Promise.allSettled which waited up to RDAP_OUTER_TIMEOUT_MS
  // (12 s) even when WHOIS was already done.  With an 800 ms cap:
  //   • If RDAP finishes within 800 ms of WHOIS → we still get the structured JSON
  //   • If RDAP is slow / unreachable → we return WHOIS-only 800 ms after WHOIS
  //     instead of waiting potentially seconds longer.
  const WHOIS_WIN_RDAP_GRACE_MS = 800;

  // ── Fire RDAP immediately ─────────────────────────────────────────────────
  // RDAP is started here — BEFORE the manual-server check and the rate-limit
  // check — so it runs in background while those awaits complete (~30-100 ms
  // total).  Previously both awaits ran sequentially first, delaying RDAP start
  // by ~30-100 ms.  If the manual server succeeds, rdapPromise is simply
  // abandoned (no harm: the fetch is a cheap no-op from the resolver's view).
  // IMPORTANT: The outer withTimeout must use RDAP_OUTER_TIMEOUT_MS (12 s), NOT
  // RDAP_TIMEOUT (4 s), so per-TLD inner timeouts in rdap_client.ts (e.g. .rw=6s,
  // .ar=10s) fire BEFORE the outer wrapper cancels the promise.
  const rdapPromise = withTimeout(lookupRdap(domain), RDAP_OUTER_TIMEOUT_MS) as Promise<RdapResult>;
  // Attach a no-op rejection handler immediately. Between this creation and the
  // race section below, queryManualServerRacing may await a DB/TCP round-trip
  // (100 ms–8 s). With a warm RDAP bootstrap cache, lookupRdap can reject
  // in ~50 ms (e.g. "No RDAP server found for <tld>") — before the race attaches
  // its own handlers — which Node flags as unhandledRejection and can crash the
  // process. Early-return paths (manual server success) also abandon this
  // promise; this catch keeps every abandonment path silent. Later .then/.catch
  // consumers still observe the rejection normally.
  rdapPromise.catch(() => {});

  // ── Admin-configured manual WHOIS server: direct query, skip RDAP ────────
  // When the admin has explicitly added a custom server (source='manual') for
  // this TLD, query it immediately and return.
  // RDAP is already running above; if manual succeeds we return early and the
  // RDAP fetch is quietly abandoned.  If manual fails we fall through to the
  // standard race using the already-warm rdapPromise — saving the manual-server
  // wait time (1-8 s) from RDAP's budget.
  // queryManualServerRacing (isUserServer=false) returns null when no manual
  // server is configured for this TLD (common case — fast DB lookup).
  {
    const manualEarly = await queryManualServerRacing(domainToQuery, tld, tldSuffix, innerTimeout);
    if (manualEarly !== null) {
      const raw = manualEarly.raw ?? "";
      if (raw.trim().length > 0 && !isIanaFallback(raw)) {
        if (isWhoisRateLimited(raw)) {
          recordFailure("rate_limited");
          setWhoisRateLimit(tldSuffix).catch(() => {});
          return failWithDns("WHOIS server temporarily rate-limited this query — please try again in a moment");
        }
        try {
          const parsed = await analyzeWhois(raw);
          const hasRegistryStatus = parsed.status?.some(s =>
            ["registry-reserved", "registry-premium", "prohibited", "registrationProhibited", "blocked"].includes(s.status ?? ""),
          );
          const detectedError = hasRegistryStatus ? null : detectWhoisError(raw);
          if (detectedError && isNotRegisteredWhoisResponse(detectedError)) {
            return await unregisteredResult(detectedError, "high");
          }
          if (!detectedError && !isEmptyResult(parsed)) {
            if (manualEarly.server) parsed.whoisServer = pickStr(parsed.whoisServer, manualEarly.server);
            parsed.rawWhoisContent = raw;
            clearTldFailureStats(tldSuffix).catch(() => {});
            const dnsProbe = isDomainQuery && unconditionalDnsProbe
              ? await raceWithFallback(unconditionalDnsProbe, 500, undefined)
              : undefined;
            return { time: elapsed(), status: true, cached: false, source: "whois", result: enrichAndPersist(parsed), dnsProbe };
          }
        } catch { /* parse failed → fall through to RDAP+WHOIS */ }
      }
      // Manual server returned empty/unparseable → fall through to RDAP+WHOIS
    }
  }

  // T006: Skip WHOIS entirely when this TLD's server is known to be rate-limiting.
  // The flag is set on first detection and expires (via Redis TTL) after 60 s,
  // automatically re-enabling WHOIS once the cooldown window clears.
  // NOTE: RDAP is already running above, so this Redis check runs in parallel
  // with the live RDAP fetch rather than sequentially before it.
  const tldWhoisRateLimited = await checkWhoisRateLimit(tldSuffix).catch(() => false);
  let _scraperError: ScraperRequiredError | null = null;
  const whoisPromise = tldWhoisRateLimited
    ? (Promise.resolve(null) as Promise<WhoisRawResult | null>)
    : withTimeout(
        tryGenericWhoisForDomain(domainToQuery, tld, tldSuffix, innerTimeout, follow),
        effectiveWhoisTimeout,
      ).catch((e: unknown) => {
        if (e instanceof ScraperRequiredError) _scraperError = e;
        throw e;
      });

  // When RDAP finishes first with good data, only wait an additional grace period
  // for WHOIS to add raw text — then proceed rather than blocking until WHOIS_TIMEOUT.
  let rdapSettled: PromiseSettledResult<RdapResult | null>;
  let whoisSettled: PromiseSettledResult<WhoisRawResult | null>;

  // Cache the first convertRdapToWhoisResult call so the final merge can reuse it
  // instead of calling it a second time — avoids 50-200 ms of redundant CPU work.
  let _precomputedRdap: WhoisAnalyzeResult | null = null;

  const rdapEarlyResult = await Promise.race([
    rdapPromise.then(v => ({ settled: true as const, value: v as RdapResult | null })).catch(() => ({ settled: true as const, value: null as RdapResult | null })),
    whoisPromise.then(() => ({ settled: false as const })).catch(() => ({ settled: false as const })),
  ]);

  if (rdapEarlyResult.settled) {
    // RDAP finished first — check if it has good data
    const rdapVal: RdapResult | null = rdapEarlyResult.value ?? null;
    const hasGoodRdap = rdapVal !== null && !("errorCode" in rdapVal);
    if (hasGoodRdap) {
      // If a streaming callback is provided, fire the partial RDAP-only result
      // immediately so the caller can stream it to the client before WHOIS arrives.
      // We always convert here (not just when onPartialResult is set) so the result
      // is cached in _precomputedRdap for the final merge, avoiding a second call.
      if (onPartialResult) {
        try {
          const partialRdapResult = await convertRdapToWhoisResult(rdapVal as RdapResponse, domain);
          partialRdapResult.rawRdapContent = JSON.stringify(rdapVal, null, 2);
          _precomputedRdap = partialRdapResult;
          onPartialResult({
            time: elapsed(),
            status: true,
            cached: false,
            source: "rdap",
            result: partialRdapResult,
          });
        } catch { /* ignore — final result will include RDAP data */ }
      }
      // Give WHOIS a short grace window to add enrichment data
      const whoisGraceResult = await raceWithFallback(
        whoisPromise
          .then(v  => ({ status: "fulfilled" as const, value: v }))
          .catch(e  => ({ status: "rejected"  as const, reason: e })),
        RDAP_WIN_WHOIS_GRACE_MS,
        { status: "rejected", reason: new Error("whois-grace-timeout") } as const,
      );
      rdapSettled  = { status: "fulfilled", value: rdapVal };
      whoisSettled = whoisGraceResult;
    } else {
      // RDAP failed/empty — unconditionalDnsProbe is already running in parallel.
      // For WHOIS-only TLDs (no RDAP server), stream a DNS-only fast partial so
      // the user sees registered/unregistered + NS + parking before WHOIS ends.
      if (onPartialResult && fastDnsProbe) {
        const fastDns = await raceWithFallback(fastDnsProbe, 800, undefined);
        if (fastDns && (fastDns.registrationStatus === "registered" || fastDns.registrationStatus === "unregistered")) {
          onPartialResult({
            time: elapsed(),
            status: true,
            cached: false,
            source: "dns",
            result: { ...initialWhoisAnalyzeResult, domain },
            dnsProbe: {
              domain,
              registrationStatus: fastDns.registrationStatus,
              confidence: fastDns.confidence,
              signals: [],
              nameservers: fastDns.nameservers,
              ipv4: fastDns.ipv4,
              ipv6: fastDns.ipv6,
              mx: fastDns.mx,
              hasSsl: null,
              ...(fastDns.parked && fastDns.parkingProvider
                ? { parking: { isParked: true, provider: fastDns.parkingProvider } }
                : {}),
            },
          });
        }
      }
      const [r, w] = await Promise.allSettled([rdapPromise, whoisPromise]);
      rdapSettled  = { status: "fulfilled", value: rdapVal };
      whoisSettled = w;
      void r; // already settled, just for symmetry
    }
  } else {
    // WHOIS finished first — read its result, then decide how long to wait for RDAP.
    const whoisResult = await whoisPromise.catch(() => null);
    whoisSettled = { status: "fulfilled", value: whoisResult };

    const whoisHasData = !!(whoisResult?.raw?.trim());
    if (whoisHasData) {
      // WHOIS returned real data → cap RDAP wait at WHOIS_WIN_RDAP_GRACE_MS.
      // Previously Promise.allSettled waited up to RDAP_OUTER_TIMEOUT_MS (12 s)
      // even when WHOIS already had everything we needed.
      const rdapGraceResult = await raceWithFallback(
        rdapPromise
          .then(v  => ({ status: "fulfilled" as const, value: v }))
          .catch(e  => ({ status: "rejected"  as const, reason: e })),
        WHOIS_WIN_RDAP_GRACE_MS,
        { status: "rejected", reason: new Error("rdap-grace-timeout") } as const,
      );
      rdapSettled = rdapGraceResult;
    } else {
      // WHOIS returned null/empty (rate-limited, no-server, etc.) — RDAP is our
      // only hope; wait for it fully up to RDAP_OUTER_TIMEOUT_MS via withTimeout.
      rdapSettled = await rdapPromise
        .then(v => ({ status: "fulfilled" as const, value: v }))
        .catch(e => ({ status: "rejected"  as const, reason: e }));
    }
  }

  const rdapSettledResult = rdapSettled.status === "fulfilled" ? rdapSettled.value : null;
  const rdapData: RdapResponse | null = rdapSettledResult && !("errorCode" in rdapSettledResult) ? rdapSettledResult as RdapResponse : null;
  const whoisData: WhoisRawResult | null = whoisSettled.status === "fulfilled" ? whoisSettled.value : null;
  const whoisError: unknown = whoisSettled.status === "rejected" ? whoisSettled.reason : null;

  // If RDAP explicitly returned "Object Not Found" (HTTP 404), the domain is
  // definitively unregistered — even when WHOIS also returned connection-error
  // text (e.g. "error: getaddrinfo ENOTFOUND whois.nic.google" embedded in the
  // whoiser response body).  This is the authoritative signal for RDAP-only TLDs
  // such as Google-managed .dev, .app, .page, .foo, .zip, .mov whose WHOIS
  // server (whois.nic.google) is not publicly resolvable.  Checking here, before
  // the whoisRawStr block, prevents the WHOIS garbage text from reaching
  // detectWhoisError and masking the real "not registered" outcome.
  const rdapErrorCode = rdapSettledResult && "errorCode" in rdapSettledResult
    ? (rdapSettledResult as { errorCode: number }).errorCode
    : null;
  // RDAP 404 means "domain not found" for TLDs that have an RDAP service
  // (e.g. Google TLDs: .dev, .app, .page).  But for TLDs with NO RDAP service
  // at all (e.g. .im), the IANA bootstrap itself returns 404 — in that case
  // WHOIS may still have valid data.  Only trust the RDAP 404 as definitive
  // when WHOIS also returned nothing useful.
  const whoisHasData = !!(whoisData?.raw?.trim());
  if (rdapErrorCode === 404 && !whoisHasData) {
    return await unregisteredResult("Domain not found", "high");
  }

  // Step 4: Build result — prefer RDAP, optionally enrich with WHOIS raw text,
  // then fall back to WHOIS-only; if neither succeeded, return error.
  const rdapRaw = rdapData ? JSON.stringify(rdapData, null, 2) : undefined;
  const whoisRawStr = whoisData?.raw || null;

  // T004: Collect DNS probe result non-blockingly — it should already be resolved
  // since DNS (<500 ms) is almost always faster than RDAP/WHOIS (1-12 s).
  // We cap the wait at 500 ms to prevent a slow DNS server from delaying results.
  const getProbeForSuccess = () => isDomainQuery && unconditionalDnsProbe
    ? raceWithFallback(unconditionalDnsProbe, 500, undefined)
    : Promise.resolve(undefined);

  if (rdapData) {
    try {
      // Reuse the pre-converted RDAP result from the streaming partial if available —
      // avoids a second convertRdapToWhoisResult call (saves 50-200 ms).
      let result = _precomputedRdap ?? await convertRdapToWhoisResult(rdapData, domain);
      // Only use WHOIS raw to enrich the RDAP result when the raw text is
      // genuine WHOIS data — not an IANA bootstrap page and not a detected
      // error (e.g. the "error: getaddrinfo ENOTFOUND" strings that whoiser
      // embeds when it cannot reach the WHOIS server).  Storing error text
      // as rawWhoisContent would pollute the "Raw WHOIS" tab for users.
      if (whoisRawStr && !isIanaFallback(whoisRawStr) && !detectWhoisError(whoisRawStr)) {
        try {
          const whoisParsed = await analyzeWhois(whoisRawStr);
          result = mergeResults(result, whoisParsed);
        } catch {}
        result.rawWhoisContent = whoisRawStr;
      }
      if (whoisData?.server) result.whoisServer = pickStr(result.whoisServer, whoisData.server);
      result.rawRdapContent = rdapRaw!;
      const dnsProbe = await getProbeForSuccess();
      // RDAP success → auto-remove any lingering failure record for this TLD
      clearTldFailureStats(tldSuffix).catch(() => {});
      return { time: elapsed(), status: true, cached: false, source: "rdap", result: enrichAndPersist(result), dnsProbe };
    } catch {}
  }

  if (whoisRawStr) {
    if (isIanaFallback(whoisRawStr)) {
      recordFailure("iana_fallback", "No WHOIS/RDAP server available for this TLD");
      return failWithDns("No WHOIS/RDAP server available for this TLD");
    }
    if (isWhoisRateLimited(whoisRawStr)) {
      recordFailure("rate_limited");
      // T006: Persist rate-limit flag so subsequent queries skip WHOIS during cooldown.
      setWhoisRateLimit(tldSuffix).catch(() => {});
      return failWithDns("WHOIS server temporarily rate-limited this query — please try again in a moment");
    }
    try {
      const result = await analyzeWhois(whoisRawStr);
      // If analyzeWhois explicitly detected a registry-level domain status
      // (reserved, premium, prohibited, blocked), trust that result even when
      // detectWhoisError() would otherwise classify the response as an error
      // via a broad pattern (e.g., CNNIC "can not be registered online" matches
      // /not registered/i, incorrectly flagging an existing reserved domain as
      // unregistered).
      const hasRegistryStatus = result.status?.some(s =>
        ["registry-reserved", "registry-premium", "prohibited", "registrationProhibited", "blocked"].includes(s.status ?? "")
      );
      if (hasRegistryStatus) {
        // Fill in the domain name from the query if the WHOIS body omitted it
        if (!result.domain) result.domain = rawExtracted;
        if (whoisData?.server) result.whoisServer = pickStr(result.whoisServer, whoisData.server);
        if (rdapRaw) result.rawRdapContent = rdapRaw;
        clearTldFailureStats(tldSuffix).catch(() => {});
        const dnsProbe = await getProbeForSuccess();
        return { time: elapsed(), status: true, cached: false, source: "whois", result: enrichAndPersist(result), dnsProbe };
      }
      const detectedError = detectWhoisError(whoisRawStr);
      if (detectedError || isEmptyResult(result)) {
        if (detectedError && isNotRegisteredWhoisResponse(detectedError)) {
          return await unregisteredResult(detectedError, "high");
        }
        // DNS-LU style restriction: the server accepted our connection but sent
        // only its usage banner — every data line withheld. This happens when
        // registries rate-limit or IP-restrict datacenter egress (Vercel IPs).
        // Explain the cause and link the registry's web WHOIS for manual lookup.
        if (!detectedError && isPolicyBannerOnly(whoisRawStr)) {
          const registryWebUrl: Record<string, string> = {
            lu: "https://dns.lu/en/domaines/whois-web",
          };
          const msg = `WHOIS server${whoisData?.server ? ` (${whoisData.server})` : ""} returned only its usage banner without domain data — the registry likely rate-limits or restricts queries from cloud networks`;
          recordFailure("parse_error", msg);
          return failWithDns(msg, registryWebUrl[tldSuffix]);
        }
        recordFailure("parse_error", detectedError || "Empty WHOIS response");
        return failWithDns(detectedError || "Empty WHOIS response");
      }
      if (whoisData?.server) result.whoisServer = pickStr(result.whoisServer, whoisData.server);
      if (rdapRaw) result.rawRdapContent = rdapRaw;
      clearTldFailureStats(tldSuffix).catch(() => {});
      const dnsProbe = await getProbeForSuccess();
      return { time: elapsed(), status: true, cached: false, source: "whois", result: enrichAndPersist(result), dnsProbe };
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "Failed to parse WHOIS response";
      recordFailure("parse_error", msg);
      return failWithDns(msg);
    }
  }

  const whoisMsg = whoisError instanceof Error ? whoisError.message : "";
  const rdapMsg = rdapSettled.status === "rejected" ? (rdapSettled.reason instanceof Error ? rdapSettled.reason.message : "") : "";
  const whoisReturnedEmpty = whoisData !== null && (!whoisData.raw || whoisData.raw.trim().length === 0);

  // Preserve the registryUrl from ScraperRequiredError so the UI can show a
  // "manual lookup" link when automated access is blocked (e.g. .ba).
  const scraperError = _scraperError
    ?? (whoisError instanceof ScraperRequiredError ? whoisError : null);
  const scraperRegistryUrl = scraperError?.registryUrl;

  const reason = /timeout|timed.?out/i.test(whoisMsg) ? "timeout" : "no_server";
  const errMsg = /not supported/i.test(whoisMsg)
    ? "WHOIS/RDAP not available for this TLD"
    : /cannot read properties/i.test(whoisMsg) || /cannot read properties/i.test(rdapMsg)
    ? "No WHOIS/RDAP data found for this query"
    : whoisReturnedEmpty && whoisData?.server
    ? `WHOIS server (${whoisData.server}) connected but returned no data — the server may restrict access by IP or require queries from the registry's country`
    : whoisMsg || scraperError?.message || rdapMsg || "Unknown error occurred";
  recordFailure(reason, errMsg);
  return failWithDns(errMsg, scraperRegistryUrl);
}


// ── Batch availability path (DNS-first) ───────────────────────────────────────
// Two-stage probe used by /api/lookup-batch. DNS decides first (fast,
// milliseconds); RDAP/WHOIS only run when DNS has no deterministic verdict or
// when a "possibly available" DNS result needs registry confirmation.

export type BatchAvailabilityRegistration = "available" | "registered" | "reserved" | "premium" | "unknown";

export type BatchAvailabilitySource = "dns" | "rdap" | "whois" | "mixed";

export type BatchAvailability = {
  registration: BatchAvailabilityRegistration;
  confidence: "high" | "medium" | "low";
  source: BatchAvailabilitySource;
  dnsProbe?: import("@/lib/whois/dns-check").FastProbeResult;
  result?: WhoisAnalyzeResult;
  error?: string;
};

/** Short TTL for DNS-derived availability verdicts — availability can change
 *  the moment someone registers the name, so we never cache it for long. */
const BATCH_DNS_TTL_S = 15;

function batchDnsKey(domain: string): string {
  return `batchdns:${toAsciiDomain(domain) || domain}`;
}

/**
 * Map a parsed WhoisAnalyzeResult's status codes into the batch row status.
 * Mirrors the frontend `getDomainStatus` classification (batch-check.tsx),
 * extended to also catch the bare "reserved" / "serverHold" RDAP status
 * strings that registries return for held names.
 */
function classifyResultStatus(result: WhoisAnalyzeResult): BatchAvailabilityRegistration {
  const codes = (result.status || []).map((s) => s.status?.toLowerCase() ?? "");
  if (codes.some((c) => c.includes("registry-reserved") || c.includes("registry-hold") || c === "reserved" || c.includes("reserved by registrar"))) return "reserved";
  if (codes.some((c) => c.includes("registry-premium"))) return "premium";
  if (codes.some((c) => c.includes("prohibited") || c.includes("blocked"))) return "reserved";
  return "registered";
}

// ── batchdns: short-TTL cache (reuses L1/L2/L3 infrastructure) ───────────────
// Verdicts are only valid for BATCH_DNS_TTL_S, so L1 hits must re-check the
// embedded cachedAt/cacheTtl — the generic 60 s L1 window would otherwise keep
// an availability verdict live four times longer than declared.
function cacheReadBatchDns(key: string): Promise<BatchAvailability | null> {
  const l1 = l1Get(key);
  if (l1) {
    const r = l1 as unknown as BatchAvailability & { cachedAt?: number; cacheTtl?: number };
    if (r.cachedAt && r.cacheTtl && Date.now() - r.cachedAt < r.cacheTtl * 1000) {
      return Promise.resolve(l1 as unknown as BatchAvailability);
    }
    l1Delete(key);
  }
  return (async () => {
    if (isRedisAvailable()) {
      const l2 = await getJsonRedisValueWithTtl<BatchAvailability>(key);
      if (l2) {
        l1Set(key, l2.value as unknown as WhoisResult);
        return l2.value;
      }
    } else {
      const l3Raw = await getWhoisDbCache(key);
      if (l3Raw) {
        try {
          const l3 = JSON.parse(l3Raw) as BatchAvailability;
          l1Set(key, l3 as unknown as WhoisResult);
          return l3;
        } catch { /* corrupted — fall through */ }
      }
    }
    return null;
  })();
}

function l1Delete(key: string): void {
  _memCache.delete(key);
}

function cacheWriteBatchDns(key: string, value: BatchAvailability): void {
  const now = Date.now();
  const toStore = { ...value, cachedAt: now, cacheTtl: BATCH_DNS_TTL_S };
  l1Set(key, toStore as unknown as WhoisResult);
  if (isRedisAvailable()) {
    setJsonRedisValue(key, toStore, BATCH_DNS_TTL_S).catch(() => {});
  } else {
    setWhoisDbCache(key, JSON.stringify(toStore), BATCH_DNS_TTL_S).catch(() => {});
  }
}

/**
 * DNS-first availability check for the batch path.
 *
 * Stage A — fast DNS probe (probeDomainFast):
 *   • NS records present (incl. parked NS) → registered, source=dns (no RDAP/WHOIS).
 *   • No NS but A/AAAA/MX → detect wildcard A:
 *       - wildcard (registry answers any subdomain) → treat as unregistered
 *         candidate (must confirm — a synthesized record is NOT registration).
 *       - real A/AAAA → registered (medium confidence).
 *   • NXDOMAIN / empty answers for all types → unregistered candidate.
 *   • All timeouts / ESERVFAIL → no info → full fallback (Stage B).
 *
 * Stage B — confirmation / fallback:
 *   • Unregistered candidate → RDAP confirm. RDAP 404 = available;
 *     RDAP data → classify reserved/premium/registered. TLD with no RDAP
 *     service → WHOIS guard (lookupWhoisWithCache).
 *   • Unknown → full lookupWhoisWithCache fallback (reuses ALL existing
 *     verdicts: built-in scrapers, .cn reserved words, isNotRegisteredWhoisResponse,
 *     registry-reserved/premium, NO_SERVER_TLDS DNS synthesis).
 */
export async function lookupBatchAvailability(domain: string): Promise<BatchAvailability> {
  const key = batchDnsKey(domain);
  const cached = await cacheReadBatchDns(key);
  if (cached) return cached;

  const probe = await probeDomainFast(domain);

  // Strong DNS registration evidence (authoritative NS) — skip WHOIS/RDAP.
  if (probe.registrationStatus === "registered" && probe.nameservers.length > 0) {
    return cacheAndReturn(key, {
      registration: "registered",
      confidence: "high",
      source: "dns",
      dnsProbe: probe,
    });
  }

  // No usable DNS signal — hand everything to the full lookup fallback.
  if (probe.registrationStatus === "unknown") {
    return fullFallback(key, domain, probe);
  }

  // DNS says unregistered (NXDOMAIN / empty) or wildcard-ambiguous.
  // Confirm via RDAP before declaring availability so we never report a
  // registered-but-unprovisioned name, or a reserved/premium name, as available.
  return confirmCandidate(key, domain, probe);
}

async function confirmCandidate(
  key: string,
  domain: string,
  probe: import("@/lib/whois/dns-check").FastProbeResult,
): Promise<BatchAvailability> {
  // RDAP confirm + WHOIS guard run CONCURRENTLY.  For TLDs without an RDAP
  // service, lookupRdap throws after its per-TLD timeout (~4s); waiting for
  // that to finish before starting WHOIS would add the full RDAP wait on top
  // of the WHOIS pass.  Racing them cuts the no-RDAP worst case from
  // ~12s (4s RDAP + 8s WHOIS) to ~8s (parallel max), and RDAP still wins
  // immediately when it has an authoritative answer (404 = available).
  const [rdapRes, whoisRes] = await Promise.all([
    (async (): Promise<{ kind: "rdap" } & ({ code: 404 } | { data: RdapResponse }) | { kind: "error" }> => {
      try {
        const res = await withTimeout(lookupRdap(domain), RDAP_OUTER_TIMEOUT_MS);
        if (res && "errorCode" in (res as object) && (res as { errorCode: number }).errorCode === 404) {
          return { kind: "rdap", code: 404 };
        }
        if (res && !("errorCode" in (res as object))) {
          return { kind: "rdap", data: res as RdapResponse };
        }
        return { kind: "error" };
      } catch {
        return { kind: "error" };
      }
    })(),
    (async (): Promise<{ kind: "whois"; r: WhoisResult }> => {
      const r = await lookupWhoisWithCache(domain);
      return { kind: "whois", r };
    })(),
  ]);

  // ── RDAP path (authoritative when it answers) ─────────────────────────────
  if (rdapRes.kind === "rdap") {
    if (rdapRes.kind === "rdap" && "code" in rdapRes && rdapRes.code === 404) {
      // Registry authoritatively says "not found" → genuinely available.
      return cacheAndReturn(key, {
        registration: "available",
        confidence: "high",
        source: "rdap",
        dnsProbe: probe,
      });
    }
    if (rdapRes.kind === "rdap" && "data" in rdapRes) {
      try {
        const converted = await convertRdapToWhoisResult(rdapRes.data, domain);
        const reg = classifyResultStatus(converted);
        // Only retain the rich result when it's not a plain "available" —
        // an RDAP hit for a queried name always means registered/reserved/premium.
        return cacheAndReturn(key, {
          registration: reg,
          confidence: "high",
          source: "rdap",
          dnsProbe: probe,
          result: converted,
        });
      } catch {
        // conversion failed → fall through to WHOIS result below
      }
    }
  }

  // ── WHOIS guard result (already settled in parallel) ──────────────────────
  const r = whoisRes.r;

  // Successful lookup → registered / reserved / premium via status codes.
  if (r.status && r.result) {
    const reg = classifyResultStatus(r.result);
    return cacheAndReturn(key, {
      registration: reg,
      confidence: "high",
      source: r.source === "rdap" ? "rdap" : "whois",
      dnsProbe: probe,
      result: r.result,
    });
  }

  // lookupWhois's unregistered verdicts: RDAP 404, WHOIS "not registered"
  // text, NO_SERVER_TLDS with synthesized unregistered DNS.
  const unregisteredVerdict =
    r.dnsProbe?.registrationStatus === "unregistered" ||
    /domain not found/i.test(r.error ?? "") ||
    /no match/i.test(r.error ?? "");
  if (!r.status && unregisteredVerdict) {
    return cacheAndReturn(key, {
      registration: "available",
      confidence: r.dnsProbe?.registrationStatus === "unregistered" ? "medium" : "high",
      source: r.source === "rdap" ? "rdap" : "mixed",
      dnsProbe: probe,
      error: r.error,
    });
  }

  // Genuine failure / no verdict — do NOT cache, do NOT mark available.
  return {
    registration: "unknown",
    confidence: "low",
    source: "whois",
    dnsProbe: probe,
    error: r.error ?? "Unknown error",
  };
}

async function fullFallback(
  key: string,
  domain: string,
  probe: import("@/lib/whois/dns-check").FastProbeResult,
): Promise<BatchAvailability> {
  const r = await lookupWhoisWithCache(domain);

  // Successful lookup → registered / reserved / premium via status codes.
  if (r.status && r.result) {
    const reg = classifyResultStatus(r.result);
    return cacheAndReturn(key, {
      registration: reg,
      confidence: "high",
      source: r.source === "rdap" ? "rdap" : "whois",
      dnsProbe: probe,
      result: r.result,
    });
  }

  // lookupWhois's unregistered verdicts: RDAP 404, WHOIS "not registered"
  // text, NO_SERVER_TLDS with synthesized unregistered DNS.
  const unregisteredVerdict =
    r.dnsProbe?.registrationStatus === "unregistered" ||
    /domain not found/i.test(r.error ?? "") ||
    /no match/i.test(r.error ?? "");
  if (!r.status && unregisteredVerdict) {
    return cacheAndReturn(key, {
      registration: "available",
      confidence: r.dnsProbe?.registrationStatus === "unregistered" ? "medium" : "high",
      source: r.source === "rdap" ? "rdap" : "mixed",
      dnsProbe: probe,
      error: r.error,
    });
  }

  // Genuine failure / no verdict — do NOT cache, do NOT mark available.
  return {
    registration: "unknown",
    confidence: "low",
    source: "whois",
    dnsProbe: probe,
    error: r.error ?? "Unknown error",
  };
}

function cacheAndReturn(key: string, value: BatchAvailability): BatchAvailability {
  cacheWriteBatchDns(key, value);
  return value;
}
