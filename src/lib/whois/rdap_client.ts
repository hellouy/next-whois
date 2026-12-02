import { WhoisAnalyzeResult, DomainStatusProps } from "./types";
import {
  getRdapServerForIpv4,
  getRdapServerForIpv6,
  getRdapServerForAsn,
} from "./rdap-bootstrap";
import { extractDomain } from "@/lib/utils";
import { applyParams } from "./common_parser";
import { domainToASCII } from "url";
import { getGtldRdapServer } from "./rdap_gtld_bootstrap";
import { resolveRegistrarIanaId, findRegistrarInfo, findRegistrarInfoByIanaId, type RegistrarInfo } from "@/data/query-page/registrar-library";
import { safeFetchWithRedirectGuard } from "@/lib/ssrf-guard";
import { isRedactedValue, isEmailLike } from "./parsers/utils";

/**
 * True when a link points at an RDAP resource served by the registry's own
 * RDAP server (e.g. https://rdap.kenic.or.ke/entity/EAL). Such links are
 * frequently the only "about"/"related" link on a registrar entity, but they
 * are NOT the registrar's website and must never surface as registrarURL.
 */
function isRdapInternalLink(l: { href?: string; type?: string; rel?: string }): boolean {
  if (!l.href || !l.href.startsWith("http")) return true;
  if (l.type && l.type !== "application/rdap+json") return false;
  if (l.rel === "self") return true;
  try {
    const u = new URL(l.href);
    // RDAP/WHOIS protocol service hosts (rdap.tucows.com, opensrs.rdap.tucows.com,
    // whois.nic.xx, rdap.org) are lookup infrastructure — never the registrar's
    // website, even when operated by the registrar itself.
    const labels = u.hostname.toLowerCase().split(".");
    if (labels.includes("rdap") || labels.includes("whois")) return true;
    return /(^|\/)(domain|entity|nameserver|ip|autnum|network|whois)\//i.test(u.pathname);
  } catch {
    return true;
  }
}

/** Registrable domain approximation: last two hostname labels (com / co.uk alike). */
function registrableDomain(host: string): string {
  const parts = host.toLowerCase().split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : host.toLowerCase();
}

/**
 * True when the RDAP-provided registrar link plausibly belongs to the
 * registrar itself: it shares the curated library website's registrable
 * domain, contains a curated match key, or contains a token from the
 * registrar's own name. An unrelated host (registry RDAP/WHOIS service,
 * registry web Whois) is treated as untrusted so the curated library
 * website wins.
 */
function registrarUrlMatchesIdentity(
  url: string,
  lib: RegistrarInfo | null,
  registrar: string,
): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (lib?.website) {
      try {
        if (registrableDomain(host) === registrableDomain(new URL(lib.website).hostname)) {
          return true;
        }
      } catch { /* malformed library website — ignore */ }
    }
    if (lib?.matchKeys?.some((k) => k.length > 3 && host.includes(k))) return true;
    const tokens = registrar
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length > 3);
    return tokens.some((t) => host.includes(t));
  } catch {
    return false;
  }
}

function derivePunycode(unicodeName: string): string | undefined {
  try {
    const ascii = domainToASCII(unicodeName.toLowerCase());
    if (ascii && ascii !== unicodeName.toLowerCase()) {
      return ascii.toUpperCase();
    }
    return undefined;
  } catch {
    return undefined;
  }
}

/** A single vcard property row: [name, params, type, value]. */
type VcardRow = [string, Record<string, unknown>, string, unknown];

export interface RdapEntity {
  handle?: string;
  roles?: string[];
  /** vcardArray[0] is "vcard"; vcardArray[1] is the array of property rows. */
  vcardArray?: ["vcard", VcardRow[]];
  publicIds?: Array<{ type: string; identifier: string }>;
  links?: Array<{ href?: string; rel?: string; type?: string }>;
  entities?: RdapEntity[];
}

export interface RdapResponse {
  handle?: string;
  ldhName?: string;
  unicodeName?: string;
  entities?: RdapEntity[];
  nameservers?: Array<{
    ldhName?: string;
    unicodeName?: string;
  }>;
  status?: string[];
  events?: Array<{
    eventAction: string;
    eventDate: string;
  }>;
  secureDNS?: {
    delegationSigned?: boolean;
    dsData?: Array<{
      keyTag?: number;
      algorithm?: number;
      digest?: string;
      digestType?: number;
    }>;
  };
  notices?: Array<{
    title?: string;
    description?: string[];
    links?: Array<{
      href: string;
      rel?: string;
      type?: string;
    }>;
  }>;
  startAddress?: string;
  endAddress?: string;
  ipVersion?: string;
  name?: string;
  type?: string;
  country?: string;
  parentHandle?: string;
  startAutnum?: string | number;
  endAutnum?: string | number;
}

function isIPAddress(query: string): boolean {
  const bare = query.replace(/\/\d{1,3}$/, "");
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
  const ipv6Regex = /^([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4}$/;
  return ipv4Regex.test(bare) || ipv6Regex.test(bare);
}

function isASNumber(query: string): boolean {
  return /^AS\d+$/i.test(query) || /^\d+$/.test(query);
}

/**
 * Fast-path RDAP endpoints for ccTLDs.
 * Entries here bypass the node-rdap IANA bootstrap lookup entirely — the domain
 * query is sent directly to the listed URL.  Sources:
 *   • IANA RDAP bootstrap  (https://data.iana.org/rdap/dns.json)  ← authoritative
 *   • registry public announcements for TLDs not yet in IANA bootstrap
 */
const CCTLD_RDAP_OVERRIDES: Record<string, string> = {
  // ── Western Europe ───────────────────────────────────────────────────────
  ad: "https://rdap.nic.ad/",
  // at: removed — rdap.nic.at NXDOMAIN; WHOIS via whois.nic.at works
  // be: removed — rdap.dns.be NXDOMAIN; WHOIS via whois.dnsbelgium.be works
  ch: "https://rdap.nic.ch/",
  de: "https://rdap.denic.de/",
  // dk: removed — rdap.punktum.dk NXDOMAIN; WHOIS via whois.punktum.dk works
  // ee: removed — rdap.tld.ee NXDOMAIN; WHOIS via whois.tld.ee works
  // es: removed — rdap.nic.es NXDOMAIN; WHOIS via whois.nic.es works
  fi: "https://rdap.fi/rdap/rdap/",
  fo: "https://rdap.centralnic.com/fo/",          // IANA: CentralNIC
  fr: "https://rdap.nic.fr/",
  gr: "https://rdap.gr/",
  // hr: removed — rdap.dns.hr NXDOMAIN; WHOIS via whois.dns.hr works
  // hu: removed — rdap.hu ENODATA (no A record, endpoint is permanently dead); WHOIS via whois.nic.hu works
  // ie: removed — rdap.iedr.ie NXDOMAIN; WHOIS via whois.iedr.ie works
  is: "https://rdap.isnic.is/rdap/",              // IANA: /rdap/ suffix
  // it: removed — rdap.nic.it NXDOMAIN; WHOIS via whois.nic.it works
  li: "https://rdap.nic.li/",
  // lt: removed — rdap.domreg.lt NXDOMAIN; WHOIS via whois.domreg.lt works
  // lu: removed — rdap.dns.lu NXDOMAIN; WHOIS via whois.dns.lu works
  // lv: removed — rdap.nic.lv NXDOMAIN; WHOIS via whois.nic.lv works
  me: "https://rdap.identitydigital.services/rdap/",  // rdap.nic.me NXDOMAIN; TCP whois.nic.me blocked from cloud IPs → Identity Digital RDAP
  nl: "https://rdap.sidn.nl/",
  no: "https://rdap.norid.no/",
  pl: "https://rdap.dns.pl/",
  // pt: removed — rdap.dns.pt NXDOMAIN; WHOIS via whois.dns.pt works
  // ro: removed — rdap.rotld.ro NXDOMAIN; WHOIS via whois.rotld.ro works
  // rs: removed — rdap.rnids.rs NXDOMAIN; WHOIS via whois.rnids.rs works
  // se: removed — rdap.iis.se NXDOMAIN; WHOIS via whois.iis.se works
  si: "https://rdap.register.si/",
  sk: "https://rdap.sk-nic.sk/",
  uk: "https://rdap.nominet.uk/uk/",
  // ── Eastern Europe / CIS ────────────────────────────────────────────────
  // al: removed — rdap.nic.al NXDOMAIN; WHOIS via IANA fallback
  // am: removed — rdap.nic.am NXDOMAIN; WHOIS via whois.amnic.net works
  // az: removed — rdap.nic.az NXDOMAIN; WHOIS via whois.ripe.net works
  // ba: removed — rdap.nic.ba NXDOMAIN; WHOIS via IANA fallback
  by: "https://rdap.cctld.by/",                   // confirmed: rdap.cctld.by
  // cy: removed — rdap.nic.cy NXDOMAIN; WHOIS via whois.ripe.net works
  cz: "https://rdap.nic.cz/",
  // ge: removed — rdap.nic.ge NXDOMAIN; WHOIS via whois.nic.ge works
  kg: "http://rdap.cctld.kg/",                    // IANA: http only (no TLS)
  kz: "https://rdap.nic.kz/",                     // confirmed: rdap.nic.kz
  // md: removed — rdap.nic.md NXDOMAIN; WHOIS via whois.nic.md works
  // mk: removed — rdap.nic.mk NXDOMAIN; WHOIS via whois.marnet.mk works
  // mt: removed — rdap.nic.mt NXDOMAIN; WHOIS via whois.ripe.net works
  ru: "https://rdap.nic.ru/",                     // confirmed: rdap.nic.ru
  // su: removed — rdap.tcinet.ru ENOTFOUND (not in IANA bootstrap); WHOIS via whois.tcinet.ru still works
  // tj: removed — rdap.nic.tj ENOTFOUND (not in IANA bootstrap)
  tm: "https://rdap.nic.tm/",
  ua: "https://rdap.hostmaster.ua/",
  uz: "https://rdap.cctld.uz/",                   // IANA: cctld.uz, not nic.uz
  // ── Other Europe ─────────────────────────────────────────────────────────
  // gl: removed — rdap.nic.gl ENOTFOUND (not in IANA bootstrap); WHOIS via whois.nic.gl works
  im: "https://rdap.centralnic.com/im/",           // Isle of Man via CentralNIC
  // xk: removed — rdap.nic.xk ENOTFOUND (not in IANA bootstrap; Kosovo not ICANN-delegated)
  // ── Africa ───────────────────────────────────────────────────────────────
  // ao: removed — rdap.nic.ao ENOTFOUND; whois.dns.pt in cctld-whois-servers.json is also wrong (Portugal DNS)
  // bw: removed — rdap.nic.bw ENOTFOUND; no known WHOIS server for Botswana
  // cd: removed — rdap.nic.cd ENOTFOUND; WHOIS via whois.nic.cd works
  ci: "https://rdap.nic.ci/",
  cm: "https://rdap.nic.cm/",                     // IANA: nic.cm, not netcom.cm
  // dj: removed — rdap.nic.dj ENOTFOUND; WHOIS whois.nic.dj also ENOTFOUND
  // et: removed — rdap.nic.et ENOTFOUND; no known WHOIS server for Ethiopia
  // gh: removed — rdap.nic.gh ENOTFOUND; WHOIS via whois.nic.gh works
  ke: "https://rdap.kenic.or.ke/",
  ly: "https://rdap.nic.ly/",
  mg: "https://rdap.nic.mg/",
  ml: "https://rdap.nic.ml/",
  mu: "https://rdap.identitydigital.services/rdap/", // IANA: IdentityDigital
  // mw: removed — rdap.nic.mw ENOTFOUND; WHOIS whois.nic.mw also times out
  mz: "https://rdap.nic.mz/",
  na: "https://keetmans.omadhina.co.na/",          // IANA: Namibian ccTLD registrar
  ng: "https://rdap.nic.net.ng/",
  rw: "https://rdap.ricta.org.rw/",
  // sc: removed — rdap.nic.sc ENOTFOUND; WHOIS now fixed to whois.nic.sc
  sd: "https://rdap.nic.sd/",
  sn: "https://rdap.nic.sn/whois43/",             // IANA: /whois43/ path required
  so: "https://rdap.nic.so/",
  ss: "https://rdap.nic.ss/",
  td: "https://rdap.nic.td/",
  tz: "https://whois.tznic.or.tz/rdap/",          // IANA: whois.tznic.or.tz/rdap/
  // ug: removed — rdap.nic.ug ENOTFOUND; WHOIS whois.co.ug also ENOTFOUND
  za: "https://rdap.registry.net.za/",             // confirmed: registry.net.za
  zm: "https://rdap.nic.zm/",                      // IANA: nic.zm, not zicta.zm
  // zw: removed — rdap.zispa.co.zw ENOTFOUND; no known WHOIS server for Zimbabwe
  // ── Middle East ──────────────────────────────────────────────────────────
  ae: "https://rdap.aeda.net.ae/",                 // confirmed: aeda.net.ae
  // bh: removed — rdap.nic.bh ENOTFOUND; WHOIS via whois.nic.bh works
  // iq: removed — rdap.nic.iq SERVFAIL in DoH; whois.cmc.iq also NXDOMAIN. No working lookup for Iraq.
  // jo: removed — rdap.nic.jo ENOTFOUND; whois.ripe.net in cctld-whois is wrong for .jo domains
  lb: "https://rdap.lbdr.org.lb/",
  // om: removed — rdap.nic.om ENOTFOUND; WHOIS via whois.registry.om works
  // ps: removed — rdap.nic.ps ENOTFOUND; WHOIS via whois.registry.ps works
  //     (whois.pnina.ps from IANA connects but returns 0 bytes to cloud egress)
  // sy: removed — rdap.nic.sy ENOTFOUND; WHOIS via whois.tld.sy works
  ye: "https://rdap.y.net.ye/",
  // ── Asia / Pacific ───────────────────────────────────────────────────────
  af: "https://rdap.nic.af/",
  as: "https://rdap.nic.as/",                      // IANA-confirmed; HTTP 403 from cloud → fail-fast to WHOIS
  au: "https://rdap.cctld.au/rdap/",
  // bn: rdap.bnnic.bn is NXDOMAIN (no RDAP service); WHOIS via whois.bnnic.bn works with DoH fallback
  // bt: removed — rdap.nic.bt ENOTFOUND; WHOIS whois.netnames.net is wrong server
  cc: "https://tld-rdap.verisign.com/cc/v1/",
  cx: "https://rdap.nic.cx/",
  // fj: removed — www.rdap.fj TLS chain invalid (UNABLE_TO_VERIFY_LEAF_SIGNATURE); WHOIS via IANA fallback
  fm: "https://rdap.centralnic.com/fm/",
  // gs: removed — rdap.nic.gs TLS cert altname mismatch (cert covers other COCCA TLDs but not .gs); no reliable WHOIS server
  // hk: removed — rdap.hkirc.hk ENOTFOUND; WHOIS via whois.hkirc.hk works
  id: "https://rdap.pandi.id/rdap/",
  in: "https://rdap.nixiregistry.in/rdap/",
  // io: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; WHOIS deprecated Aug 2025, all TCP timeouts
  jp: "https://jprs.jp/rdap/",                     // fixed: rdap.jprs.jp ENOTFOUND; jprs.jp/rdap/ works
  // kh: removed — rdap.nic.kh ENOTFOUND; WHOIS whois.nic.kh also ENOTFOUND
  // kr: removed — rdap.kr ENOTFOUND; WHOIS via whois.kr works
  // la: removed — rdap.nic.la TLS cert altname mismatch (cert has whois.nic.la but not rdap.nic.la); WHOIS via whois.nic.la works
  // mm: removed — rdap.nic.mm ENOTFOUND; no known working WHOIS server
  // mn: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; WHOIS deprecated Aug 2025, all TCP timeouts
  ms: "https://rdap.nic.ms/",
  // mv: removed — rdap.nic.mv ENOTFOUND (Maldives, no public RDAP/WHOIS)
  my: "https://rdap.mynic.my/rdap/",               // confirmed: mynic.my/rdap/
  nf: "https://rdap.nic.nf/",
  // np: removed — rdap.nic.np ENOTFOUND; no known WHOIS server for Nepal
  // nu: removed — rdap.nic.nu ENOTFOUND; WHOIS via whois.iis.nu works (was whois.nic.nu which returned empty)
  // nz: removed — rdap.srs.net.nz ENOTFOUND; WHOIS via whois.srs.net.nz works
  pg: "https://rdap.nic.pg/",
  // ph: removed — rdap.dot.ph SSL/TLS error; WHOIS whois.dot.ph also times out
  // pk: removed — rdap.pknic.net.pk ENOTFOUND; WHOIS via whois.pknic.net.pk works
  pn: "https://rdap.nominet.uk/pn/",
  pw: "https://rdap.radix.host/rdap/",
  sb: "https://rdap.nic.sb/",
  sg: "https://rdap.sgnic.sg/rdap/",
  th: "https://rdap.thains.co.th/",
  tl: "https://rdap.nic.tl/",                      // confirmed: rdap.nic.tl
  to: "https://rdap.tonicregistry.to/rdap/",       // IANA: tonicregistry.to
  tv: "https://rdap.nic.tv/",
  tw: "https://ccrdap.twnic.tw/tw/",
  // vu: removed — rdap.nic.vu ENOTFOUND; WHOIS whois.dnrs.vu also ENOTFOUND
  // ws: removed — rdap.nic.ws ENOTFOUND; WHOIS via whois.website.ws works
  // ── Americas ─────────────────────────────────────────────────────────────
  // ag: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; WHOIS deprecated Aug 2025, all TCP timeouts
  // ai: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; WHOIS deprecated Aug 2025, all TCP timeouts
  ar: "https://rdap.nic.ar/",                      // IANA-confirmed; slow → see RDAP_TLD_TIMEOUT_MS
  // bb: removed — CentralNic RDAP returns no real domain data; admin uses third-party YISI.YUN API for .bb
  // bm: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; WHOIS deprecated Aug 2025, all TCP timeouts
  br: "https://rdap.registro.br/",                 // IANA-confirmed; HTTP 403 from cloud → fail-fast to WHOIS
  // bz: moved to GTLD_RDAP_BOOTSTRAP — IdentityDigital; rdap.nic.bz ECONNREFUSED
  ca: "https://rdap.ca.fury.ca/rdap/",
  // co: removed — rdap.cctld.co SSL/TLS error (unrecognized SNI); not in IANA bootstrap
  // cr: removed — rdap.nic.cr TLS self-signed cert (DEPTH_ZERO_SELF_SIGNED_CERT); WHOIS via whois.nic.cr works
  // cu: removed — rdap.nic.cu ENOTFOUND; .cu also in STATIC_ALWAYS_FALLBACK (political restriction)
  cv: "https://rdap.nic.cv/",          // re-confirmed 2026-04-03: HTTP 404 for test domain (registry fixed; was broken 2025)
  // dm: removed — rdap.nic.dm ENOTFOUND; WHOIS via whois.nic.dm works
  ec: "https://rdap.registry.ec/",
  gd: "https://rdap.centralnic.com/gd/",           // IANA: CentralNIC
  gy: "https://rdap.registry.gy/",                 // IANA: registry.gy
  hn: "https://rdap.nic.hn/",
  ht: "https://rdap.nic.ht/",
  // jm: removed — rdap.nic.jm ENOTFOUND; no known WHOIS server for Jamaica
  kn: "https://rdap.nic.kn/",
  ky: "https://whois.kyregistry.ky/rdap/",
  // lc: moved to GTLD_RDAP_BOOTSTRAP — RDAP is complete, WHOIS blocked from our net
  // mx: removed — rdap.mx ENOTFOUND; WHOIS via whois.mx works
  // pe: removed — rdap.nic.pe ENOTFOUND; WHOIS now fixed to whois.nic.pe
  pm: "https://rdap.nic.pm/",
  re: "https://rdap.nic.re/",
  // sr: removed — whois.sr TLS cert expired (CERT_HAS_EXPIRED); no reliable WHOIS server for Suriname
  tf: "https://rdap.nic.tf/",
  // tt: removed — rdap.nic.tt ENOTFOUND; WHOIS whois.nic.tt also ENOTFOUND
  // vc: moved to GTLD_RDAP_BOOTSTRAP — RDAP is complete, WHOIS blocked from our net
  ve: "https://rdap.nic.ve/",                      // confirmed: rdap.nic.ve
  vg: "https://rdap.centralnic.com/vg/",
  vi: "https://rdap.nic.vi/",
  wf: "https://rdap.nic.wf/",
  yt: "https://rdap.nic.yt/",
  // ── IDN ccTLDs (Internationalised Country-Code TLDs) ────────────────────
  // Chinese-script
  // xn--j6w193g: removed — rdap.hkirc.hk NXDOMAIN (.香港 Hong Kong); WHOIS via whois.hkirc.hk works
  "xn--kprw13d":       "https://ccrdap.twnic.tw/taiwan/",     // .台灣 Taiwan (traditional)
  // Cyrillic
  "xn--p1ai":          "https://rdap.nic.ru/",                // .рф Russia
  // xn--90a3ac: removed — rdap.rnids.rs NXDOMAIN (.срб Serbia); WHOIS via whois.rnids.rs works
  "xn--j1amh":         "https://rdap.hostmaster.ua/",         // .укр Ukraine
  "xn--90ais":         "https://rdap.cctld.by/",              // .бел Belarus
  // xn--y9a3aq: removed — rdap.nic.am NXDOMAIN (.հայ Armenia); WHOIS via whois.amnic.net works
  // xn--node: removed — rdap.nic.ge NXDOMAIN (.გე Georgia); WHOIS via whois.nic.ge works
  // Arabic-script
  "xn--mgbah1a3hjkrd": "https://rdap.aeda.net.ae/",           // .الإمارات UAE
  // Korean
  // xn--3e0b707e: removed — rdap.kr NXDOMAIN (.한국 South Korea); WHOIS via whois.kr works
  // Indian-script
  "xn--h2brj9c":       "https://rdap.nixiregistry.in/rdap/",  // .भारत India (Devanagari)
  "xn--h2breg3eve":    "https://rdap.nixiregistry.in/rdap/",  // .भारतम् India (Sanskrit)
  "xn--gecrj9c":       "https://rdap.nixiregistry.in/rdap/",  // .ભારત India (Gujarati)
  "xn--45brj9c":       "https://rdap.nixiregistry.in/rdap/",  // .ভারত India (Bengali)
  "xn--xkc2al3hye2a":  "https://rdap.nixiregistry.in/rdap/",  // .இந்தியா India (Tamil)
  "xn--mgbai9azgqp6j": "https://rdap.nixiregistry.in/rdap/",  // .بھارت India (Urdu)
  // Sinhala/Tamil
  // xn--xkc2dl3a5ee0h: removed — rdap.nic.lk NXDOMAIN (.இலங்கை Sri Lanka Tamil); WHOIS fallback
  // xn--fzc2c9e2c: removed — rdap.nic.lk NXDOMAIN (.ශ්‍රී ලංකා Sri Lanka Sinhala); WHOIS fallback
  // Greek
  "xn--qxam":          "https://rdap.gr/",                   // .ελ Greece
};

/**
 * Set of all ccTLDs with a known direct RDAP endpoint (keys of CCTLD_RDAP_OVERRIDES).
 * Used by lookup.ts to skip the parallel WHOIS race for these TLDs — RDAP is
 * the primary protocol and WHOIS only runs as a sequential fallback if RDAP fails.
 */
export const RDAP_DIRECT_CCTLDS = new Set<string>(Object.keys(CCTLD_RDAP_OVERRIDES));

/**
 * Returns the hand-curated ccTLD RDAP override map (99 entries as of 2026-04-03).
 * Used by the admin built-in server viewer.
 */
export function getCctldRdapOverrides(): Record<string, string> {
  return { ...CCTLD_RDAP_OVERRIDES };
}

/**
 * True when we know of an RDAP endpoint for this TLD (direct ccTLD override or
 * the embedded IANA gTLD bootstrap). Used by lookup.ts to decide whether a
 * DNS-only fast partial is worthwhile: TLDs with no RDAP server at all fall
 * straight to the WHOIS path, so a sub-second DNS probe gives the user early
 * feedback while the (often slower) WHOIS round-trip completes.
 */
export function hasRdapServerForTld(tld: string): boolean {
  return !!(CCTLD_RDAP_OVERRIDES[tld] ?? getGtldRdapServer(tld));
}

/**
 * Per-TLD RDAP timeout overrides (milliseconds).
 * Used for registries that are consistently slow to respond.
 * Default timeout is 4000ms; entries here extend that for specific TLDs.
 *
 * IMPORTANT: The outer withTimeout() in lookup.ts must be set to a value
 * HIGHER than the max value here.  Use RDAP_OUTER_TIMEOUT_MS for that.
 */
const RDAP_TLD_TIMEOUT_MS: Record<string, number> = {
  // CIS / Eastern Europe — some servers have higher latency
  ru: 7000, by: 6000, kz: 6000, kg: 6000,
  // Africa — many registries are slower from global infra
  ng: 8000, ke: 7000, tz: 7000, rw: 6000,
  na: 6000, za: 6000, zm: 6000,
  // Middle East
  ye: 7000,
  // Americas — Argentina is genuinely slow from global infra
  ar: 10000,
  // Asia / Pacific — some have higher latency
  bn: 6000, pg: 6000, sb: 6000, tl: 6000,
};

/**
 * The outer safety-net timeout that lookup.ts should use when wrapping
 * lookupRdap() with withTimeout().  Must always be > max(RDAP_TLD_TIMEOUT_MS)
 * so the outer timer never fires before the inner AbortSignal.
 * (max per-TLD = 10000ms for .ar; 12000ms gives 2 s headroom)
 */
export const RDAP_OUTER_TIMEOUT_MS = 12_000;

/**
 * Direct RDAP fetch to a known server URL.
 * Returns the parsed JSON on success, an error object for HTTP errors (including 404),
 * or null on network failure / timeout.
 */
async function tryRdapWithUrl(
  baseUrl: string,
  domainToQuery: string,
  timeoutMs = 4000,
  resourceType: "domain" | "ip" | "autnum" = "domain",
): Promise<any | null> {
  const url = `${baseUrl}${resourceType}/${domainToQuery}`;
  try {
    const res = await safeFetchWithRedirectGuard(url, {
      headers: { Accept: "application/rdap+json, application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    // 404 = domain not found — return the RDAP error object so callers can
    // distinguish "domain doesn't exist" from "server unreachable".
    if (res.status === 404) {
      try {
        const errJson = await res.json();
        return errJson?.errorCode ? errJson : { errorCode: 404, title: "Object Not Found" };
      } catch {
        return { errorCode: 404, title: "Object Not Found" };
      }
    }
    if (!res.ok) return null;
    const json = await res.json();
    // Accept responses that carry any of: ldhName (ASCII domain), unicodeName
    // (IDN domain), handle (IANA handle for IP/ASN), or rdapConformance (all
    // spec-compliant RDAP responses must include this field).
    return json?.ldhName || json?.unicodeName || json?.handle || json?.rdapConformance ? json : null;
  } catch {
    return null;
  }
}

export async function lookupRdap(query: string): Promise<any> {
  const cleanQuery = query.trim().toLowerCase();

  if (isIPAddress(cleanQuery)) {
    const ip = cleanQuery;
    const server = ip.includes(":")
      ? getRdapServerForIpv6(ip)
      : getRdapServerForIpv4(ip);
    if (!server) throw new Error(`No RDAP server found for ${ip}`);
    const result = await tryRdapWithUrl(server, ip, 4000, "ip");
    if (result !== null) return result;
    throw new Error(`No RDAP server found for ${ip}`);
  } else if (isASNumber(cleanQuery)) {
    const asNumber = cleanQuery.replace(/^as/i, "");
    const server = getRdapServerForAsn(parseInt(asNumber));
    if (!server) throw new Error(`No RDAP server found for ${cleanQuery}`);
    const result = await tryRdapWithUrl(server, asNumber, 4000, "autnum");
    if (result !== null) return result;
    throw new Error(`No RDAP server found for ${cleanQuery}`);
  } else {
    const domainToQuery = extractDomain(cleanQuery) || cleanQuery;
    const tld = domainToQuery.split(".").pop()?.toLowerCase() ?? "";

    // ── Local bootstrap fast path ─────────────────────────────────────────
    // Check our local maps first (ccTLD overrides + embedded IANA gTLD bootstrap).
    // This bypasses any IANA-bootstrap network round-trip entirely — the maps
    // are fully static since 4a (rdap-bootstrap.ts).
    const localServer = CCTLD_RDAP_OVERRIDES[tld] ?? getGtldRdapServer(tld);
    if (localServer) {
      const timeoutMs = RDAP_TLD_TIMEOUT_MS[tld] ?? 4000;
      const result = await tryRdapWithUrl(localServer, domainToQuery, timeoutMs);
      if (result !== null) return result;
    }

    // ── No known RDAP server for this TLD ──────────────────────────────────
    // Previously this called node-rdap which fetched the live IANA dns.json
    // bootstrap.  Since 4a (rdap-bootstrap.ts) the gTLD map is fully static —
    // a TLD that misses both CCTLD_RDAP_OVERRIDES and GTLD_RDAP_BOOTSTRAP has
    // no RDAP server known to us; the WHOIS path in lookup.ts handles it.
    throw new Error(`No RDAP server found for ${domainToQuery}`);
  }
}

function extractVcardField(vcardArray: VcardRow[], fieldName: string): string {
  if (!vcardArray || !Array.isArray(vcardArray)) return "Unknown";

  for (const entry of vcardArray) {
    if (Array.isArray(entry) && entry[0] === fieldName) {
      return Array.isArray(entry[3])
        ? entry[3].join(", ")
        : String(entry[3] || "Unknown");
    }
  }
  return "Unknown";
}

/**
 * Extract a specific component from a vCard `adr` field.
 * vCard 4.0 adr format: [po-box, ext-addr, street, locality, region, postal-code, country]
 */
function extractVcardAdr(vcardArray: VcardRow[], component: "street" | "locality" | "region" | "postal-code" | "country"): string {
  if (!vcardArray || !Array.isArray(vcardArray)) return "Unknown";
  const idxMap = { street: 2, locality: 3, region: 4, "postal-code": 5, country: 6 };
  const idx = idxMap[component];
  for (const entry of vcardArray) {
    if (Array.isArray(entry) && entry[0] === "adr") {
      const val = Array.isArray(entry[3]) ? entry[3][idx] : undefined;
      if (val && String(val).trim()) return String(val).trim();
    }
  }
  return "Unknown";
}

/**
 * Extract fax number from vCard tel entries with type=fax.
 */
function extractVcardFax(vcardArray: VcardRow[]): string {
  if (!vcardArray || !Array.isArray(vcardArray)) return "Unknown";
  for (const entry of vcardArray) {
    if (Array.isArray(entry) && entry[0] === "tel") {
      const params = entry[1] as Record<string, unknown> | undefined;
      if (params && (
        String(params.type || "").toLowerCase().includes("fax") ||
        String(params["type"] || "").toLowerCase().includes("fax")
      )) {
        return String(entry[3] || "Unknown").replace(/^tel:/i, "").trim();
      }
    }
  }
  return "Unknown";
}

function parseRdapEntity(entities: RdapEntity[]): {
  registrar: string;
  registrarURL: string;
  ianaId: string;
  registrarHandle: string | null;
  registrantName: string;
  registrantOrganization: string;
  registrantCountry: string;
  registrantProvince: string;
  registrantCity: string;
  registrantAddress: string;
  registrantPostalCode: string;
  registrantPhone: string;
  registrantFax: string;
  registrantEmail: string;
  adminName: string;
  adminOrganization: string;
  adminCountry: string;
  adminEmail: string;
  adminPhone: string;
  techName: string;
  techOrganization: string;
  techEmail: string;
  techPhone: string;
  abuseEmail: string;
  abusePhone: string;
} {
  let registrar = "Unknown";
  let registrarURL = "Unknown";
  let ianaId = "N/A";
  let registrarHandle: string | null = null;
  let registrantName = "Unknown";
  let registrantOrganization = "Unknown";
  let registrantCountry = "Unknown";
  let registrantProvince = "Unknown";
  let registrantCity = "Unknown";
  let registrantAddress = "Unknown";
  let registrantPostalCode = "Unknown";
  let registrantPhone = "Unknown";
  let registrantFax = "Unknown";
  let registrantEmail = "Unknown";
  let adminName = "Unknown";
  let adminOrganization = "Unknown";
  let adminCountry = "Unknown";
  let adminEmail = "Unknown";
  let adminPhone = "Unknown";
  let techName = "Unknown";
  let techOrganization = "Unknown";
  let techEmail = "Unknown";
  let techPhone = "Unknown";
  let abuseEmail = "Unknown";
  let abusePhone = "Unknown";

  for (const entity of entities) {
    if (entity.roles?.includes("registrar")) {
      if (entity.handle && !registrarHandle) registrarHandle = entity.handle;
      if (entity.vcardArray?.[1]) {
        const fn = extractVcardField(entity.vcardArray[1], "fn");
        if (fn && fn !== "Unknown") registrar = fn;
      }
      if (entity.publicIds) {
        const ianaEntry = entity.publicIds.find(
          (pub) => pub.type === "IANA Registrar ID",
        );
        if (ianaEntry) ianaId = ianaEntry.identifier;
      }
      // Capture the registrar entity handle (e.g. "DIRECTNIC") for the IANA
      // ID backfill in convertRdapToWhoisResult when publicIds are missing.
      if (entity.handle) registrarHandle = entity.handle;
      // Prefer explicit `url` field on entity, then fall back to links
      if (entity.links) {
        // Skip RDAP-internal resource links (e.g. /entity/EAL on the registry's
        // own server) — those are registry metadata, not the registrar website.
        const aboutLink = entity.links.find(
          (l) => (l.rel === "about" || l.rel === "related") && !isRdapInternalLink(l),
        );
        const anyLink = entity.links.find(
          (l) => l.href?.startsWith("http") && !isRdapInternalLink(l),
        );
        const best = aboutLink || anyLink;
        if (best?.href && best.href.startsWith("http")) {
          registrarURL = best.href;
        }
      }
      // Check nested entities inside registrar for abuse contact
      if (entity.entities) {
        for (const sub of entity.entities) {
          if (sub.roles?.includes("abuse") && sub.vcardArray?.[1]) {
            const email = extractVcardField(sub.vcardArray[1], "email");
            const phone = extractVcardField(sub.vcardArray[1], "tel");
            if (email && email !== "Unknown" && isEmailLike(email)) abuseEmail = email;
            if (phone && phone !== "Unknown" && !isRedactedValue(phone)) abusePhone = phone.replace(/^tel:/i, "").trim();
          }
        }
      }
    }

    // Top-level abuse entity
    if (entity.roles?.includes("abuse") && entity.vcardArray?.[1]) {
      const email = extractVcardField(entity.vcardArray[1], "email");
      const phone = extractVcardField(entity.vcardArray[1], "tel");
      if (email && email !== "Unknown" && isEmailLike(email)) abuseEmail = email;
      if (phone && phone !== "Unknown" && !isRedactedValue(phone)) abusePhone = phone.replace(/^tel:/i, "").trim();
    }

    if (entity.roles?.includes("registrant") && entity.vcardArray?.[1]) {
      const vc = entity.vcardArray[1];
      const fn = extractVcardField(vc, "fn");
      const org = extractVcardField(vc, "org");
      const country = extractVcardField(vc, "country-name") !== "Unknown"
        ? extractVcardField(vc, "country-name")
        : extractVcardAdr(vc, "country");
      const province = extractVcardField(vc, "region") !== "Unknown"
        ? extractVcardField(vc, "region")
        : extractVcardAdr(vc, "region");
      const city = extractVcardAdr(vc, "locality");
      const address = extractVcardAdr(vc, "street");
      const postal = extractVcardAdr(vc, "postal-code");
      const phone = extractVcardField(vc, "tel");
      const fax = extractVcardFax(vc);
      const email = extractVcardField(vc, "email");

      if (fn && fn !== "Unknown" && !isRedactedValue(fn)) registrantName = fn;
      if (org && org !== "Unknown" && !isRedactedValue(org)) registrantOrganization = org;
      if (country && country !== "Unknown") registrantCountry = country;
      if (province && province !== "Unknown") registrantProvince = province;
      if (city && city !== "Unknown") registrantCity = city;
      if (address && address !== "Unknown") registrantAddress = address;
      if (postal && postal !== "Unknown" && !isRedactedValue(postal)) registrantPostalCode = postal;
      if (phone && phone !== "Unknown" && !isRedactedValue(phone))
        registrantPhone = phone.replace(/^tel:/i, "").trim();
      if (fax && fax !== "Unknown" && !isRedactedValue(fax)) registrantFax = fax;
      if (email && email !== "Unknown" && isEmailLike(email)) registrantEmail = email;
    }

    // Administrative contact
    if (entity.roles?.includes("administrative") && entity.vcardArray?.[1]) {
      const vc = entity.vcardArray[1];
      const fn = extractVcardField(vc, "fn");
      const org = extractVcardField(vc, "org");
      const country = extractVcardField(vc, "country-name") !== "Unknown"
        ? extractVcardField(vc, "country-name")
        : extractVcardAdr(vc, "country");
      const phone = extractVcardField(vc, "tel");
      const email = extractVcardField(vc, "email");

      if (fn && fn !== "Unknown" && adminName === "Unknown" && !isRedactedValue(fn)) adminName = fn;
      if (org && org !== "Unknown" && adminOrganization === "Unknown" && !isRedactedValue(org)) adminOrganization = org;
      if (country && country !== "Unknown" && adminCountry === "Unknown") adminCountry = country;
      if (phone && phone !== "Unknown" && adminPhone === "Unknown" && !isRedactedValue(phone))
        adminPhone = phone.replace(/^tel:/i, "").trim();
      if (email && email !== "Unknown" && adminEmail === "Unknown" && isEmailLike(email)) adminEmail = email;
    }

    // Technical contact
    if (entity.roles?.includes("technical") && entity.vcardArray?.[1]) {
      const vc = entity.vcardArray[1];
      const fn = extractVcardField(vc, "fn");
      const org = extractVcardField(vc, "org");
      const phone = extractVcardField(vc, "tel");
      const email = extractVcardField(vc, "email");

      if (fn && fn !== "Unknown" && techName === "Unknown" && !isRedactedValue(fn)) techName = fn;
      if (org && org !== "Unknown" && techOrganization === "Unknown" && !isRedactedValue(org)) techOrganization = org;
      if (phone && phone !== "Unknown" && techPhone === "Unknown" && !isRedactedValue(phone))
        techPhone = phone.replace(/^tel:/i, "").trim();
      if (email && email !== "Unknown" && techEmail === "Unknown" && isEmailLike(email)) techEmail = email;
    }
  }

  // When RDAP exposed no usable website link (most ccTLD registries only serve
  // RDAP-internal links), fall back to the curated registrar library so the
  // registrar card still links to the actual registrar website.
  // Additionally, when RDAP DID provide a link, keep it only if it plausibly
  // belongs to the registrar itself — "about" links frequently point at the
  // registry's RDAP/WHOIS service host or web Whois instead (e.g. whois.org
  // surfaced https://opensrs.rdap.tucows.com/ as Tucows' website).
  {
    const lib =
      findRegistrarInfo(registrar) ??
      (ianaId !== "N/A" && ianaId !== "" ? findRegistrarInfoByIanaId(ianaId) : null);
    if (lib?.website) {
      if (registrarURL === "Unknown" || !registrarUrlMatchesIdentity(registrarURL, lib, registrar)) {
        registrarURL = lib.website;
      }
    }
  }

  return {
    registrar,
    registrarURL,
    ianaId,
    registrarHandle,
    registrantName,
    registrantOrganization,
    registrantCountry,
    registrantProvince,
    registrantCity,
    registrantAddress,
    registrantPostalCode,
    registrantPhone,
    registrantFax,
    registrantEmail,
    adminName,
    adminOrganization,
    adminCountry,
    adminEmail,
    adminPhone,
    techName,
    techOrganization,
    techEmail,
    techPhone,
    abuseEmail,
    abusePhone,
  };
}

export async function convertRdapToWhoisResult(
  rdapData: RdapResponse,
  originalQuery: string,
): Promise<WhoisAnalyzeResult> {
  const entities = rdapData.entities || [];
  const entityData = parseRdapEntity(entities);

  const events = rdapData.events || [];
  const creationEvent = events.find(
    (e) => e.eventAction === "registration",
  );
  const updateEvent = events.find((e) => e.eventAction === "last changed");
  const expirationEvent = events.find(
    (e) => e.eventAction === "expiration",
  );

  const creationDate = creationEvent?.eventDate || "Unknown";
  const updatedDate = updateEvent?.eventDate || "Unknown";
  const expirationDate = expirationEvent?.eventDate || "Unknown";

  const domainAge =
    creationDate !== "Unknown"
      ? Math.floor(
          (Date.now() - new Date(creationDate).getTime()) /
            (1000 * 60 * 60 * 24),
        )
      : null;

  const remainingDays =
    expirationDate !== "Unknown"
      ? Math.floor(
          (new Date(expirationDate).getTime() - Date.now()) /
            (1000 * 60 * 60 * 24),
        )
      : null;

  const status: DomainStatusProps[] = (rdapData.status || [])
    .map((s) => {
      const str = typeof s === "string" ? s
        : s && typeof (s as Record<string, unknown>).value === "string" ? (s as Record<string, unknown>).value as string
        : s && typeof (s as Record<string, unknown>).status === "string" ? (s as Record<string, unknown>).status as string
        : typeof s === "number" ? String(s)
        : "";
      return str ? { status: str, url: "https://icann.org/epp" } : null;
    })
    .filter((s): s is DomainStatusProps => s !== null);

  const nameServers = (rdapData.nameservers || []).map(
    (ns) => (ns.ldhName || ns.unicodeName || "Unknown").split(/\s+/)[0],
  );

  const ldhNameRaw = rdapData.ldhName || undefined;
  const ldhName = ldhNameRaw ? ldhNameRaw.toUpperCase() : undefined;
  const unicodeName = rdapData.unicodeName || undefined;

  let displayDomain: string;
  let punycodeDomain: string | undefined;

  if (unicodeName) {
    displayDomain = unicodeName;
    if (ldhName && ldhName.toLowerCase() !== unicodeName.toLowerCase()) {
      punycodeDomain = ldhName;
    } else {
      punycodeDomain = derivePunycode(unicodeName);
    }
  } else if (ldhNameRaw) {
    const { domainToUnicode } = require("url");
    try {
      const unicode = domainToUnicode(ldhNameRaw.toLowerCase());
      if (unicode && unicode !== ldhNameRaw.toLowerCase()) {
        displayDomain = unicode;
        punycodeDomain = ldhName;
      } else {
        displayDomain = ldhName || ldhNameRaw;
      }
    } catch {
      displayDomain = ldhName || ldhNameRaw;
    }
  } else {
    displayDomain = originalQuery;
  }

  // Backfill IANA ID from the built-in registrar library when the RDAP record
  // omitted it (many registries only publish a handle, e.g. "DIRECTNIC").
  const hasExplicitIanaId = entityData.ianaId !== "N/A" && entityData.ianaId !== "";
  const libraryIanaId =
    hasExplicitIanaId
      ? null
      : (entityData.registrarHandle
          ? resolveRegistrarIanaId(entityData.registrarHandle)
          : null) ?? resolveRegistrarIanaId(entityData.registrar);

  const result = {
    domain: displayDomain,
    domainPunycode: punycodeDomain,
    registrar: entityData.registrar,
    registrarURL: entityData.registrarURL,
    ianaId: hasExplicitIanaId ? entityData.ianaId : libraryIanaId ?? "N/A",
    registrarIanaId: hasExplicitIanaId
      ? entityData.ianaId
      : libraryIanaId ?? null,
    ianaIdFromLibrary: !hasExplicitIanaId && libraryIanaId !== null,
    // RDAP responses carry no WHOIS server hint; leave "Unknown" so the WHOIS
    // fallback path and mergeResults can fill in the real referral server
    // instead of a bootstrap placeholder.
    whoisServer: "Unknown",
    registryDomainId: rdapData.handle || "Unknown",
    updatedDate,
    creationDate,
    expirationDate,
    status,
    nameServers,
    registrantName: entityData.registrantName,
    registrantOrganization: entityData.registrantOrganization,
    registrantCountry: entityData.registrantCountry,
    registrantProvince: entityData.registrantProvince,
    registrantCity: entityData.registrantCity,
    registrantAddress: entityData.registrantAddress,
    registrantPostalCode: entityData.registrantPostalCode,
    registrantPhone: entityData.registrantPhone,
    registrantFax: entityData.registrantFax,
    registrantEmail: entityData.registrantEmail,
    adminName: entityData.adminName,
    adminOrganization: entityData.adminOrganization,
    adminCountry: entityData.adminCountry,
    adminEmail: entityData.adminEmail,
    adminPhone: entityData.adminPhone,
    techName: entityData.techName,
    techOrganization: entityData.techOrganization,
    techEmail: entityData.techEmail,
    techPhone: entityData.techPhone,
    abuseEmail: entityData.abuseEmail,
    abusePhone: entityData.abusePhone,
    dnssec: rdapData.secureDNS?.delegationSigned
      ? "signedDelegation"
      : "unsigned",
    rawWhoisContent: "",
    rawRdapContent: JSON.stringify(rdapData, null, 2),
    domainAge,
    remainingDays,
    registerPrice: null,
    renewPrice: null,
    negotiable: null,
    cidr:
      rdapData.startAddress && rdapData.endAddress
        ? `${rdapData.startAddress}-${rdapData.endAddress}`
        : "Unknown",
    inetNum: rdapData.startAddress || "Unknown",
    inet6Num:
      rdapData.ipVersion === "v6"
        ? rdapData.startAddress || "Unknown"
        : "Unknown",
    netRange:
      rdapData.startAddress && rdapData.endAddress
        ? `${rdapData.startAddress} - ${rdapData.endAddress}`
        : "Unknown",
    netName: rdapData.name || "Unknown",
    netType: rdapData.type || "Unknown",
    originAS: rdapData.startAutnum ? `AS${rdapData.startAutnum}` : "Unknown",
  };

  return await applyParams(result);
}
