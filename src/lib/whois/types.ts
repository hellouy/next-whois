import { DomainPricing } from "../pricing/client";
import { DnsProbeResult } from "./dns-check";

/** Raw output from any WHOIS/scraper transport layer. */
export interface WhoisRawResult {
  raw: string;
  structured: Record<string, unknown>;
  server?: string;
  registryUrl?: string;
}

export type WhoisResult = {
  status: boolean;
  time: number;
  cached?: boolean;
  cachedAt?: number;
  cacheTtl?: number;
  source?: "rdap" | "whois" | "dns" | "tian.hu" | "YISI.YUN" | "whois.ph" | "whois.nic.tt" | "whois.nic.gm" | "whois.telecoms.gov.bb";
  result?: WhoisAnalyzeResult;
  error?: string;
  dnsProbe?: DnsProbeResult;
  /** Premium-domain detection for unregistered names (see premium-check). */
  premium?: PremiumCheckResult | null;
  registryUrl?: string;
};

/**
 * Result of premium-domain detection for an *unregistered* domain.
 * Filled in only when the domain is available but likely carries a
 * registry-premium / aftermarket price.
 */
export type PremiumCheckResult = {
  isPremium: boolean;
  /** Regular (non-promo) registration price in the source currency, when available. */
  price: number | null;
  /** Renewal price in the source currency, when available. */
  renewalPrice: number | null;
  currency: string;
  source: "porkbun" | "netim";
};

export type WhoisAnalyzeResult = {
  domain: string;
  domainPunycode?: string;
  registrar: string;
  registrarURL: string;
  ianaId: string;
  whoisServer: string;
  registryDomainId: string;
  updatedDate: string;
  creationDate: string;
  expirationDate: string;
  status: DomainStatusProps[];
  nameServers: string[];

  // Registrant contact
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

  // Administrative contact
  adminName: string;
  adminOrganization: string;
  adminCountry: string;
  adminEmail: string;
  adminPhone: string;

  // Technical contact
  techName: string;
  techOrganization: string;
  techEmail: string;
  techPhone: string;

  abuseEmail: string;
  abusePhone: string;
  dnssec: string;
  rawWhoisContent: string;
  rawRdapContent?: string;

  // Domain age and expiration
  domainAge: number | null;
  remainingDays: number | null;

  // Domain pricing
  registerPrice: DomainPricing | null;
  renewPrice: DomainPricing | null;
  negotiable: boolean | null;

  cidr: string;
  inetNum: string;
  inet6Num: string;
  netRange: string;
  netName: string;
  netType: string;
  originAS: string;

  // ── Domain-info enhancement (optional, filled by domain-enrichment.ts) ──
  /** Per-nameserver brand attribution with kind classification. */
  nsAttributions?: NsAttribution[];
  /** Brand attribution of the authoritative WHOIS server (IANA / registry). */
  whoisServerAttribution?: string;
  /** Detected parking / aftermarket platform via NS records. */
  parkingProvider?: string;
  /** Parking platform kind (parking / aftermarket / both). */
  parkingKind?: "parking" | "aftermarket" | "both";
  /** Whether the domain shows for-sale signals (RDAP status / WHOIS text / NS). */
  forSale?: boolean;
  /** For-sale signal source for display / debugging. */
  forSaleSource?: string;
  /** Date sanity check verdicts (creation <= updated <= expiry). */
  dateSanity?: DateSanity;
  /** True when registrant contact fields were redacted by a privacy proxy. */
  registrantPrivacy?: boolean;
  /** IANA ID filled from the built-in registrar library, not from the record. */
  ianaIdFromLibrary?: boolean;
  /** Registrar IANA ID when present in the record or resolved from the library. */
  registrarIanaId?: string | null;
};

/**
 * Per-nameserver brand attribution produced by the enrichment service.
 * `kind` mirrors the parking-platform / ns-brands classification.
 */
export type NsAttribution = {
  ns: string;
  brand: string | null;
  kind: "dns-hosting" | "parking" | "registrar" | "unknown";
};

/** Sanity checks on the WHOIS date triplet. */
export type DateSanity = {
  valid: boolean;
  /** List of violated rules, e.g. "creation > updated". */
  issues: string[];
};

export type DomainStatusProps = {
  status: string;
  url: string;
};

export const initialWhoisAnalyzeResult: WhoisAnalyzeResult = {
  domain: "",
  registrar: "Unknown",
  registrarURL: "Unknown",
  ianaId: "N/A",
  whoisServer: "Unknown",
  registryDomainId: "Unknown",
  updatedDate: "Unknown",
  creationDate: "Unknown",
  expirationDate: "Unknown",
  status: [],
  nameServers: [],

  // Registrant contact
  registrantName: "Unknown",
  registrantOrganization: "Unknown",
  registrantCountry: "Unknown",
  registrantProvince: "Unknown",
  registrantCity: "Unknown",
  registrantAddress: "Unknown",
  registrantPostalCode: "Unknown",
  registrantPhone: "Unknown",
  registrantFax: "Unknown",
  registrantEmail: "Unknown",

  // Administrative contact
  adminName: "Unknown",
  adminOrganization: "Unknown",
  adminCountry: "Unknown",
  adminEmail: "Unknown",
  adminPhone: "Unknown",

  // Technical contact
  techName: "Unknown",
  techOrganization: "Unknown",
  techEmail: "Unknown",
  techPhone: "Unknown",

  abuseEmail: "Unknown",
  abusePhone: "Unknown",
  dnssec: "",
  rawWhoisContent: "",

  // Domain age and expiration
  domainAge: null,
  remainingDays: null,

  // Domain pricing
  registerPrice: null,
  renewPrice: null,
  negotiable: null,

  cidr: "Unknown",
  inetNum: "Unknown",
  inet6Num: "Unknown",
  netRange: "Unknown",
  netName: "Unknown",
  netType: "Unknown",
  originAS: "Unknown",
};
