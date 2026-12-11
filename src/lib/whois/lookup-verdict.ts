/**
 * Presentation-layer verdict predicates for a failed lookup (status=false).
 *
 * These decide whether a failure is a DEFINITIVE "the name is unregistered"
 * (the registry authoritatively answered "not found", or the TLD has no
 * public registry at all) versus a genuine technical failure (timeout / rate
 * limit / network) that must render as LOOKUP FAILED.
 *
 * isRegistryNotFound delegates to the canonical classifier in
 * error-messages.ts (isUnregisteredVerdict) so the page's decision and the
 * user-facing text can never drift apart again. The classifier's precedence
 * ensures connection/DNS-reachability substrings ("host not found", "could
 * not resolve", "nxdomain", "enotfound") are NOT treated as a verdict.
 */

import { isUnregisteredVerdict } from "./error-messages";

export function isDefinitiveNoServer(error: unknown): boolean {
  return (
    typeof error === "string" &&
    /no whois\/rdap server available|not available for this tld|not supported|no rdap server/i.test(
      error,
    )
  );
}

export function isRegistryNotFound(queryType: string, error: unknown): boolean {
  return queryType === "domain" && isUnregisteredVerdict(error);
}
