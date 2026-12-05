/**
 * Client-side localization of API error responses.
 *
 * Many API routes return human-readable error strings (currently in English)
 * that the frontend would otherwise display verbatim.  These helpers let the
 * client map the common, well-defined conditions (rate limiting in particular)
 * onto a localized message regardless of the server's wording, so a 429 from
 * any endpoint is shown in the user's language.
 */

export function isRateLimitError(status?: number, error?: string): boolean {
  if (status === 429) return true;
  if (typeof error === "string") {
    return /too many requests|rate[- ]?limit|slow down/i.test(error);
  }
  return false;
}

export function rateLimitMessage(isZh: boolean): string {
  return isZh ? "请求过于频繁，请稍后再试" : "Too many requests, please try again later";
}
