/**
 * Client-side localization of API error responses.
 *
 * Many API routes return human-readable error strings (currently in English)
 * that the frontend would otherwise display verbatim.  These helpers let the
 * client map the common, well-defined conditions (rate limiting in particular)
 * onto a localized message regardless of the server's wording, so a 429 from
 * any endpoint is shown in the user's language.
 */

/** Machine-readable code carried by every rate-limited API response. */
export const RATE_LIMITED_CODE = "RATE_LIMITED";

/** A rate-limit body returned by server API routes (shared with the client). */
export function rateLimitErrorBody(
  message = "Too many requests, please try again later",
): { code: string; error: string } {
  return { code: RATE_LIMITED_CODE, error: message };
}

/** True when the raw error string (or an error object's message) is rate-limit-like. */
function isRateLimitString(error: unknown): boolean {
  if (typeof error !== "string") return false;
  return /too many requests|rate[- ]?limit|slow down|temporarily rate-limited/i.test(error);
}

/**
 * Robust rate-limit detection.
 * - status 429 is always a rate limit;
 * - a `code === "RATE_LIMITED"` on the parsed body is authoritative;
 * - otherwise the error message is matched against known rate-limit wording
 *   (covers endpoints that return a non-429 status with a rate-limit body).
 */
export function isRateLimitError(
  status?: number,
  error?: string | { code?: string; error?: string } | null,
): boolean {
  if (status === 429) return true;
  if (error && typeof error === "object" && error.code === RATE_LIMITED_CODE) return true;
  if (typeof error === "string") return isRateLimitString(error);
  return false;
}

export function rateLimitMessage(isZh: boolean): string {
  return isZh ? "请求过于频繁，请稍后再试" : "Too many requests, please try again later";
}

/**
 * Localize an arbitrary API error string before it reaches the UI.
 * - a rate-limit error is always replaced with the localized rate-limit message;
 * - an already-localized (Chinese) error is shown as-is;
 * - any other error is replaced with the localized `fallback` so an English
 *   server message can never leak verbatim into a Chinese interface.
 */
export function localizeApiError(
  error: string | null | undefined,
  isZh: boolean,
  fallback: string,
): string {
  if (!error) return fallback;
  if (isRateLimitString(error)) return rateLimitMessage(isZh);
  if (/[\u4e00-\u9fa5]/.test(error)) return error;
  return fallback;
}
