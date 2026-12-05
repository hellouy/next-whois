import { describe, it, expect } from "vitest";
import {
  isRateLimitError,
  rateLimitMessage,
  localizeApiError,
  rateLimitErrorBody,
  RATE_LIMITED_CODE,
} from "./api-error-l10n";

describe("isRateLimitError", () => {
  it("detects 429 status", () => {
    expect(isRateLimitError(429, undefined)).toBe(true);
    expect(isRateLimitError(429, "anything")).toBe(true);
  });

  it("detects the RATE_LIMITED code on an error object", () => {
    expect(isRateLimitError(200, { code: RATE_LIMITED_CODE, error: "Too many requests" })).toBe(true);
  });

  it("detects rate-limit wording on a string", () => {
    expect(isRateLimitError(200, "Too many requests, please try again later")).toBe(true);
    expect(isRateLimitError(200, "too many requests")).toBe(true);
    expect(isRateLimitError(200, "please slow down")).toBe(true);
    expect(isRateLimitError(200, "WHOIS server temporarily rate-limited this query")).toBe(true);
  });

  it("does not flag unrelated errors", () => {
    expect(isRateLimitError(200, "Invalid URL")).toBe(false);
    expect(isRateLimitError(200, undefined)).toBe(false);
  });
});

describe("rateLimitMessage", () => {
  it("returns the localized message", () => {
    expect(rateLimitMessage(true)).toContain("请求过于频繁");
    expect(rateLimitMessage(false)).toBe("Too many requests, please try again later");
  });
});

describe("rateLimitErrorBody", () => {
  it("carries the machine code and message", () => {
    const body = rateLimitErrorBody();
    expect(body.code).toBe(RATE_LIMITED_CODE);
    expect(body.error).toContain("Too many requests");
    expect(rateLimitErrorBody("slow down").error).toBe("slow down");
  });
});

describe("localizeApiError", () => {
  it("localizes a rate-limit error to the user language", () => {
    expect(localizeApiError("Too many requests, please try again later", true, "fallback")).toContain("请求过于频繁");
    expect(localizeApiError("too many requests", false, "fallback")).toBe("Too many requests, please try again later");
  });

  it("keeps an already-localized (Chinese) error as-is", () => {
    expect(localizeApiError("该域名已被注册", true, "fallback")).toBe("该域名已被注册");
  });

  it("replaces an English non-rate-limit error with the fallback", () => {
    expect(localizeApiError("Invalid URL", true, "请求失败")).toBe("请求失败");
  });

  it("falls back for empty/undefined errors", () => {
    expect(localizeApiError(undefined, true, "请求失败")).toBe("请求失败");
    expect(localizeApiError("", true, "请求失败")).toBe("请求失败");
  });
});
