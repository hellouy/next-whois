import { describe, it, expect } from "vitest";
import { humanizeLookupError, isUnregisteredVerdict } from "./error-messages";

describe("humanizeLookupError", () => {
  it("returns null for empty/unknown input", () => {
    expect(humanizeLookupError(null, true)).toBeNull();
    expect(humanizeLookupError(undefined, true)).toBeNull();
    expect(humanizeLookupError("gibberish that matches nothing", true)).toBeNull();
    expect(humanizeLookupError("", true)).toBeNull();
  });

  it("maps INVALID_DOMAIN_TLD marker", () => {
    expect(humanizeLookupError("INVALID_DOMAIN_TLD", true)).toContain("域名");
    expect(humanizeLookupError("INVALID_DOMAIN_TLD", false)).toContain("Invalid domain");
  });

  it("maps rate limits, timeouts and connectivity issues", () => {
    expect(humanizeLookupError("too many requests (429)", true)).toContain("限流");
    expect(humanizeLookupError("WHOIS server temporarily rate-limited this query", true)).toContain("限流");
    expect(humanizeLookupError("request timed out", true)).toContain("超时");
    expect(humanizeLookupError("connect ETIMEDOUT 1.2.3.4:43", true)).toContain("超时");
    expect(humanizeLookupError("getaddrinfo ENOTFOUND whois.example", true)).toContain("连接");
  });

  it("maps unsupported/empty/scraper errors", () => {
    expect(humanizeLookupError("No WHOIS/RDAP server available for this TLD", true)).toContain("不支持");
    expect(humanizeLookupError("Empty WHOIS response", true)).toContain("空响应");
    expect(humanizeLookupError("nic.gw scraper error: could not parse", true)).toContain("暂不支持");
  });

  it("localizes output", () => {
    const en = humanizeLookupError("request timed out", false);
    expect(en).toContain("timed out");
    expect(en).not.toContain("超时");
  });

  it("presents an authoritative registry 'not found' verdict as available", () => {
    expect(humanizeLookupError("Domain not found", true)).toContain("未被注册");
    expect(humanizeLookupError("no match", true)).toContain("未被注册");
    expect(humanizeLookupError("Domain not found", false)).toContain("not registered");
  });

  it("never presents a reachability failure containing 'not found' as available", () => {
    // A DNS/host resolution failure that merely contains "not found" must be a
    // connection error, not an unregistered verdict.
    expect(humanizeLookupError("host not found", true)).toContain("连接");
    expect(humanizeLookupError("host not found", true)).not.toContain("未被注册");
    expect(humanizeLookupError("BB 注册局查询失败: could not resolve host", true)).toContain("连接");
    expect(humanizeLookupError("BB 注册局查询失败: could not resolve host", true)).not.toContain("未被注册");
  });
});

describe("isUnregisteredVerdict", () => {
  it("recognizes every registry not-found phrasing the humanizer can show", () => {
    expect(isUnregisteredVerdict("Domain not found")).toBe(true);
    expect(isUnregisteredVerdict("Domain not found.")).toBe(true);
    expect(isUnregisteredVerdict("Domain not found or not registered")).toBe(true);
    expect(isUnregisteredVerdict("No match for domain")).toBe(true);
    expect(isUnregisteredVerdict("No Object Found")).toBe(true);
    expect(isUnregisteredVerdict("No entries found")).toBe(true);
    expect(isUnregisteredVerdict("No data found")).toBe(true);
    expect(isUnregisteredVerdict("not registered")).toBe(true);
  });

  it("is NOT a verdict for technical failures even when they mention not-found", () => {
    // Precedence: connection/timeout/rate-limit buckets win over not-found.
    expect(isUnregisteredVerdict("host not found")).toBe(false);
    expect(isUnregisteredVerdict("getaddrinfo ENOTFOUND whois.example")).toBe(false);
    expect(isUnregisteredVerdict("NXDOMAIN from whois server")).toBe(false);
    expect(isUnregisteredVerdict("could not resolve host")).toBe(false);
    expect(isUnregisteredVerdict("WHOIS query timed out after 8000ms")).toBe(false);
    expect(isUnregisteredVerdict("too many requests (429)")).toBe(false);
    expect(isUnregisteredVerdict("Empty WHOIS response")).toBe(false);
    expect(isUnregisteredVerdict("Registry reported unregistered but DNS confirms the name is registered")).toBe(false);
  });

  it("handles non-string input", () => {
    expect(isUnregisteredVerdict(undefined)).toBe(false);
    expect(isUnregisteredVerdict(null)).toBe(false);
    expect(isUnregisteredVerdict(42)).toBe(false);
  });
});
