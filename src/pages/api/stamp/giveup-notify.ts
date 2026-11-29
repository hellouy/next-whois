import type { NextApiRequest, NextApiResponse } from "next";
import { one, isDbReady } from "@/lib/db-query";
import { sendEmail, stampVerifyTimeoutHtml, getSiteLabel } from "@/lib/email";
import { getEmailStrings } from "@/lib/email-strings";
import { getSiteUrl } from "@/lib/server/site-settings-server";
import { isPrivateHost } from "@/lib/ssrf-guard";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const { ok: allowed } = await checkRateLimit(getClientIp(req), 10, 60_000);
  if (!allowed) return res.status(429).json({ error: "Too many requests" });

  const { id, domain, appUrl } = req.body;
  if (!id || !domain) return res.status(400).json({ error: "Missing id or domain" });

  if (!(await isDbReady())) return res.status(503).json({ error: "Database unavailable" });

  const stamp = await one<{ email: string; verify_token: string; verified: boolean }>(
    "SELECT s.email, s.verify_token, s.verified FROM stamps s WHERE s.id = $1 AND s.domain = $2",
    [id, String(domain).toLowerCase().trim()],
  );

  if (!stamp) return res.status(404).json({ error: "Stamp not found" });
  if (stamp.verified) return res.status(200).json({ skipped: true, reason: "already_verified" });

  const { email, verify_token } = stamp;
  const fileContent = `next-whois-verify=${verify_token}`;
  // appUrl is client-controlled and used as the base of an email link, so it
  // must be a well-formed http(s) URL with a public (non-private) hostname.
  // Anything else falls back to the configured site URL.
  let appBase: string = await getSiteUrl();
  if (typeof appUrl === "string" && appUrl) {
    try {
      const parsed = new URL(appUrl);
      const host = parsed.hostname;
      const isPublicHost = host && !isPrivateHost(host);
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && isPublicHost) {
        appBase = appUrl;
      }
    } catch {
      appBase = await getSiteUrl();
    }
  }
  const verifyUrl = `${appBase}/stamp?domain=${encodeURIComponent(domain)}`;

  const siteName = await getSiteLabel().catch(() => "WHOIS");
  const userRow = await one<{ locale: string | null }>(
    "SELECT locale FROM users WHERE email = $1",
    [email],
  ).catch(() => null);
  const locale = userRow?.locale || "zh";
  const s = getEmailStrings(locale);

  await sendEmail({
    to: email,
    subject: s.subj_stamp_verify(domain),
    html: stampVerifyTimeoutHtml({ domain, fileContent, verifyUrl, siteName, locale }),
  });

  return res.status(200).json({ sent: true, to: email });
}
