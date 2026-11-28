import type { NextApiRequest, NextApiResponse } from "next";
import { one, run, isDbReady } from "@/lib/db-query";
import { checkRateLimit } from "@/lib/rate-limit";

export const config = { maxDuration: 15 };

const VERCEL_API = "https://api.vercel.com";

function headers() {
  return {
    Authorization: `Bearer ${process.env.VERCEL_API_TOKEN}`,
    "Content-Type": "application/json",
  };
}

function projectUrl(path = "") {
  const base = `${VERCEL_API}/v10/projects/${process.env.VERCEL_PROJECT_ID}/domains`;
  return path ? `${base}${path}` : base;
}

async function getDomainInfo(domain: string) {
  const res = await fetch(
    `${VERCEL_API}/v9/projects/${process.env.VERCEL_PROJECT_ID}/domains/${domain}`,
    { headers: headers(), signal: AbortSignal.timeout(10_000) },
  );
  return res.ok ? res.json() : null;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  // Tight IP rate limit: the endpoint drives the token-guarded Vercel API,
  // so anonymous abuse must not be able to spam the project domain list.
  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
  const rl = await checkRateLimit(`vercel-add-domain:${ip}`, 3, 60 * 60 * 1000);
  if (!rl.ok) return res.status(429).json({ error: "Too many requests" });

  const { domain, stampId } = req.body;
  if (!domain || !stampId)
    return res.status(400).json({ error: "Missing domain or stampId" });

  // Domain must look like a registrable name before we touch the Vercel API.
  const d = String(domain).toLowerCase().trim();
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d) || d.length > 253)
    return res.status(400).json({ error: "Invalid domain" });

  if (!process.env.VERCEL_API_TOKEN || !process.env.VERCEL_PROJECT_ID)
    return res.status(503).json({ error: "Vercel integration not configured" });

  if (!(await isDbReady())) return res.status(503).json({ error: "Service temporarily unavailable" });

  const stamp = await one<{ id: string; verified: boolean }>(
    "SELECT id, verified FROM stamps WHERE id = $1 AND domain = $2",
    [stampId, String(domain).toLowerCase().trim()],
  );
  if (!stamp) return res.status(404).json({ error: "Stamp not found" });
  if (stamp.verified) return res.status(200).json({ verified: true, already: true });

  const markVerified = () =>
    run(
      "UPDATE stamps SET verified = true, verified_at = $1 WHERE id = $2",
      [new Date().toISOString(), stampId],
    );

  const addRes = await fetch(projectUrl(), {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: headers(),
    body: JSON.stringify({ name: domain }),
  });
  const addData = await addRes.json();

  if (!addRes.ok) {
    const code: string = addData.error?.code ?? "";
    if (code === "domain_already_exists" || addRes.status === 409) {
      const info = await getDomainInfo(domain);
      if (info) {
        if (info.verified) {
          await markVerified();
          return res.status(200).json({ verified: true });
        }
        const txt = (info.verification ?? []).find((v: any) => v.type === "TXT");
        return res.status(200).json({
          verified: false,
          txtName: "_vercel",
          txtValue: txt?.value ?? null,
          txtFullDomain: txt?.domain ?? `_vercel.${domain}`,
        });
      }
    }
    return res.status(200).json({
      verified: false,
      apiError: addData.error?.message ?? "Failed to register domain with Vercel",
      apiCode: code,
    });
  }

  if (addData.verified) {
    await markVerified();
    return res.status(200).json({ verified: true });
  }

  const txt = (addData.verification ?? []).find((v: any) => v.type === "TXT");
  return res.status(200).json({
    verified: false,
    txtName: "_vercel",
    txtValue: txt?.value ?? null,
    txtFullDomain: txt?.domain ?? `_vercel.${domain}`,
  });
}
