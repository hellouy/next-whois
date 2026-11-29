import type { NextApiRequest, NextApiResponse } from "next";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";

const TIANHU_BASE = "https://api.tian.hu";
const TIMEOUT_MS = 8000;

export type TianhuTranslateResult = {
  src: string;
  dst: string;
  parts: { part_name: string; means: string[] }[];
};

const _cache = new Map<string, { data: TianhuTranslateResult; ts: number }>();
const CACHE_TTL = 10 * 60_000;
const CACHE_MAX = 5000;

function cacheSet(stem: string, entry: { data: TianhuTranslateResult; ts: number }) {
  if (_cache.size >= CACHE_MAX) {
    const now = Date.now();
    let oldestKey: string | null = null;
    let oldestTs = Infinity;
    for (const [k, v] of _cache) {
      if (now - v.ts >= CACHE_TTL) { _cache.delete(k); continue; }
      if (v.ts < oldestTs) { oldestTs = v.ts; oldestKey = k; }
    }
    if (_cache.size >= CACHE_MAX && oldestKey) _cache.delete(oldestKey);
  }
  _cache.set(stem, entry);
}

export default async function handler(
  req: NextApiRequest,
  res: NextApiResponse,
) {
  const { ok: allowed } = await checkRateLimit(getClientIp(req), 20, 60_000);
  if (!allowed) return res.status(429).json({ error: "Too many requests" });

  const { domain } = req.query;
  if (!domain || typeof domain !== "string") {
    return res.status(400).json({ error: "missing domain" });
  }

  const stem = domain.split(".")[0]?.toLowerCase() || "";
  if (!stem || /^\d+$/.test(stem) || stem.length < 2) {
    return res.status(200).json({ src: stem, dst: null, parts: [] });
  }

  const cached = _cache.get(stem);
  if (cached && Date.now() - cached.ts < CACHE_TTL) {
    res.setHeader("Cache-Control", "public, max-age=300, stale-while-revalidate=600");
    return res.status(200).json(cached.data);
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const r = await fetch(`${TIANHU_BASE}/translate/${encodeURIComponent(stem)}`, {
      signal: ctrl.signal,
      headers: { "lang": "zh" },
    });
    if (!r.ok) return res.status(200).json({ src: stem, dst: null, parts: [] });
    const json = await r.json();
    if (json.code !== 200 || !json.data) {
      return res.status(200).json({ src: stem, dst: null, parts: [] });
    }
    const parts: { part_name: string; means: string[] }[] =
      json.data.dict?.symbols?.[0]?.parts || [];
    const data: TianhuTranslateResult = {
      src: json.data.src || stem,
      dst: json.data.dst || null,
      parts,
    };
    cacheSet(stem, { data, ts: Date.now() });
    res.setHeader("Cache-Control", "public, max-age=300, stale-while-revalidate=600");
    return res.status(200).json(data);
  } catch {
    return res.status(200).json({ src: stem, dst: null, parts: [] });
  } finally {
    clearTimeout(timer);
  }
}
