import type { NextApiRequest, NextApiResponse } from "next";
import { randomBytes } from "crypto";
import { getServerSession } from "next-auth/next";
import { authOptions } from "@/pages/api/auth/[...nextauth]";
import { checkRateLimit } from "@/lib/rate-limit";
import { sendEmail, subscriptionConfirmHtml, getSiteLabel } from "@/lib/email";
import { localeFromCookieHeader, getEmailStrings } from "@/lib/email-strings";
import { computeLifecycle, fmtDate } from "@/lib/lifecycle";
import { one, run, withTransaction, isDbReady } from "@/lib/db-query";
import { loadLifecycleOverrides } from "@/lib/server/lifecycle-overrides";
import { lookupWhoisWithCache } from "@/lib/whois/lookup";
import { createLogger } from "@/lib/logger";
import { snipeServicePrice } from "@/lib/server/snipe-pricing";
import {
  createUserSnipeTarget,
  freezeForSnipe,
  SNIPE_OCCUPIED_STATUSES,
  SnipeTakenError,
} from "@/lib/server/snipe-balance";

const logger = createLogger("api/remind/submit");

type WhoisFetchResult = {
  date: string;
  eppStatus: string[];
  registrar: string | null;
  creationDate: string | null;
  nameservers: string[];
};

/**
 * Try to get the domain's real expiration date and other WHOIS fields.
 * Returns null if unavailable or if the lookup takes too long.
 */
async function fetchWhoisExpiry(domain: string): Promise<WhoisFetchResult | null> {
  try {
    const result = await Promise.race([
      lookupWhoisWithCache(domain),
      new Promise<null>(resolve => setTimeout(() => resolve(null), 8000)),
    ]);
    if (!result || !result.result) return null;
    const r = result.result;
    const expiry = r.expirationDate;
    const epp: string[] = Array.isArray(r.status)
      ? r.status.map((s: { status?: string }) => s.status ?? "").filter(Boolean)
      : [];
    if (!expiry || expiry === "Unknown") return null;
    const d = new Date(expiry);
    if (isNaN(d.getTime())) return null;

    const clean = (v: any) => (v && v !== "Unknown" && v !== "N/A" ? String(v) : null);
    const registrar = clean(r.registrar);
    const creationDate = (() => {
      const raw = clean(r.creationDate);
      if (!raw) return null;
      const cd = new Date(raw);
      return isNaN(cd.getTime()) ? null : cd.toISOString().slice(0, 10);
    })();
    const nameservers: string[] = Array.isArray(r.nameServers)
      ? r.nameServers.map((ns: any) => String(ns).toLowerCase().trim()).filter((ns: string) => ns && ns !== "unknown").slice(0, 6)
      : [];

    return { date: d.toISOString().slice(0, 10), eppStatus: epp, registrar, creationDate, nameservers };
  } catch {
    return null;
  }
}

const FREE_TIER_LIMIT = 5;

const ALL_THRESHOLDS   = [60, 30, 10, 5, 1];
const DEFAULT_THRESHOLDS = [60, 30, 1];

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
  const rl = await checkRateLimit(ip, 5);
  if (!rl.ok) return res.status(429).json({ error: "Too many requests, please try again later" });

  const { domain, email, expirationDate, phaseAlerts, thresholds, regStatusType, snipe } = req.body;
  if (!domain || !email) return res.status(400).json({ error: "Missing required fields" });
  const snipeRequested = snipe === true || snipe === "true";

  const flags = {
    grace:         phaseAlerts?.grace         !== false,
    redemption:    phaseAlerts?.redemption    !== false,
    pendingDelete: phaseAlerts?.pendingDelete !== false,
    dropSoon:      phaseAlerts?.dropSoon      !== false,
    dropped:       phaseAlerts?.dropped       !== false,
  };

  // Validate & deduplicate thresholds (only allow known values)
  const selectedThresholds: number[] = Array.isArray(thresholds)
    ? [...new Set(thresholds.filter((t: any) => ALL_THRESHOLDS.includes(Number(t))).map(Number))].sort((a, b) => b - a)
    : DEFAULT_THRESHOLDS;

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(String(email))) return res.status(400).json({ error: "Invalid email format" });
  // Normalise email to lowercase so "Foo@Bar.com" and "foo@bar.com" are treated
  // as the same subscription (prevents duplicate reminders bypassing the limit).
  const cleanEmail = String(email).trim().toLowerCase();

  if (!(await isDbReady())) return res.status(500).json({ error: "Database unavailable" });

  const cleanDomain  = String(domain).toLowerCase().trim().replace(/^https?:\/\//, "").replace(/\/$/, "").replace(/\/.*$/, "");

  // Basic domain format validation
  function isValidDomain(d: string): boolean {
    if (!d || d.length > 253) return false;
    if (!d.includes(".")) return false;
    if (d.startsWith(".") || d.endsWith(".")) return false;
    if (d.includes("..")) return false;
    const labels = d.split(".");
    const tld = labels[labels.length - 1];
    if (tld.length < 2) return false;
    return labels.every(l =>
      l.length > 0 && l.length <= 63 &&
      /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(l)
    );
  }
  if (!isValidDomain(cleanDomain)) {
    return res.status(400).json({ error: "Invalid domain format, please enter a valid domain (e.g. example.com)" });
  }

  // ── Enforce free-tier subscription limit (re-validate from DB, not JWT) ─────
  const session = await getServerSession(req, res, authOptions);
  let isMember = false;
  if (session?.user?.email) {
    const userRow = await one<{ subscription_access: boolean; subscription_expires_at: string | null }>(
      "SELECT subscription_access, subscription_expires_at FROM users WHERE email = $1",
      [session.user.email],
    ).catch(() => null);
    const expired = userRow?.subscription_expires_at
      ? new Date(userRow.subscription_expires_at) < new Date()
      : false;
    isMember = !!(userRow?.subscription_access && !expired);
  }
  if (!isMember) {
    const countRow = await one<{ count: string }>(
      "SELECT COUNT(*) as count FROM reminders WHERE email = $1 AND active = true",
      [cleanEmail],
    ).catch(() => null);
    const activeCount = parseInt(countRow?.count ?? "0", 10);
    // Allow updating existing subscription without counting toward limit
    const existing = await one<{ id: string }>(
      "SELECT id FROM reminders WHERE domain = $1 AND email = $2",
      [cleanDomain, cleanEmail],
    ).catch(() => null);
    if (!existing && activeCount >= FREE_TIER_LIMIT) {
      return res.status(403).json({
        error: `Free users can subscribe to at most ${FREE_TIER_LIMIT} domains. Upgrade to membership for unlimited subscriptions.`,
        code: "LIMIT_EXCEEDED",
        limit: FREE_TIER_LIMIT,
        current: activeCount,
      });
    }
  }
  const userExpDate  = expirationDate ? String(expirationDate) : null;
  const cancelToken  = randomBytes(20).toString("hex");
  const id           = randomBytes(8).toString("hex");

  // ── Preorder first-come-first-served guard ────────────────────────────────
  // Reject the whole submission before writing anything when the domain is
  // already occupied by another user's active preorder (R2.1).
  if (snipeRequested) {
    const taken = await one<{ id: string }>(
      `SELECT id FROM snipe_targets
        WHERE domain = $1
          AND (user_email IS NULL OR user_email <> $2)
          AND status = ANY($3)`,
      [cleanDomain, cleanEmail, SNIPE_OCCUPIED_STATUSES],
    ).catch(() => null);
    if (taken) {
      return res.status(409).json({
        code: "SNIPE_TAKEN",
        error: "该域名已被其他用户预定抢注",
      });
    }
  }

  let reminderId: string;
  let cancelTok: string;

  try {
    const existing = await one<{ id: string; cancel_token: string; active: boolean }>(
      "SELECT id, cancel_token, active FROM reminders WHERE domain = $1 AND email = $2",
      [cleanDomain, cleanEmail],
    );

    if (existing && existing.active) {
      // Already subscribed and active — tell the client so it can show a friendly message
      return res.status(409).json({ code: "ALREADY_SUBSCRIBED", error: "Already subscribed" });
    }

    if (existing) {
      // Previously cancelled — allow re-subscribe by updating the record
      reminderId = existing.id;
      cancelTok  = existing.cancel_token || cancelToken;
      await run(
        `UPDATE reminders
         SET expiration_date = $1, active = true, cancelled_at = NULL,
             cancel_reason = NULL, cancel_token = $2, phase_flags = $3, thresholds_json = $4,
             whois_synced_at = NULL, whois_expiry_date = NULL,
             hold_notified_at = NULL, reserved_notified_at = NULL
         WHERE id = $5`,
        [userExpDate, cancelTok, JSON.stringify(flags), JSON.stringify(selectedThresholds), reminderId],
      );
      await run("DELETE FROM reminder_logs WHERE reminder_id = $1", [reminderId]);
    } else {
      reminderId = id;
      cancelTok  = cancelToken;
      const inserted = await run(
        `INSERT INTO reminders (id, domain, email, expiration_date, active, cancel_token, phase_flags, thresholds_json)
         VALUES ($1, $2, $3, $4, true, $5, $6, $7)
         ON CONFLICT (domain, email) WHERE active = true DO NOTHING`,
        [reminderId, cleanDomain, cleanEmail, userExpDate, cancelTok, JSON.stringify(flags), JSON.stringify(selectedThresholds)],
      );
      if (inserted !== 1) {
        // A concurrent request created the same subscription between our
        // SELECT above and this INSERT — treat it as already subscribed.
        const concurrent = await one<{ id: string; active: boolean }>(
          "SELECT id, active FROM reminders WHERE domain = $1 AND email = $2",
          [cleanDomain, cleanEmail],
        ).catch(() => null);
        if (concurrent?.active) {
          return res.status(409).json({ code: "ALREADY_SUBSCRIBED", error: "Already subscribed" });
        }
        // Raced against an inactive row — re-activate that row with this
        // request's payload and reuse its id/token.
        if (concurrent) {
          reminderId = concurrent.id;
          cancelTok  = cancelToken;
          await run(
            `UPDATE reminders
             SET expiration_date = $1, active = true, cancelled_at = NULL,
                 cancel_reason = NULL, cancel_token = $2, phase_flags = $3, thresholds_json = $4,
                 whois_synced_at = NULL, whois_expiry_date = NULL,
                 hold_notified_at = NULL, reserved_notified_at = NULL
             WHERE id = $5`,
            [userExpDate, cancelTok, JSON.stringify(flags), JSON.stringify(selectedThresholds), reminderId],
          );
          await run("DELETE FROM reminder_logs WHERE reminder_id = $1", [reminderId]);
        }
      }
    }
  } catch (dbErr: any) {
    logger.error("[remind/submit] DB error:", dbErr);
    return res.status(500).json({ error: "Database write failed, please try again" });
  }

  // ── WHOIS sync: verify expiry date against live registry data ──────────────
  // Runs after DB save; result updates stored expiry if WHOIS provides one.
  let verifiedExpDate = userExpDate;
  let eppStatuses: string[] = [];
  let whoisRegistrar: string | null = null;
  let whoisCreationDate: string | null = null;
  let whoisNameservers: string[] = [];
  const whoisData = await fetchWhoisExpiry(cleanDomain);
  if (whoisData) {
    eppStatuses = whoisData.eppStatus;
    whoisRegistrar = whoisData.registrar;
    whoisCreationDate = whoisData.creationDate;
    whoisNameservers = whoisData.nameservers;
    const whoisDate = whoisData.date;
    // Accept WHOIS date as authoritative unless user-provided date is much newer
    // (user might have manually renewed and WHOIS not yet updated)
    const useDateFromWhois = !userExpDate || (() => {
      const ud = new Date(userExpDate).getTime();
      const wd = new Date(whoisDate).getTime();
      const diffDays = Math.abs(ud - wd) / 86_400_000;
      // If WHOIS date is within 7 days of user date or WHOIS is later → use WHOIS
      return diffDays <= 7 || wd > ud;
    })();
    if (useDateFromWhois) {
      verifiedExpDate = whoisDate;
      await run(
        `UPDATE reminders
         SET expiration_date = $1, whois_expiry_date = $2, whois_synced_at = NOW(),
             registrar = $3, creation_date = $4, nameservers_json = $5
         WHERE id = $6`,
        [whoisDate, whoisDate, whoisRegistrar, whoisCreationDate,
         whoisNameservers.length ? JSON.stringify(whoisNameservers) : null, reminderId],
      ).catch((e: Error) => logger.warn("[remind/submit] WHOIS date update failed:", e.message));
    }
  }

  // ── Preorder sniping (optional extension) ─────────────────────────────────
  // When the user checked "预定抢注", reserve the domain for them: create a
  // snipe_target owned by their account and freeze the service price. Success
  // or a blocked_balance state is reported in the response for the frontend.
  let snipeInfo: {
    status: "armed" | "blocked_balance" | "failed";
    serviceCents?: number;
    balanceCents?: number;
    neededCents?: number;
    reason?: string;
  } | null = null;

  if (snipeRequested) {
    const quote = await snipeServicePrice(cleanDomain);
    if (!quote || quote.serviceCents == null || quote.serviceCents <= 0) {
      snipeInfo = { status: "failed", reason: "无法获取注册报价，抢注暂不可用" };
    } else {
      const serviceCents = quote.serviceCents as number;
      try {
        const outcome = await withTransaction(async (tx) => {
          const targetId = await createUserSnipeTarget(tx, {
            domain: cleanDomain,
            tld: (() => {
              const labels = cleanDomain.split(".");
              return labels[labels.length - 1] ?? "";
            })(),
            userEmail: cleanEmail,
            serviceCents,
            expirationDate: verifiedExpDate,
          });
          const hold = await freezeForSnipe(tx, targetId, cleanEmail, serviceCents);
          // Persist the resulting lifecycle status so downstream jobs
          // (auto-arm on recharge, list badges, engine state machine) can see
          // it. Without this the target would stay `watching` forever.
          await tx.run(
            `UPDATE snipe_targets SET status = $2, updated_at = NOW() WHERE id = $1`,
            [targetId, hold.ok ? "armed" : "blocked_balance"],
          );
          return { targetId, hold };
        });

        if (outcome.hold.insufficient) {
          snipeInfo = {
            status: "blocked_balance",
            serviceCents,
            balanceCents: outcome.hold.balanceCents,
            neededCents: serviceCents - Math.max(0, outcome.hold.balanceCents),
          };
        } else {
          snipeInfo = { status: "armed", serviceCents };
        }
      } catch (e) {
        if (e instanceof SnipeTakenError) {
          // A concurrent request claimed the domain between the pre-check and
          // now. Reject the preorder portion with the same contract.
          return res.status(409).json({
            code: "SNIPE_TAKEN",
            error: "该域名已被其他用户预定抢注",
          });
        } else {
          logger.error("[remind/submit] snipe target creation failed:", e);
          snipeInfo = { status: "failed", reason: "抢注预定创建失败，请稍后重试" };
        }
      }
    }
  }

  // Use admin-curated and AI-scraped lifecycle overrides for accurate email info
  const overrides = await loadLifecycleOverrides().catch(() => ({}));
  const lc = computeLifecycle(cleanDomain, verifiedExpDate, eppStatuses.length ? eppStatuses : undefined, overrides);
  const lifecycleInfo = lc ? {
    phase:           lc.phase,
    graceEnd:        fmtDate(lc.graceEnd),
    redemptionEnd:   fmtDate(lc.redemptionEnd),
    dropDate:        fmtDate(lc.dropDate),
    hasGrace:        lc.cfg.grace > 0,
    hasRedemption:   lc.cfg.redemption > 0,
    hasPendingDelete: lc.cfg.pendingDelete > 0,
    registry:        lc.cfg.registry,
  } : undefined;

  const siteName = await getSiteLabel().catch(() => "WHOIS");
  const isRestricted = regStatusType === "prohibited" || regStatusType === "reserved";
  const locale = localeFromCookieHeader(req.headers.cookie) || "zh";
  const s = getEmailStrings(locale);
  await sendEmail({
    to: cleanEmail,
    subject: isRestricted
      ? s.subj_sub_restricted(cleanDomain)
      : s.subj_sub_confirm(cleanDomain),
    html: subscriptionConfirmHtml({
      domain: cleanDomain,
      expirationDate: verifiedExpDate,
      cancelToken: cancelTok,
      thresholds: selectedThresholds,
      regStatusType: regStatusType ? String(regStatusType) : undefined,
      lifecycle: lifecycleInfo,
      siteName,
      locale,
    }),
  });

  return res.status(200).json({ id: reminderId, thresholds: selectedThresholds, snipe: snipeInfo });
}
