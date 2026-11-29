import { randomBytes, createHash, createHmac, timingSafeEqual } from "crypto";
import { run, one, many, withTransaction } from "@/lib/db-query";
import { sendEmail, paymentConfirmHtml, getSiteLabel } from "@/lib/email";
import { autoArmBlockedTargets } from "@/lib/server/snipe-balance";
import { createLogger } from "@/lib/logger";

const logger = createLogger("payment");

export type PaymentProvider = "stripe" | "xunhupay" | "alipay" | "paypal" | "wechat";
export type OrderStatus = "pending" | "paid" | "failed" | "expired" | "refunded";

export interface PaymentPlan {
  id: string;
  name: string;
  description: string | null;
  price: number;
  currency: string;
  duration_days: number | null;
  is_recurring: boolean;
  grants_subscription: boolean;
  balance_grant_cents: number;
  is_active: boolean;
  sort_order: number;
}

export interface PaymentOrder {
  id: string;
  user_id: string | null;
  user_email: string;
  plan_id: string | null;
  plan_name: string;
  amount: number;
  currency: string;
  provider: PaymentProvider;
  provider_order_id: string | null;
  status: OrderStatus;
  paid_at: string | null;
  created_at: string;
}

export function genOrderId(): string {
  return randomBytes(12).toString("hex").toUpperCase();
}

export async function getActivePlans(): Promise<PaymentPlan[]> {
  const rows = await many<PaymentPlan>(
    `SELECT id, name, description, price::float AS price, currency,
            duration_days, is_recurring, grants_subscription,
            COALESCE(balance_grant_cents, 0) AS balance_grant_cents,
            is_active, sort_order
     FROM payment_plans WHERE is_active = true ORDER BY sort_order ASC, price ASC`
  );
  return rows;
}

export async function createOrder(params: {
  userId: string | null;
  userEmail: string;
  planId: string;
  provider: PaymentProvider;
}): Promise<{ order: PaymentOrder; plan: PaymentPlan }> {
  const plan = await one<PaymentPlan>(
    `SELECT id, name, description, price::float AS price, currency,
            duration_days, is_recurring, grants_subscription,
            COALESCE(balance_grant_cents, 0) AS balance_grant_cents,
            is_active, sort_order
     FROM payment_plans WHERE id = $1 AND is_active = true`,
    [params.planId]
  );
  if (!plan) throw new Error("套餐不存在或已下线");

  const id = genOrderId();
  const expiredAt = new Date(Date.now() + 30 * 60 * 1000); // 30 min to pay

  await run(
    `INSERT INTO payment_orders
       (id, user_id, user_email, plan_id, plan_name, amount, currency, provider, status, expired_at, balance_grant_cents)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'pending',$9,$10)`,
    [id, params.userId, params.userEmail, plan.id, plan.name,
     plan.price, plan.currency, params.provider, expiredAt.toISOString(),
     plan.balance_grant_cents ?? 0]
  );

  const order = await one<PaymentOrder>(
    `SELECT id, user_id, user_email, plan_id, plan_name, amount::float AS amount,
            currency, provider, provider_order_id, status, paid_at, created_at
     FROM payment_orders WHERE id = $1`,
    [id]
  );
  return { order: order!, plan };
}

export const RECHARGE_MIN_CENTS = 100;
export const RECHARGE_MAX_CENTS = 5_000_000;

/**
 * Create a free-amount balance top-up order. Unlike plan purchases this order
 * has no payment_plans row: the credit equals the paid amount and is carried
 * on the order itself (balance_grant_cents), which markOrderPaid already
 * supports as a fallback. No subscription entitlement is granted.
 */
export async function createRechargeOrder(params: {
  userId: string | null;
  userEmail: string;
  amountCents: number;
  currency: string;
  provider: PaymentProvider;
}): Promise<{ order: PaymentOrder; plan: PaymentPlan }> {
  if (!Number.isInteger(params.amountCents) || params.amountCents < RECHARGE_MIN_CENTS) {
    throw new Error("充值金额过低");
  }
  if (params.amountCents > RECHARGE_MAX_CENTS) {
    throw new Error("充值金额过高");
  }

  const id = genOrderId();
  const expiredAt = new Date(Date.now() + 30 * 60 * 1000);
  const price = params.amountCents / 100;

  await run(
    `INSERT INTO payment_orders
       (id, user_id, user_email, plan_id, plan_name, amount, currency, provider, status, expired_at, balance_grant_cents)
     VALUES ($1,$2,$3,NULL,$4,$5,$6,$7,'pending',$8,$9)`,
    [id, params.userId, params.userEmail, "余额充值", price,
     params.currency, params.provider, expiredAt.toISOString(), params.amountCents]
  );

  const order = await one<PaymentOrder>(
    `SELECT id, user_id, user_email, plan_id, plan_name, amount::float AS amount,
            currency, provider, provider_order_id, status, paid_at, created_at
     FROM payment_orders WHERE id = $1`,
    [id]
  );

  const plan: PaymentPlan = {
    id: "",
    name: "余额充值",
    description: null,
    price,
    currency: params.currency,
    duration_days: null,
    is_recurring: false,
    grants_subscription: false,
    balance_grant_cents: params.amountCents,
    is_active: true,
    sort_order: 0,
  };

  return { order: order!, plan };
}

export async function markOrderPaid(params: {
  orderId: string;
  providerOrderId?: string;
  webhookRaw?: string;
  expectedAmount?: number | null;
  expectedCurrency?: string | null;
}): Promise<{ alreadyPaid: boolean; userEmail: string; grantsSubscription: boolean }> {
  // Amount-confusion guard: when the provider callback carries the paid amount
  // and currency, they must match the DB order within a small tolerance. This
  // runs BEFORE the paid claim so a mismatched callback can never flip status.
  if (params.expectedAmount != null && params.expectedCurrency) {
    const expectedCurrency = params.expectedCurrency.toUpperCase();
    let expectedAmount = params.expectedAmount;
    const order = await one<{ amount: number; currency: string }>(
      `SELECT amount::float AS amount, currency FROM payment_orders WHERE id = $1`,
      [params.orderId],
    ).catch(() => null);
    if (order) {
      // PayPal settles in USD even when the plan currency was entered as CNY.
      const orderCurrency = (order.currency === "CNY" ? "USD" : order.currency).toUpperCase();
      // Caller may report minor integers (cents) or major units (fiat). Normalize
      // cents to major units when the reported amount is obviously scaled (≥100×).
      if (expectedAmount >= 100 && Math.abs(order.amount) < 100 && Math.abs(expectedAmount / 100 - order.amount) < Math.abs(expectedAmount - order.amount)) {
        expectedAmount = expectedAmount / 100;
      }
      const currencyMatches = expectedCurrency === orderCurrency;
      const amountMatches = Number.isFinite(expectedAmount) && Math.abs(expectedAmount - order.amount) <= 0.01;
      if (!currencyMatches || !amountMatches) {
        const mismatch = new Error(
          `Order ${params.orderId} amount mismatch — order=${order.amount} ${orderCurrency}, reported=${expectedAmount} ${expectedCurrency}; NOT marking paid`
        );
        logger.error(`[markOrderPaid] ${mismatch.message}`);
        throw mismatch;
      }
    }
  }

  // Atomically claim the "paid" transition. `WHERE status <> 'paid'` makes
  // the whole mark+grant sequence idempotent under concurrent webhook retries
  // (Stripe at-least-once delivery, PayPal page-refresh double capture): the
  // second concurrent caller sees rowCount = 0 and returns alreadyPaid without
  // re-granting subscription/balance. Without this guard two racing webhook
  // deliveries could both pass the SELECT check and double-credit the user.
  const claimed = await run(
    `UPDATE payment_orders
        SET status='paid', paid_at=NOW(),
            provider_order_id=COALESCE($2, provider_order_id),
            webhook_raw=COALESCE($3, webhook_raw)
      WHERE id=$1 AND status <> 'paid'`,
    [params.orderId, params.providerOrderId ?? null, params.webhookRaw ?? null]
  );
  if (claimed === 0) {
    const already = await one<{ user_email: string }>(
      `SELECT user_email FROM payment_orders WHERE id=$1`, [params.orderId]
    );
    if (!already) throw new Error("订单不存在");
    return { alreadyPaid: true, userEmail: already.user_email, grantsSubscription: false };
  }

  const order = await one<{
    id: string; user_id: string | null; user_email: string; plan_id: string | null;
  }>(
    `SELECT id, user_id, user_email, plan_id FROM payment_orders WHERE id = $1`,
    [params.orderId]
  );
  if (!order) throw new Error("订单不存在");

  let grantsSubscription = false;
  let balanceGrantCents = 0;
  if (order.plan_id) {
    const plan = await one<{ grants_subscription: boolean; balance_grant_cents: number }>(
      `SELECT grants_subscription, COALESCE(balance_grant_cents, 0) AS balance_grant_cents FROM payment_plans WHERE id = $1`,
      [order.plan_id]
    );
    grantsSubscription = plan?.grants_subscription ?? false;
    balanceGrantCents = plan?.balance_grant_cents ?? 0;
  }
  // Also check the order-level balance_grant_cents (populated at order creation)
  if (!balanceGrantCents) {
    const orderRow = await one<{ balance_grant_cents: number }>(
      `SELECT COALESCE(balance_grant_cents, 0) AS balance_grant_cents FROM payment_orders WHERE id = $1`,
      [params.orderId]
    );
    balanceGrantCents = orderRow?.balance_grant_cents ?? 0;
  }

  // Grant subscription + balance inside ONE transaction. If any write fails the
  // whole grant rolls back, so an order can never be marked paid while its
  // entitlements are only half-applied (the old code would burn the payment
  // but lose the subscription when the balance UPDATE failed midway).
  await withTransaction(async (tx) => {
    if (grantsSubscription) {
      const planRow = order.plan_id ? await tx.one<{ duration_days: number | null }>(
        `SELECT duration_days FROM payment_plans WHERE id = $1`, [order.plan_id]
      ) : null;
      const durationDays = planRow?.duration_days ?? null;

      if (order.user_id) {
        if (durationDays) {
          await tx.run(
            `UPDATE users SET subscription_access = TRUE, updated_at = NOW(),
             subscription_expires_at = GREATEST(COALESCE(subscription_expires_at, NOW()), NOW()) + ($2 || ' days')::INTERVAL,
             membership_remind_stage = NULL
             WHERE id = $1`,
            [order.user_id, durationDays]
          );
        } else {
          await tx.run(
            `UPDATE users SET subscription_access = TRUE, updated_at = NOW(), subscription_expires_at = NULL,
             membership_remind_stage = NULL
             WHERE id = $1`,
            [order.user_id]
          );
        }
      } else if (order.user_email) {
        if (durationDays) {
          await tx.run(
            `UPDATE users SET subscription_access = TRUE, updated_at = NOW(),
             subscription_expires_at = GREATEST(COALESCE(subscription_expires_at, NOW()), NOW()) + ($2 || ' days')::INTERVAL,
             membership_remind_stage = NULL
             WHERE email = $1`,
            [order.user_email, durationDays]
          );
        } else {
          await tx.run(
            `UPDATE users SET subscription_access = TRUE, updated_at = NOW(), subscription_expires_at = NULL,
             membership_remind_stage = NULL
             WHERE email = $1`,
            [order.user_email]
          );
        }
      }
    }

    // Credit balance if applicable
    if (balanceGrantCents > 0) {
      const uid = order.user_id;
      const email = order.user_email;
      if (uid) {
        await tx.run(`UPDATE users SET balance_cents = balance_cents + $2 WHERE id = $1`, [uid, balanceGrantCents]);
        await tx.run(
          `INSERT INTO balance_transactions (user_id, amount_cents, type, description) VALUES ($1, $2, 'recharge', $3)`,
          [uid, balanceGrantCents, `支付充值（订单 ${params.orderId}）`]
        );
      } else if (email) {
        const u = await tx.one<{ id: string }>(`SELECT id FROM users WHERE email = $1`, [email]);
        if (u) {
          await tx.run(`UPDATE users SET balance_cents = balance_cents + $2 WHERE id = $1`, [u.id, balanceGrantCents]);
          await tx.run(
            `INSERT INTO balance_transactions (user_id, amount_cents, type, description) VALUES ($1, $2, 'recharge', $3)`,
            [u.id, balanceGrantCents, `支付充值（订单 ${params.orderId}）`]
          );
        }
      }
    }

    const paidOrder = await tx.one<{ plan_name: string; amount: number; currency: string }>(
      `SELECT plan_name, amount::float AS amount, currency FROM payment_orders WHERE id=$1`,
      [params.orderId]
    );
    const userRow = await tx.one<{ name: string | null }>(
      `SELECT name FROM users WHERE id=$1 OR email=$2 LIMIT 1`,
      [order.user_id ?? "", order.user_email]
    );
    // Record payment as a sponsor entry with the correct currency from the order
    await tx.run(
      `INSERT INTO sponsors (id, name, avatar_url, amount, currency, message, sponsor_date, is_anonymous, is_visible, platform)
       VALUES ($1, $2, NULL, $3, $4, $5, CURRENT_DATE, false, false, $6)
       ON CONFLICT DO NOTHING`,
      [
        randomBytes(8).toString("hex"),
        order.user_email,
        paidOrder?.amount ?? 0,
        paidOrder?.currency ?? "CNY",
        "通过支付系统赞助",
        order.plan_id ?? "payment",
      ]
    );
  }).catch(e => {
    logger.error("[markOrderPaid] grant transaction failed:", e);
    throw e;
  });

  // Confirmation email — sent only AFTER the grant transaction commits so a
  // rollback can never deliver a false "payment succeeded" notice. Fired with
  // `void` so SMTP latency never blocks the webhook response, and a failure
  // never voids the already-granted payment.
  try {
    const siteName = await getSiteLabel();
    const isTopUp = !grantsSubscription && balanceGrantCents > 0;
    const emailData = await one<{ plan_name: string; amount: number; currency: string }>(
      `SELECT plan_name, amount::float AS amount, currency FROM payment_orders WHERE id=$1`,
      [params.orderId]
    ).catch(() => null);
    const nameRow = await one<{ name: string | null }>(
      `SELECT name FROM users WHERE id=$1 OR email=$2 LIMIT 1`,
      [order.user_id ?? "", order.user_email]
    ).catch(() => null);
    void sendEmail({
      to: order.user_email,
      subject: isTopUp
        ? `支付成功 — 您的余额充值已到账 | ${siteName}`
        : `支付成功 — 您的会员订阅已开通 | ${siteName}`,
      html: paymentConfirmHtml({
        name: nameRow?.name ?? null,
        email: order.user_email,
        planName: emailData?.plan_name ?? "订阅套餐",
        amount: emailData?.amount ?? 0,
        currency: emailData?.currency ?? "CNY",
        orderId: params.orderId,
        siteName,
      }),
    }).catch(e => logger.error("[markOrderPaid] email error:", e));
  } catch (e) {
    logger.error("[markOrderPaid] email build error:", e);
  }

  // User preorders stuck on blocked_balance: after this top-up lands, try to
  // complete their holds and arm them. Runs outside the grant transaction so a
  // per-target email failure never voids the payment.
  if (balanceGrantCents > 0) {
    void autoArmBlockedTargets(order.user_email).catch(e =>
      logger.error("[markOrderPaid] auto-arm blocked targets failed:", e)
    );
  }

  return { alreadyPaid: false, userEmail: order.user_email, grantsSubscription };
}

export async function getOrderById(orderId: string): Promise<PaymentOrder | null> {
  return one<PaymentOrder>(
    `SELECT id, user_id, user_email, plan_id, plan_name, amount::float AS amount,
            currency, provider, provider_order_id, status, paid_at, created_at
     FROM payment_orders WHERE id = $1`,
    [orderId]
  );
}

export function xunhupaySign(params: Record<string, string>, appSecret: string): string {
  const sorted = Object.keys(params)
    .filter(k => k !== "sign" && params[k] !== "")
    .sort()
    .map(k => `${k}=${params[k]}`)
    .join("&");
  return createHash("md5").update(sorted + appSecret).digest("hex");
}

export function verifyXunhupayWebhook(body: Record<string, string>, appSecret: string): boolean {
  const { sign, ...rest } = body;
  if (!sign) return false;
  const expected = xunhupaySign(rest, appSecret);
  const a = Buffer.from(sign.toLowerCase());
  const b = Buffer.from(expected.toLowerCase());
  if (a.length !== b.length) {
    timingSafeEqual(b, b);
    return false;
  }
  return timingSafeEqual(a, b);
}

export function verifyStripeWebhookSignature(
  payload: string,
  sigHeader: string,
  secret: string
): boolean {
  try {
    const parts = sigHeader.split(",").reduce<Record<string, string>>((acc, p) => {
      const [k, v] = p.split("=");
      acc[k.trim()] = v?.trim() ?? "";
      return acc;
    }, {});
    const timestamp = parts["t"];
    const signatures = Object.entries(parts)
      .filter(([k]) => k === "v1")
      .map(([, v]) => v);
    if (!timestamp || signatures.length === 0) return false;

    // Replay protection: reject timestamps older than 5 minutes.
    const tsNum = parseInt(timestamp, 10);
    if (!Number.isFinite(tsNum)) return false;
    const ageSeconds = Math.abs(Math.floor(Date.now() / 1000) - tsNum);
    if (ageSeconds > 300) return false;

    const signedPayload = `${timestamp}.${payload}`;
    const expected = createHmac("sha256", secret).update(signedPayload).digest("hex");
    const expectedBuf = Buffer.from(expected);
    for (const sig of signatures) {
      const sigBuf = Buffer.from(sig);
      if (sigBuf.length === expectedBuf.length && timingSafeEqual(sigBuf, expectedBuf)) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

// ── PayPal REST API helpers ────────────────────────────────────────────────

export async function getPaypalBase(): Promise<string> {
  try {
    const row = await one<{ value: string }>(
      `SELECT value FROM site_settings WHERE key = 'payment_paypal_env'`
    );
    const env = row?.value || process.env.PAYPAL_ENV || "live";
    return env === "sandbox" ? "https://api-m.sandbox.paypal.com" : "https://api-m.paypal.com";
  } catch {
    return process.env.PAYPAL_ENV === "sandbox"
      ? "https://api-m.sandbox.paypal.com"
      : "https://api-m.paypal.com";
  }
}

export async function paypalGetToken(): Promise<string> {
  // DB-first with env var fallback
  let clientId = "";
  let secret = "";
  try {
    const rows = await many<{ key: string; value: string }>(
      `SELECT key, value FROM site_settings WHERE key IN ('payment_paypal_client_id','payment_paypal_client_secret')`
    );
    const map: Record<string, string> = {};
    for (const r of rows) map[r.key] = r.value;
    clientId = map.payment_paypal_client_id || process.env.PAYPAL_CLIENT_ID || "";
    secret = map.payment_paypal_client_secret || process.env.PAYPAL_CLIENT_SECRET || "";
  } catch {
    clientId = process.env.PAYPAL_CLIENT_ID || "";
    secret = process.env.PAYPAL_CLIENT_SECRET || "";
  }
  if (!clientId || !secret) throw new Error("PayPal 未配置 Client ID / Secret");
  const PAYPAL_BASE = await getPaypalBase();
  const basic = Buffer.from(`${clientId}:${secret}`).toString("base64");
  const res = await fetch(`${PAYPAL_BASE}/v1/oauth2/token`, {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=client_credentials",
  });
  const data = await res.json() as any;
  if (!data.access_token) throw new Error("PayPal access token 获取失败");
  return data.access_token;
}

export async function paypalCreateOrder(params: {
  orderId: string; amount: number; currency: string;
  description: string; returnUrl: string; cancelUrl: string;
}): Promise<{ id: string; approveUrl: string }> {
  const token = await paypalGetToken();
  const PAYPAL_BASE = await getPaypalBase();
  const res = await fetch(`${PAYPAL_BASE}/v2/checkout/orders`, {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      intent: "CAPTURE",
      purchase_units: [{
        reference_id: params.orderId,
        description: params.description,
        amount: { currency_code: params.currency.toUpperCase(), value: params.amount.toFixed(2) },
      }],
      payment_source: {
        paypal: {
          experience_context: {
            return_url: params.returnUrl,
            cancel_url: params.cancelUrl,
            user_action: "PAY_NOW",
          },
        },
      },
    }),
  });
  const data = await res.json() as any;
  if (data.status !== "CREATED") throw new Error(`PayPal 创建订单失败: ${data.message ?? JSON.stringify(data)}`);
  const approveLink = data.links?.find((l: any) => l.rel === "payer-action" || l.rel === "approve");
  if (!approveLink) throw new Error("PayPal 未返回支付链接");
  return { id: data.id, approveUrl: approveLink.href };
}

export async function paypalCaptureOrder(paypalOrderId: string): Promise<{
  status: string;
  captureId: string;
  amount?: string;
  currency?: string;
  payerEmail?: string;
}> {
  const token = await paypalGetToken();
  const PAYPAL_BASE = await getPaypalBase();
  const res = await fetch(`${PAYPAL_BASE}/v2/checkout/orders/${paypalOrderId}/capture`, {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
  });
  const data = await res.json() as any;
  const captureStatus = data.status;
  const capture = data.purchase_units?.[0]?.payments?.captures?.[0];
  const captureId = capture?.id ?? data.id;
  return {
    status: captureStatus,
    captureId,
    amount: capture?.amount?.value,
    currency: capture?.amount?.currency_code,
    payerEmail: data.payer?.email_address,
  };
}

export function verifyAlipaySign(
  params: Record<string, string>,
  publicKey: string
): boolean {
  const { sign, sign_type, ...rest } = params;
  if (!sign) return false;
  const sorted = Object.keys(rest)
    .filter(k => rest[k] !== "" && rest[k] !== undefined)
    .sort()
    .map(k => `${k}=${rest[k]}`)
    .join("&");
  try {
    const { createVerify } = require("crypto");
    const verify = createVerify("RSA-SHA256");
    verify.update(sorted);
    const pubKey = publicKey.includes("BEGIN") ? publicKey :
      `-----BEGIN PUBLIC KEY-----\n${publicKey.match(/.{1,64}/g)!.join("\n")}\n-----END PUBLIC KEY-----`;
    return verify.verify(pubKey, sign, "base64");
  } catch {
    return false;
  }
}
