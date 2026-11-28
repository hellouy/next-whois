import React, { useCallback, useEffect, useState } from "react";
import Head from "next/head";
import Link from "next/link";
import { useRouter } from "next/router";
import { useSession } from "next-auth/react";
import { RiLoader4Line, RiShieldCheckLine } from "@remixicon/react";
import { toast } from "sonner";
import { useTranslation } from "@/lib/i18n";
import { SnipeDetailPage, type SnipeTargetDetail } from "@/components/dashboard/SnipeDetailPage";
import { snipeApiErrorMessage, SNIPE_BALANCE_SYM } from "@/components/dashboard/snipe-status";

export default function SnipeDetailRoute() {
  const router = useRouter();
  const { status } = useSession();
  const { t } = useTranslation();
  const encodedDomain = (router.query.domain as string) ?? "";
  const domain = decodeURIComponent(encodedDomain);

  const [target, setTarget] = useState<SnipeTargetDetail | null>(null);
  const [balanceCents, setBalanceCents] = useState(0);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);

  const load = useCallback(async () => {
    if (!domain || status !== "authenticated") return;
    setLoading(true);
    setNotFound(false);
    try {
      const res = await fetch(`/api/user/snipe-targets/${encodeURIComponent(domain)}`);
      if (res.status === 404) {
        setNotFound(true);
        setTarget(null);
        return;
      }
      if (!res.ok) throw new Error(String(res.status));
      const data = await res.json();
      setTarget(data.target);
      setBalanceCents(data.balanceCents ?? 0);
    } catch {
      toast.error(t("snipe.page.load_failed"));
    } finally {
      setLoading(false);
    }
  }, [domain, status, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleEnable = useCallback(async () => {
    if (!domain) return;
    const res = await fetch(`/api/user/snipe-targets/${encodeURIComponent(domain)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "enable" }),
    });
    const data = await res.json().catch(() => ({}));

    if (res.status === 409 && data.code === "SNIPE_TAKEN") {
      toast.error(t("snipe.error.taken"));
      setTarget(prev => prev ? { ...prev, status: "failed", failReason: "taken_by_other" } : prev);
      return;
    }
    if (!res.ok) {
      toast.error(snipeApiErrorMessage(data, t) || t("snipe.page.enable_failed_retry"));
      return;
    }

    const snipe = data.snipe ?? {};
    if (snipe.status === "blocked_balance") {
      toast.warning(t("snipe.page.insufficient", { sym: SNIPE_BALANCE_SYM, amount: ((snipe.neededCents ?? 0) / 100).toFixed(2) }));
      setBalanceCents(snipe.balanceCents ?? 0);
    } else {
      toast.success(t("snipe.page.enabled"));
    }
    await load();
  }, [domain, load, t]);

  const handleDisable = useCallback(async () => {
    if (!domain) return;
    const res = await fetch(`/api/user/snipe-targets/${encodeURIComponent(domain)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "disable" }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      toast.error(snipeApiErrorMessage(data, t) || t("snipe.page.disable_failed_retry"));
      return;
    }
    const released = data.snipe?.releasedCents ?? 0;
    toast.success(released > 0
      ? t("snipe.page.disabled_refund", { sym: SNIPE_BALANCE_SYM, amount: (released / 100).toFixed(2) })
      : t("snipe.page.disabled"));
    await load();
  }, [domain, load, t]);

  if (status === "loading") {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <RiLoader4Line className="w-6 h-6 animate-spin text-muted-foreground" />
      </div>
    );
  }

  if (status === "unauthenticated") {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <div className="text-center space-y-3">
          <RiShieldCheckLine className="w-8 h-8 mx-auto text-muted-foreground/60" />
          <p className="text-sm text-muted-foreground">{t("snipe.page.login_required")}</p>
          <Link href="/login" className="text-sm font-medium text-primary hover:underline">{t("snipe.page.login_cta")}</Link>
        </div>
      </div>
    );
  }

  return (
    <>
      <Head><title>{`${domain} · ${t("snipe.page.detail_title")}`}</title></Head>
      <div className="max-w-2xl mx-auto px-4 py-8">
        <SnipeDetailPage
          domain={domain}
          target={target}
          balanceCents={balanceCents}
          loading={loading}
          notFound={notFound}
          onEnable={() => handleEnable()}
          onDisable={() => handleDisable()}
        />
      </div>
    </>
  );
}
