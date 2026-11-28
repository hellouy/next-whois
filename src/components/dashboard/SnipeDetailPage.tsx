import React from "react";
import Link from "next/link";
import { useRouter } from "next/router";
import {
  RiArrowLeftSLine, RiLoader4Line, RiWalletLine,
  RiShieldCheckLine, RiTimeLine, RiCheckLine, RiCloseCircleLine,
  RiExternalLinkLine, RiVipCrownLine, RiArrowDownSLine, RiArrowUpSLine,
  RiScanLine, RiErrorWarningLine,
} from "@remixicon/react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { useTranslation, type TranslationKey } from "@/lib/i18n";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter,
} from "@/components/ui/dialog";
import { SNIPE_BALANCE_SYM, getSnipeStatusMeta, SNIPE_STATUS_LABEL_KEYS, snipeFailReasonKey } from "./snipe-status";
import { fmt } from "./types";

export type SnipeTargetDetail = {
  id: string;
  domain: string;
  tld: string;
  status: string;
  serviceCents: number | null;
  frozenCents: number;
  failReason: string | null;
  notes: string | null;
  dropEta: string | null;
  huntStart: string | null;
  huntEnd: string | null;
  registeredAt: string | null;
  createdAt: string;
  updatedAt: string;
  hasSubscription: boolean;
  linkedReminderId?: string | null;
};

export type SnipeDetailPageProps = {
  domain: string;
  target: SnipeTargetDetail | null;
  balanceCents: number;
  loading: boolean;
  notFound: boolean;
  onEnable: () => void;
  onDisable: () => void;
};

const FLOW_STEPS: { key: string; labelKey: TranslationKey; descKey: TranslationKey }[] = [
  { key: "book", labelKey: "snipe.flow.book_label", descKey: "snipe.flow.book_desc" },
  { key: "freeze", labelKey: "snipe.flow.freeze_label", descKey: "snipe.flow.freeze_desc" },
  { key: "race", labelKey: "snipe.flow.race_label", descKey: "snipe.flow.race_desc" },
  { key: "done", labelKey: "snipe.flow.done_label", descKey: "snipe.flow.done_desc" },
];

function stepStateFor(status: string, index: number): "done" | "current" | "todo" {
  const map: Record<string, number> = {
    watching: 0,
    blocked_balance: 0,
    armed: 1,
    sniping: 2,
    succeeded: 3,
    failed: 3,
    cancelled: 0,
    paused: 0,
  };
  const reached = map[status] ?? 0;
  if (index < reached) return "done";
  if (index === reached) {
    if (status === "failed" || status === "cancelled") return "todo";
    if (status === "succeeded") return "done";
    return "current";
  }
  return "todo";
}

function fmtDateTime(v: string | null | undefined, locale?: string): string {
  if (!v) return "-";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString(locale, {
    year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit",
  });
}

export function SnipeFlowSteps({ status }: { status: string }) {
  const { t } = useTranslation();
  const currentIndex = FLOW_STEPS.findIndex(step => stepStateFor(status, FLOW_STEPS.indexOf(step)) === "current");
  return (
    <div className="grid grid-cols-4 gap-1">
      {FLOW_STEPS.map((step, i) => {
        const state = stepStateFor(status, i);
        const isCurrent = state === "current";
        const isDone = state === "done";
        return (
          <div key={step.key} className={cn(
            "flex flex-col items-center text-center gap-1 rounded-xl py-2 px-1 transition-colors",
            isCurrent ? "bg-primary/10 ring-1 ring-primary/30" :
            isDone ? "bg-emerald-50 dark:bg-emerald-950/20" :
            "bg-muted/30"
          )}>
            <div className={cn(
              "w-6 h-6 rounded-full flex items-center justify-center shrink-0",
              isDone ? "bg-emerald-500 text-white" :
              isCurrent ? "bg-primary text-primary-foreground" :
              "bg-muted text-muted-foreground"
            )}>
              {isDone ? <RiCheckLine className="w-3 h-3" /> : <span className="text-[10px] font-bold">{i + 1}</span>}
            </div>
            <span className={cn(
              "text-[10px] font-semibold",
              isCurrent ? "text-primary" : isDone ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"
            )}>{t(step.labelKey)}</span>
            <span className="text-[8px] leading-tight text-muted-foreground/70 hidden sm:block">{t(step.descKey)}</span>
          </div>
        );
      })}
    </div>
  );
}

export function SnipeDetailPage({
  domain, target, balanceCents, loading, notFound, onEnable, onDisable,
}: SnipeDetailPageProps) {
  const router = useRouter();
  const { t, locale } = useTranslation();
  const [showDisableConfirm, setShowDisableConfirm] = React.useState(false);
  const [showRules, setShowRules] = React.useState(false);
  const [activating, setActivating] = React.useState(false);

  const handleEnable = async () => {
    setActivating(true);
    try {
      await onEnable();
    } finally {
      setActivating(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-3">
        <div className="h-8 w-1/3 rounded-lg bg-muted/40 animate-pulse" />
        <div className="h-24 rounded-2xl bg-muted/30 animate-pulse" />
        <div className="h-32 rounded-2xl bg-muted/30 animate-pulse" />
      </div>
    );
  }

  if (notFound || !target) {
    return (
      <div className="glass-panel border border-border rounded-2xl p-8 text-center space-y-3 max-w-lg mx-auto">
        <RiCloseCircleLine className="w-10 h-10 text-muted-foreground/40 mx-auto" />
        <p className="text-sm font-bold">{t("snipe.detail.not_found_title")}</p>
        <p className="text-xs text-muted-foreground">{t("snipe.detail.not_found_desc")}</p>
        <div className="flex items-center justify-center gap-2 pt-1">
          <Button variant="outline" size="sm" onClick={() => router.push("/dashboard?tab=subscriptions")} className="h-9 rounded-xl text-xs">
            <RiArrowLeftSLine className="w-3.5 h-3.5" />{t("snipe.detail.back")}
          </Button>
          <Button size="sm" onClick={handleEnable} disabled={activating} className="h-9 rounded-xl text-xs gap-1.5">
            {activating ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiShieldCheckLine className="w-3.5 h-3.5" />}
            {t("snipe.detail.enable")}
          </Button>
        </div>
      </div>
    );
  }

  const meta = getSnipeStatusMeta(target.status);
  const statusKey = SNIPE_STATUS_LABEL_KEYS[target.status];
  const shortfall = Math.max(0, (target.serviceCents ?? 0) - target.frozenCents);
  const isBlocked = target.status === "blocked_balance";
  const failKey = snipeFailReasonKey(target.failReason);
  const failText = target.failReason ? (failKey ? t(failKey) : target.failReason) : "";

  return (
    <div className="max-w-lg mx-auto space-y-3">
      {/* Back bar */}
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => router.push("/dashboard?tab=subscriptions")}
          className="flex items-center gap-0.5 text-[11px] text-muted-foreground hover:text-foreground px-2 py-1.5 rounded-lg hover:bg-muted transition-colors min-h-[36px]"
        >
          <RiArrowLeftSLine className="w-4 h-4" />{t("snipe.detail.back")}
        </button>
      </div>

      {/* Header card */}
      <div className="glass-panel border border-border rounded-2xl p-4 space-y-2">
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-xl bg-violet-100 dark:bg-violet-950/40 flex items-center justify-center shrink-0">
            <RiScanLine className="w-4.5 h-4.5 text-violet-600 dark:text-violet-400" />
          </div>
          <div className="flex-1 min-w-0">
            <h1 className="text-base font-bold truncate">{target.domain}</h1>
            <p className="text-[10px] text-muted-foreground">{t("snipe.booked_on", { date: fmt(new Date(target.createdAt), locale) })}</p>
          </div>
          <span className={cn("text-[10px] px-2 py-1 rounded-full flex items-center gap-1 font-semibold border", meta.cls)}>
            <span className={cn("w-1.5 h-1.5 rounded-full", meta.dot)} />
            {statusKey ? t(statusKey) : target.status}
          </span>
        </div>

        {target.hasSubscription && (
          <Link href="/dashboard?tab=subscriptions" className="flex items-center gap-1.5 text-[11px] text-sky-600 dark:text-sky-400 hover:underline">
            <RiVipCrownLine className="w-3 h-3" />{t("snipe.detail.linked_sub")}
            <RiExternalLinkLine className="w-3 h-3" />
          </Link>
        )}
      </div>

      {/* Flow steps */}
      <div className="glass-panel border border-border rounded-2xl p-3">
        <p className="text-[11px] font-bold text-muted-foreground mb-2">{t("snipe.detail.flow_title")}</p>
        <SnipeFlowSteps status={target.status} />
      </div>

      {/* Hunt window */}
      {(target.dropEta || target.huntStart || target.huntEnd) && (
        <div className="glass-panel border border-border rounded-2xl p-3.5 space-y-2">
          <p className="text-[11px] font-bold text-muted-foreground flex items-center gap-1">
            <RiTimeLine className="w-3.5 h-3.5" />{t("snipe.detail.window_title")}
          </p>
          <div className="grid grid-cols-1 gap-1.5 text-[11px]">
            {target.dropEta && (
              <div className="flex items-center justify-between gap-3">
                <span className="text-muted-foreground">{t("snipe.detail.drop_eta")}</span>
                <span className="font-medium text-right">{fmtDateTime(target.dropEta, locale)}</span>
              </div>
            )}
            {target.huntStart && (
              <div className="flex items-center justify-between gap-3">
                <span className="text-muted-foreground">{t("snipe.detail.hunt_start")}</span>
                <span className="font-medium text-right">{fmtDateTime(target.huntStart, locale)}</span>
              </div>
            )}
            {target.huntEnd && (
              <div className="flex items-center justify-between gap-3">
                <span className="text-muted-foreground">{t("snipe.detail.hunt_end")}</span>
                <span className="font-medium text-right">{fmtDateTime(target.huntEnd, locale)}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Failure explanation */}
      {target.status === "failed" && failText && (
        <div className="glass-panel border border-rose-200 dark:border-rose-900/40 rounded-2xl p-3.5 space-y-1">
          <p className="text-[11px] font-bold text-rose-600 dark:text-rose-400 flex items-center gap-1">
            <RiErrorWarningLine className="w-3.5 h-3.5" />{t("snipe.detail.fail_title")}
          </p>
          <p className="text-[11px] text-muted-foreground leading-relaxed">{failText}</p>
        </div>
      )}

      {/* Key numbers */}
      <div className="grid grid-cols-2 gap-2">
        <div className="glass-panel border border-border rounded-2xl p-3.5">
          <p className="text-[10px] text-muted-foreground flex items-center gap-1"><RiWalletLine className="w-3 h-3" />{t("snipe.detail.service_price")}</p>
          <p className="text-lg font-bold font-mono mt-1">{SNIPE_BALANCE_SYM}{(target.serviceCents ?? 0) / 100}</p>
        </div>
        <div className="glass-panel border border-border rounded-2xl p-3.5">
          <p className="text-[10px] text-muted-foreground flex items-center gap-1"><RiShieldCheckLine className="w-3 h-3" />{t("snipe.detail.frozen_amount")}</p>
          <p className="text-lg font-bold font-mono mt-1 text-emerald-600 dark:text-emerald-400">{SNIPE_BALANCE_SYM}{(target.frozenCents ?? 0) / 100}</p>
        </div>
        <div className="glass-panel border border-border rounded-2xl p-3.5">
          <p className="text-[10px] text-muted-foreground">{t("snipe.detail.current_balance")}</p>
          <p className={cn("text-lg font-bold font-mono mt-1", balanceCents < (target.serviceCents ?? 0) ? "text-amber-600 dark:text-amber-400" : "")}>
            {SNIPE_BALANCE_SYM}{(balanceCents ?? 0) / 100}
          </p>
        </div>
        <div className="glass-panel border border-border rounded-2xl p-3.5">
          <p className="text-[10px] text-muted-foreground flex items-center gap-1"><RiErrorWarningLine className="w-3 h-3" />{t("snipe.detail.shortfall")}</p>
          <p className={cn("text-lg font-bold font-mono mt-1", shortfall > 0 ? "text-red-600 dark:text-red-400" : "text-emerald-600 dark:text-emerald-400")}>
            {shortfall > 0 ? `${SNIPE_BALANCE_SYM}${(shortfall / 100).toFixed(2)}` : t("snipe.detail.none")}
          </p>
        </div>
      </div>

      {/* Action bar */}
      <div className="flex gap-2">
        {isBlocked ? (
          <Link href="/payment/checkout" className="flex-1">
            <Button className="w-full h-10 rounded-xl text-xs bg-amber-500 hover:bg-amber-600 text-white gap-1.5">
              <RiWalletLine className="w-3.5 h-3.5" />{t("snipe.detail.topup_cta")}
            </Button>
          </Link>
        ) : target.status === "armed" || target.status === "sniping" ? (
          <>
            <Button className="flex-1 h-10 rounded-xl text-xs" disabled>{t("snipe.detail.in_progress")}</Button>
            <Button variant="outline" className="h-10 rounded-xl text-xs" onClick={() => setShowDisableConfirm(true)}>
              {t("snipe.list.disable")}
            </Button>
          </>
        ) : (
          <Button className="flex-1 h-10 rounded-xl text-xs gap-1.5" onClick={handleEnable} disabled={activating}>
            {activating ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiShieldCheckLine className="w-3.5 h-3.5" />}
            {t("snipe.detail.enable")}
          </Button>
        )}
      </div>

      {/* Rules collapsible */}
      <div className="glass-panel border border-border rounded-2xl overflow-hidden">
        <button
          type="button"
          onClick={() => setShowRules(v => !v)}
          className="w-full flex items-center justify-between px-4 py-3 text-left"
        >
          <span className="text-[11px] font-bold text-muted-foreground">{t("snipe.detail.rules_title")}</span>
          {showRules ? <RiArrowUpSLine className="w-4 h-4 text-muted-foreground" /> : <RiArrowDownSLine className="w-4 h-4 text-muted-foreground" />}
        </button>
        {showRules && (
          <div className="px-4 pb-4 space-y-2.5 text-[11px] text-muted-foreground leading-relaxed">
            <div className="flex items-start gap-1.5">
              <RiShieldCheckLine className="w-3 h-3 mt-0.5 shrink-0 text-violet-500" />
              <p><span className="font-semibold text-foreground">{t("snipe.detail.rules_fee_label")}</span>{t("snipe.detail.rules_fee_text")}</p>
            </div>
            <div className="flex items-start gap-1.5">
              <RiWalletLine className="w-3 h-3 mt-0.5 shrink-0 text-violet-500" />
              <p><span className="font-semibold text-foreground">{t("snipe.detail.rules_freeze_label")}</span>{t("snipe.detail.rules_freeze_text")}</p>
            </div>
            <div className="flex items-start gap-1.5">
              <RiTimeLine className="w-3 h-3 mt-0.5 shrink-0 text-violet-500" />
              <p><span className="font-semibold text-foreground">{t("snipe.detail.rules_window_label")}</span>{t("snipe.detail.rules_window_text")}</p>
            </div>
            <div className="flex items-start gap-1.5">
              <RiVipCrownLine className="w-3 h-3 mt-0.5 shrink-0 text-violet-500" />
              <p><span className="font-semibold text-foreground">{t("snipe.detail.rules_ownership_label")}</span>{t("snipe.detail.rules_ownership_text")}</p>
            </div>
          </div>
        )}
      </div>

      {/* Disable confirm dialog */}
      <Dialog open={showDisableConfirm} onOpenChange={setShowDisableConfirm}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>{t("snipe.detail.disable_title")}</DialogTitle>
            <DialogDescription>
              {t("snipe.detail.disable_desc", { sym: SNIPE_BALANCE_SYM, amount: ((target.frozenCents ?? 0) / 100).toFixed(2) })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" size="sm" className="rounded-xl" onClick={() => setShowDisableConfirm(false)}>{t("common.cancel")}</Button>
            <Button
              variant="destructive"
              size="sm"
              className="rounded-xl"
              onClick={async () => {
                setShowDisableConfirm(false);
                await onDisable();
              }}
            >
              {t("snipe.detail.disable_confirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
