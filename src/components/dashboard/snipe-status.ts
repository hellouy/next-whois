/**
 * Shared user-facing snipe target status visuals. Text is resolved through
 * the snipe.* locale namespace via the translation keys below so list,
 * detail and subscription views render in the active locale; raw engine
 * failure markers are mapped to friendly keys here.
 */
import type { TranslationKey } from "@/lib/i18n";
import { snipeFailReasonCategory } from "@/lib/snipe-status";
import type { TFunction } from "./types";

export const SNIPE_STATUS_META: Record<string, { cls: string; dot: string }> = {
  watching:        { cls: "bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300", dot: "bg-gray-400" },
  armed:           { cls: "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300", dot: "bg-emerald-500" },
  blocked_balance: { cls: "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300", dot: "bg-amber-500" },
  sniping:         { cls: "bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-300", dot: "bg-blue-500" },
  succeeded:       { cls: "bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-300", dot: "bg-emerald-500" },
  failed:          { cls: "bg-rose-100 text-rose-700 dark:bg-rose-900/30 dark:text-rose-300", dot: "bg-rose-500" },
  cancelled:       { cls: "bg-gray-200 text-gray-600 dark:bg-gray-800 dark:text-gray-400", dot: "bg-gray-400" },
  paused:          { cls: "bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-300", dot: "bg-amber-500" },
};

export const SNIPE_ACTIVE_STATUSES = ["armed", "blocked_balance", "sniping"];

export type SnipeFilter = "all" | "armed" | "blocked_balance" | "sniping" | "ended";

export const SNIPE_FILTERS: { key: SnipeFilter; labelKey: TranslationKey }[] = [
  { key: "all", labelKey: "snipe.filter.all" },
  { key: "armed", labelKey: "snipe.filter.armed" },
  { key: "blocked_balance", labelKey: "snipe.filter.blocked_balance" },
  { key: "sniping", labelKey: "snipe.filter.sniping" },
  { key: "ended", labelKey: "snipe.filter.ended" },
];

export const SNIPE_BALANCE_SYM = "¥";

export const SNIPE_STATUS_LABEL_KEYS: Record<string, TranslationKey> = {
  watching: "snipe.status.watching",
  armed: "snipe.status.armed",
  blocked_balance: "snipe.status.blocked_balance",
  sniping: "snipe.status.sniping",
  succeeded: "snipe.status.succeeded",
  failed: "snipe.status.failed",
  cancelled: "snipe.status.cancelled",
  paused: "snipe.status.paused",
};

export const SNIPE_CAPTION_KEYS: Record<string, TranslationKey> = {
  armed: "snipe.caption.armed",
  watching: "snipe.caption.watching",
  sniping: "snipe.caption.sniping",
  succeeded: "snipe.caption.succeeded",
  cancelled: "snipe.caption.cancelled",
  paused: "snipe.caption.paused",
};

const SNIPE_FAIL_REASON_TKEYS: Record<string, TranslationKey> = {
  taken_by_other: "snipe.fail.taken_by_other",
  no_ope_id: "snipe.fail.no_ope_id",
  netim_failed: "snipe.fail.netim_failed",
  ope_unknown: "snipe.fail.ope_unknown",
  hold_short: "snipe.fail.hold_short",
  transient: "snipe.fail.transient",
  registrar_refused: "snipe.fail.registrar_refused",
  already_registered: "snipe.fail.already_registered",
  timeout_network: "snipe.fail.timeout_network",
  unknown: "snipe.fail.unknown",
};

export const SNIPE_ERROR_KEYS: Record<string, TranslationKey> = {
  SNIPE_TAKEN: "snipe.error.taken",
  QUOTE_UNAVAILABLE: "snipe.error.quote_unavailable",
  ACTION_FAILED: "snipe.error.action_failed",
  DISABLE_FAILED: "snipe.error.disable_failed",
  SNIPE_ACTIVE: "dashboard.delete_blocked_snipe",
  DELETE_FAILED: "dashboard.delete_failed",
};

export function getSnipeStatusMeta(status: string): { cls: string; dot: string } {
  return SNIPE_STATUS_META[status] ?? {
    cls: "bg-muted text-muted-foreground border-border/50",
    dot: "bg-muted",
  };
}

export function isSnipeActive(status: string): boolean {
  return SNIPE_ACTIVE_STATUSES.includes(status);
}

/**
 * Translation key for a raw engine failure marker. Returns null when the
 * reason is empty or already human-readable (CJK) — callers should render
 * the raw string as-is in that case.
 */
export function snipeFailReasonKey(reason: string | null | undefined): TranslationKey | null {
  const category = snipeFailReasonCategory(reason);
  if (category === null) return null;
  return SNIPE_FAIL_REASON_TKEYS[category];
}

/**
 * Resolve a snipe API error payload to display text: known machine codes map
 * to translated messages, anything else falls back to the raw error string.
 */
export function snipeApiErrorMessage(data: Record<string, unknown>, t: TFunction): string {
  const code = typeof data.code === "string" ? data.code : "";
  const key = SNIPE_ERROR_KEYS[code];
  if (key) return t(key);
  if (typeof data.error === "string" && data.error) return data.error;
  return "";
}
