import React from "react";
import Head from "next/head";
import * as BatchRunner from "@/lib/batch-runner";
import { AdminLayout } from "@/components/admin-layout";
import { useRouter } from "next/router";
import Link from "next/link";
import { PageTabs } from "@/components/page-tabs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  RiLoader4Line,
  RiSearchLine,
  RiDeleteBinLine,
  RiRefreshLine,
  RiRobot2Line,
  RiExternalLinkLine,
  RiCheckboxCircleLine,
  RiErrorWarningLine,
  RiPlayCircleLine,
  RiStopCircleLine,
  RiTimeLine,
  RiBarChartLine,
  RiGlobalLine,
  RiMapPin2Line,
  RiEditLine,
  RiSaveLine,
  RiCloseLine,
  RiUserLine,
  RiLockLine,
  RiAlertLine,
  RiSettings3Line,
  RiAddLine,
  RiCheckLine,
  RiSparklingLine,
  RiArrowRightLine,
  RiArrowUpLine,
  RiArrowDownLine,
} from "@remixicon/react";
import { LIFECYCLE_TABLE } from "@/lib/lifecycle";
import IANA_TLDS from "@/data/iana-tlds.json";
import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogFooter,
} from "@/components/ui/dialog";
import { TextArea } from "@/components/ui/textarea";
import type { TldFailureRow } from "@/pages/api/admin/tld-failures";
import { toast } from "sonner";
import { cn } from "@/lib/utils";
import type { CompareRow } from "@/pages/api/admin/tld-lifecycle-compare";
import { getCached, setCached } from "@/lib/client-cache";

// ── Client-side cache keys & TTLs (module-level, shared by all sub-components) ─
const CACHE_RULES      = "admin:tld-rules";        // rules + scrapeStats, 3 min
const CACHE_MODELS     = "admin:ai-models";         // AI providers, 5 min
const CACHE_IANA       = "admin:tld-list";          // IANA gTLD list, 30 min
const CACHE_LIFECYCLE  = "admin:tld-lifecycle";     // lifecycle overrides, 5 min
const TTL_RULES      = 3 * 60_000;
const TTL_MODELS     = 5 * 60_000;
const TTL_IANA       = 30 * 60_000;
const TTL_LIFECYCLE  = 5 * 60_000;

/* ── Types borrowed from domains.tsx ──────────────────────────────────────── */
type DbOverride = {
  id: string; tld: string;
  grace: number; redemption: number; pending_delete: number;
  registry: string | null; notes: string | null;
};
type TldRow = {
  tld: string; grace: number; redemption: number; pendingDelete: number;
  registry: string | null; notes: string | null; modified: boolean; dbId: string | null;
};
type FeedbackItem = {
  id: string; tld: string; status: "pending" | "approved" | "rejected";
  current_grace: number | null; current_redemption: number | null; current_pending_delete: number | null;
  suggested_grace: number; suggested_redemption: number; suggested_pending_delete: number;
  notes: string | null; source_url: string | null; submitter_email: string | null;
  reviewed_by: string | null; reviewed_at: string | null; created_at: string;
};

type TldRule = {
  tld: string;
  grace_period_days: number;
  redemption_period_days: number;
  pending_delete_days: number;
  total_release_days: number;
  source_url: string | null;
  confidence: "high" | "ai" | "est";
  drop_hour: number | null;
  drop_minute: number | null;
  drop_second: number | null;
  drop_timezone: string | null;
  pre_expiry_days: number | null;
  scraped_at: string | null;
  updated_at: string;
  model_used: string | null;
  ai_reasoning: string | null;
  manually_edited: boolean;
  scrape_status: "ok" | "warn_defaults" | "failed" | "pending" | "no_data";
  failure_reason: string | null;
  fetch_strategy: string | null;
  scrape_attempts: number;
  needs_admin_review: boolean;
  covered_by_override?: boolean;
};

type ScrapeStats = {
  total: number;
  ianaTotal: number;
  remaining: number;
  ok: number;
  warn_defaults: number;
  failed: number;
  pending: number;
  no_data: number;
  manually_edited: number;
};

type EditForm = {
  grace_period_days: string;
  redemption_period_days: string;
  pending_delete_days: string;
  drop_hour: string;
  drop_minute: string;
  drop_second: string;
  drop_timezone: string;
  pre_expiry_days: string;
  source_url: string;
};

type AiModelInfo = {
  id: string;
  name: string;
  provider: string;
  env_var: string;
  configured: boolean;
  priority: number;
};

// ── ccTLD batch list: all IANA-delegated 2-letter country codes ──────────────
const CC_TLDS: { tld: string }[] = [
  // A
  { tld: "ac" }, { tld: "ad" }, { tld: "ae" }, { tld: "af" }, { tld: "ag" },
  { tld: "ai" }, { tld: "al" }, { tld: "am" }, { tld: "ao" }, { tld: "aq" },
  { tld: "ar" }, { tld: "as" }, { tld: "at" }, { tld: "au" }, { tld: "aw" },
  { tld: "ax" }, { tld: "az" },
  // B
  { tld: "ba" }, { tld: "bb" }, { tld: "bd" }, { tld: "be" }, { tld: "bf" },
  { tld: "bg" }, { tld: "bh" }, { tld: "bi" }, { tld: "bj" }, { tld: "bm" },
  { tld: "bn" }, { tld: "bo" }, { tld: "br" }, { tld: "bs" }, { tld: "bt" },
  { tld: "bw" }, { tld: "by" }, { tld: "bz" },
  // C
  { tld: "ca" }, { tld: "cc" }, { tld: "cd" }, { tld: "cf" }, { tld: "cg" },
  { tld: "ch" }, { tld: "ci" }, { tld: "ck" }, { tld: "cl" }, { tld: "cm" },
  { tld: "cn" }, { tld: "co" }, { tld: "cr" }, { tld: "cu" }, { tld: "cv" },
  { tld: "cw" }, { tld: "cx" }, { tld: "cy" }, { tld: "cz" },
  // D
  { tld: "de" }, { tld: "dj" }, { tld: "dk" }, { tld: "dm" }, { tld: "do" },
  { tld: "dz" },
  // E
  { tld: "ec" }, { tld: "ee" }, { tld: "eg" }, { tld: "er" }, { tld: "es" },
  { tld: "et" }, { tld: "eu" },
  // F
  { tld: "fi" }, { tld: "fj" }, { tld: "fk" }, { tld: "fm" }, { tld: "fo" },
  { tld: "fr" },
  // G
  { tld: "ga" }, { tld: "gd" }, { tld: "ge" }, { tld: "gf" }, { tld: "gg" },
  { tld: "gh" }, { tld: "gi" }, { tld: "gl" }, { tld: "gm" }, { tld: "gn" },
  { tld: "gp" }, { tld: "gq" }, { tld: "gr" }, { tld: "gs" }, { tld: "gt" },
  { tld: "gu" }, { tld: "gw" }, { tld: "gy" },
  // H
  { tld: "hk" }, { tld: "hm" }, { tld: "hn" }, { tld: "hr" }, { tld: "ht" },
  { tld: "hu" },
  // I
  { tld: "id" }, { tld: "ie" }, { tld: "il" }, { tld: "im" }, { tld: "in" },
  { tld: "io" }, { tld: "iq" }, { tld: "ir" }, { tld: "is" }, { tld: "it" },
  // J
  { tld: "je" }, { tld: "jm" }, { tld: "jo" }, { tld: "jp" },
  // K
  { tld: "ke" }, { tld: "kg" }, { tld: "kh" }, { tld: "ki" }, { tld: "km" },
  { tld: "kn" }, { tld: "kp" }, { tld: "kr" }, { tld: "kw" }, { tld: "ky" },
  { tld: "kz" },
  // L
  { tld: "la" }, { tld: "lb" }, { tld: "lc" }, { tld: "li" }, { tld: "lk" },
  { tld: "lr" }, { tld: "ls" }, { tld: "lt" }, { tld: "lu" }, { tld: "lv" },
  { tld: "ly" },
  // M
  { tld: "ma" }, { tld: "mc" }, { tld: "md" }, { tld: "me" }, { tld: "mg" },
  { tld: "mh" }, { tld: "mk" }, { tld: "ml" }, { tld: "mm" }, { tld: "mn" },
  { tld: "mo" }, { tld: "mp" }, { tld: "mq" }, { tld: "mr" }, { tld: "ms" },
  { tld: "mt" }, { tld: "mu" }, { tld: "mv" }, { tld: "mw" }, { tld: "mx" },
  { tld: "my" }, { tld: "mz" },
  // N
  { tld: "na" }, { tld: "nc" }, { tld: "ne" }, { tld: "nf" }, { tld: "ng" },
  { tld: "ni" }, { tld: "nl" }, { tld: "no" }, { tld: "np" }, { tld: "nr" },
  { tld: "nu" }, { tld: "nz" },
  // O
  { tld: "om" },
  // P
  { tld: "pa" }, { tld: "pe" }, { tld: "pf" }, { tld: "pg" }, { tld: "ph" },
  { tld: "pk" }, { tld: "pl" }, { tld: "pm" }, { tld: "pn" }, { tld: "pr" },
  { tld: "ps" }, { tld: "pt" }, { tld: "pw" }, { tld: "py" },
  // Q
  { tld: "qa" },
  // R
  { tld: "re" }, { tld: "ro" }, { tld: "rs" }, { tld: "ru" }, { tld: "rw" },
  // S
  { tld: "sa" }, { tld: "sb" }, { tld: "sc" }, { tld: "sd" }, { tld: "se" },
  { tld: "sg" }, { tld: "sh" }, { tld: "si" }, { tld: "sk" }, { tld: "sl" },
  { tld: "sm" }, { tld: "sn" }, { tld: "so" }, { tld: "sr" }, { tld: "ss" },
  { tld: "st" }, { tld: "su" }, { tld: "sv" }, { tld: "sx" }, { tld: "sy" },
  { tld: "sz" },
  // T
  { tld: "tc" }, { tld: "td" }, { tld: "tf" }, { tld: "tg" }, { tld: "th" },
  { tld: "tj" }, { tld: "tk" }, { tld: "tl" }, { tld: "tm" }, { tld: "tn" },
  { tld: "to" }, { tld: "tr" }, { tld: "tt" }, { tld: "tv" }, { tld: "tw" },
  { tld: "tz" },
  // U
  { tld: "ua" }, { tld: "ug" }, { tld: "uk" }, { tld: "us" }, { tld: "uy" },
  { tld: "uz" },
  // V
  { tld: "va" }, { tld: "vc" }, { tld: "ve" }, { tld: "vg" }, { tld: "vi" },
  { tld: "vn" }, { tld: "vu" },
  // W
  { tld: "wf" }, { tld: "ws" },
  // Y
  { tld: "ye" }, { tld: "yt" },
  // Z
  { tld: "za" }, { tld: "zm" }, { tld: "zw" },
];

// ── gTLD batch list: major generic TLDs from LIFECYCLE_TABLE ─────────────────
const G_TLDS: { tld: string; source_url?: string }[] = [
  // Tier-1
  { tld: "com", source_url: "https://www.verisign.com/en_US/domain-names/com-domain-names/index.xhtml" },
  { tld: "net", source_url: "https://www.verisign.com/en_US/domain-names/com-domain-names/index.xhtml" },
  { tld: "org", source_url: "https://www.pir.org/resources/org-policies/" },
  { tld: "info" }, { tld: "biz" }, { tld: "name" }, { tld: "mobi" }, { tld: "tel" },
  { tld: "pro" }, { tld: "jobs" }, { tld: "travel" }, { tld: "museum" },
  { tld: "coop" }, { tld: "aero" }, { tld: "int" }, { tld: "edu" }, { tld: "gov" },
  { tld: "mil" }, { tld: "xxx" }, { tld: "post" }, { tld: "cat" },
  // Google / popular new gTLDs
  { tld: "app", source_url: "https://get.app/intl/en/domain-information/" },
  { tld: "dev", source_url: "https://get.dev/intl/en/domain-information/" },
  { tld: "page" }, { tld: "zip" }, { tld: "dad" }, { tld: "phd" }, { tld: "nexus" },
  { tld: "web" },
  // Very popular new gTLDs
  { tld: "xyz" }, { tld: "club" }, { tld: "fun" }, { tld: "icu" }, { tld: "top" },
  { tld: "vip" }, { tld: "wiki" }, { tld: "ink" }, { tld: "buzz" }, { tld: "website" },
  { tld: "uno" }, { tld: "bio" }, { tld: "ski" }, { tld: "ltd" }, { tld: "llc" },
  { tld: "srl" }, { tld: "gmbh" }, { tld: "inc" }, { tld: "bar" }, { tld: "fit" },
  { tld: "fan" }, { tld: "bet" }, { tld: "best" }, { tld: "cash" }, { tld: "deal" },
  // Business & professional
  { tld: "shop" }, { tld: "blog" }, { tld: "cloud" }, { tld: "tech" },
  { tld: "online" }, { tld: "site" }, { tld: "store" }, { tld: "live" },
  { tld: "link" }, { tld: "media" }, { tld: "news" }, { tld: "email" },
  { tld: "space" }, { tld: "world" }, { tld: "work" }, { tld: "tools" },
  { tld: "run" }, { tld: "team" }, { tld: "digital" }, { tld: "global" },
  { tld: "network" }, { tld: "host" }, { tld: "studio" }, { tld: "design" },
  { tld: "agency" }, { tld: "group" }, { tld: "plus" }, { tld: "guru" },
  { tld: "expert" }, { tld: "solutions" }, { tld: "systems" }, { tld: "services" },
  { tld: "support" }, { tld: "help" }, { tld: "guide" }, { tld: "review" },
  { tld: "reviews" }, { tld: "social" }, { tld: "photos" }, { tld: "video" },
  { tld: "audio" }, { tld: "music" }, { tld: "art" }, { tld: "gallery" },
  { tld: "sale" }, { tld: "deals" }, { tld: "events" }, { tld: "fashion" },
  { tld: "sport" }, { tld: "health" }, { tld: "care" }, { tld: "yoga" },
  { tld: "finance" }, { tld: "money" }, { tld: "fund" }, { tld: "capital" },
  { tld: "bank" }, { tld: "law" }, { tld: "legal" }, { tld: "academy" },
  { tld: "school" }, { tld: "university" }, { tld: "college" }, { tld: "mba" },
  { tld: "doctor" }, { tld: "dental" }, { tld: "healthcare" }, { tld: "clinic" },
  // Geographic / city
  { tld: "london" }, { tld: "tokyo" }, { tld: "nyc" }, { tld: "paris" },
  { tld: "berlin" }, { tld: "amsterdam" }, { tld: "dubai" }, { tld: "moscow" },
  { tld: "osaka" }, { tld: "nagoya" }, { tld: "yokohama" }, { tld: "vegas" },
  { tld: "miami" }, { tld: "boston" }, { tld: "quebec" }, { tld: "barcelona" },
  { tld: "brussels" }, { tld: "istanbul" }, { tld: "capetown" }, { tld: "rio" },
  { tld: "wien" }, { tld: "koeln" }, { tld: "cologne" }, { tld: "zuerich" },
  { tld: "tirol" }, { tld: "saarland" }, { tld: "nrw" },
  { tld: "wales" }, { tld: "scot" }, { tld: "irish" }, { tld: "eus" },
  { tld: "africa" }, { tld: "arab" }, { tld: "asia" },
  // Amazon registry
  { tld: "free" }, { tld: "fast" }, { tld: "hot" }, { tld: "spot" },
  { tld: "talk" }, { tld: "you" },
];

// BatchStatus + BatchItem types live in @/lib/batch-runner

type Tab = "cc" | "gtld" | "compare" | "failures" | "lifecycle";

type CompareData = {
  total: number;
  scraped: number;
  conflicts: number;
  rows: CompareRow[];
};

/* ── Helpers (shared with lifecycle/failures tabs) ─────────────────────── */
function fmtRel(d: string | null): string {
  if (!d) return "—";
  const diff = Date.now() - new Date(d).getTime();
  const m = Math.floor(diff / 60000), h = Math.floor(diff / 3600000), dy = Math.floor(diff / 86400000);
  if (m < 1) return "刚刚";
  if (m < 60) return `${m}分前`;
  if (h < 24) return `${h}时前`;
  if (dy < 7) return `${dy}天前`;
  return new Date(d).toLocaleDateString("zh-CN", { month: "2-digit", day: "2-digit" });
}
function fmtDate(s: string | null) {
  if (!s) return "—";
  const dt = new Date(s);
  if (isNaN(dt.getTime())) return s;
  return dt.toLocaleDateString("zh-CN", { year: "numeric", month: "2-digit", day: "2-digit" });
}

function DayBadge({ label, current, suggested }: { label: string; current: number | null; suggested: number }) {
  const changed = current !== null && current !== suggested;
  return (
    <div className="flex flex-col items-center gap-0.5 min-w-[52px]">
      <span className="text-[9px] font-bold uppercase tracking-wide text-muted-foreground/60">{label}</span>
      {current !== null && changed && (
        <span className="text-[10px] line-through text-muted-foreground/40 font-mono">{current}d</span>
      )}
      <span className={cn("text-[13px] font-bold font-mono", changed ? "text-amber-600 dark:text-amber-400" : "text-foreground")}>
        {suggested}d
      </span>
    </div>
  );
}

/* ── LifecycleTabInline ─────────────────────────────────────────────────── */
function LifecycleTabInline() {
  const [overrides, setOverrides] = React.useState<DbOverride[]>(
    () => getCached<{ overrides: DbOverride[] }>(CACHE_LIFECYCLE, TTL_LIFECYCLE)?.overrides ?? []
  );
  const [loading, setLoading] = React.useState(
    () => !getCached(CACHE_LIFECYCLE, TTL_LIFECYCLE)
  );
  const [search, setSearch] = React.useState("");
  const [dialogOpen, setDialogOpen] = React.useState(false);
  const [editingRow, setEditingRow] = React.useState<TldRow | null>(null);
  const [form, setForm] = React.useState({ grace: "0", redemption: "0", pending_delete: "0", registry: "", notes: "" });
  const [saving, setSaving] = React.useState(false);
  const [resetting, setResetting] = React.useState<string | null>(null);

  const [fbItems, setFbItems] = React.useState<FeedbackItem[]>([]);
  const [fbLoading, setFbLoading] = React.useState(true);
  const [fbFilter, setFbFilter] = React.useState<"pending" | "approved" | "rejected" | "all">("pending");
  const [fbActing, setFbActing] = React.useState<string | null>(null);

  const [syncTld, setSyncTld] = React.useState("");
  const [syncing, setSyncing] = React.useState(false);
  const [syncResult, setSyncResult] = React.useState<{ refreshed: number; skipped: number; failed: number } | null>(null);

  // AI → lifecycle sync state
  const [aiSyncStats, setAiSyncStats] = React.useState<{ ai_ok: number; already_overridden: number; would_import: number } | null>(null);
  const [aiSyncLoading, setAiSyncLoading] = React.useState(false);
  const [aiSyncing, setAiSyncing] = React.useState(false);
  const [aiSyncResult, setAiSyncResult] = React.useState<{ imported: number; skipped: number; message: string } | null>(null);

  async function loadAiSyncStats() {
    setAiSyncLoading(true);
    try {
      const res = await fetch("/api/admin/tld-lifecycle-sync");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "加载失败");
      setAiSyncStats(data);
    } catch { /* silent */ }
    finally { setAiSyncLoading(false); }
  }

  async function handleAiSync() {
    if (!confirm(`确认将 AI 抓取的数据批量导入生命周期规则库？已有手动修正的 TLD 将被跳过。`)) return;
    setAiSyncing(true); setAiSyncResult(null);
    try {
      const res = await fetch("/api/admin/tld-lifecycle-sync", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "导入失败");
      setAiSyncResult({ imported: data.imported ?? 0, skipped: data.skipped ?? 0, message: data.message ?? "" });
      toast.success(data.message ?? `已导入 ${data.imported} 条`);
      await loadOverrides(); await loadAiSyncStats();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "导入失败"); }
    finally { setAiSyncing(false); }
  }

  async function handleSubSync(tld?: string) {
    setSyncing(true); setSyncResult(null);
    try {
      const body: Record<string, unknown> = { limit: 100 };
      if (tld) body.tld = tld;
      const res = await fetch("/api/admin/subscription-sync", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "同步失败");
      setSyncResult({ refreshed: data.refreshed ?? 0, skipped: data.skipped ?? 0, failed: data.failed ?? 0 });
      toast.success(`同步完成：已更新 ${data.refreshed} 条订阅`);
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "同步失败"); }
    finally { setSyncing(false); }
  }

  async function loadFb(status = fbFilter) {
    setFbLoading(true);
    try {
      const res = await fetch(`/api/admin/tld-lifecycle-feedback?status=${status}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "加载失败");
      setFbItems(data.items ?? []);
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "加载失败"); }
    finally { setFbLoading(false); }
  }
  React.useEffect(() => { loadFb(fbFilter); }, [fbFilter]);

  async function handleFbAction(id: string, action: "approve" | "reject") {
    setFbActing(id + action);
    try {
      const res = await fetch(`/api/admin/tld-lifecycle-feedback?id=${id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "操作失败");
      toast.success(action === "approve" ? "已采纳并写入 TLD 规则" : "已拒绝");
      loadFb(fbFilter); loadOverrides();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "操作失败"); }
    finally { setFbActing(null); }
  }

  async function handleFbDelete(id: string) {
    if (!confirm("确认删除该条反馈记录？")) return;
    setFbActing(id + "delete");
    try {
      const res = await fetch(`/api/admin/tld-lifecycle-feedback?id=${id}`, { method: "DELETE" });
      if (!res.ok) { const d = await res.json(); throw new Error(d.error || "删除失败"); }
      toast.success("已删除"); loadFb(fbFilter);
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "删除失败"); }
    finally { setFbActing(null); }
  }

  async function loadOverrides(silent = false) {
    if (!silent) setLoading(true);
    try {
      const res = await fetch("/api/admin/tld-lifecycle");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "加载失败");
      const overrides = data.overrides ?? [];
      setCached(CACHE_LIFECYCLE, { overrides });
      setOverrides(overrides);
    } catch (e: unknown) { if (!silent) toast.error(e instanceof Error ? e.message : "加载失败"); }
    finally { setLoading(false); }
  }
  React.useEffect(() => {
    const hasCached = !!getCached(CACHE_LIFECYCLE, TTL_LIFECYCLE);
    loadOverrides(hasCached);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const allTlds: TldRow[] = React.useMemo(() => {
    const map: Record<string, DbOverride> = {};
    for (const ov of overrides) map[ov.tld] = ov;
    const seen = new Set<string>();
    const result: TldRow[] = [];
    for (const entry of (Object.entries(LIFECYCLE_TABLE).map(([tld, lc]) => ({ tld, ...lc })) as { tld: string; grace: number; redemption: number; pendingDelete: number; registry?: string }[])) {
      seen.add(entry.tld);
      const ov = map[entry.tld];
      result.push({
        tld: entry.tld, grace: ov ? ov.grace : entry.grace,
        redemption: ov ? ov.redemption : entry.redemption,
        pendingDelete: ov ? ov.pending_delete : entry.pendingDelete,
        registry: ov ? (ov.registry ?? entry.registry ?? null) : (entry.registry ?? null),
        notes: ov?.notes ?? null, modified: !!ov, dbId: ov?.id ?? null,
      });
    }
    for (const tld of IANA_TLDS as string[]) {
      if (seen.has(tld)) continue;
      seen.add(tld);
      const ov = map[tld];
      result.push({
        tld, grace: ov ? ov.grace : 30, redemption: ov ? ov.redemption : 30, pendingDelete: ov ? ov.pending_delete : 5,
        registry: ov?.registry ?? null, notes: ov?.notes ?? null, modified: !!ov, dbId: ov?.id ?? null,
      });
    }
    for (const ov of overrides) {
      if (!seen.has(ov.tld)) {
        result.push({ tld: ov.tld, grace: ov.grace, redemption: ov.redemption, pendingDelete: ov.pending_delete,
          registry: ov.registry, notes: ov.notes, modified: true, dbId: ov.id });
      }
    }
    return result.sort((a, b) => a.tld.localeCompare(b.tld));
  }, [overrides]);

  const filtered = React.useMemo(() => {
    const q = search.toLowerCase().trim();
    if (!q) return allTlds;
    return allTlds.filter(r => r.tld.startsWith(q) || r.tld.includes(q) ||
      (r.registry ?? "").toLowerCase().includes(q) || (r.notes ?? "").toLowerCase().includes(q));
  }, [allTlds, search]);

  function openEdit(row: TldRow) {
    setEditingRow(row);
    setForm({ grace: String(row.grace), redemption: String(row.redemption),
      pending_delete: String(row.pendingDelete), registry: row.registry ?? "", notes: row.notes ?? "" });
    setDialogOpen(true);
  }

  async function handleSave() {
    if (!editingRow) return;
    setSaving(true);
    try {
      const body = { tld: editingRow.tld, grace: Number(form.grace) || 0,
        redemption: Number(form.redemption) || 0, pending_delete: Number(form.pending_delete) || 0,
        registry: form.registry || null, notes: form.notes || null };
      const res = editingRow.dbId
        ? await fetch(`/api/admin/tld-lifecycle?id=${editingRow.dbId}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
        : await fetch("/api/admin/tld-lifecycle", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      if (!res.ok) { const d = await res.json(); throw new Error(d.error || "保存失败"); }
      toast.success(`.${editingRow.tld} 已保存`);
      setDialogOpen(false); await loadOverrides();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "保存失败"); }
    finally { setSaving(false); }
  }

  async function handleReset(row: TldRow) {
    if (!row.dbId) return;
    if (!confirm(`确认将 .${row.tld} 重置为系统内置默认值？`)) return;
    setResetting(row.tld);
    try {
      const res = await fetch(`/api/admin/tld-lifecycle?id=${row.dbId}`, { method: "DELETE" });
      if (!res.ok) throw new Error("重置失败");
      toast.success(`.${row.tld} 已重置`); await loadOverrides();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "重置失败"); }
    finally { setResetting(null); }
  }

  const th = "py-2.5 px-3 text-left text-[11px] font-semibold text-muted-foreground uppercase tracking-wide";
  const tdC = "py-2.5 px-3 text-sm";

  React.useEffect(() => { loadAiSyncStats(); }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <p className="text-xs text-muted-foreground">点击编辑任意 TLD，保存后立即同步到数据库生效</p>
        <Button size="sm" variant="outline" onClick={() => loadOverrides()} disabled={loading} className="h-8 rounded-xl">
          <RiRefreshLine className={cn("w-3.5 h-3.5 mr-1.5", loading && "animate-spin")} />刷新
        </Button>
      </div>

      {/* AI → lifecycle import panel */}
      <div className="rounded-xl border border-emerald-200/60 dark:border-emerald-800/40 bg-emerald-50/50 dark:bg-emerald-950/20 p-3.5 space-y-2.5">
        <div className="flex items-center gap-2">
          <RiSparklingLine className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <p className="text-[12px] font-semibold text-emerald-800 dark:text-emerald-300">AI 抓取数据 → 生命周期规则库</p>
          {aiSyncLoading && <RiLoader4Line className="w-3 h-3 animate-spin text-muted-foreground ml-1" />}
          {aiSyncStats && (
            <span className="text-[10px] text-muted-foreground ml-auto">
              AI已确认 <strong className="text-foreground">{aiSyncStats.ai_ok}</strong>
              {" · "}已修正 <strong className="text-emerald-600 dark:text-emerald-400">{aiSyncStats.already_overridden}</strong>
              {aiSyncStats.would_import > 0 && (
                <> · 可新增 <strong className="text-sky-600 dark:text-sky-400">{aiSyncStats.would_import}</strong></>
              )}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <Button size="sm" variant="outline" onClick={loadAiSyncStats} disabled={aiSyncLoading}
            className="h-7 text-[11px] rounded-lg border-emerald-200 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-100 dark:hover:bg-emerald-950/50">
            {aiSyncLoading ? <RiLoader4Line className="w-3 h-3 animate-spin mr-1" /> : <RiRefreshLine className="w-3 h-3 mr-1" />}
            检查
          </Button>
          <Button size="sm" onClick={handleAiSync}
            disabled={aiSyncing || !aiSyncStats || aiSyncStats.would_import === 0}
            className="h-7 text-[11px] rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white shrink-0">
            {aiSyncing ? <RiLoader4Line className="w-3 h-3 animate-spin mr-1" /> : <RiArrowRightLine className="w-3 h-3 mr-1" />}
            {aiSyncing ? "导入中…" : `一键导入 ${aiSyncStats?.would_import ?? 0} 条`}
          </Button>
          {aiSyncResult && (
            <span className="text-[11px] text-muted-foreground">
              已导入 <span className="font-semibold text-emerald-600 dark:text-emerald-400">{aiSyncResult.imported}</span>
              {" · "}跳过 {aiSyncResult.skipped}
            </span>
          )}
        </div>
        <p className="text-[10px] text-muted-foreground/70">
          将 AI 批量抓取（已确认）的宽限期/赎回期/待删期数据写入生命周期规则库，已有手动修正的 TLD 自动跳过。
        </p>
      </div>

      {/* Subscription sync */}
      <div className="rounded-xl border border-border bg-muted/20 p-3.5 space-y-2.5">
        <div className="flex items-center gap-2">
          <RiRefreshLine className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
          <p className="text-[12px] font-semibold">订阅 WHOIS 批量同步</p>
          <span className="text-[10px] text-muted-foreground ml-auto">以最新 WHOIS 数据更新用户订阅的到期日</span>
        </div>
        <div className="flex items-center gap-2">
          <Input className="h-8 text-sm rounded-lg flex-1 max-w-[140px]" placeholder="TLD（如 com）"
            value={syncTld} onChange={e => setSyncTld(e.target.value.toLowerCase().replace(/[^a-z0-9\-]/g, ""))} />
          <Button size="sm" className="h-8 rounded-lg shrink-0" variant="secondary"
            onClick={() => handleSubSync(syncTld.trim() || undefined)} disabled={syncing}>
            {syncing ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin mr-1.5" /> : <RiRefreshLine className="w-3.5 h-3.5 mr-1.5" />}
            {syncTld.trim() ? `同步 .${syncTld}` : "全量同步"}
          </Button>
          {syncResult && (
            <span className="text-[11px] text-muted-foreground">
              更新 <span className="font-semibold text-emerald-600 dark:text-emerald-400">{syncResult.refreshed}</span>
              {" · "}跳过 {syncResult.skipped}{" · "}失败 {syncResult.failed}
            </span>
          )}
        </div>
        <p className="text-[10px] text-muted-foreground/70">
          留空 TLD 字段同步所有近期到期订阅（最多 100 条）；指定 TLD 仅同步该后缀的订阅。每域名每 24h 自动限频。
        </p>
      </div>

      <div className="flex items-center gap-3">
        <div className="relative flex-1 max-w-xs">
          <RiSearchLine className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-muted-foreground" />
          <Input className="pl-9 h-8 text-sm" placeholder="搜索 TLD 或注册局..." value={search} onChange={e => setSearch(e.target.value)} />
        </div>
        <p className="text-xs text-muted-foreground shrink-0">
          {search ? `${filtered.length} / ${allTlds.length} 个` : `共 ${allTlds.length} 个`}
          {overrides.length > 0 && <span className="ml-1.5 text-emerald-600 dark:text-emerald-400 font-medium">· 已修正 {overrides.length} 个</span>}
        </p>
      </div>

      <div className="border border-border rounded-xl overflow-hidden">
        <div className="overflow-x-auto" style={{ maxHeight: "60vh", overflowY: "auto" }}>
          <table className="w-full">
            <thead className="bg-muted/30 border-b sticky top-0 z-10 backdrop-blur-sm">
              <tr>
                <th className={th}>TLD</th>
                <th className={cn(th, "text-center")}>宽限期</th>
                <th className={cn(th, "text-center")}>赎回期</th>
                <th className={cn(th, "text-center")}>待删除</th>
                <th className={th}>注册局</th>
                <th className={cn(th, "text-right")}>操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/40">
              {loading ? (
                <tr><td colSpan={6} className="text-center py-10 text-muted-foreground">
                  <RiLoader4Line className="w-5 h-5 animate-spin mx-auto mb-2" /><span className="text-sm">加载中...</span>
                </td></tr>
              ) : filtered.length === 0 ? (
                <tr><td colSpan={6} className="text-center py-10 text-muted-foreground text-sm">未找到匹配的 TLD</td></tr>
              ) : filtered.map(row => (
                <tr key={row.tld} className={cn("hover:bg-muted/20 transition-colors", row.modified && "bg-emerald-50/40 dark:bg-emerald-950/10")}>
                  <td className={cn(tdC, "font-mono font-semibold")}>
                    .{row.tld}
                    {row.modified && <span className="ml-1.5 text-[9px] px-1 py-0.5 rounded bg-emerald-100 dark:bg-emerald-900/30 text-emerald-600 dark:text-emerald-400 font-semibold align-middle">已修正</span>}
                  </td>
                  <td className={cn(tdC, "text-center tabular-nums text-muted-foreground")}>{row.grace}d</td>
                  <td className={cn(tdC, "text-center tabular-nums text-muted-foreground")}>{row.redemption}d</td>
                  <td className={cn(tdC, "text-center tabular-nums text-muted-foreground")}>{row.pendingDelete}d</td>
                  <td className={cn(tdC, "text-xs text-muted-foreground")}>{row.registry ?? "—"}</td>
                  <td className={cn(tdC, "text-right")}>
                    <div className="flex items-center justify-end gap-1">
                      <button onClick={() => openEdit(row)} title="编辑" className="p-1.5 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition-colors">
                        <RiEditLine className="w-3.5 h-3.5" />
                      </button>
                      {row.modified && (
                        <button onClick={() => handleReset(row)} disabled={resetting === row.tld} title="重置为内置默认值"
                          className="p-1.5 rounded hover:bg-amber-50 dark:hover:bg-amber-950/30 text-muted-foreground hover:text-amber-500 transition-colors">
                          {resetting === row.tld ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiDeleteBinLine className="w-3.5 h-3.5" />}
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader><DialogTitle>修正 .{editingRow?.tld}</DialogTitle></DialogHeader>
          <div className="space-y-4 py-2">
            <div className="grid grid-cols-3 gap-3">
              <div>
                <Label className="text-xs font-semibold">宽限期（天）</Label>
                <Input className="mt-1.5 text-center" type="number" min="0" max="365" value={form.grace}
                  onChange={e => setForm(f => ({ ...f, grace: e.target.value }))} />
              </div>
              <div>
                <Label className="text-xs font-semibold">赎回期（天）</Label>
                <Input className="mt-1.5 text-center" type="number" min="0" max="365" value={form.redemption}
                  onChange={e => setForm(f => ({ ...f, redemption: e.target.value }))} />
              </div>
              <div>
                <Label className="text-xs font-semibold">待删除（天）</Label>
                <Input className="mt-1.5 text-center" type="number" min="0" max="30" value={form.pending_delete}
                  onChange={e => setForm(f => ({ ...f, pending_delete: e.target.value }))} />
              </div>
            </div>
            <div>
              <Label className="text-xs font-semibold">注册局（可选）</Label>
              <Input className="mt-1.5" placeholder="Verisign / CNNIC / Nominet" value={form.registry}
                onChange={e => setForm(f => ({ ...f, registry: e.target.value }))} />
            </div>
            <div>
              <Label className="text-xs font-semibold">备注（可选）</Label>
              <TextArea className="mt-1.5 text-sm" rows={2} placeholder="数据来源、修正原因等" value={form.notes}
                onChange={e => setForm(f => ({ ...f, notes: e.target.value }))} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={saving}>取消</Button>
            <Button onClick={handleSave} disabled={saving}>
              {saving ? <RiLoader4Line className="w-4 h-4 animate-spin mr-1.5" /> : null}保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 用户纠错反馈 */}
      <div className="mt-8 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold flex items-center gap-2">
              <RiTimeLine className="w-4 h-4 text-amber-500" />用户纠错反馈
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">用户提交的宽限期 / 赎回期 / 待删除期纠正建议，采纳后立即写入覆盖规则</p>
          </div>
          <Button variant="outline" size="sm" onClick={() => loadFb(fbFilter)} disabled={fbLoading}>
            <RiRefreshLine className={cn("w-4 h-4 mr-1.5", fbLoading && "animate-spin")} />刷新
          </Button>
        </div>
        <div className="flex gap-2 flex-wrap">
          {(["pending", "approved", "rejected", "all"] as const).map(s => (
            <button key={s} onClick={() => setFbFilter(s)}
              className={cn(
                "px-3 py-1 rounded-full text-xs font-semibold border transition-colors",
                fbFilter === s ? "bg-foreground text-background border-foreground" : "bg-muted/30 border-border/50 text-muted-foreground hover:bg-muted/60",
              )}>
              {{ pending: "待审核", approved: "已采纳", rejected: "已拒绝", all: "全部" }[s]}
              {s === "pending" && fbFilter === "pending" && fbItems.length > 0 && (
                <span className="ml-1 bg-amber-500 text-white rounded-full text-[9px] px-1.5 font-bold">{fbItems.length}</span>
              )}
            </button>
          ))}
        </div>
        {fbLoading ? (
          <div className="flex items-center justify-center py-10">
            <RiLoader4Line className="w-6 h-6 animate-spin text-muted-foreground" />
          </div>
        ) : fbItems.length === 0 ? (
          <div className="text-center py-10 text-muted-foreground text-sm">
            {fbFilter === "pending" ? "暂无待审核的纠错反馈" : "无记录"}
          </div>
        ) : (
          <div className="space-y-3">
            {fbItems.map(item => (
              <div key={item.id} className={cn(
                "rounded-xl border bg-card p-4 space-y-3",
                item.status === "pending" && "border-amber-400/30",
                item.status === "approved" && "border-emerald-400/30 bg-emerald-500/5",
                item.status === "rejected" && "border-border/40 opacity-60",
              )}>
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <span className="text-lg font-bold font-mono">.{item.tld}</span>
                    <span className={cn(
                      "px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-wide border",
                      item.status === "pending" && "bg-amber-500/10 border-amber-400/30 text-amber-600 dark:text-amber-400",
                      item.status === "approved" && "bg-emerald-500/10 border-emerald-400/30 text-emerald-600 dark:text-emerald-400",
                      item.status === "rejected" && "bg-muted/40 border-border/30 text-muted-foreground",
                    )}>
                      {{ pending: "待审核", approved: "已采纳", rejected: "已拒绝" }[item.status]}
                    </span>
                  </div>
                  <span className="text-[10px] text-muted-foreground/60 font-mono shrink-0">
                    {new Date(item.created_at).toLocaleString("zh-CN", { dateStyle: "short", timeStyle: "short" })}
                  </span>
                </div>
                <div className="flex gap-6 px-1">
                  <DayBadge label="宽限期" current={item.current_grace} suggested={item.suggested_grace} />
                  <DayBadge label="赎回期" current={item.current_redemption} suggested={item.suggested_redemption} />
                  <DayBadge label="待删除" current={item.current_pending_delete} suggested={item.suggested_pending_delete} />
                </div>
                {(item.notes || item.source_url || item.submitter_email) && (
                  <div className="space-y-1.5 rounded-lg bg-muted/30 px-3 py-2.5 text-xs text-muted-foreground">
                    {item.notes && <p><span className="font-semibold text-foreground/70">备注：</span>{item.notes}</p>}
                    {item.source_url && (
                      <p className="flex items-center gap-1">
                        <span className="font-semibold text-foreground/70">来源：</span>
                        <a href={item.source_url} target="_blank" rel="noopener noreferrer"
                          className="text-sky-500 hover:underline flex items-center gap-0.5 break-all">
                          {item.source_url.length > 60 ? item.source_url.slice(0, 60) + "…" : item.source_url}
                          <RiExternalLinkLine className="w-2.5 h-2.5 shrink-0" />
                        </a>
                      </p>
                    )}
                    {item.submitter_email && <p><span className="font-semibold text-foreground/70">提交者：</span>{item.submitter_email}</p>}
                  </div>
                )}
                {item.reviewed_by && item.status !== "pending" && (
                  <p className="text-[10px] text-muted-foreground/50">
                    由 {item.reviewed_by} {item.status === "approved" ? "采纳" : "拒绝"}于{" "}
                    {new Date(item.reviewed_at!).toLocaleString("zh-CN", { dateStyle: "short", timeStyle: "short" })}
                  </p>
                )}
                {item.status === "pending" ? (
                  <div className="flex items-center gap-2 pt-1">
                    <Button size="sm" className="h-7 text-xs bg-emerald-500 hover:bg-emerald-600 text-white"
                      onClick={() => handleFbAction(item.id, "approve")} disabled={!!fbActing}>
                      {fbActing === item.id + "approve"
                        ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                        : <RiCheckLine className="w-3.5 h-3.5 mr-1" />}
                      采纳并写入规则
                    </Button>
                    <Button variant="outline" size="sm" className="h-7 text-xs border-red-300/50 text-red-500 hover:bg-red-500/10"
                      onClick={() => handleFbAction(item.id, "reject")} disabled={!!fbActing}>
                      {fbActing === item.id + "reject"
                        ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                        : <RiCloseLine className="w-3.5 h-3.5 mr-1" />}
                      拒绝
                    </Button>
                    <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground hover:text-red-500 ml-auto"
                      onClick={() => handleFbDelete(item.id)} disabled={!!fbActing}>
                      <RiDeleteBinLine className="w-3.5 h-3.5" />
                    </Button>
                  </div>
                ) : (
                  <div className="flex justify-end">
                    <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground hover:text-red-500"
                      onClick={() => handleFbDelete(item.id)} disabled={!!fbActing}>
                      <RiDeleteBinLine className="w-3.5 h-3.5 mr-1" />删除
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

/* ── FailuresTabInline ──────────────────────────────────────────────────── */
const FAIL_REASON_META: Record<string, { label: string; color: string }> = {
  no_server:    { label: "无服务器",  color: "text-red-600    bg-red-50    dark:bg-red-950/40    border-red-200    dark:border-red-800"    },
  iana_fallback:{ label: "IANA兜底",  color: "text-orange-600 bg-orange-50 dark:bg-orange-950/40 border-orange-200 dark:border-orange-800" },
  timeout:      { label: "超时",      color: "text-yellow-600 bg-yellow-50 dark:bg-yellow-950/40 border-yellow-200 dark:border-yellow-800" },
  rate_limited: { label: "限速",      color: "text-amber-600  bg-amber-50  dark:bg-amber-950/40  border-amber-200  dark:border-amber-800"  },
  parse_error:  { label: "解析失败",  color: "text-blue-600   bg-blue-50   dark:bg-blue-950/40   border-blue-200   dark:border-blue-800"   },
};

const CACHE_FAILURES = "admin:tld-failures";
const TTL_FAILURES   = 2 * 60_000; // 2 min

function FailuresTabInline() {
  const [rows, setRows] = React.useState<TldFailureRow[]>(
    () => getCached<{ rows: TldFailureRow[] }>(CACHE_FAILURES, TTL_FAILURES)?.rows ?? []
  );
  const [loading, setLoading] = React.useState(
    () => !getCached(CACHE_FAILURES, TTL_FAILURES)
  );
  const [search, setSearch] = React.useState("");
  const [resettingTld, setResettingTld] = React.useState<string | null>(null);
  const [clearingAll, setClearingAll] = React.useState(false);
  const [addOpen, setAddOpen] = React.useState(false);
  const [addTld, setAddTld] = React.useState("");
  const [addServer, setAddServer] = React.useState("");
  const [adding, setAdding] = React.useState(false);

  async function load(silent = false) {
    if (!silent) setLoading(true);
    try {
      const r = await fetch("/api/admin/tld-failures");
      const d = await r.json();
      const rows = d.rows ?? [];
      setCached(CACHE_FAILURES, { rows });
      setRows(rows);
    } catch { if (!silent) toast.error("加载失败"); }
    finally { setLoading(false); }
  }
  React.useEffect(() => {
    const hasCached = !!getCached(CACHE_FAILURES, TTL_FAILURES);
    load(hasCached);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function resetTld(tld: string) {
    if (!confirm(`确认重置 .${tld} 的失败记录？`)) return;
    setResettingTld(tld);
    try {
      const r = await fetch("/api/admin/tld-failures", {
        method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tld }),
      });
      if (!r.ok) throw new Error("重置失败");
      toast.success(`.${tld} 记录已清零`); await load();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "操作失败"); }
    finally { setResettingTld(null); }
  }

  async function clearAllFailures() {
    if (!confirm(`确认清零全部 ${rows.length} 条失败记录？此操作不可撤销。`)) return;
    setClearingAll(true);
    try {
      const r = await fetch("/api/admin/tld-failures", {
        method: "DELETE", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ clear_all: true }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error("操作失败");
      toast.success(`已清零 ${d.cleared ?? 0} 条失败记录`); await load();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "操作失败"); }
    finally { setClearingAll(false); }
  }

  async function saveServer() {
    const tld = addTld.trim().toLowerCase().replace(/^\./, "");
    const server = addServer.trim();
    if (!tld || !server) { toast.error("TLD 和服务器地址都是必填项"); return; }
    setAdding(true);
    try {
      const r = await fetch("/api/admin/tld-servers", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tld, server }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.message ?? "添加失败");
      toast.success(d.message ?? "已添加"); setAddOpen(false); await load();
    } catch (e: unknown) { toast.error(e instanceof Error ? e.message : "操作失败"); }
    finally { setAdding(false); }
  }

  const filtered = rows.filter(r => !search || r.tld.includes(search.toLowerCase()));
  const noServerCount = rows.filter(r => r.fail_reason === "no_server" || r.fail_reason === "iana_fallback").length;

  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-sm font-bold flex items-center gap-1.5">
            <RiAlertLine className="w-4 h-4 text-primary" />查询失败记录（简览）
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            记录 WHOIS/RDAP 查询失败的后缀，选择对应后缀一键添加服务器来增强查询能力。完整统计请访问
            <Link href="/admin/tld-failures" className="ml-1 text-primary underline underline-offset-2">失败统计页</Link>。
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {noServerCount > 0 && (
            <span className="text-xs bg-red-50 dark:bg-red-950/40 text-red-600 border border-red-200 dark:border-red-800 rounded-lg px-2 py-1">
              {noServerCount} 个后缀无服务器
            </span>
          )}
          {rows.length > 0 && (
            <Button onClick={clearAllFailures} variant="outline" size="sm" className="h-8 text-xs rounded-xl border-red-200/60 text-red-500 hover:bg-red-50 dark:hover:bg-red-950/30" disabled={clearingAll}>
              {clearingAll ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin mr-1" /> : <RiDeleteBinLine className="w-3.5 h-3.5 mr-1" />}
              清除全部
            </Button>
          )}
          <Button onClick={() => { setAddTld(""); setAddServer(""); setAddOpen(true); }} variant="outline" size="sm" className="h-8 text-xs rounded-xl">
            <RiAddLine className="w-3.5 h-3.5 mr-1" />添加服务器
          </Button>
          <Button onClick={() => load()} variant="outline" size="sm" className="h-8 text-xs rounded-xl" disabled={loading}>
            {loading ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiRefreshLine className="w-3.5 h-3.5" />}
          </Button>
        </div>
      </div>

      <div className="flex gap-2">
        <div className="relative flex-1 max-w-xs">
          <RiSearchLine className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-muted-foreground" />
          <Input value={search} onChange={e => setSearch(e.target.value)}
            placeholder="搜索 TLD…" className="pl-8 h-8 text-xs rounded-xl" />
        </div>
      </div>

      {loading && rows.length === 0 ? (
        <div className="flex items-center justify-center py-16 text-muted-foreground text-sm">
          <RiLoader4Line className="w-5 h-5 animate-spin mr-2" />加载中…
        </div>
      ) : filtered.length === 0 ? (
        <div className="flex flex-col items-center justify-center py-16 text-muted-foreground text-sm gap-2">
          <RiCheckboxCircleLine className="w-8 h-8 opacity-30" />
          <p>{search ? "无匹配结果" : "暂无失败记录，所有后缀查询正常"}</p>
        </div>
      ) : (
        <div className="rounded-2xl border border-border overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="bg-muted/40 text-muted-foreground border-b border-border">
                  <th className="text-left py-2.5 px-3 font-semibold w-24">后缀</th>
                  <th className="text-left py-2.5 px-3 font-semibold w-16">失败次数</th>
                  <th className="text-left py-2.5 px-3 font-semibold w-24">原因</th>
                  <th className="text-left py-2.5 px-3 font-semibold hidden sm:table-cell">最近域名</th>
                  <th className="text-left py-2.5 px-3 font-semibold hidden lg:table-cell">错误详情</th>
                  <th className="text-left py-2.5 px-3 font-semibold w-20 hidden md:table-cell">时间</th>
                  <th className="text-right py-2.5 px-3 font-semibold w-36">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filtered.map(row => {
                  const meta = FAIL_REASON_META[row.fail_reason ?? "no_server"] ?? FAIL_REASON_META.no_server;
                  return (
                    <tr key={row.tld} className="hover:bg-muted/20 transition-colors">
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-1.5">
                          <code className="font-mono font-bold text-foreground">.{row.tld}</code>
                          {row.has_custom_server && (
                            <span className="text-emerald-600" title="已有自定义服务器">
                              <RiCheckboxCircleLine className="w-3.5 h-3.5" />
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={cn(
                          "inline-flex items-center justify-center w-7 h-7 rounded-lg font-bold text-sm",
                          row.fail_count >= 10 ? "bg-red-100 dark:bg-red-950/40 text-red-700"
                            : row.fail_count >= 3 ? "bg-orange-100 dark:bg-orange-950/40 text-orange-700"
                            : "bg-muted text-muted-foreground"
                        )}>
                          {row.fail_count}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <span className={cn("inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-xs border font-medium", meta.color)}>
                          {meta.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 hidden sm:table-cell">
                        <span className="text-muted-foreground font-mono">{row.last_domain ?? "—"}</span>
                      </td>
                      <td className="py-2.5 px-3 hidden lg:table-cell max-w-xs">
                        <span className="text-muted-foreground truncate block" title={row.sample_error ?? ""}>{row.sample_error ?? "—"}</span>
                      </td>
                      <td className="py-2.5 px-3 hidden md:table-cell text-muted-foreground">{fmtRel(row.last_fail_at)}</td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center justify-end gap-1.5">
                          {!row.has_custom_server && (
                            <Button size="sm" onClick={() => { setAddTld(row.tld); setAddServer(""); setAddOpen(true); }}
                              className="h-7 text-xs rounded-lg px-2">
                              <RiAddLine className="w-3 h-3 mr-0.5" />添加服务器
                            </Button>
                          )}
                          <button onClick={() => resetTld(row.tld)} disabled={resettingTld === row.tld}
                            title="重置计数" className="p-1.5 rounded-lg hover:bg-muted text-muted-foreground hover:text-foreground transition-colors">
                            {resettingTld === row.tld
                              ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                              : <RiDeleteBinLine className="w-3.5 h-3.5" />}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="text-sm">为 .{addTld} 添加 WHOIS 服务器</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-1">
            <div className="space-y-1.5">
              <Label className="text-xs">后缀</Label>
              <Input value={addTld} onChange={e => setAddTld(e.target.value.replace(/^\./, ""))}
                placeholder="com" className="h-8 text-xs rounded-xl font-mono" />
            </div>
            <div className="space-y-1.5">
              <Label className="text-xs">WHOIS 服务器主机名</Label>
              <Input value={addServer} onChange={e => setAddServer(e.target.value)}
                placeholder="whois.example.com" className="h-8 text-xs rounded-xl font-mono" />
              <p className="text-xs text-muted-foreground">仅填写主机名（如 whois.nic.xxx），高级 JSON 格式请在服务器管理页配置</p>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)} className="h-8 text-xs rounded-xl">
              <RiCloseLine className="w-3.5 h-3.5 mr-1" />取消
            </Button>
            <Button onClick={saveServer} disabled={adding} className="h-8 text-xs rounded-xl">
              {adding ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin mr-1" /> : <RiSaveLine className="w-3.5 h-3.5 mr-1" />}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/* ═══════════════════════════════════════════════════════════════════════════
   Page
══════════════════════════════════════════════════════════════════════════════ */
const TLD_TABS = [
  { href: "/admin/domains",    label: "TLD 管理" },
  { href: "/admin/tld-rules", label: "TLD 规则" },
];

type WorkspaceProps = { embedded?: boolean; initialTab?: Tab; workspaceTabs?: Tab[] };

const WORKSPACE_TABS: { id: Tab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "cc", label: "国别域名 (ccTLD)", icon: RiMapPin2Line },
  { id: "gtld", label: "通用顶级域 (gTLD)", icon: RiGlobalLine },
  { id: "compare", label: "对比分析", icon: RiBarChartLine },
  { id: "failures", label: "失败记录", icon: RiAlertLine },
  { id: "lifecycle", label: "生命周期设置", icon: RiSettings3Line },
];

export function TldRulesWorkspace({ embedded = false, initialTab = "cc", workspaceTabs }: WorkspaceProps = {}) {
  const router = useRouter();
  const innerParam = router.query.inner as string | undefined;
  const [tab, setTab] = React.useState<Tab>(initialTab);

  React.useEffect(() => {
    if (embedded || workspaceTabs) return;
    if (innerParam === "failures") setTab("failures");
    else if (innerParam === "lifecycle") setTab("lifecycle");
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [innerParam, embedded, workspaceTabs]);

  const visibleTabs = workspaceTabs && workspaceTabs.length > 0
    ? WORKSPACE_TABS.filter(t => workspaceTabs.includes(t.id))
    : WORKSPACE_TABS;
  const hideTabBar = embedded && visibleTabs.length <= 1;
  const isCrawlView = visibleTabs.some(t => t.id === "cc" || t.id === "gtld");

  const [rules, setRules] = React.useState<TldRule[]>(
    () => getCached<{ rules: TldRule[]; stats: ScrapeStats | null }>(CACHE_RULES, TTL_RULES)?.rules ?? []
  );
  const [scrapeStats, setScrapeStats] = React.useState<ScrapeStats | null>(
    () => getCached<{ rules: TldRule[]; stats: ScrapeStats | null }>(CACHE_RULES, TTL_RULES)?.stats ?? null
  );
  const [loading, setLoading] = React.useState(
    () => !getCached(CACHE_RULES, TTL_RULES) // show spinner only on cache miss
  );
  const [search, setSearch] = React.useState("");
  const [rulePage, setRulePage] = React.useState(1);
  const [rulePerPage, setRulePerPage] = React.useState(50);
  const [showAllAttention, setShowAllAttention] = React.useState(false);
  const [rescanSelected, setRescanSelected] = React.useState<Set<string>>(new Set());
  const [rescanning, setRescanning] = React.useState(false);
  const [rescanResult, setRescanResult] = React.useState<{ tld: string; ok: boolean; scrape_status?: string; error: string | null }[] | null>(null);
  const [scraping, setScraping] = React.useState(false);
  const [deleting, setDeleting] = React.useState<string | null>(null);
  const [form, setForm] = React.useState({ tld: "", source_url: "", force: false });
  const [lastResult, setLastResult] = React.useState<any>(null);

  // Inline edit state
  const [editingTld, setEditingTld] = React.useState<string | null>(null);
  const [editForm, setEditForm] = React.useState<EditForm>({
    grace_period_days: "", redemption_period_days: "", pending_delete_days: "",
    drop_hour: "", drop_minute: "", drop_second: "", drop_timezone: "", pre_expiry_days: "", source_url: "",
  });
  const [saving, setSaving] = React.useState(false);

  // AI model state
  const [aiModels, setAiModels] = React.useState<AiModelInfo[]>(
    () => getCached<{ providers: AiModelInfo[] }>(CACHE_MODELS, TTL_MODELS)?.providers ?? []
  );
  const [selectedModel, setSelectedModel] = React.useState<string>(""); // "" = auto (priority order)
  const [batchModel, setBatchModel] = React.useState<string>("");

  // ── Batch: React re-renders whenever the singleton notifies ──────────────
  const [, _batchTick] = React.useReducer(x => x + 1, 0);
  React.useEffect(() => BatchRunner.subscribe(_batchTick), []);
  const batch = BatchRunner.getState();

  // IANA gTLD list (dynamically fetched, 1000+)
  const [ianaGtlds, setIanaGtlds] = React.useState<{ tld: string }[]>(
    () => getCached<{ tlds: { tld: string }[]; fetched_at: string | null }>(CACHE_IANA, TTL_IANA)?.tlds ?? []
  );
  const [ianaLoading, setIanaLoading] = React.useState(false);
  const [ianaFetchedAt, setIanaFetchedAt] = React.useState<string | null>(
    () => getCached<{ tlds: { tld: string }[]; fetched_at: string | null }>(CACHE_IANA, TTL_IANA)?.fetched_at ?? null
  );

  // Compare state
  const [compareData, setCompareData] = React.useState<CompareData | null>(null);
  const [compareLoading, setCompareLoading] = React.useState(false);
  const [compareSearch, setCompareSearch] = React.useState("");
  const [showOnlyConflicts, setShowOnlyConflicts] = React.useState(false);
  const [showOnlyScraped, setShowOnlyScraped] = React.useState(false);
  const [showOnlyDefaults, setShowOnlyDefaults] = React.useState(false);

  async function load(silent = false) {
    if (!silent) setLoading(true);
    try {
      const res = await fetch("/api/admin/tld-rules");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "加载失败");
      const rules = data.rules ?? [];
      const stats = data.stats ?? null;
      setCached(CACHE_RULES, { rules, stats });
      setRules(rules);
      if (stats) setScrapeStats(stats);
    } catch (e: unknown) {
      if (!silent) toast.error(e instanceof Error ? e.message : "加载失败");
    } finally {
      setLoading(false);
    }
  }

  async function loadCompare() {
    setCompareLoading(true);
    try {
      const res = await fetch("/api/admin/tld-lifecycle-compare");
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "加载失败");
      setCompareData(data);
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "对比数据加载失败");
    } finally {
      setCompareLoading(false);
    }
  }

  // On mount: instant cache hit → silent background refresh; cache miss → full load
  React.useEffect(() => {
    const hasCachedRules = !!getCached(CACHE_RULES, TTL_RULES);
    load(hasCachedRules /* silent if cache hit */);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  React.useEffect(() => { if (tab === "compare" && !compareData) loadCompare(); }, [tab]);

  // Load AI model list on mount (always refresh, but show cached instantly)
  React.useEffect(() => {
    fetch("/api/admin/ai-models")
      .then(r => r.json())
      .then(d => { if (d.providers) { setCached(CACHE_MODELS, { providers: d.providers }); setAiModels(d.providers); } })
      .catch(() => {});
  }, []);

  // Load full IANA gTLD list when gtld tab opens (1000+, cached 30 min)
  React.useEffect(() => {
    if (tab !== "gtld") return;
    const hasCached = !!getCached(CACHE_IANA, TTL_IANA);
    if (hasCached) {
      // Already initialized from cache; silent background refresh
      fetch("/api/admin/tld-list")
        .then(r => r.json())
        .then(d => {
          if (d.tlds) {
            const tlds = (d.tlds as string[]).map(t => ({ tld: t }));
            const fetched_at = d.fetched_at ?? null;
            setCached(CACHE_IANA, { tlds, fetched_at });
            setIanaGtlds(tlds);
            setIanaFetchedAt(fetched_at);
          }
        })
        .catch(() => {});
      return;
    }
    setIanaLoading(true);
    fetch("/api/admin/tld-list")
      .then(r => r.json())
      .then(d => {
        if (d.tlds) {
          const tlds = (d.tlds as string[]).map(t => ({ tld: t }));
          const fetched_at = d.fetched_at ?? null;
          setCached(CACHE_IANA, { tlds, fetched_at });
          setIanaGtlds(tlds);
          setIanaFetchedAt(fetched_at);
        } else {
          throw new Error(d.error || "加载失败");
        }
      })
      .catch(e => toast.error(`IANA 列表加载失败: ${e.message}`))
      .finally(() => setIanaLoading(false));
  }, [tab]);

  // ── Sync DB state → batch grid on load / tab change ─────────────────────
  // The singleton guards itself: if a batch is running, initFromDb is a no-op.
  React.useEffect(() => {
    const list = tab === "cc" ? CC_TLDS : (ianaGtlds.length > 0 ? ianaGtlds : G_TLDS);
    BatchRunner.initFromDb(list, rules);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rules, tab, ianaGtlds]);

  // Export helpers
  function exportAs(format: "json" | "csv") {
    const link = document.createElement("a");
    link.href = `/api/admin/tld-rules?format=${format}`;
    link.download = "";
    link.click();
  }

  async function handleScrape(e: React.FormEvent) {
    e.preventDefault();
    const tld = form.tld.toLowerCase().replace(/^\./, "").trim();
    if (!tld) { toast.error("请填写 TLD"); return; }
    setScraping(true);
    setLastResult(null);
    try {
      const res = await fetch("/api/admin/tld-rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tld, source_url: form.source_url.trim() || undefined, force: form.force, model: selectedModel || undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "抓取失败");
      if (data.skipped) {
        if (data.reason === "manually_edited") {
          toast.info(`.${tld} 已被手动修改，自动爬取已跳过。勾选"强制重爬"可覆盖并重新抓取。`);
        } else {
          toast.info(`.${tld} 数据仍有效（有效至 ${data.fresh_until?.slice(0,10) ?? "—"}），跳过重爬。勾选"强制重爬"可覆盖。`);
        }
        setLastResult(data);
      } else {
        setLastResult(data);
        toast.success(`.${tld} 规则提取成功！`);
      }
      setForm({ tld: "", source_url: "", force: false });
      load();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : "抓取失败";
      toast.error(msg);
      setLastResult({ error: msg });
    } finally {
      setScraping(false);
    }
  }

  async function handleDelete(tld: string) {
    if (!confirm(`确定删除 .${tld} 的规则吗？`)) return;
    setDeleting(tld);
    try {
      const res = await fetch("/api/admin/tld-rules", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tld }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "删除失败");
      toast.success(`已删除 .${tld}`);
      load();
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "删除失败");
    } finally {
      setDeleting(null);
    }
  }

  // ── Inline edit ───────────────────────────────────────────────────────────
  function startEdit(r: TldRule) {
    setEditingTld(r.tld);
    setEditForm({
      grace_period_days: String(r.grace_period_days),
      redemption_period_days: String(r.redemption_period_days),
      pending_delete_days: String(r.pending_delete_days),
      drop_hour: r.drop_hour !== null ? String(r.drop_hour) : "",
      drop_minute: r.drop_minute !== null ? String(r.drop_minute) : "",
      drop_second: r.drop_second !== null ? String(r.drop_second) : "",
      drop_timezone: r.drop_timezone ?? "",
      pre_expiry_days: r.pre_expiry_days !== null ? String(r.pre_expiry_days) : "",
      source_url: r.source_url ?? "",
    });
  }

  async function handleSaveEdit(tld: string) {
    setSaving(true);
    try {
      const body: Record<string, unknown> = {
        tld,
        grace_period_days: parseInt(editForm.grace_period_days) || 0,
        redemption_period_days: parseInt(editForm.redemption_period_days) || 0,
        pending_delete_days: parseInt(editForm.pending_delete_days) || 0,
        drop_hour: editForm.drop_hour !== "" ? parseInt(editForm.drop_hour) : null,
        drop_minute: editForm.drop_minute !== "" ? parseInt(editForm.drop_minute) : null,
        drop_second: editForm.drop_second !== "" ? parseInt(editForm.drop_second) : null,
        drop_timezone: editForm.drop_timezone || null,
        pre_expiry_days: editForm.pre_expiry_days !== "" ? parseInt(editForm.pre_expiry_days) : null,
        source_url: editForm.source_url || null,
      };
      const res = await fetch("/api/admin/tld-rules", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "保存失败");
      toast.success(`.${tld} 已手动修改保存（后续爬取将跳过此记录）`);
      setEditingTld(null);
      load();
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "保存失败");
    } finally {
      setSaving(false);
    }
  }

  // ── Batch scrape ──────────────────────────────────────────────────────────
  // A TLD is "already done" only if scrape_status='ok' (real data) or manually_edited
  function isTldDone(tld: string): boolean {
    const rule = rules.find(r => r.tld === tld);
    if (!rule) return false;
    if (rule.manually_edited) return true;
    return rule.scrape_status === "ok";
  }

  // Purge all failed/no_data/warn_defaults records
  const [purging, setPurging] = React.useState(false);

  // Bulk re-scrape selected TLDs (R13 AC2/AC3): reset each non-manual rule to
  // pending, then scrape one by one — individual failures don't stop the rest.
  async function handleRescanMany() {
    const tlds = Array.from(rescanSelected);
    if (tlds.length === 0) return;
    if (!confirm(`确定批量重抓 ${tlds.length} 个 TLD？\n已成功的数据将重置后重新抓取（手动录入的除外），单个失败不影响其余继续。`)) return;
    setRescanning(true);
    setRescanResult(null);
    try {
      const res = await fetch("/api/admin/tld-rules", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "rescan-many", tlds }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "批量重抓失败");
      setRescanResult(data.results ?? []);
      const failed = (data.results ?? []).filter((r: any) => !r.ok).length;
      toast.success(failed === 0
        ? `批量重抓完成：${data.processed ?? 0} 个全部成功`
        : `批量重抓完成：${data.processed ?? 0} 个，其中 ${failed} 个失败`);
      setRescanSelected(new Set());
      load();
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "批量重抓失败");
    } finally {
      setRescanning(false);
    }
  }

  function toggleRescanSelect(tld: string) {
    setRescanSelected(prev => {
      const next = new Set(prev);
      if (next.has(tld)) next.delete(tld);
      else next.add(tld);
      return next;
    });
  }

  async function purgeFailed() {
    const batchWasRunning = BatchRunner.getState().status === "running";
    const msg = batchWasRunning
      ? "批量爬取正在运行！删除后爬取器会立即重新写入这些记录。\n\n确定要强制停止爬取，并重置全部「失败 / 无数据 / 仅默认值」记录吗？（手动录入的记录不受影响）"
      : "确定要重置全部「失败 / 无数据 / 仅默认值」记录吗？（手动录入的记录不受影响）\n\n这些记录将从数据库删除，下次批量抓取时会重新爬取。";
    if (!confirm(msg)) return;
    if (batchWasRunning) {
      BatchRunner.stop();
      toast.info("批量爬取已停止");
    }
    setPurging(true);
    try {
      const res = await fetch("/api/admin/tld-rules", {
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "purge_failed" }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "清除失败");
      toast.success(`已重置 ${data.deleted ?? 0} 条问题记录（失败 / 无数据 / 仅默认值）`);
      // Push changes to GitHub
      try {
        await fetch("/api/admin/git-force-push", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "push", message: "chore: purge failed TLD scrape records" }),
        });
      } catch {}
      load();
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "清除失败");
    } finally {
      setPurging(false);
    }
  }

  // Single TLD retry scrape (for failed/warn records)
  const [retrying, setRetrying] = React.useState<string | null>(null);
  async function handleRetry(tld: string) {
    setRetrying(tld);
    try {
      const res = await fetch("/api/admin/tld-rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tld, force: true, model: selectedModel || undefined }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "重新抓取失败");
      if (data.scrape_status === "ok") {
        toast.success(`.${tld} 重新抓取成功！宽限${data.grace_period_days}d 赎回${data.redemption_period_days}d 待删${data.pending_delete_days}d`);
      } else {
        toast.warning(`.${tld} 抓取完成但仅获得默认值，AI未找到具体政策数据`);
      }
      load();
    } catch (e: unknown) {
      toast.error(e instanceof Error ? e.message : "重新抓取失败");
    } finally {
      setRetrying(null);
    }
  }

  // startBatch / stopBatch / runLoop → now in BatchRunner singleton

  const filtered = React.useMemo(() => {
    const q = search.toLowerCase().trim();
    let rows = q ? rules.filter(r => r.tld.includes(q)) : rules;
    if (showOnlyDefaults) rows = rows.filter(r =>
      !r.manually_edited && r.grace_period_days === 30 && r.redemption_period_days === 30 && r.pending_delete_days === 5
    );
    return rows;
  }, [rules, search, showOnlyDefaults]);

  const filteredCount = filtered.length;
  const ruleTotalPages = Math.max(1, Math.ceil(filteredCount / rulePerPage));
  const currentPage = Math.min(rulePage, ruleTotalPages);
  const paginatedRows = React.useMemo(() => {
    const start = (currentPage - 1) * rulePerPage;
    return filtered.slice(start, start + rulePerPage);
  }, [filtered, currentPage, rulePerPage]);

  const attentionList = React.useMemo(() =>
    rules.filter(r => !r.manually_edited && !r.covered_by_override &&
      (r.scrape_status === "failed" || r.scrape_status === "warn_defaults" || r.scrape_status === "no_data")),
  [rules]);
  const ATTENTION_INITIAL = 8;
  const attentionVisible = showAllAttention ? attentionList : attentionList.slice(0, ATTENTION_INITIAL);

  const filteredCompare = React.useMemo(() => {
    if (!compareData) return [];
    let rows = compareData.rows;
    if (showOnlyConflicts) rows = rows.filter(r => r.hasConflict);
    if (showOnlyScraped) rows = rows.filter(r => r.db_grace !== null);
    const q = compareSearch.toLowerCase().trim();
    if (q) rows = rows.filter(r => r.tld.includes(q));
    return rows;
  }, [compareData, showOnlyConflicts, showOnlyScraped, compareSearch]);

  /**
   * Unified status badge — ONE clear label per TLD row.
   * Replaces the confusing combination of sourceBadge + confidenceBadge.
   *
   * Priority order (most specific → least specific):
   *   手动录入 > 官方数据 > AI确认 > 估算值 > 仅默认值 > 抓取失败 > 无数据 > 待抓取
   */
  function statusBadge(r: TldRule) {
    const tooltip = [
      r.model_used    ? `模型: ${r.model_used}`        : "",
      r.fetch_strategy? `策略: ${r.fetch_strategy}`    : "",
      r.scrape_attempts > 1 ? `尝试 ${r.scrape_attempts} 次` : "",
      r.scraped_at    ? `抓取: ${r.scraped_at.slice(0, 10)}` : "",
    ].filter(Boolean).join(" · ");

    if (r.manually_edited)
      return <span title="管理员手动录入，已锁定保护" className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-amber-100 text-amber-700 dark:bg-amber-900/30 dark:text-amber-400 font-medium"><RiLockLine className="w-2.5 h-2.5" />手动录入</span>;

    if (r.scrape_status === "ok") {
      if (r.confidence === "high")
        return <span title={`官方数据（置信度最高）· ${tooltip}`} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-green-100 text-green-700 dark:bg-green-900/30 dark:text-green-400 font-medium"><RiCheckboxCircleLine className="w-2.5 h-2.5" />官方数据</span>;
      if (r.confidence === "ai")
        return <span title={`AI 解析确认· ${tooltip}`} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-teal-100 text-teal-700 dark:bg-teal-900/30 dark:text-teal-400 font-medium"><RiRobot2Line className="w-2.5 h-2.5" />AI确认</span>;
      // confidence === "est": AI scraped but data is estimated
      return <span title={`AI估算值，非注册局官方政策· ${tooltip}`} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-gray-100 text-gray-600 dark:bg-gray-800 dark:text-gray-400 font-medium"><RiBarChartLine className="w-2.5 h-2.5" />估算值</span>;
    }

    if (r.scrape_status === "warn_defaults")
      return <span title={r.ai_reasoning ?? "AI未找到注册局具体政策，使用行业默认值 30/30/5d"} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400 font-medium"><RiErrorWarningLine className="w-2.5 h-2.5" />仅默认值</span>;

    if (r.scrape_status === "failed")
      return <span title={r.failure_reason ?? "抓取失败"} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400 font-medium"><RiErrorWarningLine className="w-2.5 h-2.5" />抓取失败</span>;

    if (r.scrape_status === "no_data")
      return <span title={r.failure_reason ?? "已穷尽重试，无有效数据"} className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-rose-100 text-rose-700 dark:bg-rose-900/30 dark:text-rose-400 font-medium"><RiErrorWarningLine className="w-2.5 h-2.5" />无数据</span>;

    // pending / unknown
    return <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-full bg-muted text-muted-foreground font-medium"><RiTimeLine className="w-2.5 h-2.5" />待抓取</span>;
  }

  function formatDropTime(r: TldRule | CompareRow, prefix: "db_" | "" = "") {
    const h = prefix === "db_" ? (r as CompareRow).db_dropHour : (r as TldRule).drop_hour;
    const m = prefix === "db_" ? null : (r as TldRule).drop_minute;
    const tz = prefix === "db_" ? (r as CompareRow).db_dropTimezone : (r as TldRule).drop_timezone;
    if (h === null || h === undefined) return null;
    return `${String(h).padStart(2,"0")}:${String(m??0).padStart(2,"0")} ${tz ?? "UTC"}`;
  }

  // ── Batch summary helpers (derived from singleton state) ─────────────────
  const batchDone    = batch.items.filter(i => i.status === "ok").length;
  const batchErr     = batch.items.filter(i => i.status === "error").length;
  const batchSkip    = batch.items.filter(i => i.status === "skipped").length;
  const batchPending = batch.items.filter(i => i.status === "pending").length;
  // Progress % = processed items (ok + error + skipped) out of total
  const batchPct = batch.items.length
    ? Math.round(((batchDone + batchErr + batchSkip) / batch.items.length) * 100)
    : 0;

  function BatchPanel({ list, label }: { list: { tld: string; source_url?: string }[]; label: string }) {
    const isActive  = batch.status === "running";
    const isDone    = batch.status === "done";
    const isStopped = batch.status === "stopped";
    const processed = batch.items.filter(i => i.status === "ok" || i.status === "error").length;
    const autoStopRate = processed > 0 ? Math.round(batchErr / processed * 100) : 0;
    const wasAutoStopped = isStopped && processed >= 20 && autoStopRate > 85;

    return (
      <div className="border rounded-xl p-5 space-y-4 bg-card">
        {/* ── Header ── */}
        <div className="flex items-center justify-between flex-wrap gap-2">
          <h2 className="font-medium flex items-center gap-2 flex-wrap">
            <RiPlayCircleLine className="w-4 h-4 text-violet-500" />
            {label}
            <span className="text-xs text-muted-foreground font-normal">
              — 已成功(ok)的自动跳过，失败/默认值记录自动重试，关闭页面即停止
            </span>
          </h2>
          <div className="flex items-center gap-2 flex-wrap">
            {aiModels.filter(m => m.configured).length > 0 && !isActive && (
              <select
                value={batchModel}
                onChange={e => setBatchModel(e.target.value)}
                className="h-7 rounded border text-xs px-2 bg-background"
              >
                <option value="">AI 自动选择（按优先级）</option>
                {aiModels.filter(m => m.configured).map(m => (
                  <option key={m.id} value={m.id}>{m.name}</option>
                ))}
              </select>
            )}
            {isActive ? (
              <Button variant="outline" size="sm"
                onClick={() => { BatchRunner.stop(); toast.info("已停止批量抓取"); }}
                className="gap-1.5 text-red-600 border-red-300 hover:bg-red-50 dark:hover:bg-red-950/30">
                <RiStopCircleLine className="w-4 h-4" />停止
              </Button>
            ) : (
              <Button variant="outline" size="sm"
                onClick={() => {
                  const pending = list.filter(t => {
                    const r = rules.find(x => x.tld === t.tld);
                    return !r?.manually_edited && r?.scrape_status !== "ok";
                  });
                  if (pending.length === 0) { toast.info(`所有 ${list.length} 个 TLD 已成功抓取`); return; }
                  toast.info(`跳过 ${list.length - pending.length} 个已成功 TLD，准备抓取 ${pending.length} 个`);
                  BatchRunner.start(list, rules, batchModel || undefined);
                }}
                className="gap-1.5">
                <RiPlayCircleLine className="w-4 h-4" />
                {isDone ? "重新批量" : "开始批量抓取"}
              </Button>
            )}
          </div>
        </div>

        {/* ── Auto-stop warning ── */}
        {wasAutoStopped && (
          <div className="flex items-start gap-2 rounded-xl bg-amber-50 dark:bg-amber-950/30 border border-amber-200/60 dark:border-amber-800/40 px-4 py-3">
            <RiErrorWarningLine className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
            <div className="text-xs text-amber-700 dark:text-amber-400">
              <strong>已自动停止：</strong>失败率过高（{autoStopRate}%，已处理 {processed} 个），批量抓取已暂停以防止刷爆请求。
              可检查 API 密钥、模型配置或稍后重试。
            </div>
          </div>
        )}

        {/* ── Progress bar (running or done) ── */}
        {(isActive || isDone || isStopped) && batch.items.length > 0 && (
          <div className="space-y-1">
            <div className="flex justify-between text-xs text-muted-foreground">
              <span>
                {isActive
                  ? `正在处理 .${batch.items[batch.idx]?.tld ?? "…"} (${batch.idx + 1} / ${batch.items.length})`
                  : isStopped
                  ? `已停止 — 完成 ${batchDone} · 失败 ${batchErr} · 跳过 ${batchSkip}`
                  : `本次完成 ${batchDone} · 失败 ${batchErr} · 跳过 ${batchSkip}`}
              </span>
              <span>{batchPct}%</span>
            </div>
            <div className="w-full h-1.5 rounded-full bg-muted overflow-hidden">
              <div className={cn("h-full transition-all duration-300", isStopped ? "bg-amber-500" : "bg-violet-500")} style={{ width: `${batchPct}%` }} />
            </div>
          </div>
        )}

        {/* ── DB-status summary row (idle only) ── */}
        {!isActive && !isDone && batch.items.length > 0 && (
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-green-500 shrink-0" />已确认 <strong className="text-foreground">{batchDone}</strong>
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-red-400 shrink-0" />失败/默认 <strong className="text-foreground">{batchErr}</strong>
            </span>
            <span className="inline-flex items-center gap-1">
              <span className="w-2 h-2 rounded-full bg-muted-foreground/40 shrink-0" />待抓取 <strong className="text-foreground">{batchPending}</strong>
            </span>
            {batchSkip > 0 && (
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-yellow-400 shrink-0" />手动保护 <strong className="text-foreground">{batchSkip}</strong>
              </span>
            )}
          </div>
        )}

        {/* ── TLD grid — always visible, populated from DB on load ── */}
        {batch.items.length > 0 ? (
          <div className="max-h-64 overflow-y-auto grid grid-cols-3 sm:grid-cols-6 gap-1">
            {batch.items.map((it, i) => {
              const isCurrent = isActive && i === batch.idx && it.status === "pending";
              return (
                <div key={it.tld} title={it.msg ?? it.tld} className={cn(
                  "text-xs px-2 py-1 rounded flex items-center gap-1 truncate",
                  it.status === "ok"      && "bg-green-100  text-green-700  dark:bg-green-900/30  dark:text-green-400",
                  it.status === "error"   && "bg-red-100    text-red-700    dark:bg-red-900/30    dark:text-red-400",
                  it.status === "skipped" && "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/20 dark:text-yellow-500",
                  isCurrent               && "bg-violet-100 text-violet-700 dark:bg-violet-900/30 dark:text-violet-300",
                  it.status === "pending" && !isCurrent && "bg-muted text-muted-foreground",
                )}>
                  {isCurrent
                    ? <RiLoader4Line className="w-3 h-3 animate-spin shrink-0" />
                    : it.status === "ok"    ? <RiCheckboxCircleLine className="w-3 h-3 shrink-0" />
                    : it.status === "error" ? <RiErrorWarningLine   className="w-3 h-3 shrink-0" />
                    : null}
                  .{it.tld}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            数据库状态加载中…已确认(ok)的 TLD 将自动跳过，失败/默认值的记录自动重试，每次成功抓取实时写入数据库。
          </p>
        )}
      </div>
    );
  }

  const mainContent = (
    <>
      <div className="space-y-6 max-w-6xl">

        {!embedded && (
          <>
            <PageTabs tabs={TLD_TABS} />
            <div>
              <h1 className="text-xl font-semibold">TLD 生命周期规则 — AI 自动抓取</h1>
              <p className="text-sm text-muted-foreground mt-1">
                爬取注册局页面，多模型 AI（GLM/Groq/Gemini/DeepSeek 自动回退）提取宽限期、赎回期、精确掉落时间和时区，IANA 页面自动发现注册局生命周期子页。
              </p>
            </div>
          </>
        )}

        {/* ── AI 抓取进度总览 (crawl view only) ─────────────────────────── */}
        {isCrawlView && scrapeStats && (() => {
          const iana = scrapeStats.ianaTotal ?? 1285;
          const inDb = scrapeStats.total;
          const notYet = Math.max(0, iana - inDb);
          const pct = Math.round((inDb / iana) * 100);
          const okPct = Math.round((scrapeStats.ok / iana) * 100);
          const warnPct = Math.round((scrapeStats.warn_defaults / iana) * 100);
          const failPct = Math.round(((scrapeStats.failed + scrapeStats.no_data) / iana) * 100);
          const pendPct = Math.round((scrapeStats.pending / iana) * 100);
          const notYetPct = Math.round((notYet / iana) * 100);
          return (
            <div className="border rounded-xl bg-card overflow-hidden">
              {/* Header row */}
              <div className="flex items-center justify-between px-5 py-3 border-b bg-muted/30 gap-2 flex-wrap">
                <div className="flex items-center gap-2 min-w-0">
                  <RiRobot2Line className={cn("w-4 h-4 shrink-0", batch.status === "running" ? "text-violet-500 animate-pulse" : "text-violet-500")} />
                  <span className="font-medium text-sm">AI 批量抓取进度</span>
                  <span className="text-xs text-muted-foreground hidden sm:inline">
                    {batch.status === "running"
                      ? `— 正在爬取 (${batch.items.filter(i=>i.status==="ok").length+batch.items.filter(i=>i.status==="error").length+batch.items.filter(i=>i.status==="skipped").length}/${batch.items.length})`
                      : batch.status === "done" ? "— 已完成"
                      : batch.status === "stopped" ? "— 已停止"
                      : "— 向下滚动可启动批量抓取"}
                  </span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className="text-xs font-mono font-bold text-muted-foreground">{inDb} / {iana} 个</span>
                  {batch.status === "running" ? (
                    <button
                      onClick={() => { BatchRunner.stop(); toast.info("已停止批量抓取"); }}
                      className="flex items-center gap-1.5 h-7 px-3 rounded-lg bg-red-500 hover:bg-red-600 active:bg-red-700 text-white text-xs font-semibold transition-colors shadow-sm"
                    >
                      <RiStopCircleLine className="w-3.5 h-3.5" />停止爬取
                    </button>
                  ) : batch.status === "stopped" ? (
                    <span className="inline-flex items-center gap-1 text-[11px] px-2.5 py-1 rounded-lg bg-amber-100 dark:bg-amber-950/30 text-amber-700 dark:text-amber-400 font-medium">
                      <RiStopCircleLine className="w-3 h-3" />已停止
                    </span>
                  ) : batch.status === "done" ? (
                    <span className="inline-flex items-center gap-1 text-[11px] px-2.5 py-1 rounded-lg bg-green-100 dark:bg-green-950/30 text-green-700 dark:text-green-400 font-medium">
                      <RiCheckboxCircleLine className="w-3 h-3" />已完成
                    </span>
                  ) : null}
                </div>
              </div>

              <div className="px-5 py-4 space-y-3">
                {/* Segmented progress bar */}
                <div>
                  <div className="flex items-center justify-between text-xs text-muted-foreground mb-1.5">
                    <span>IANA 根区 {iana} 个 TLD（不含 IDN）</span>
                    <span className="font-semibold">{pct}% 已进入数据库</span>
                  </div>
                  <div className="w-full h-3 rounded-full bg-muted overflow-hidden flex">
                    <div title={`✅ 已确认 ${scrapeStats.ok}`} style={{width:`${okPct}%`}} className="h-full bg-green-500 transition-all" />
                    <div title={`⚠️ 仅默认值 ${scrapeStats.warn_defaults}`} style={{width:`${warnPct}%`}} className="h-full bg-orange-400 transition-all" />
                    <div title={`❌/🚫 失败 ${scrapeStats.failed + scrapeStats.no_data}`} style={{width:`${failPct}%`}} className="h-full bg-red-400 transition-all" />
                    <div title={`⏳ 待处理 ${scrapeStats.pending}`} style={{width:`${pendPct}%`}} className="h-full bg-blue-300 transition-all" />
                    <div title={`— 尚未入库 ${notYet}`} style={{width:`${notYetPct}%`}} className="h-full bg-muted-foreground/20 transition-all" />
                  </div>
                  {/* Legend */}
                  <div className="flex flex-wrap gap-x-4 gap-y-1 mt-2">
                    {[
                      { dot: "bg-green-500",          label: "已确认",  val: scrapeStats.ok,              desc: "实际数据，可信" },
                      { dot: "bg-orange-400",         label: "仅默认值", val: scrapeStats.warn_defaults,   desc: "30/30/5 行业默认，AI未找到具体数据" },
                      { dot: "bg-red-400",            label: "失败/无数据", val: scrapeStats.failed + scrapeStats.no_data, desc: "网络错误或多次重试失败" },
                      { dot: "bg-blue-300",           label: "待处理",  val: scrapeStats.pending,         desc: "已入库，等待重新抓取" },
                      { dot: "bg-muted-foreground/30",label: "未入库",  val: notYet,                      desc: "尚未被批量爬取器处理" },
                    ].map(({ dot, label, val, desc }) => (
                      <span key={label} className="inline-flex items-center gap-1.5 text-xs text-muted-foreground" title={desc}>
                        <span className={cn("w-2 h-2 rounded-full shrink-0", dot)} />
                        {label} <strong className="text-foreground">{val}</strong>
                      </span>
                    ))}
                    {scrapeStats.manually_edited > 0 && (
                      <span className="inline-flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400" title="管理员手动录入，受保护不被覆盖">
                        <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
                        手动录入 <strong>{scrapeStats.manually_edited}</strong>
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          );
        })()}

        {/* ── Failed / Warn / No-data records panel (crawl view only) ────── */}
        {isCrawlView && !loading && attentionList.length > 0 && (
          <div className="border rounded-xl overflow-hidden bg-card">
            <div className="flex items-center gap-3 px-4 py-3 border-b bg-red-50/50 dark:bg-red-950/10">
              <RiErrorWarningLine className="w-4 h-4 text-red-500" />
              <span className="font-medium text-sm text-red-700 dark:text-red-400">
                需要关注的记录
              </span>
              <span className="text-xs text-muted-foreground">
                — 失败、默认值或已穷尽重试的 TLD（已在生命周期规则库中手动覆盖的除外），建议手动录入或重置后再次抓取
              </span>
              <div className="flex-1" />
              <Button
                variant="outline" size="sm"
                className="h-7 gap-1 text-xs border-violet-300 text-violet-700 hover:bg-violet-50 dark:border-violet-800 dark:text-violet-400"
                disabled={rescanning || rescanSelected.size === 0}
                title="将选中的问题记录重置为待抓取并逐个重新抓取"
                onClick={handleRescanMany}
              >
                {rescanning ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiRefreshLine className="w-3.5 h-3.5" />}
                批量重抓{rescanSelected.size > 0 ? ` (${rescanSelected.size})` : ""}
              </Button>
              <button
                onClick={purgeFailed}
                disabled={purging}
                title="重置全部失败/无数据/仅默认值记录（手动录入不受影响），并推送 GitHub"
                className="flex items-center gap-1.5 h-7 px-3 rounded-lg border border-red-300 dark:border-red-700 bg-red-50 dark:bg-red-950/30 text-red-600 dark:text-red-400 hover:bg-red-100 dark:hover:bg-red-950/50 text-[11px] font-semibold disabled:opacity-50 transition-colors"
              >
                {purging ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiDeleteBinLine className="w-3.5 h-3.5" />}
                重置问题记录
              </button>
            </div>
            <div className="divide-y divide-border">
              {rescanResult && (
                <div className="px-4 py-2 bg-violet-50/60 dark:bg-violet-950/20 text-xs text-violet-700 dark:text-violet-300">
                  批量重抓结果：{rescanResult.filter(r => r.ok).length} 成功 / {rescanResult.filter(r => !r.ok).length} 失败
                  {rescanResult.filter(r => !r.ok).slice(0, 3).map(r => (
                    <span key={r.tld} className="ml-2 font-mono">.{r.tld}: {r.error}</span>
                  ))}
                </div>
              )}
              {attentionVisible.map(r => (
                  <div key={r.tld} className={cn(
                    "flex items-start gap-3 px-4 py-3",
                    r.scrape_status === "failed"        && "bg-red-50/30 dark:bg-red-950/10",
                    r.scrape_status === "warn_defaults" && "bg-orange-50/30 dark:bg-orange-950/10",
                    r.scrape_status === "no_data"       && "bg-rose-50/40 dark:bg-rose-950/10",
                  )}>
                    <input
                      type="checkbox"
                      checked={rescanSelected.has(r.tld)}
                      disabled={r.manually_edited || rescanning}
                      onChange={() => toggleRescanSelect(r.tld)}
                      className="mt-1 shrink-0 accent-violet-600"
                      title={r.manually_edited ? "手动录入记录不可批量重抓" : "勾选后批量重抓"}
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono font-bold text-sm">.{r.tld}</span>
                        {statusBadge(r)}
                        {r.scrape_attempts > 0 && (
                          <span className="text-[10px] text-muted-foreground">尝试 {r.scrape_attempts} 次</span>
                        )}
                        {r.scrape_status === "no_data" && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-100 dark:bg-rose-950/30 text-rose-700 dark:text-rose-300 font-medium">已穷尽重试</span>
                        )}
                        {r.fetch_strategy && r.scrape_status !== "failed" && r.scrape_status !== "no_data" && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground">{r.fetch_strategy}</span>
                        )}
                        {r.model_used && r.scrape_status !== "failed" && r.scrape_status !== "no_data" && (
                          <span className="text-[10px] text-muted-foreground">{r.model_used}</span>
                        )}
                      </div>
                      {r.scrape_status === "failed" && r.failure_reason && (
                        <p className="text-xs text-red-600 dark:text-red-400 mt-1 font-mono break-all">
                          {r.failure_reason}
                        </p>
                      )}
                      {r.scrape_status === "no_data" && r.failure_reason && (
                        <p className="text-xs text-rose-600 dark:text-rose-400 mt-1 italic">
                          {r.failure_reason}
                        </p>
                      )}
                      {r.scrape_status === "warn_defaults" && r.ai_reasoning && (
                        <p className="text-xs text-orange-700 dark:text-orange-400 mt-1 italic">
                          {r.ai_reasoning}
                        </p>
                      )}
                      {(r.scrape_status === "warn_defaults" || r.scrape_status === "no_data") && (
                        <p className="text-xs text-muted-foreground mt-0.5">
                          当前值: {r.grace_period_days}d / {r.redemption_period_days}d / {r.pending_delete_days}d
                          {r.source_url && (() => { try { return <> · <a href={r.source_url!} target="_blank" rel="noopener noreferrer" className="text-blue-600 hover:underline">{new URL(r.source_url!).hostname}</a></>; } catch { return null; } })()}
                        </p>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0 mt-0.5">
                      {r.scrape_status === "no_data" ? (
                        <Button
                          variant="outline" size="sm"
                          className="h-7 gap-1 text-xs border-rose-300 text-rose-700 hover:bg-rose-50 dark:border-rose-800 dark:text-rose-400"
                          disabled={retrying === r.tld}
                          onClick={async () => {
                            setRetrying(r.tld);
                            try {
                              const res = await fetch("/api/admin/tld-rules", {
                                method: "PATCH",
                                headers: { "Content-Type": "application/json" },
                                body: JSON.stringify({ action: "reset-to-pending", tld: r.tld }),
                              });
                              const data = await res.json();
                              if (data.ok) { toast.success(data.message); load(); }
                              else toast.error(data.error ?? "重置失败");
                            } catch { toast.error("重置失败"); }
                            finally { setRetrying(null); }
                          }}
                        >
                          {retrying === r.tld
                            ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                            : <RiRefreshLine className="w-3.5 h-3.5" />}
                          重置重抓
                        </Button>
                      ) : (
                        <Button
                          variant="outline" size="sm"
                          className={cn(
                            "h-7 gap-1 text-xs",
                            r.scrape_status === "failed"
                              ? "border-red-300 text-red-700 hover:bg-red-50 dark:border-red-800 dark:text-red-400"
                              : "border-orange-300 text-orange-700 hover:bg-orange-50 dark:border-orange-800 dark:text-orange-400"
                          )}
                          disabled={retrying === r.tld}
                          onClick={() => handleRetry(r.tld)}
                        >
                          {retrying === r.tld
                            ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                            : <RiRefreshLine className="w-3.5 h-3.5" />}
                          重新抓取
                        </Button>
                      )}
                      <Button
                        variant="ghost" size="sm"
                        className="h-7 gap-1 text-xs text-blue-600 hover:bg-blue-50"
                        title="手动填写正确数据"
                        onClick={() => startEdit(r)}
                      >
                        <RiEditLine className="w-3.5 h-3.5" />手动填写
                      </Button>
                    </div>
                  </div>
                ))}
            </div>
            {attentionList.length > ATTENTION_INITIAL && (
              <div className="px-4 py-2.5 border-t bg-muted/20">
                <button
                  onClick={() => setShowAllAttention(v => !v)}
                  className="w-full flex items-center justify-center gap-1.5 text-xs font-medium text-muted-foreground hover:text-foreground transition-colors"
                >
                  {showAllAttention ? (
                    <><RiArrowUpLine className="w-3.5 h-3.5" />收起（仅显示 {ATTENTION_INITIAL} 条）</>
                  ) : (
                    <><RiArrowDownLine className="w-3.5 h-3.5" />展开全部 {attentionList.length} 条</>
                  )}
                </button>
              </div>
            )}
          </div>
        )}

        {/* Tab bar — hidden when a single embedded tab is pinned by the hub page */}
        {!hideTabBar && (
          <div className="flex gap-1 border-b overflow-x-auto">
            {visibleTabs.map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={cn(
                  "flex items-center gap-1.5 px-4 py-2 text-sm font-medium border-b-2 -mb-px transition-colors whitespace-nowrap shrink-0",
                  tab === id
                    ? "border-primary text-primary"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                )}
              >
                <Icon className="w-4 h-4" />
                {label}
              </button>
            ))}
          </div>
        )}

        {/* ── ccTLD tab ────────────────────────────────────────────────────── */}
        {tab === "cc" && (
          <>
            {/* Single scrape form */}
            <div className="border rounded-xl p-5 space-y-4 bg-card">
              <h2 className="font-medium flex items-center gap-2">
                <RiRobot2Line className="w-4 h-4 text-blue-500" />
                抓取单个 TLD
              </h2>
              <form onSubmit={handleScrape} className="grid grid-cols-1 sm:grid-cols-[120px_1fr_auto] gap-3 items-end">
                <div className="space-y-1">
                  <Label className="text-xs text-muted-foreground">TLD（不含点）</Label>
                  <Input placeholder="如 mk" value={form.tld}
                    onChange={e => setForm(f => ({ ...f, tld: e.target.value }))} className="h-9" />
                </div>
                <div className="space-y-1">
                  <Label className="text-xs text-muted-foreground">
                    注册局页面 URL
                    <span className="ml-1 text-muted-foreground/60">（可选，留空自动用 IANA 页）</span>
                  </Label>
                  <Input
                    placeholder={form.tld
                      ? `https://www.iana.org/domains/root/db/${form.tld.toLowerCase().replace(/^\./, "")}.html`
                      : "留空则自动使用 IANA 官方页面"}
                    value={form.source_url}
                    onChange={e => setForm(f => ({ ...f, source_url: e.target.value }))}
                    className="h-9"
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Button type="submit" disabled={scraping} className="h-9 gap-1.5 shrink-0">
                    {scraping ? <><RiLoader4Line className="w-4 h-4 animate-spin" />抓取中…</>
                      : <><RiRobot2Line className="w-4 h-4" />抓取</>}
                  </Button>
                  <label className="flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer select-none">
                    <input type="checkbox" checked={form.force}
                      onChange={e => setForm(f => ({ ...f, force: e.target.checked }))} />
                    强制重爬
                  </label>
                </div>
              </form>

              {/* AI Model selector */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <RiRobot2Line className="w-3.5 h-3.5" />
                  <span>AI 模型：</span>
                  <select
                    value={selectedModel}
                    onChange={e => setSelectedModel(e.target.value)}
                    className="h-7 rounded border text-xs px-2 bg-background"
                  >
                    <option value="">自动选择（按优先级）</option>
                    {aiModels.filter(m => m.configured).map(m => (
                      <option key={m.id} value={m.id}>{m.name} ({m.provider})</option>
                    ))}
                    {aiModels.filter(m => !m.configured).map(m => (
                      <option key={m.id} value={m.id} disabled>🔒 {m.name} (需 {m.env_var})</option>
                    ))}
                  </select>
                </div>
                <div className="flex gap-1 flex-wrap">
                  {aiModels.slice(0, 6).map(m => (
                    <span key={m.id} className={cn(
                      "text-[10px] px-1.5 py-0.5 rounded-full border",
                      m.configured
                        ? "bg-green-50 border-green-200 text-green-700 dark:bg-green-900/20 dark:border-green-800 dark:text-green-400"
                        : "bg-muted border-border text-muted-foreground"
                    )}>
                      {m.configured ? "✓" : "✗"} {m.name}
                    </span>
                  ))}
                  {aiModels.length > 6 && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded-full border bg-muted text-muted-foreground">
                      +{aiModels.length - 6} 个
                    </span>
                  )}
                </div>
              </div>

              {scraping && <p className="text-xs text-muted-foreground animate-pulse">正在爬取页面，调用 AI 提取规则（支持自动回退到备用模型），请稍等 5-20 秒…</p>}

              {lastResult && (
                <div className={cn("rounded-lg p-4 text-sm border",
                  lastResult.error
                    ? "bg-red-50 border-red-200 dark:bg-red-900/20 dark:border-red-800"
                    : lastResult.skipped
                    ? "bg-yellow-50 border-yellow-200 dark:bg-yellow-900/20 dark:border-yellow-800"
                    : "bg-green-50 border-green-200 dark:bg-green-900/20 dark:border-green-800"
                )}>
                  {lastResult.error ? (
                    <div className="flex items-start gap-2 text-red-700 dark:text-red-400">
                      <RiErrorWarningLine className="w-4 h-4 mt-0.5 shrink-0" />{lastResult.error}
                    </div>
                  ) : lastResult.skipped ? (
                    <div className="flex items-start gap-2 text-yellow-700 dark:text-yellow-400">
                      <RiTimeLine className="w-4 h-4 mt-0.5 shrink-0" />
                      {lastResult.reason === "already_ok"
                        ? `.${lastResult.tld} 已成功抓取（${lastResult.scraped_at?.slice(0,10) ?? "—"}），跳过重爬。勾选"强制重爬"可强制覆盖。`
                        : lastResult.reason === "manually_edited"
                        ? `.${lastResult.tld} 已被手动修改，自动爬取已跳过。勾选"强制重爬"可覆盖并重新抓取。`
                        : `.${lastResult.tld} 已跳过重爬。勾选"强制重爬"可强制覆盖。`}
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <div className="flex items-center gap-2 font-medium text-green-700 dark:text-green-400">
                        <RiCheckboxCircleLine className="w-4 h-4" />.{lastResult.tld} 提取成功
                        {lastResult.model_used && (
                          <span className="text-xs font-normal text-muted-foreground ml-1">via {lastResult.model_used}</span>
                        )}
                        {lastResult.has_lifecycle_info === false && (
                          <span className="text-xs font-normal text-amber-600 ml-1">⚠ 页面无明确生命周期数据，已用行业默认值</span>
                        )}
                      </div>
                      {lastResult.source_url && lastResult.source_url !== lastResult.source_url_requested && (
                        <p className="text-xs text-blue-600 dark:text-blue-400">
                          🔍 自动发现注册局生命周期页面：{lastResult.source_url}
                        </p>
                      )}
                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                        {[
                          ["宽限期", `${lastResult.grace_period_days}天`],
                          ["赎回期", `${lastResult.redemption_period_days}天`],
                          ["待删期", `${lastResult.pending_delete_days}天`],
                          ["总天数", `${lastResult.total_release_days}天`],
                        ].map(([label, val]) => (
                          <div key={label} className="bg-white dark:bg-black/20 rounded px-3 py-2">
                            <div className="text-muted-foreground">{label}</div>
                            <div className="font-bold text-lg">{val}</div>
                          </div>
                        ))}
                      </div>
                      {(lastResult.drop_hour !== null && lastResult.drop_hour !== undefined) && (
                        <div className="flex items-center gap-1.5 text-xs text-blue-700 dark:text-blue-400">
                          <RiTimeLine className="w-3.5 h-3.5" />
                          掉落时间: {String(lastResult.drop_hour).padStart(2,"0")}:{String(lastResult.drop_minute??0).padStart(2,"0")} {lastResult.drop_timezone ?? "UTC"}
                          {lastResult.pre_expiry_days > 0 && ` · 提前 ${lastResult.pre_expiry_days} 天删除`}
                        </div>
                      )}
                      {lastResult.reasoning && <p className="text-xs text-muted-foreground italic">{lastResult.reasoning}</p>}
                    </div>
                  )}
                </div>
              )}
            </div>

            <BatchPanel list={CC_TLDS} label={`国别域名 (ccTLD) 批量 — 全部 ${CC_TLDS.length} 个`} />
          </>
        )}

        {/* ── gTLD tab ─────────────────────────────────────────────────────── */}
        {tab === "gtld" && (
          <div className="space-y-4">
            {ianaLoading && (
              <div className="flex items-center gap-2 text-sm text-muted-foreground">
                <RiLoader4Line className="w-4 h-4 animate-spin" />
                正在从 IANA 获取完整 gTLD 列表…
              </div>
            )}
            {!ianaLoading && ianaGtlds.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <RiGlobalLine className="w-3.5 h-3.5" />
                IANA 列表：<strong className="text-foreground">{ianaGtlds.length} 个 gTLD</strong>
                {ianaFetchedAt && <span>· 获取时间 {ianaFetchedAt.slice(0,10)} （24小时缓存）</span>}
              </div>
            )}
            {!ianaLoading && ianaGtlds.length === 0 && (
              <div className="text-sm text-muted-foreground">
                IANA 列表加载失败，使用内置列表（{G_TLDS.length} 个）作为回退
              </div>
            )}
            <BatchPanel
              list={ianaGtlds.length > 0 ? ianaGtlds : G_TLDS}
              label={`通用顶级域 (gTLD) 批量 — ${ianaGtlds.length > 0 ? ianaGtlds.length : G_TLDS.length} 个`}
            />
          </div>
        )}

        {/* ── Compare tab ──────────────────────────────────────────────────── */}
        {tab === "compare" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="outline" size="sm" onClick={loadCompare} disabled={compareLoading} className="gap-1.5">
                {compareLoading ? <RiLoader4Line className="w-4 h-4 animate-spin" /> : <RiRefreshLine className="w-4 h-4" />}
                刷新对比
              </Button>
              <Button variant="outline" size="sm" onClick={() => exportAs("json")} className="gap-1.5 text-blue-600 border-blue-300 hover:bg-blue-50">
                <RiExternalLinkLine className="w-3.5 h-3.5" />导出 JSON
              </Button>
              <Button variant="outline" size="sm" onClick={() => exportAs("csv")} className="gap-1.5 text-green-700 border-green-300 hover:bg-green-50">
                <RiExternalLinkLine className="w-3.5 h-3.5" />导出 CSV
              </Button>
              {compareData && (
                <div className="flex gap-2 text-xs text-muted-foreground">
                  <span>静态库: <strong>{compareData.total}</strong> 条</span>
                  <span>已抓取: <strong>{compareData.scraped}</strong> 条</span>
                  <span className={compareData.conflicts > 0 ? "text-orange-600 font-medium" : ""}>
                    数据冲突: <strong>{compareData.conflicts}</strong> 条
                  </span>
                </div>
              )}
              <label className="flex items-center gap-1.5 text-xs cursor-pointer">
                <input type="checkbox" checked={showOnlyConflicts} onChange={e => setShowOnlyConflicts(e.target.checked)} />
                仅显示冲突
              </label>
              <label className="flex items-center gap-1.5 text-xs cursor-pointer">
                <input type="checkbox" checked={showOnlyScraped} onChange={e => setShowOnlyScraped(e.target.checked)} />
                仅显示已抓取
              </label>
            </div>

            <div className="flex items-center gap-2">
              <RiSearchLine className="w-4 h-4 text-muted-foreground shrink-0" />
              <Input placeholder="搜索 TLD…" value={compareSearch}
                onChange={e => setCompareSearch(e.target.value)}
                className="h-8 text-sm max-w-xs" />
              <span className="text-xs text-muted-foreground">{filteredCompare.length} 条</span>
            </div>

            {compareLoading ? (
              <div className="flex items-center gap-2 py-12 justify-center text-muted-foreground">
                <RiLoader4Line className="w-5 h-5 animate-spin" />加载对比数据…
              </div>
            ) : !compareData ? (
              <div className="text-center py-12 text-sm text-muted-foreground">点击“刷新对比”加载数据</div>
            ) : (
              <div className="border rounded-xl overflow-hidden bg-card">
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-muted/50 text-muted-foreground">
                      <tr>
                        <th className="text-left px-3 py-2.5 font-medium">TLD</th>
                        <th className="text-center px-2 py-2.5 font-medium" colSpan={3}>静态数据（宽/赎/删）</th>
                        <th className="text-center px-2 py-2.5 font-medium" colSpan={3}>AI 数据（宽/赎/删）</th>
                        <th className="text-left px-2 py-2.5 font-medium">掉落时间</th>
                        <th className="text-left px-2 py-2.5 font-medium">差异</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {filteredCompare.map(r => (
                        <tr key={r.tld} className={cn(
                          "hover:bg-muted/30 transition-colors",
                          r.hasConflict && "bg-orange-50/50 dark:bg-orange-950/20"
                        )}>
                          <td className="px-3 py-2 font-mono font-medium">
                            .{r.tld}
                            <div className="text-muted-foreground text-[10px]">{r.s_registry ?? ""}</div>
                          </td>
                          {/* Static */}
                          <td className="px-2 py-2 text-center">{r.s_grace}d</td>
                          <td className="px-2 py-2 text-center">{r.s_redemption}d</td>
                          <td className="px-2 py-2 text-center">{r.s_pending}d</td>
                          {/* DB */}
                          {r.db_grace !== null ? (
                            <>
                              <td className={cn("px-2 py-2 text-center", r.db_grace !== r.s_grace && "text-orange-600 font-medium")}>{r.db_grace}d</td>
                              <td className={cn("px-2 py-2 text-center", r.db_redemption !== r.s_redemption && "text-orange-600 font-medium")}>{r.db_redemption}d</td>
                              <td className={cn("px-2 py-2 text-center", r.db_pending !== r.s_pending && "text-orange-600 font-medium")}>{r.db_pending}d</td>
                            </>
                          ) : (
                            <td className="px-2 py-2 text-center text-muted-foreground" colSpan={3}>未抓取</td>
                          )}
                          {/* Drop time */}
                          <td className="px-2 py-2">
                            {r.s_dropHour !== null ? (
                              <span className="flex items-center gap-1 text-blue-600">
                                <RiTimeLine className="w-3 h-3" />
                                {String(r.s_dropHour).padStart(2,"0")}:00 {r.s_dropTimezone ?? "UTC"}
                                <span className="text-muted-foreground">(静)</span>
                              </span>
                            ) : r.db_dropHour !== null ? (
                              <span className="flex items-center gap-1 text-violet-600">
                                <RiTimeLine className="w-3 h-3" />
                                {String(r.db_dropHour).padStart(2,"0")}:00 {r.db_dropTimezone ?? "UTC"}
                                <span className="text-muted-foreground">(AI)</span>
                              </span>
                            ) : (
                              <span className="text-muted-foreground">—</span>
                            )}
                          </td>
                          {/* Diffs */}
                          <td className="px-2 py-2 max-w-[180px]">
                            {r.hasConflict ? (
                              <div className="space-y-0.5">
                                {r.diffs.map((d, i) => (
                                  <div key={i} className="text-orange-700 dark:text-orange-400 text-[10px]">{d}</div>
                                ))}
                              </div>
                            ) : r.db_grace !== null ? (
                              <span className="text-green-600 text-[10px]">一致</span>
                            ) : (
                              <span className="text-muted-foreground text-[10px]">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            <div className="rounded-xl border bg-blue-50 dark:bg-blue-950/20 border-blue-200 dark:border-blue-900 p-4 text-xs text-blue-800 dark:text-blue-300 space-y-1">
              <p className="font-medium text-sm">如何处理冲突？</p>
              <ul className="list-disc list-inside space-y-0.5 leading-relaxed">
                <li>橙色行表示 AI 抓取数据与本地静态数据存在差异</li>
                <li>若 AI 数据来自注册局官方政策页面（confidence=high），建议以 AI 数据为准并更新 lifecycle.ts</li>
                <li>若 AI 数据仅为估算（confidence=ai），仍以本地静态数据为基准</li>
                <li>掉落时间（蓝色）精确到分秒，是域名进入公开抢注阶段的时刻</li>
                <li>优先级: 手动覆盖表 &gt; AI 抓取 (tld_rules) &gt; 静态 lifecycle.ts &gt; 默认值</li>
              </ul>
            </div>
          </div>
        )}

        {/* ── Rules table (all tabs) ───────────────────────────────────────── */}
        <div className="border rounded-xl overflow-hidden bg-card">
          <div className="flex items-center gap-3 px-4 py-3 border-b">
            <RiSearchLine className="w-4 h-4 text-muted-foreground" />
            <Input placeholder="搜索已抓取的 TLD…" value={search}
              onChange={e => { setSearch(e.target.value); setRulePage(1); }}
              className="h-8 border-0 shadow-none focus-visible:ring-0 p-0 text-sm" />
            <button
              onClick={() => { setShowOnlyDefaults(v => !v); setRulePage(1); }}
              title="仅显示使用默认值 (30/30/5) 的条目"
              className={cn(
                "flex items-center gap-1 text-xs px-2 py-1 rounded-md border whitespace-nowrap transition-colors",
                showOnlyDefaults
                  ? "bg-orange-100 text-orange-700 border-orange-300 dark:bg-orange-900/30 dark:text-orange-400 dark:border-orange-700"
                  : "text-muted-foreground border-transparent hover:border-border hover:bg-muted/50"
              )}>
              <RiErrorWarningLine className="w-3.5 h-3.5" />仅显示默认值
            </button>
            <span className="text-xs text-muted-foreground whitespace-nowrap">{filtered.length} 条</span>
            <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => load()}>
              <RiRefreshLine className="w-3.5 h-3.5" />
            </Button>
          </div>

          {loading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <RiLoader4Line className="w-5 h-5 animate-spin mr-2" />加载中…
            </div>
          ) : filtered.length === 0 ? (
            <div className="text-center py-12 text-sm text-muted-foreground">
              {rules.length === 0 ? "暂无数据，请先抓取" : "无匹配结果"}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-muted/50 text-xs text-muted-foreground">
                  <tr>
                    <th className="text-left px-4 py-2.5 font-medium">TLD</th>
                    <th className="text-right px-3 py-2.5 font-medium">宽限</th>
                    <th className="text-right px-3 py-2.5 font-medium">赎回</th>
                    <th className="text-right px-3 py-2.5 font-medium">待删</th>
                    <th className="text-right px-3 py-2.5 font-medium">总天</th>
                    <th className="text-left px-3 py-2.5 font-medium">掉落时间</th>
                    <th className="text-right px-3 py-2.5 font-medium">提前删</th>
                    <th className="text-left px-3 py-2.5 font-medium">来源</th>
                    <th className="text-left px-3 py-2.5 font-medium">更新</th>
                    <th className="px-3 py-2.5" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {paginatedRows.map(r => {
                    const dt = formatDropTime(r);
                    const isEditing = editingTld === r.tld;
                    return (
                      <React.Fragment key={r.tld}>
                        <tr className={cn(
                          "hover:bg-muted/30 transition-colors",
                          r.manually_edited && "bg-amber-50/40 dark:bg-amber-950/10",
                          !r.manually_edited && r.scrape_status === "failed" && "bg-red-50/30 dark:bg-red-950/10",
                          !r.manually_edited && r.scrape_status === "warn_defaults" && "bg-orange-50/30 dark:bg-orange-950/10",
                          isEditing && "bg-blue-50/60 dark:bg-blue-950/20"
                        )}>
                          <td className="px-4 py-2.5">
                            <div className="flex flex-col gap-0.5">
                              <span className="font-mono font-medium">.{r.tld}</span>
                              {statusBadge(r)}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-right">{r.grace_period_days}d</td>
                          <td className="px-3 py-2.5 text-right">{r.redemption_period_days}d</td>
                          <td className="px-3 py-2.5 text-right">{r.pending_delete_days}d</td>
                          <td className="px-3 py-2.5 text-right font-medium">{r.total_release_days}d</td>
                          <td className="px-3 py-2.5">
                            {dt ? (
                              <span className="flex items-center gap-1 text-xs text-blue-600">
                                <RiTimeLine className="w-3 h-3 shrink-0" />{dt}
                              </span>
                            ) : <span className="text-muted-foreground text-xs">—</span>}
                          </td>
                          <td className="px-3 py-2.5 text-right text-xs">
                            {r.pre_expiry_days ? `${r.pre_expiry_days}d` : "—"}
                          </td>
                          <td className="px-3 py-2.5">
                            {r.source_url ? (
                              <a href={r.source_url} target="_blank" rel="noopener noreferrer"
                                className="flex items-center gap-1 text-xs text-blue-600 hover:underline max-w-[120px] truncate">
                                <RiExternalLinkLine className="w-3 h-3 shrink-0" />
                                <span className="truncate">{new URL(r.source_url).hostname}</span>
                              </a>
                            ) : <span className="text-muted-foreground text-xs">—</span>}
                          </td>
                          <td className="px-3 py-2.5 text-xs text-muted-foreground">
                            {r.updated_at ? new Date(r.updated_at).toLocaleDateString("zh-CN") : "—"}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex items-center gap-1">
                              {isEditing ? (
                                <>
                                  <Button variant="ghost" size="icon" className="h-7 w-7 text-green-600 hover:text-green-700 hover:bg-green-50"
                                    disabled={saving} onClick={() => handleSaveEdit(r.tld)}>
                                    {saving ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiSaveLine className="w-3.5 h-3.5" />}
                                  </Button>
                                  <Button variant="ghost" size="icon" className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                    onClick={() => setEditingTld(null)}>
                                    <RiCloseLine className="w-3.5 h-3.5" />
                                  </Button>
                                </>
                              ) : (
                                <>
                                  <Button variant="ghost" size="icon" className="h-7 w-7 text-blue-500 hover:text-blue-600 hover:bg-blue-50"
                                    title="手动编辑" onClick={() => startEdit(r)}>
                                    <RiEditLine className="w-3.5 h-3.5" />
                                  </Button>
                                  <Button variant="ghost" size="icon" className="h-7 w-7 text-red-500 hover:text-red-600 hover:bg-red-50"
                                    disabled={deleting === r.tld} onClick={() => handleDelete(r.tld)}>
                                    {deleting === r.tld
                                      ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" />
                                      : <RiDeleteBinLine className="w-3.5 h-3.5" />}
                                  </Button>
                                </>
                              )}
                            </div>
                          </td>
                        </tr>

                        {/* Inline edit form row */}
                        {isEditing && (
                          <tr className="bg-blue-50/80 dark:bg-blue-950/30">
                            <td colSpan={11} className="px-4 py-3">
                              <div className="space-y-3">
                                <div className="flex items-center gap-2 text-xs font-medium text-blue-700 dark:text-blue-400">
                                  <RiEditLine className="w-3.5 h-3.5" />
                                  手动编辑 .{r.tld} — 保存后此记录将被标记为“手动修改”，自动爬取将跳过
                                  {r.manually_edited && (
                                    <span className="flex items-center gap-1 ml-2 text-amber-600">
                                      <RiLockLine className="w-3 h-3" />已受保护
                                    </span>
                                  )}
                                </div>
                                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2">
                                  {[
                                    { label: "宽限期(天)", key: "grace_period_days" as const, placeholder: "30" },
                                    { label: "赎回期(天)", key: "redemption_period_days" as const, placeholder: "30" },
                                    { label: "待删期(天)", key: "pending_delete_days" as const, placeholder: "5" },
                                    { label: "提前删(天)", key: "pre_expiry_days" as const, placeholder: "0" },
                                    { label: "掉落时(h)", key: "drop_hour" as const, placeholder: "如 16" },
                                    { label: "掉落分(m)", key: "drop_minute" as const, placeholder: "如 0" },
                                    { label: "掉落秒(s)", key: "drop_second" as const, placeholder: "如 0" },
                                  ].map(({ label, key, placeholder }) => (
                                    <div key={key} className="space-y-1">
                                      <Label className="text-[10px] text-muted-foreground">{label}</Label>
                                      <Input
                                        type="number"
                                        className="h-7 text-xs px-2"
                                        placeholder={placeholder}
                                        value={editForm[key]}
                                        onChange={e => setEditForm(f => ({ ...f, [key]: e.target.value }))}
                                      />
                                    </div>
                                  ))}
                                </div>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                  <div className="space-y-1">
                                    <Label className="text-[10px] text-muted-foreground">时区 (IANA格式，如 UTC / Europe/Berlin)</Label>
                                    <Input
                                      className="h-7 text-xs px-2"
                                      placeholder="如 Asia/Tokyo，留空则无"
                                      value={editForm.drop_timezone}
                                      onChange={e => setEditForm(f => ({ ...f, drop_timezone: e.target.value }))}
                                    />
                                  </div>
                                  <div className="space-y-1">
                                    <Label className="text-[10px] text-muted-foreground">来源 URL（政策页链接）</Label>
                                    <Input
                                      className="h-7 text-xs px-2"
                                      placeholder="https://..."
                                      value={editForm.source_url}
                                      onChange={e => setEditForm(f => ({ ...f, source_url: e.target.value }))}
                                    />
                                  </div>
                                </div>
                                <div className="flex gap-2">
                                  <Button size="sm" className="h-7 gap-1.5 text-xs" disabled={saving}
                                    onClick={() => handleSaveEdit(r.tld)}>
                                    {saving ? <RiLoader4Line className="w-3.5 h-3.5 animate-spin" /> : <RiSaveLine className="w-3.5 h-3.5" />}
                                    保存手动修改
                                  </Button>
                                  <Button size="sm" variant="ghost" className="h-7 gap-1.5 text-xs"
                                    onClick={() => setEditingTld(null)}>
                                    <RiCloseLine className="w-3.5 h-3.5" />取消
                                  </Button>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                       </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {/* Pagination */}
          {!loading && filteredCount > 0 && (
            <div className="flex items-center gap-2 px-4 py-2.5 border-t">
              <span className="text-xs text-muted-foreground whitespace-nowrap">
                共 {filteredCount} 条 · 第 {currentPage}/{ruleTotalPages} 页
              </span>
              <div className="flex-1" />
              <Button variant="outline" size="sm" className="h-7 px-2 text-xs"
                disabled={currentPage <= 1} onClick={() => setRulePage(currentPage - 1)}>
                上一页
              </Button>
              <select
                value={rulePerPage}
                onChange={e => { setRulePerPage(Number(e.target.value)); setRulePage(1); }}
                className="h-7 rounded border text-xs px-1.5 bg-background text-muted-foreground"
              >
                {[20, 50, 100, 200].map(n => <option key={n} value={n}>{n} / 页</option>)}
              </select>
              <Button variant="outline" size="sm" className="h-7 px-2 text-xs"
                disabled={currentPage >= ruleTotalPages} onClick={() => setRulePage(currentPage + 1)}>
                下一页
              </Button>
            </div>
          )}
        </div>

        {/* ── failures tab ─────────────────────────────────────────────────── */}
        {tab === "failures" && (
          <div className="pt-4">
            <FailuresTabInline />
          </div>
        )}

        {/* ── lifecycle tab ─────────────────────────────────────────────────── */}
        {tab === "lifecycle" && (
          <div className="pt-4">
            <LifecycleTabInline />
          </div>
        )}
      </div>
    </>
  );

  if (embedded) return mainContent;

  return (
    <AdminLayout title="TLD 管理">
      <Head><title>TLD 生命周期规则 - AI 抓取</title></Head>
      {mainContent}
    </AdminLayout>
  );
}

export default function AdminTldRulesPage() {
  const router = useRouter();
  React.useEffect(() => {
    const inner = router.query.inner as string | undefined;
    const tab = inner === "failures" ? "failures" : inner === "lifecycle" ? "lifecycle" : "lifecycle";
    router.replace(`/admin/tlds-hub?tab=${tab}`, undefined, { shallow: true });
  }, [router]);
  return <TldRulesWorkspace />;
}
