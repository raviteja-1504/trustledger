"use client";

/**
 * Dashboard: one screen that answers "how governed is our code right now, and what should we do next?" before
 * anyone opens a specific page.
 *
 *   1. Trust Score hero: score, 30-day trend, the six dimensions, the actions worth the most points.
 *   2. Six headline numbers, each linking to where it's handled.
 *   3. Risk trend for the period, next to the review queue.
 *   4. Governance: AI tool usage, leaked secrets, audit evidence.
 *   5. Repositories, next to recent activity.
 *
 * Every number comes from real data: the dashboard payload (api.dashboard), /api/trust-score, /api/shadow-ai,
 * /api/secrets and /api/evidence/collect?overview=1. Panels whose data can't load say so instead of guessing.
 */

import { csvLine } from "@/lib/csv";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import AuthGuard from "@/components/AuthGuard";
import Reveal from "@/components/motion/Reveal";
import { Spinner } from "@/components/Loading";
import { api } from "@/lib/api";
import { loadPolicy } from "@/lib/policy";
import { computeTrustScore } from "@/lib/trustScore";
import { useScansRealtime } from "@/lib/realtime";
import { useAuth } from "@/lib/auth";
import PlanBanner from "@/components/PlanBanner";
import SetupBanner from "@/components/setup/SetupBanner";
import { useRole, ROLE_LABELS, ROLE_COLORS } from "@/lib/roles";
import RoleGate from "@/components/RoleGate";
import NewScanPanel from "@/components/NewScanPanel";
import type { DashboardData, ActivityEvent } from "@/types";
import type { GovernanceScore } from "@/lib/governanceScore";
import type { ShadowSummary } from "@/lib/shadowAi";
import type { EvidenceOverview } from "@/lib/evidenceEngine";
import { applyLiveReviewState } from "@/lib/dashboardLiveState";
import { activityKey, deriveActivity, mergeActivity } from "@/lib/dashboardActivity";
import { authedFetch, isSeedMode } from "@/lib/useRealData";
import TrustHero, { type TrustHistoryPoint } from "@/components/dashboard/TrustHero";
import KpiStrip, { buildKpis } from "@/components/dashboard/KpiStrip";
import ReviewQueue, { buildQueue } from "@/components/dashboard/ReviewQueue";
import RiskPanel from "@/components/dashboard/RiskPanel";
import RepoTable, { buildRepoRows } from "@/components/dashboard/RepoTable";
import ActivityList from "@/components/dashboard/ActivityList";
import NeedsAttention, { buildAttention, selectDueSoon } from "@/components/dashboard/NeedsAttention";
import SinceLastVisit from "@/components/dashboard/SinceLastVisit";
import { diffVisit, parseStore, recordVisit, visitKey, type VisitDiff, type VisitSnapshot, type VisitStore } from "@/lib/sinceLastVisit";
import { EvidencePanel, SecretsPanel, ShadowAiPanel, countSecrets, type Loadable, type SecretCounts } from "@/components/dashboard/GovernancePanels";

const DAYS_OPTIONS = [7, 30, 90] as const;
type DaysOption = (typeof DAYS_OPTIONS)[number];
type RangeMode = DaysOption | "custom";
const ORG = process.env.NEXT_PUBLIC_ORG ?? "acme";

const SEEN_SIG_KEY = "tl_dash_seen_signoff";
const riskPrefix =(r: string) => r === "CRITICAL" ? "crit" : r === "HIGH" ? "high" : r === "MEDIUM" ? "med" : "low";

function KeyboardIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="2" y="7" width="20" height="14" rx="2"/><path d="M7 21V7"/><path d="M17 21V7"/><path d="M2 11h20"/><path d="M2 15h20"/>
    </svg>
  );
}

// The dashboard's New scan button, its N shortcut and its panel are held back for now; set true to show them again.
const SHOW_NEW_SCAN = false;

function ShortcutsToast({ onClose }: { onClose: () => void }) {
  const shortcuts = [
    ...(SHOW_NEW_SCAN ? [{ key: "N", desc: "New scan" }] : []), { key: "E", desc: "Export CSV" },
    { key: "7", desc: "Last 7 days" }, { key: "3", desc: "Last 30 days" }, { key: "9", desc: "Last 90 days" },
    { key: "?", desc: "This menu" },
  ];
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 backdrop-blur-sm" onClick={onClose}>
      <div className="bg-white rounded-2xl shadow-2xl p-6 w-80 mx-4 animate-fade-up" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4">
          <p className="font-bold text-gray-900 flex items-center gap-2"><KeyboardIcon /> Keyboard shortcuts</p>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600 text-lg leading-none" aria-label="Close">×</button>
        </div>
        <ul className="space-y-2">
          {shortcuts.map(s => (
            <li key={s.key} className="flex items-center justify-between">
              <span className="text-sm text-gray-600">{s.desc}</span>
              <kbd className="text-xs font-bold bg-gray-100 text-gray-700 px-2 py-0.5 rounded-lg border border-gray-200">{s.key}</kbd>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function SectionHeading({ title, sub }: { title: string; sub: string }) {
  return (
    <div className="flex items-center gap-3 px-1">
      <span aria-hidden="true" className="h-px w-6 shrink-0" style={{ background: "linear-gradient(90deg, #22d3ee, transparent)" }} />
      <h2 className="text-[12.5px] font-black uppercase tracking-[0.18em] text-cyan-300 font-mono shrink-0">{title}</h2>
      <p className="text-sm text-slate-500 truncate">{sub}</p>
      <span aria-hidden="true" className="h-px flex-1 min-w-4" style={{ background: "linear-gradient(90deg, rgba(255,255,255,0.12), transparent)" }} />
    </div>
  );
}

function greeting(name?: string | null) {
  const h = new Date().getHours();
  const part = h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
  return name ? `${part}, ${name}` : part;
}

export default function DashboardPage() {
  const [rangeMode,     setRangeMode]     = useState<RangeMode>(90);
  const [days,          setDays]          = useState<DaysOption>(90);
  const [startDate,     setStartDate]     = useState("");
  const [endDate,       setEndDate]       = useState("");
  const [pendingStart,  setPendingStart]  = useState("");
  const [pendingEnd,    setPendingEnd]    = useState("");
  const [data,          setData]          = useState<DashboardData | null>(null);
  const [error,         setError]         = useState<string | null>(null);
  const [loading,       setLoading]       = useState(true);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [refreshAgo,    setRefreshAgo]    = useState("");
  const [refreshing,    setRefreshing]    = useState(false);
  const [activity,      setActivity]      = useState<ActivityEvent[]>([]);
  const [localActivity, setLocalActivity] = useState<ActivityEvent[]>([]); // sign-offs made on the PR page
  const [policyName,    setPolicyName]    = useState("Standard");
  const [scanPanelOpen, setScanPanelOpen] = useState(false);
  const [showShortcuts, setShowShortcuts] = useState(false);
  const [reloadKey,     setReloadKey]     = useState(0);
  const [violationStatuses, setViolationStatuses] = useState<Record<string, string>>({});
  const [secretCounts,  setSecretCounts]  = useState<Loadable<SecretCounts>>(null);
  const [trust,         setTrust]         = useState<Loadable<{ score: GovernanceScore; history: TrustHistoryPoint[] }>>(null);
  const [shadow,        setShadow]        = useState<Loadable<ShadowSummary>>(null);
  const [evidence,      setEvidence]      = useState<Loadable<EvidenceOverview>>(null);
  /** Next dashboard load bypasses the server cache (set after a sign-off). */
  const bustCache    = useRef(false);
  /** Newest locally recorded sign-off at the last check; null until the first check. */
  const lastLocalSig = useRef<string | null>(null);

  const { role, permissions, perms, canAttestRisk } = useRole();
  const roleColor = ROLE_COLORS[role];
  const { profile } = useAuth();
  const isDeveloperView = role === "developer";
  const seed = isSeedMode();
  const orgLabel = profile?.org_id ? (profile.org_name || profile.org_slug || ORG) : ORG;

  // A new scan landed: reload the dashboard payload.
  useScansRealtime(profile?.org_id, () => setReloadKey(k => k + 1));

  useEffect(() => { setPolicyName(loadPolicy().name); }, []);

  // Review state and open secrets live server-side, so this agrees with the sidebar badges and their pages.
  useEffect(() => {
    async function sync() {
      if (!profile?.org_id) return;
      if (isSeedMode()) {
        const total = parseInt(localStorage.getItem("tl_secret_total") ?? "0", 10);
        setSecretCounts({ CRITICAL: 0, HIGH: 0, MEDIUM: isNaN(total) ? 0 : total });
        return;
      }
      try {
        const [overridesRes, secretsRes] = await Promise.all([
          authedFetch<{ overrides: Record<string, { status: string }> }>("/api/violation-status"),
          authedFetch<{ findings: { status: string; severity?: string }[] }>("/api/secrets?status=open"),
        ]);
        const next: Record<string, string> = {};
        for (const [id, o] of Object.entries(overridesRes.overrides ?? {})) next[id] = o.status;
        setViolationStatuses(next);
        setSecretCounts(countSecrets(secretsRes.findings ?? []));
      } catch { setSecretCounts(prev => prev ?? "unavailable"); }
    }
    function onVisible() { if (!document.hidden) sync(); }
    sync();
    window.addEventListener("focus", sync);
    window.addEventListener("tl:badge", sync);
    document.addEventListener("visibilitychange", onVisible);
    // Focus, a badge event and the tab becoming visible refresh at once; the interval only catches changes made elsewhere. 3 minutes, like the
    // other pages' background refresh (it was 30 s: three requests, several Redis commands each, for every visible Dashboard tab).
    const id = setInterval(() => { if (!document.hidden) sync(); }, 180_000);
    return () => {
      window.removeEventListener("focus", sync);
      window.removeEventListener("tl:badge", sync);
      document.removeEventListener("visibilitychange", onVisible);
      clearInterval(id);
    };
  }, [profile?.org_id]);

  // Trust Score, AI tool usage and audit evidence: server-computed, independent of the date range.
  useEffect(() => {
    if (seed) return;
    let live = true;
    authedFetch<{ score: GovernanceScore; history: TrustHistoryPoint[] }>("/api/trust-score?history=30")
      .then(r => { if (live) setTrust(r?.score ? { score: r.score, history: r.history ?? [] } : "unavailable"); })
      .catch(() => { if (live) setTrust("unavailable"); });
    authedFetch<{ summary: ShadowSummary }>("/api/shadow-ai?days=30")
      .then(r => { if (live) setShadow(r?.summary ?? "unavailable"); })
      .catch(() => { if (live) setShadow("unavailable"); });
    if (!isDeveloperView) {
      authedFetch<EvidenceOverview>("/api/evidence/collect?overview=1")
        .then(o => { if (live) setEvidence(Array.isArray(o?.frameworks) ? o : "unavailable"); })
        .catch(() => { if (live) setEvidence("unavailable"); });
    }
    return () => { live = false; };
  }, [seed, isDeveloperView, reloadKey]);

  // A sign-off anywhere -- this tab, another tab, or the PR page before coming back -- reloads everything (dashboard
  // payload with the server cache bypassed, Trust Score, AI usage, evidence), not just the activity list.
  // The PR page records each sign-off in tl_local_activity and fires tl:attestation; either is the signal.
  const resync = useCallback(() => { bustCache.current = true; setReloadKey(k => k + 1); }, []);
  useEffect(() => {
    function syncLocal() {
      let list: ActivityEvent[] = [];
      try { list = JSON.parse(localStorage.getItem("tl_local_activity") ?? "[]") as ActivityEvent[]; } catch {}
      setLocalActivity(list.slice(0, 15));
      const sig = list[0] ? `${activityKey(list[0])}::${list[0].timestamp}` : "";
      // First check after (re)mounting compares with what this session last saw, so coming back from the PR page
      // after signing off also bypasses the cache.
      let seen = lastLocalSig.current;
      if (seen === null) { try { seen = sessionStorage.getItem(SEEN_SIG_KEY); } catch {} }
      if (seen !== null && sig !== seen) resync();
      lastLocalSig.current = sig;
      try { sessionStorage.setItem(SEEN_SIG_KEY, sig); } catch {}
    }
    function onStorage(e: StorageEvent) { if (e.key === "tl_local_activity") syncLocal(); }
    function onVisible() { if (!document.hidden) syncLocal(); }
    syncLocal();
    window.addEventListener("focus", syncLocal);
    window.addEventListener("storage", onStorage);
    window.addEventListener("tl:attestation", resync);
    document.addEventListener("visibilitychange", onVisible);
    const id = setInterval(syncLocal, 5_000);
    return () => {
      window.removeEventListener("focus", syncLocal);
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("tl:attestation", resync);
      document.removeEventListener("visibilitychange", onVisible);
      clearInterval(id);
    };
  }, [resync]);

  // Dashboard payload for the selected range.
  useEffect(() => {
    // Opt-in dev seed, only without a real org.
    const seedRaw = typeof window !== "undefined" && localStorage.getItem("tl_force_seed") === "1" && !profile?.org_id
      ? localStorage.getItem("tl_notif_snapshot") : null;
    if (seedRaw) {
      try {
        const s = JSON.parse(seedRaw) as DashboardData;
        if (Array.isArray(s?.repos) && s.repos.length > 0) {
          setData(s); setLastRefreshed(new Date()); setLoading(false); setActivity(deriveActivity(s));
          return;
        }
      } catch {}
    }
    let live = true;
    setError(null); setLoading(true);
    const sd = rangeMode === "custom" ? startDate : undefined;
    const ed = rangeMode === "custom" ? endDate : undefined;
    const nocache = bustCache.current;
    bustCache.current = false;
    api.dashboard(ORG, typeof rangeMode === "number" ? rangeMode : days, sd, ed, nocache)
      .then(d => { if (!live) return; setData(d); setLastRefreshed(new Date()); setActivity(d.repos.length > 0 ? deriveActivity(d) : []); })
      .catch((e: Error) => { if (live) { setData(null); setError(e?.message || "Failed to load dashboard data"); } })
      .finally(() => { if (live) setLoading(false); });
    return () => { live = false; };
  }, [days, rangeMode, startDate, endDate, profile?.org_id, reloadKey]);

  useEffect(() => {
    function tick() {
      if (!lastRefreshed) { setRefreshAgo(""); return; }
      const s = Math.floor((Date.now() - lastRefreshed.getTime()) / 1000);
      setRefreshAgo(s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)}m ago` : `${Math.floor(s / 3600)}h ago`);
    }
    tick();
    const id = setInterval(tick, 30_000);
    return () => clearInterval(id);
  }, [lastRefreshed]);

  const { effectiveData, unresolvedRepoScans } = useMemo(() => applyLiveReviewState(data, violationStatuses), [data, violationStatuses]);

  // Each scan / sign-off once; the server's copy wins over the PR page's local one.
  const displayActivity = useMemo(
    () => mergeActivity(activity, localActivity, data && data.repos.length ? new Set(data.repos.map(r => r.repo)) : undefined),
    [localActivity, activity, data]);

  const queue = useMemo(() => effectiveData
    ? buildQueue(effectiveData, Date.now(), f => violationStatuses[`${riskPrefix(f.risk_score)}::${f.scan_id}::${f.file_path}`] === "in_review")
    : [], [effectiveData, violationStatuses]);

  const kpis = useMemo(() => {
    if (!effectiveData) return [];
    const d = effectiveData;
    const sevenDaysAgo = new Date(Date.now() - 7 * 86400000).toISOString().split("T")[0];
    const scanned7d = d.repos.filter(r => r.last_scan && r.last_scan >= sevenDaysAgo).length;
    const connected = Math.max(d.connected_repo_count ?? 0, d.repos.length);
    const totalHigh = d.total_high_crit ?? null;
    const reviewed = d.attested_high_crit ?? null;
    const unreviewed = d.top_risk_files.filter(f => !f.attested && (f.risk_score === "CRITICAL" || f.risk_score === "HIGH"));
    const sla = (d.sla_breach_critical_count ?? 0) + (d.sla_breach_high_count ?? 0);
    const secrets = secretCounts === null || secretCounts === "unavailable" ? null : secretCounts;
    return buildKpis({
      unreviewedHighRisk: unreviewed.length,
      unreviewedCritical: unreviewed.filter(f => f.risk_score === "CRITICAL").length,
      awaitingSignoffRepos: d.unattested_deploy_count,
      slaBreaches: sla,
      openSecrets: secrets ? secrets.CRITICAL + secrets.HIGH + secrets.MEDIUM : null,
      openCriticalSecrets: secrets ? secrets.CRITICAL : null,
      reviewCoverage: totalHigh ? d.attestation_rate : null,
      reviewedFiles: reviewed, totalHighRiskFiles: totalHigh,
      scanCoverage: connected ? scanned7d / connected : 0,
      reposScanned7d: scanned7d, reposConnected: connected,
    });
  }, [effectiveData, secretCounts]);

  const attention = useMemo(() => {
    if (!effectiveData) return [];
    const d = effectiveData;
    const secrets = secretCounts && secretCounts !== "unavailable" ? secretCounts : null;
    const now = Date.now();
    // Overdue files straight from the SLA breaches, oldest deadline first (signed-off ones drop out).
    const signedOff = new Set(d.top_risk_files.filter(f => f.attested).map(f => `${f.scan_id}::${f.file_path}`));
    const overdueFiles = (d.sla_breach_files ?? [])
      .filter(b => !signedOff.has(`${b.scan_id}::${b.file_path}`))
      .sort((a, b) => a.sla_deadline.localeCompare(b.sla_deadline))
      .map(b => ({ file: b.file_path, scanId: b.scan_id, repo: b.repo, risk: b.risk_score, overdueHours: Math.max(0, Math.floor((now - Date.parse(b.sla_deadline)) / 3600_000)) }));
    // Awaiting attestation: every file still waiting for a sign-off -- including ones someone is reviewing, so the
    // count matches the Trust Score and repository table -- worst first, in the review queue's order.
    const ref = (f: (typeof queue)[number]) => ({ file: f.file_path, scanId: f.scan_id, repo: f.repo, risk: f.risk_score });
    const awaiting = buildQueue(d, now);
    return buildAttention({
      slaOverdue: d.sla_breach_files ? overdueFiles.length : (d.sla_breach_critical_count ?? 0) + (d.sla_breach_high_count ?? 0),
      overdueFiles,
      dueSoon: selectDueSoon(d.sla_open_files ?? [], signedOff, now),
      unreviewedCritical: awaiting.filter(f => f.risk_score === "CRITICAL").map(ref),
      unreviewedHigh: awaiting.filter(f => f.risk_score === "HIGH").map(ref),
      awaitingRepos: unresolvedRepoScans,
      openCriticalSecrets: secrets ? secrets.CRITICAL : null,
      openOtherSecrets: secrets ? secrets.HIGH + secrets.MEDIUM : null,
      unapprovedAiTools: shadow && shadow !== "unavailable" ? shadow.open_violations : null,
      failingControls: evidence && evidence !== "unavailable" ? evidence.gaps.filter(g => g.status === "fail").length : null,
      canAttestRisk,
    });
  // canAttestRisk is rebuilt every render; the permissions it reads are its dependency.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [effectiveData, secretCounts, unresolvedRepoScans, shadow, evidence, perms]);

  const repoRows = useMemo(() => effectiveData
    ? buildRepoRows(effectiveData.repos, trust && trust !== "unavailable" ? trust.score.repos : null)
    : [], [effectiveData, trust]);

  // Since the last visit: record this visit's numbers once the org-wide ones (Trust Score, secrets) have settled,
  // and diff against the previous visit's.
  const [visitDiff, setVisitDiff] = useState<VisitDiff | null>(null);
  useEffect(() => {
    const orgId = profile?.org_id;
    if (seed || !orgId || !effectiveData || trust === null || secretCounts === null) return;
    const d = effectiveData;
    const signedOff = new Set(d.top_risk_files.filter(f => f.attested).map(f => `${f.scan_id}::${f.file_path}`));
    const snap: VisitSnapshot = {
      at: Date.now(),
      range: rangeMode === "custom" ? `custom:${startDate}..${endDate}` : String(rangeMode),
      trustScore: trust !== "unavailable" && trust.score.scored ? trust.score.total : null,
      openSecrets: secretCounts !== "unavailable" ? secretCounts.CRITICAL + secretCounts.HIGH + secretCounts.MEDIUM : null,
      awaiting: d.top_risk_files.filter(f => !f.attested && (f.risk_score === "CRITICAL" || f.risk_score === "HIGH")).length,
      overdue: d.sla_breach_files ? d.sla_breach_files.filter(b => !signedOff.has(`${b.scan_id}::${b.file_path}`)).length : null,
    };
    let store: VisitStore | null = null;
    try { store = recordVisit(parseStore(localStorage.getItem(visitKey(orgId))), snap); localStorage.setItem(visitKey(orgId), JSON.stringify(store)); } catch {}
    setVisitDiff(diffVisit(store, displayActivity));
  }, [seed, profile?.org_id, effectiveData, trust, secretCounts, rangeMode, startDate, endDate, displayActivity]);

  const demoTotal = useMemo(() => seed && effectiveData ? computeTrustScore(effectiveData).total : null, [seed, effectiveData]);

  function exportCSV() {
    if (!effectiveData) return;
    const rows = [
      ["Repository", "Trust Score", "Open CRITICAL", "Open HIGH", "High-risk reviewed %", "AI %", "Scans", "Last scan"],
      ...repoRows.map(r => [r.repo, r.score ?? "", r.openCritical ?? "", r.openHigh ?? r.highCrit, Math.round(r.review * 100), (r.ai * 100).toFixed(1), r.scans, r.lastScan ?? ""]),
    ];
    const csv = rows.map(csvLine).join("\n");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    a.download = `trustledger-repositories-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  async function refresh() {
    setRefreshing(true);
    try {
      const sd = rangeMode === "custom" ? startDate : undefined;
      const ed = rangeMode === "custom" ? endDate : undefined;
      const d = await api.dashboard(ORG, typeof rangeMode === "number" ? rangeMode : days, sd, ed, true);
      setData(d); setLastRefreshed(new Date()); setActivity(d.repos.length > 0 ? deriveActivity(d) : []);
      setReloadKey(k => k + 1);
    } catch {}
    setRefreshing(false);
  }

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const tag = (e.target as HTMLElement).tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "?" || e.key === "/") { setShowShortcuts(s => !s); return; }
      if (e.key === "n" || e.key === "N") { if (SHOW_NEW_SCAN && permissions.canScan) setScanPanelOpen(true); }
      if (e.key === "e" || e.key === "E") { if (permissions.canExportData) exportCSV(); }
      if (e.key === "7") { setDays(7); setRangeMode(7); }
      if (e.key === "3") { setDays(30); setRangeMode(30); }
      if (e.key === "9") { setDays(90); setRangeMode(90); }
      if (e.key === "Escape") setShowShortcuts(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [permissions, repoRows]); // eslint-disable-line react-hooks/exhaustive-deps

  const hasData = !!effectiveData && effectiveData.repos.length > 0;
  const periodLabel = rangeMode === "custom"
    ? (startDate && endDate ? `${startDate} → ${endDate}` : "custom range")
    : `last ${rangeMode} days`;
  const firstName = profile?.name?.split(" ")[0] ?? null;

  const showAttention = effectiveData ? hasData : loading;
  const rangeIdx = rangeMode === "custom" ? DAYS_OPTIONS.length : Math.max(0, DAYS_OPTIONS.indexOf(rangeMode as DaysOption));
  const GLASS = { borderColor: "rgba(255,255,255,0.12)", background: "rgba(255,255,255,0.045)", backdropFilter: "blur(14px)" } as const;

  return (
    <AuthGuard>
      <div className="max-w-[1500px] mx-auto space-y-8 pb-16">

        <PlanBanner />

        {/* ── Command bar ── */}
        <header className="animate-fade-up flex flex-wrap items-end justify-between gap-5">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-emerald-300 bg-emerald-400/10 px-2.5 py-1 rounded-full ring-1 ring-emerald-400/30">
                <span className="relative flex w-1.5 h-1.5">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full w-1.5 h-1.5 bg-emerald-400" />
                </span>
                Live
              </span>
              <span className="text-xs font-semibold text-slate-400 break-words">{orgLabel}</span>
              <span className={`inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full ring-1 ${roleColor.bg} ${roleColor.text} ${roleColor.ring}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${roleColor.dot}`} />{ROLE_LABELS[role]}
              </span>
              <Link href="/settings" className="text-[11px] font-semibold text-slate-400 hover:text-cyan-300 transition-colors">
                {/policy/i.test(policyName) ? policyName : `${policyName} policy`}
              </Link>
            </div>
            <h1 className="mc-title mt-2 text-3xl sm:text-4xl font-black tracking-tight leading-tight">{greeting(firstName)}</h1>
            <p className="text-sm text-slate-400 mt-1">
              {isDeveloperView ? "Your pull requests" : "Code governance across your organisation"} · {periodLabel}
              {refreshAgo && <span className="text-slate-500"> · updated {refreshAgo}</span>}
            </p>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <div className="relative grid grid-cols-4 p-1 rounded-xl border" style={GLASS} role="group" aria-label="Period">
              <span className="absolute top-1 bottom-1 left-1 rounded-lg transition-transform duration-300 ease-out pointer-events-none" aria-hidden="true"
                style={{ width: "calc((100% - 0.5rem) / 4)", transform: `translateX(${rangeIdx * 100}%)`, background: "linear-gradient(135deg, rgba(34,211,238,0.30), rgba(167,139,250,0.30))", boxShadow: "0 0 20px rgba(34,211,238,0.28), inset 0 0 0 1px rgba(255,255,255,0.16)" }} />
              {DAYS_OPTIONS.map(d => (
                <button key={d} onClick={() => { setDays(d); setRangeMode(d); }} aria-pressed={rangeMode === d}
                  className="relative z-10 px-3.5 py-1.5 text-xs font-bold rounded-lg transition-colors" style={{ color: rangeMode === d ? "#fff" : "#94a3b8" }}>
                  {d}d
                </button>
              ))}
              <button onClick={() => { setRangeMode("custom"); setPendingStart(""); setPendingEnd(""); }} aria-pressed={rangeMode === "custom"}
                className="relative z-10 px-3.5 py-1.5 text-xs font-bold rounded-lg transition-colors" style={{ color: rangeMode === "custom" ? "#fff" : "#94a3b8" }}>
                Custom
              </button>
            </div>
            <button onClick={refresh} disabled={refreshing} aria-label="Refresh data" title="Refresh"
              className="w-10 h-10 flex items-center justify-center text-slate-300 border rounded-xl hover:text-white hover:border-cyan-300/40 disabled:opacity-50 transition-colors" style={GLASS}>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" className={refreshing ? "animate-spin" : ""}>
                <polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
              </svg>
            </button>
            <button onClick={() => setShowShortcuts(true)} title="Keyboard shortcuts (?)" aria-label="Keyboard shortcuts"
              className="hidden lg:flex w-10 h-10 items-center justify-center text-slate-400 border rounded-xl hover:text-white hover:border-cyan-300/40 transition-colors" style={GLASS}>
              <KeyboardIcon />
            </button>
            {SHOW_NEW_SCAN && <RoleGate requires="canScan">
              <button onClick={() => setScanPanelOpen(true)} title="New scan (N)"
                className="flex items-center gap-1.5 px-4 py-2.5 text-sm font-bold bg-indigo-600 text-white rounded-xl hover:bg-indigo-700 active:scale-[0.98] transition-all shadow-sm shadow-indigo-200">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
                New scan
              </button>
            </RoleGate>}
          </div>
        </header>

        {rangeMode === "custom" && (
          <div className="flex flex-wrap items-center gap-3 border rounded-xl px-4 py-3" style={GLASS}>
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider">Custom range</span>
            <label className="flex items-center gap-2 text-[10px] font-bold text-slate-500 uppercase tracking-wider">From
              <input type="date" value={pendingStart} onChange={e => setPendingStart(e.target.value)}
                className="text-sm border rounded-lg px-3 py-1.5 focus:outline-none focus:ring-2 focus:ring-cyan-400/50" />
            </label>
            <label className="flex items-center gap-2 text-[10px] font-bold text-slate-500 uppercase tracking-wider">To
              <input type="date" value={pendingEnd} onChange={e => setPendingEnd(e.target.value)}
                className="text-sm border rounded-lg px-3 py-1.5 focus:outline-none focus:ring-2 focus:ring-cyan-400/50" />
            </label>
            <div className="flex items-center gap-2 ml-auto">
              <button disabled={!pendingStart || !pendingEnd} onClick={() => { setStartDate(pendingStart); setEndDate(pendingEnd); }}
                className="px-4 py-1.5 text-sm font-bold bg-indigo-600 text-white rounded-lg disabled:opacity-40 hover:bg-indigo-700">Apply</button>
              <button onClick={() => { setRangeMode(90); setDays(90); }} className="px-3 py-1.5 text-sm font-semibold text-slate-400 hover:text-white">Cancel</button>
            </div>
          </div>
        )}

        <SetupBanner />

        {hasData && <SinceLastVisit diff={visitDiff} now={Date.now()} />}

        {error && !loading && (
          <div role="alert" className="flex items-center justify-between gap-3 bg-rose-50 border border-rose-200 text-rose-800 px-4 py-3 rounded-xl text-sm">
            <span><span className="font-bold">Couldn&apos;t load the dashboard.</span> {error}</span>
            <button onClick={() => setReloadKey(k => k + 1)} className="shrink-0 font-bold text-xs text-rose-600 hover:text-rose-900">Retry</button>
          </div>
        )}

        {isDeveloperView && (
          <div className="flex items-center gap-3 bg-indigo-50 border border-indigo-100 rounded-xl px-4 py-2.5 text-xs text-indigo-700">
            <span className="font-bold">My PRs</span>
            Showing repositories and files from pull requests opened by @{profile?.github_login ?? profile?.email?.split("@")[0] ?? "you"}. The Trust Score is your organisation&apos;s.
          </div>
        )}

        {/* ── 1. What needs action now, first ── */}
        {showAttention && (
          <div className="animate-fade-up">
            {/* "All clear" only once open secrets are known too (no org → nothing to wait for). */}
            <NeedsAttention items={attention} ready={!!effectiveData && (secretCounts !== null || !profile?.org_id)} />
          </div>
        )}

        {/* ── 2. Headline numbers ── */}
        {effectiveData && hasData && (
          <Reveal className="space-y-4">
            <SectionHeading title="At a glance" sub="Each number links to where it's handled" />
            <KpiStrip kpis={kpis} />
          </Reveal>
        )}

        {/* ── 3. Trust Score ── */}
        <div className="animate-fade-up">
          <TrustHero
            score={trust && trust !== "unavailable" ? trust.score : null}
            history={trust && trust !== "unavailable" ? trust.history : []}
            demoTotal={demoTotal}
            loading={!seed && trust === null} />
        </div>

        {loading && !effectiveData && (
          <div className="space-y-8" role="status" aria-label="Loading dashboard">
            <p className="flex items-center gap-2 text-sm font-semibold text-cyan-300"><Spinner size={16} /> Loading your dashboard…</p>
            <div className="grid grid-cols-2 md:grid-cols-3 2xl:grid-cols-6 gap-5">
              {[0, 1, 2, 3, 4, 5].map(i => <div key={i} className="h-[150px] rounded-2xl bg-white border border-gray-100 animate-pulse" />)}
            </div>
            <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
              <div className="section-card h-72 animate-pulse xl:col-span-2" />
              <div className="section-card h-72 animate-pulse" />
            </div>
          </div>
        )}

        {effectiveData && hasData && (
          <>
            {/* ── 3. Risk + review queue ── */}
            <Reveal className="space-y-4">
              <SectionHeading title="Risk & review" sub={`What was flagged ${periodLabel}, and what's waiting for a reviewer`} />
              <div className="grid grid-cols-1 2xl:grid-cols-12 gap-6 items-start">
                <div className="2xl:col-span-8 min-w-0"><RiskPanel data={effectiveData} periodLabel={periodLabel} /></div>
                <div className="2xl:col-span-4 min-w-0"><ReviewQueue items={queue} canAttestRisk={canAttestRisk} /></div>
              </div>
            </Reveal>

            {/* ── 4. Governance ── */}
            <Reveal className="space-y-6">
              <SectionHeading title="Governance" sub="AI tool usage, leaked credentials and audit evidence" />
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <ShadowAiPanel summary={seed ? "unavailable" : shadow} />
                <SecretsPanel counts={secretCounts} />
              </div>
              {!isDeveloperView && <EvidencePanel overview={seed ? "unavailable" : evidence} />}
            </Reveal>

            {/* ── 5. Repositories + activity ── */}
            <Reveal className="space-y-4">
              <SectionHeading title="Repositories & activity" sub="Where risk sits, and what changed recently" />
              <div className="grid grid-cols-1 2xl:grid-cols-12 gap-6 items-start">
                <div className="2xl:col-span-8 min-w-0"><RepoTable rows={repoRows} onExport={permissions.canExportData ? exportCSV : undefined} /></div>
                <div className="2xl:col-span-4 min-w-0"><ActivityList events={displayActivity} /></div>
              </div>
            </Reveal>
          </>
        )}
      </div>

      {SHOW_NEW_SCAN && <NewScanPanel open={scanPanelOpen} onClose={() => setScanPanelOpen(false)} />}
      {showShortcuts && <ShortcutsToast onClose={() => setShowShortcuts(false)} />}
    </AuthGuard>
  );
}
