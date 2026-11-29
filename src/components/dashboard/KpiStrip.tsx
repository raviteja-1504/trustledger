"use client";

/**
 * Six headline numbers, each a different question and each a link to where it's handled. Tone (good / warn / bad)
 * comes from the number itself, never from a target the data doesn't support.
 */
import { useRef } from "react";
import Link from "next/link";
import CountUp from "@/components/motion/CountUp";
import { stagger, useReveal } from "@/components/motion/Reveal";
import { spotlightLeave, spotlightMove } from "@/components/motion/spotlight";

export type KpiTone = "good" | "warn" | "bad" | "neutral";

export interface Kpi {
  key: string;
  label: string;
  value: string;
  sub: string;
  href: string;
  tone: KpiTone;
  /** 0-1 for a progress bar under the value (coverage-style metrics). */
  progress?: number;
}

const TONE: Record<KpiTone, { bar: string; value: string; icon: string; glow: string; status: string; label: string; neon: string }> = {
  good:    { bar: "bg-emerald-400", value: "text-emerald-300", icon: "bg-emerald-400/10 text-emerald-300 ring-emerald-400/30", glow: "from-emerald-400",  status: "text-emerald-300 bg-emerald-400/10", label: "On track",   neon: "rgba(52,211,153,0.45)" },
  warn:    { bar: "bg-amber-400",   value: "text-amber-300",   icon: "bg-amber-400/10 text-amber-300 ring-amber-400/30",       glow: "from-amber-400",    status: "text-amber-300 bg-amber-400/10",     label: "Needs work", neon: "rgba(251,191,36,0.45)" },
  bad:     { bar: "bg-rose-400",    value: "text-rose-300",    icon: "bg-rose-400/10 text-rose-300 ring-rose-400/30",          glow: "from-rose-400",     status: "text-rose-300 bg-rose-400/10",       label: "Act now",    neon: "rgba(251,113,133,0.5)" },
  neutral: { bar: "bg-indigo-400",  value: "text-slate-200",   icon: "bg-white/5 text-slate-300 ring-white/15",                glow: "from-slate-400",    status: "text-slate-400 bg-white/5",          label: "No data",    neon: "rgba(148,163,184,0.25)" },
};

function KpiIcon({ k }: { k: string }) {
  const p = { width: 16, height: 16, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 2, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true };
  switch (k) {
    case "unreviewed": return <svg {...p}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" /><line x1="12" y1="12" x2="12" y2="15" /><line x1="12" y1="18" x2="12.01" y2="18" /></svg>;
    case "signoff":    return <svg {...p}><rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></svg>;
    case "sla":        return <svg {...p}><circle cx="12" cy="12" r="9" /><polyline points="12 7 12 12 15 14" /></svg>;
    case "secrets":    return <svg {...p}><circle cx="8" cy="15" r="4" /><path d="M10.85 12.15 19 4" /><path d="m18 5 2 2" /><path d="m15 8 2 2" /></svg>;
    case "review":     return <svg {...p}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" /><polyline points="9 12 11 14 15 10" /></svg>;
    default:           return <svg {...p}><path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2" /><rect x="7" y="7" width="10" height="10" rx="1" /></svg>;
  }
}

export interface KpiInput {
  unreviewedHighRisk: number;
  unreviewedCritical: number;
  awaitingSignoffRepos: number;
  slaBreaches: number;
  openSecrets: number | null;
  openCriticalSecrets: number | null;
  reviewCoverage: number | null;
  reviewedFiles: number | null;
  totalHighRiskFiles: number | null;
  scanCoverage: number;
  reposScanned7d: number;
  reposConnected: number;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function buildKpis(k: KpiInput): Kpi[] {
  return [
    {
      key: "unreviewed", label: "Unreviewed high-risk", value: String(k.unreviewedHighRisk),
      sub: k.unreviewedHighRisk ? `${k.unreviewedCritical} critical · need sign-off` : "Every HIGH/CRITICAL file signed off",
      href: "#review-queue", tone: k.unreviewedCritical ? "bad" : k.unreviewedHighRisk ? "warn" : "good",
    },
    {
      key: "signoff", label: "Repos awaiting sign-off", value: String(k.awaitingSignoffRepos),
      sub: k.awaitingSignoffRepos ? "Merges held by the gate" : "No merges held",
      href: "#repositories", tone: k.awaitingSignoffRepos ? "warn" : "good",
    },
    {
      key: "sla", label: "Past fix deadline", value: String(k.slaBreaches),
      sub: k.slaBreaches ? "HIGH/CRITICAL beyond SLA" : "All within deadline",
      href: "/sla", tone: k.slaBreaches ? "bad" : "good",
    },
    {
      key: "secrets", label: "Open secrets", value: k.openSecrets == null ? "—" : String(k.openSecrets),
      sub: k.openSecrets == null ? "Loading…" : k.openSecrets ? `${k.openCriticalSecrets ?? 0} critical · rotate & resolve` : "No leaked credentials open",
      href: "/secrets", tone: k.openSecrets == null ? "neutral" : k.openCriticalSecrets ? "bad" : k.openSecrets ? "warn" : "good",
    },
    {
      key: "review", label: "High-risk reviewed",
      value: k.reviewCoverage == null ? "—" : `${Math.round(k.reviewCoverage * 100)}%`,
      sub: k.totalHighRiskFiles ? `${k.reviewedFiles ?? 0} of ${plural(k.totalHighRiskFiles, "file")}` : "No high-risk files in this period",
      href: "#review-queue", progress: k.reviewCoverage ?? undefined,
      tone: k.reviewCoverage == null || !k.totalHighRiskFiles ? "neutral" : k.reviewCoverage >= 0.9 ? "good" : k.reviewCoverage >= 0.5 ? "warn" : "bad",
    },
    {
      key: "coverage", label: "Scanned in 7 days", value: `${Math.round(k.scanCoverage * 100)}%`,
      sub: `${k.reposScanned7d} of ${plural(k.reposConnected, "repo")}`,
      href: "/scans", progress: k.scanCoverage,
      tone: !k.reposConnected ? "neutral" : k.scanCoverage >= 0.8 ? "good" : k.scanCoverage >= 0.5 ? "warn" : "bad",
    },
  ];
}

function KpiCard({ k, index }: { k: Kpi; index: number }) {
  const t = TONE[k.tone];
  const ref = useRef<HTMLAnchorElement>(null);
  useReveal(ref);
  return (
    <Link ref={ref} href={k.href} onPointerMove={spotlightMove} onPointerLeave={spotlightLeave} data-tilt=""
            className="tl-spot tl-tilt group relative overflow-hidden rounded-2xl border p-5 hover:border-white/25"
      style={{ ...stagger(index), borderColor: "rgba(255,255,255,0.1)", background: `radial-gradient(120% 90% at 100% 0%, ${t.neon.replace(/[\d.]+\)$/, "0.10)")}, transparent 60%), rgba(255,255,255,0.04)`, boxShadow: "0 1px 0 rgba(255,255,255,0.05) inset, 0 18px 40px rgba(0,0,0,0.3)", backdropFilter: "blur(14px)" }}>
      <span className="tl-shine" aria-hidden="true" />
      <span className={`absolute inset-x-0 top-0 h-px bg-gradient-to-r ${t.glow} via-transparent to-transparent`} aria-hidden="true" />
      <div className="relative z-[2] flex items-start justify-between gap-2">
        <span className={`w-9 h-9 rounded-xl ring-1 flex items-center justify-center shrink-0 transition-transform duration-300 group-hover:scale-110 group-hover:-rotate-3 ${t.icon}`}><KpiIcon k={k.key} /></span>
        <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full whitespace-nowrap ${t.status}`}>{t.label}</span>
      </div>
      <p className="relative z-[2] mt-4 text-[11px] font-semibold uppercase tracking-wide text-slate-400 leading-snug">{k.label}</p>
      <CountUp as="p" value={k.value} duration={1300} style={stagger(index)} className={`tl-numpop relative z-[2] mt-1 text-3xl leading-none font-black tabular-nums tracking-tight ${t.value}`} />
      {k.progress != null && (
        <div className="relative z-[2] mt-3 h-1.5 rounded-full bg-gray-100 overflow-hidden">
          <div className={`tl-grow h-full rounded-full ${t.bar}`} style={{ width: `${Math.round(Math.max(0, Math.min(1, k.progress)) * 100)}%`, ...stagger(index) }} />
        </div>
      )}
      <p className="relative z-[2] mt-2.5 pr-4 text-[11px] text-slate-400 leading-snug">{k.sub}</p>
      <span className="absolute bottom-4 right-4 z-[2] text-slate-500 transition-all duration-300 group-hover:text-cyan-300 group-hover:translate-x-1" aria-hidden="true">→</span>
    </Link>
  );
}

export default function KpiStrip({ kpis }: { kpis: readonly Kpi[] }) {
  return (
    // Six across only on wide screens; labels and notes wrap instead of being cut.
    <div className="grid grid-cols-1 min-[420px]:grid-cols-2 md:grid-cols-3 2xl:grid-cols-6 gap-5">
      {kpis.map((k, i) => <KpiCard key={k.key} k={k} index={i} />)}
    </div>
  );
}
