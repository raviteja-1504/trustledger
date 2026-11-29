"use client";

/**
 * Dashboard hero: the Trust Score (lib/governanceScore.ts, computed by /api/trust-score), its 30-day history, the six
 * dimensions with their grades, and the actions worth the most points. Everything here is the server's score; in
 * demo mode only a total is known, so only the total is shown.
 */
import Link from "next/link";
import type { Dimension, GovernanceScore, ScoreAction } from "@/lib/governanceScore";
import CountUp from "@/components/motion/CountUp";
import { stagger } from "@/components/motion/Reveal";
import { spotlightMove } from "@/components/motion/spotlight";

export interface TrustHistoryPoint { day: string; total: number }

const BAND_COLOR: Record<GovernanceScore["band"], string> = {
  Excellent: "#34d399", Good: "#4ade80", Fair: "#fbbf24", Poor: "#fb923c", Critical: "#f87171",
};
const GRADE_COLOR: Record<Dimension["grade"], string> = {
  A: "#34d399", B: "#a3e635", C: "#fbbf24", D: "#fb923c", F: "#f87171",
};

export function bandFor(total: number): GovernanceScore["band"] {
  return total >= 850 ? "Excellent" : total >= 700 ? "Good" : total >= 550 ? "Fair" : total >= 400 ? "Poor" : "Critical";
}

/** The top `n` actions across all dimensions, most points first; one per destination so the list isn't repetitive. */
export function topActions(dimensions: readonly Pick<Dimension, "actions">[], n = 3): ScoreAction[] {
  const all = dimensions.flatMap(d => d.actions).filter(a => a.gain > 0).sort((a, b) => b.gain - a.gain);
  const seen = new Set<string>();
  const out: ScoreAction[] = [];
  for (const a of all) {
    if (seen.has(a.label)) continue;
    seen.add(a.label); out.push(a);
    if (out.length === n) break;
  }
  return out;
}

/** Change over the history window: latest snapshot minus the one at least `days` back (null without enough history). */
export function scoreDelta(history: readonly TrustHistoryPoint[], days = 7): number | null {
  if (history.length < 2) return null;
  const last = history[history.length - 1];
  const cutoff = new Date(Date.parse(last.day) - days * 86400_000).toISOString().slice(0, 10);
  const base = [...history].reverse().find(p => p.day <= cutoff) ?? history[0];
  return base === last ? null : last.total - base.total;
}

function Ring({ total, color }: { total: number | null; color: string }) {
  const r = 52, c = 2 * Math.PI * r;
  const frac = total == null ? 0 : Math.max(0, Math.min(1, total / 1000));
  return (
    <svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label={total == null ? "Trust Score loading" : `Trust Score ${total} out of 1000`}>
      <circle cx="66" cy="66" r={r} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth="10" />
      <circle className="tl-ring-draw" cx="66" cy="66" r={r} fill="none" stroke={color} strokeWidth="10" strokeLinecap="round"
        strokeDasharray={`${c * frac} ${c}`} transform="rotate(-90 66 66)" style={{ transition: "stroke-dasharray 0.8s ease" }} />
      <text x="66" y="64" textAnchor="middle" fill="#fff" fontSize="32" fontWeight="900" style={{ fontVariantNumeric: "tabular-nums" }}><CountUp as="tspan" value={total ?? "—"} duration={1300} /></text>
      <text x="66" y="84" textAnchor="middle" fill="rgba(255,255,255,0.45)" fontSize="11" fontWeight="600">of 1000</text>
    </svg>
  );
}

function Sparkline({ points }: { points: readonly TrustHistoryPoint[] }) {
  if (points.length < 2) return <p className="text-[11px] text-white/40">History builds up daily.</p>;
  const W = 220, H = 44, pad = 3;
  const vals = points.map(p => p.total);
  const min = Math.min(...vals), max = Math.max(...vals), span = Math.max(max - min, 20);
  const x = (i: number) => pad + (i / (points.length - 1)) * (W - pad * 2);
  const y = (v: number) => H - pad - ((v - min) / span) * (H - pad * 2);
  const d = vals.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
  return (
    <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id="trust-spark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#818cf8" stopOpacity="0.45" /><stop offset="1" stopColor="#818cf8" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path className="tl-fade" d={`${d} L${x(vals.length - 1)},${H} L${x(0)},${H} Z`} fill="url(#trust-spark)" />
      <path className="tl-line" pathLength={1} d={d} fill="none" stroke="#a5b4fc" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
      <circle className="tl-pop" cx={x(vals.length - 1)} cy={y(vals[vals.length - 1])} r="3" fill="#fff" />
    </svg>
  );
}

export default function TrustHero({ score, history, demoTotal, loading }: {
  score: GovernanceScore | null;
  history: readonly TrustHistoryPoint[];
  /** Demo mode: a local estimate of the total only. */
  demoTotal?: number | null;
  loading?: boolean;
}) {
  // an org that has scanned nothing has no score (it used to read 790 "Good" for having no findings)
  const unscored = !!score && score.scored === false;
  const total = unscored ? null : (score?.total ?? demoTotal ?? null);
  const band = unscored ? null : (score?.band ?? (total != null ? bandFor(total) : null));
  const color = band ? BAND_COLOR[band] : "#818cf8";
  const delta = scoreDelta(history);
  const actions = score ? topActions(score.dimensions) : [];

  return (
    <section aria-label="Trust Score" className="relative overflow-hidden rounded-3xl text-white"
      style={{ background: "radial-gradient(120% 140% at 0% 0%, #312e81 0%, #1e1b4b 38%, #0b1020 100%)" }}>
      <div className="tl-orb absolute pointer-events-none" aria-hidden="true" />
      <div className="tl-orb2 absolute pointer-events-none" aria-hidden="true" />
      <div className="tl-pills" aria-hidden="true"><span /><span /><span /></div>
      <div className="absolute inset-0 pointer-events-none opacity-[0.07]"
        style={{ backgroundImage: "linear-gradient(rgba(255,255,255,0.6) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,0.6) 1px, transparent 1px)", backgroundSize: "28px 28px" }} />
      {/* Score and "Do next" side by side; the six drivers get a full-width row below, so labels fit on one line. */}
      <div className="relative grid grid-cols-1 lg:grid-cols-[auto_minmax(0,1fr)] gap-8 lg:gap-x-12 lg:gap-y-6 p-6 sm:p-8">

        {/* Score */}
        <div className="flex items-center gap-5">
          <Ring total={loading ? null : total} color={color} />
          <div className="min-w-0 space-y-2">
            <p className="text-[11px] font-bold uppercase tracking-[0.14em] text-indigo-200/70">Trust Score</p>
            {band && <p className="text-2xl font-black leading-none" style={{ color }}>{band}</p>}
            {unscored && <p className="text-lg font-black leading-tight text-white/90">No score yet</p>}
            {delta != null && (
              <p className={`text-xs font-semibold ${delta > 0 ? "text-emerald-300" : delta < 0 ? "text-rose-300" : "text-white/50"}`}>
                {delta > 0 ? "▲" : delta < 0 ? "▼" : "■"} {Math.abs(delta)} pts in 7 days
              </p>
            )}
            {!unscored && <div className="w-44"><Sparkline points={history} /></div>}
            <Link href="/trust-score" className="inline-block text-xs font-semibold text-indigo-200 hover:text-white">How it&apos;s calculated →</Link>
          </div>
        </div>

        {/* Next actions */}
        <div onPointerMove={spotlightMove} className="tl-spot rounded-2xl bg-white/[0.06] ring-1 ring-white/10 p-5 self-start">
          <span className="tl-shine" aria-hidden="true" />
          <p className="text-[11px] font-bold uppercase tracking-[0.14em] text-indigo-200/70 mb-2.5">Do next</p>
          {unscored ? (
            <p className="text-sm text-white/80 leading-relaxed">
              Your Trust Score appears after your first scan. <Link href="/onboarding" className="font-semibold text-indigo-200 underline underline-offset-2 hover:text-white">Connect a repository</Link> and open a pull request: nothing has been measured yet, so there is nothing to score.
            </p>
          ) : actions.length ? (
            <ol className="tl-stagger space-y-2.5">
              {actions.map((a, i) => (
                <li key={a.label}>
                  <Link href={a.href} className="group flex items-start gap-2.5 rounded-xl px-2 py-1.5 -mx-2 hover:bg-white/[0.06]">
                    <span className="mt-0.5 w-5 h-5 rounded-full bg-white/10 text-[10px] font-black flex items-center justify-center shrink-0">{i + 1}</span>
                    <span className="min-w-0 flex-1 text-sm text-white/90 leading-snug group-hover:text-white">{a.label}</span>
                    <span className="text-xs font-black text-emerald-300 tabular-nums shrink-0 whitespace-nowrap">+{a.gain} pts</span>
                  </Link>
                </li>
              ))}
            </ol>
          ) : (
            <p className="text-xs text-white/55 leading-relaxed">
              {score ? "Nothing to win back — every dimension is at full marks." : "Your highest-value fixes appear here once the score is calculated."}
            </p>
          )}
        </div>
        {/* Dimensions */}
        <div className="min-w-0 lg:col-span-2 pt-6 border-t border-white/10">
          <p className="text-[11px] font-bold uppercase tracking-[0.14em] text-indigo-200/70 mb-4">What drives it</p>
          {score && !unscored ? (
            <ul className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-x-10 gap-y-5">
              {score.dimensions.map((d, di) => (
                <li key={d.key} className="min-w-0">
                  <div className="flex items-start justify-between gap-3">
                    <span className="min-w-0 text-sm font-semibold text-white/90 leading-snug">{d.label}</span>
                    <span className="flex items-baseline gap-1.5 shrink-0 whitespace-nowrap">
                      <span className="text-xs tabular-nums text-white/55">{d.points}/{d.max_points}</span>
                      <span className="text-sm font-black text-right min-w-[1rem]" style={{ color: GRADE_COLOR[d.grade] }}>{d.grade}</span>
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 rounded-full bg-white/10 overflow-hidden">
                    <div className="tl-grow h-full rounded-full" style={{ width: `${Math.round(d.value * 100)}%`, background: GRADE_COLOR[d.grade], ...stagger(di) }} />
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-white/55">
              {unscored ? "The six drivers (open risk, review, fix deadlines, approved AI tools, scan coverage and leaked secrets) are scored once your first scan lands. Until then there is nothing to grade." : loading ? "Calculating from your scans, reviews, findings and AI tool usage…" : "Open risk, review of risky code, fix deadlines, approved AI tools, scan coverage and leaked secrets — each scored from your real data."}
            </p>
          )}
        </div>

      </div>
    </section>
  );
}
