"use client";
/**
 * Fix First: the open security findings across the org's code (the latest scan of each repository), in the order that
 * lowers real risk fastest -- severity weighed by whether the code can be reached and how strong the evidence is
 * (lib/fixFirst.ts, served by /api/fix-first). Findings in code nothing calls are set apart as safe to schedule later.
 */
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import AuthGuard from "@/components/AuthGuard";
import Tip from "@/components/Tip";
import { authedFetch } from "@/lib/useRealData";
import { burnDown, checklist, fixesForShare, splitByReach, type FixItem, type Severity } from "@/lib/fixFirst";
import { fileHref } from "@/lib/ruleUsage";
import { REACH_COLORS, REACH_DESC, REACH_LABEL } from "@/lib/signalClassification";

interface Payload { items: FixItem[]; total: number; repos: number; scannedAt: Record<string, string>; scope: "org" | "own" }

const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-rose-50 text-rose-700 border-rose-200", high: "bg-orange-50 text-orange-700 border-orange-200",
  medium: "bg-amber-50 text-amber-700 border-amber-200", low: "bg-slate-50 text-slate-600 border-slate-200",
};
const SELECT = "text-xs font-semibold text-gray-700 bg-white border border-gray-200 rounded-lg px-2.5 py-1.5 focus:outline-none focus:ring-2 focus:ring-indigo-200 max-w-[16rem]";
const TOP_CHOICES = [10, 25, 50] as const;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export default function FixFirstPage() {
  const [data, setData] = useState<Payload | null>(null);
  const [err, setErr] = useState<string | null>(null);
  // A link from the Repositories page names one (?repo=). The menu only renders once data has loaded on the client, so
  // reading the URL here can't differ from what the server rendered.
  const [repo, setRepo] = useState(() => (typeof window === "undefined" ? null : new URLSearchParams(window.location.search).get("repo")) ?? "all");
  const [severity, setSeverity] = useState<"all" | Severity>("all");
  const [top, setTop] = useState<number>(10);
  const [showDeferred, setShowDeferred] = useState(false);
  const [copied, setCopied] = useState<"idle" | "done" | "failed">("idle");

  useEffect(() => {
    authedFetch<Payload>("/api/fix-first").then(setData).catch(e => setErr(e instanceof Error ? e.message : "Couldn't rank your findings."));
  }, []);

  const repos = useMemo(() => [...new Set([...(data?.items ?? []).map(i => i.repo), ...(repo === "all" ? [] : [repo])])].sort((a, b) => a.localeCompare(b)), [data, repo]);
  const filtered = useMemo(() => (data?.items ?? []).filter(i => (repo === "all" || i.repo === repo) && (severity === "all" || i.severity === severity)), [data, repo, severity]);
  const { now, deferred } = useMemo(() => splitByReach(filtered), [filtered]);
  const shown = now.slice(0, top);
  const removed = burnDown(now, top);
  const half = fixesForShare(now, 50);
  const reachableCount = now.filter(i => i.reachability !== "unknown").length;

  async function copyChecklist() {
    try { await navigator.clipboard.writeText(checklist(now, top)); setCopied("done"); }
    catch { setCopied("failed"); }
  }

  return (
    <AuthGuard>
      <div className="max-w-6xl mx-auto space-y-5 pb-10">
        <div>
          <h1 className="text-xl font-black text-gray-900 tracking-tight">Fix First</h1>
          <p className="text-sm text-gray-500 mt-1 max-w-3xl">
            Your open security findings in the order that lowers real risk fastest. Severity counts, but so does whether an
            attacker can reach the code and how strong the evidence is: a critical finding in code nothing calls can wait
            behind a high one that user input reaches.
            {data?.scope === "own" && " You're seeing findings from your own pull requests."}
          </p>
        </div>

        {err && <p role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">{err}</p>}
        {!data && !err && <p className="text-sm text-gray-400">Ranking findings…</p>}

        {data && data.items.length === 0 && (
          <div className="rounded-2xl border border-gray-100 bg-white px-6 py-10 text-center">
            <p className="text-sm font-bold text-gray-900">Nothing to fix</p>
            <p className="text-xs text-gray-500 mt-1">
              {data.repos === 0 ? "No repository has been scanned yet." : `No open security findings in the latest scan of ${plural(data.repos, "repository", "repositories")}.`}
            </p>
          </div>
        )}

        {data && data.items.length > 0 && (
          <>
            <section aria-label="Where to start" className="rounded-2xl border border-indigo-100 bg-indigo-50/60 px-5 py-4">
              {now.length > 0 ? (
                <>
                  <p className="text-base font-black text-gray-900" data-testid="headline">
                    Fixing the top {removed.fixed} removes {removed.share}% of your exploitable risk.
                  </p>
                  <p className="text-xs text-gray-600 mt-1">
                    Half of it sits in {plural(half, "finding")} of {now.length}.
                    {deferred.length > 0 && ` ${plural(deferred.length, "more finding")} ${deferred.length === 1 ? "is" : "are"} in code nothing calls and can wait.`}
                  </p>
                  <div className="mt-3 h-2 rounded-full bg-white overflow-hidden" role="meter" aria-label="Share of risk removed by the top findings" aria-valuemin={0} aria-valuemax={100} aria-valuenow={removed.share}>
                    <div className="h-full bg-indigo-500" style={{ width: `${removed.share}%` }} />
                  </div>
                </>
              ) : (
                <p className="text-sm font-bold text-gray-900">Every open finding here is in code nothing calls: nothing urgent.</p>
              )}
            </section>

            <section aria-label="Summary" className="grid gap-3 sm:grid-cols-3">
              <Stat label="Findings to fix" value={String(now.length)} sub={`in ${plural(new Set(now.map(i => i.repo)).size, "repository", "repositories")}`} tip="Open security findings that aren't accepted, marked false positive, in tests or in vendored code." />
              <Stat label="Reachability known" value={String(reachableCount)} sub={`${now.length - reachableCount} the scanner could not decide`} tip="Findings whose call-graph or data-flow reachability the scanner could decide. Unknown ones are ranked as half as likely to matter." />
              <Stat label="Can wait" value={String(deferred.length)} sub="in code nothing calls" tone={deferred.length ? "good" : undefined} tip="Findings the call graph shows no path to. Still worth fixing, but not first." />
            </section>

            <div className="flex flex-wrap items-center gap-2">
              <label className="sr-only" htmlFor="ff-repo">Repository</label>
              <select id="ff-repo" value={repo} onChange={e => setRepo(e.target.value)} className={SELECT}>
                <option value="all">All repositories</option>
                {repos.map(r => <option key={r} value={r}>{r}</option>)}
              </select>
              <label className="sr-only" htmlFor="ff-sev">Severity</label>
              <select id="ff-sev" value={severity} onChange={e => setSeverity(e.target.value as "all" | Severity)} className={SELECT}>
                <option value="all">Any severity</option>
                {(["critical", "high", "medium", "low"] as const).map(s => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
              </select>
              <label className="sr-only" htmlFor="ff-top">How many</label>
              <select id="ff-top" value={top} onChange={e => setTop(Number(e.target.value))} className={SELECT}>
                {TOP_CHOICES.map(n => <option key={n} value={n}>Top {n}</option>)}
              </select>
              <button onClick={copyChecklist} disabled={now.length === 0} className="ml-auto text-xs font-bold px-3 py-1.5 rounded-lg border border-gray-200 bg-white text-gray-700 hover:bg-gray-50 disabled:opacity-50">
                {copied === "done" ? "Copied" : copied === "failed" ? "Couldn't copy" : `Copy top ${Math.min(top, now.length)} as a checklist`}
              </button>
            </div>

            {data.total > data.items.length && (
              <p className="text-xs text-amber-700">Showing the first {data.items.length} of {data.total} findings. Pick a repository to focus.</p>
            )}

            {now.length > 0 && <FindingList label="Fix first" items={shown} />}
            {now.length === 0 && filtered.length === 0 && <p className="text-sm text-gray-500">No findings match these filters.</p>}

            {deferred.length > 0 && (
              <section aria-label="Can wait" className="rounded-2xl border border-gray-100 bg-white px-4 py-3">
                <button onClick={() => setShowDeferred(v => !v)} aria-expanded={showDeferred} className="text-sm font-bold text-gray-900">
                  {showDeferred ? "▾" : "▸"} Can wait: {plural(deferred.length, "finding")} in code nothing calls
                </button>
                <p className="text-xs text-gray-500 mt-0.5">The call graph shows no path from an entry point to these lines. Schedule them, but after the list above.</p>
                {showDeferred && <div className="mt-2"><FindingList label="Can wait list" items={deferred} start={0} /></div>}
              </section>
            )}

            <details className="rounded-2xl border border-gray-100 bg-white px-4 py-3">
              <summary className="cursor-pointer text-xs font-bold text-gray-700">How the order is worked out</summary>
              <ul className="mt-2 space-y-1 text-xs text-gray-600 list-disc pl-5">
                <li>Severity sets the base: critical 40, high 20, medium 8, low 2.</li>
                <li>Reachability scales it: reached from an entry point or by traced user input ×1, called from application code ×0.75, not known ×0.5, in code nothing calls ×0.1.</li>
                <li>Evidence strength scales it from ×0.5 (a weak pattern) to ×1 (a confirmed data flow).</li>
                <li>The same finding repeated in a file adds a tenth per repeat (up to half again), and code the latest pull request added counts a tenth more: it&apos;s cheapest to fix while fresh.</li>
                <li>Findings you accepted or marked false positive, and those in tests or vendored code, are left out.</li>
              </ul>
            </details>
          </>
        )}
      </div>
    </AuthGuard>
  );
}

function FindingList({ label, items, start = 0 }: { label: string; items: FixItem[]; start?: number }) {
  return (
    <ol aria-label={label} className="rounded-2xl border border-gray-100 bg-white divide-y divide-gray-50">
      {items.map((i, k) => (
        <li key={i.key} className="px-4 py-3 flex gap-3">
          <span className="w-6 shrink-0 text-sm font-black text-gray-300 tabular-nums">{start + k + 1}</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${SEV_STYLE[i.severity]}`}>{i.severity}</span>
              <span className="text-sm font-semibold text-gray-900">{i.label}</span>
              {i.cwe && <span className="text-[10px] font-mono text-gray-400">{i.cwe}</span>}
              <Tip tip={i.reachReason ?? REACH_DESC[i.reachability]}>
                <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ring-1 ${REACH_COLORS[i.reachability].badge}`}>{REACH_LABEL[i.reachability]}</span>
              </Tip>
              {i.introduced && <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-indigo-50 text-indigo-700">New</span>}
            </div>
            <Link href={fileHref(i)} className="mt-0.5 block text-xs font-mono text-indigo-700 hover:underline truncate">
              {i.repo} · {i.file_path}{i.lines.length ? `:${i.lines.join(", ")}` : ""}
            </Link>
            <p className="text-[11px] text-gray-500 mt-0.5">{i.why.join(" · ")}</p>
          </div>
          <Tip tip="Relative priority: only the order and the shares mean anything.">
            <span className="shrink-0 text-xs font-black text-gray-700 tabular-nums cursor-help">{i.score}</span>
          </Tip>
        </li>
      ))}
    </ol>
  );
}

function Stat({ label, value, sub, tone, tip }: { label: string; value: string; sub: string; tone?: "good"; tip: string }) {
  return (
    <Tip tip={tip} className="flex">
      <div tabIndex={0} className="w-full cursor-help rounded-2xl border border-gray-100 bg-white px-4 py-3 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-200">
        <p className="text-[10px] font-black uppercase tracking-widest text-gray-400">{label}</p>
        <p className={`text-2xl font-black tabular-nums mt-1 ${tone === "good" ? "text-emerald-600" : "text-gray-900"}`}>{value}</p>
        <p className="text-[11px] text-gray-500 mt-0.5 leading-snug">{sub}</p>
      </div>
    </Tip>
  );
}
