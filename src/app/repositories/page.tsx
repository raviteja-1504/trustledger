"use client";
/**
 * Repositories: every connected repository in one table -- risk now, which way it's moving, sign-off, secrets, who works
 * on it -- and, first, the coverage gaps: repositories TrustLedger isn't really watching (lib/repoInventory.ts, served
 * by /api/repos/inventory). Each row opens the repository's page; its finding count opens Fix First for it.
 */
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import AuthGuard from "@/components/AuthGuard";
import Tip from "@/components/Tip";
import { authedFetch } from "@/lib/useRealData";
import { relativeTime } from "@/lib/timezone";
import { GAP_INFO, sortInventory, CONCENTRATION_SHARE, RECENT_DAYS, TREND_DAYS, type Gap, type InventorySort, type InventorySummary, type RepoRow } from "@/lib/repoInventory";

interface Payload { repos: RepoRow[]; summary: InventorySummary; scope: "org" | "own"; baselines: boolean }

const SELECT = "text-xs font-semibold text-gray-700 bg-white border border-gray-200 rounded-lg px-2.5 py-1.5 focus:outline-none focus:ring-2 focus:ring-indigo-200";
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const repoHref = (repo: string) => `/repo/${repo}`;
const GAP_ORDER: Gap[] = ["never_scanned", "last_failed", "stale", "partial", "no_baseline"];

export default function RepositoriesPage() {
  const [data, setData] = useState<Payload | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [sort, setSort] = useState<InventorySort>("risk");
  const [gapsOnly, setGapsOnly] = useState(false);
  const [gap, setGap] = useState<Gap | null>(null);

  useEffect(() => {
    authedFetch<Payload>("/api/repos/inventory").then(setData).catch(e => setErr(e instanceof Error ? e.message : "Couldn't load your repositories."));
  }, []);

  const rows = useMemo(() => {
    const s = q.trim().toLowerCase();
    return sortInventory((data?.repos ?? []).filter(r =>
      (!s || r.repo.toLowerCase().includes(s)) && (!gapsOnly || r.gaps.length > 0) && (!gap || r.gaps.includes(gap))), sort);
  }, [data, q, sort, gapsOnly, gap]);
  const monitored = rows.filter(r => r.active);
  const off = rows.filter(r => !r.active);
  const sum = data?.summary;

  return (
    <AuthGuard>
      <div className="max-w-7xl mx-auto space-y-5 pb-10">
        <div>
          <h1 className="text-xl font-black text-gray-900 tracking-tight">Repositories</h1>
          <p className="text-sm text-gray-500 mt-1 max-w-3xl">
            Every connected repository: how risky it is now, which way that&apos;s moving, and whether it&apos;s really being
            watched. A repository nobody scans looks clean, so coverage gaps come first.
            {data?.scope === "own" && " Scan figures are from your own pull requests."}
          </p>
        </div>

        {err && <p role="alert" className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">{err}</p>}
        {!data && !err && <p className="text-sm text-gray-400">Loading repositories…</p>}

        {data && data.repos.length === 0 && (
          <div className="rounded-2xl border border-gray-100 bg-white px-6 py-10 text-center">
            <p className="text-sm font-bold text-gray-900">No repositories connected</p>
            <p className="text-xs text-gray-500 mt-1">Connect your GitHub repositories in <Link href="/settings?tab=repositories" className="text-indigo-700 underline">Settings</Link> to start scanning them.</p>
          </div>
        )}

        {data && sum && data.repos.length > 0 && (
          <>
            <section aria-label="Summary" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Stat label="Monitored" value={String(sum.monitored)} sub={sum.off ? `${sum.off} switched off` : "all connected repositories"} tip="Repositories switched on for scanning." />
              <Stat label={`Scanned in ${RECENT_DAYS} days`} value={sum.monitored ? `${Math.round((sum.recent / sum.monitored) * 100)}%` : "—"} sub={`${sum.recent} of ${sum.monitored}`}
                tone={sum.monitored && sum.recent < sum.monitored ? "warn" : undefined} tip={`Monitored repositories with a pull-request scan or default-branch scan in the last ${RECENT_DAYS} days.`} />
              <Stat label="Coverage gaps" value={String(sum.withGaps)} sub={sum.withGaps ? plural(sum.withGaps, "repository", "repositories") + " not fully watched" : "every repository is covered"}
                tone={sum.withGaps ? "bad" : "good"} tip="Never scanned, quiet for a month, last scan failed or partial, or default branch never scanned." />
              <Stat label="Risk concentration" value={sum.concentration ? `${sum.concentration.repos} of ${sum.concentration.of}` : "—"}
                sub={sum.concentration ? `repositories hold ${CONCENTRATION_SHARE}% of the risk` : "no open findings"} tip="The fewest repositories that together carry most of the org's open risk: where a security push pays off first." />
            </section>

            {sum.withGaps > 0 && (
              <section aria-label="Coverage gaps" className="rounded-2xl border border-rose-100 bg-rose-50/50 px-4 py-3">
                <p className="text-sm font-bold text-gray-900">Coverage gaps</p>
                <p className="text-xs text-gray-600 mt-0.5">Fix these first: until they&apos;re covered, the numbers below can&apos;t be trusted for these repositories.</p>
                <ul className="mt-2 space-y-1.5">
                  {GAP_ORDER.filter(g => sum.gapCounts[g] > 0).map(g => (
                    <li key={g} className="flex flex-wrap items-baseline gap-x-2 text-xs">
                      <button onClick={() => setGap(cur => (cur === g ? null : g))} aria-pressed={gap === g}
                        className={`font-bold underline-offset-2 hover:underline ${gap === g ? "text-rose-800 underline" : "text-rose-700"}`}>
                        {GAP_INFO[g].label}: {plural(sum.gapCounts[g], "repository", "repositories")}
                      </button>
                      <span className="text-gray-600">{GAP_INFO[g].why} {GAP_INFO[g].action}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor="repo-search" className="sr-only">Search repositories</label>
              <input id="repo-search" value={q} onChange={e => setQ(e.target.value)} placeholder="Search repositories…"
                className="text-sm px-3 py-2 rounded-xl border border-gray-200 bg-white w-64 max-w-full focus:outline-none focus:ring-2 focus:ring-indigo-200" />
              <label htmlFor="repo-sort" className="sr-only">Sort by</label>
              <select id="repo-sort" value={sort} onChange={e => setSort(e.target.value as InventorySort)} className={SELECT}>
                <option value="risk">Highest risk first</option>
                <option value="gaps">Most gaps first</option>
                <option value="activity">Recently active first</option>
                <option value="name">Name</option>
              </select>
              <label className="flex items-center gap-1.5 text-xs font-semibold text-gray-700">
                <input type="checkbox" checked={gapsOnly} onChange={e => setGapsOnly(e.target.checked)} /> Only with gaps
              </label>
              {gap && <button onClick={() => setGap(null)} className="text-xs font-bold text-indigo-700 underline">Clear “{GAP_INFO[gap].label}”</button>}
            </div>

            {monitored.length > 0 ? (
              <div className="rounded-2xl border border-gray-100 bg-white overflow-x-auto">
                <table className="w-full text-xs" aria-label="Monitored repositories">
                  <thead>
                    <tr className="text-left text-[10px] font-black uppercase tracking-widest text-gray-400 border-b border-gray-100">
                      <th className="px-4 py-2">Repository</th>
                      <th className="px-3 py-2"><Tip tip="The latest scan's open findings as Fix First scores them, plus the default branch's open findings weighted by severity. Relative."><span className="cursor-help">Risk</span></Tip></th>
                      <th className="px-3 py-2"><Tip tip={`Open findings on the default branch, and the change over the last ${TREND_DAYS} days.`}><span className="cursor-help">Default branch</span></Tip></th>
                      <th className="px-3 py-2">Latest scan</th>
                      <th className="px-3 py-2"><Tip tip="Open security findings in the latest completed scan; opens Fix First for this repository."><span className="cursor-help">To fix</span></Tip></th>
                      <th className="px-3 py-2"><Tip tip="Critical and high files in the latest scan that a reviewer has signed off."><span className="cursor-help">Sign-off</span></Tip></th>
                      <th className="px-3 py-2">Secrets</th>
                      <th className="px-3 py-2">Contributors</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-gray-50">
                    {monitored.map(r => <Row key={r.repo} r={r} baselines={data.baselines} />)}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-sm text-gray-500">No repositories match.</p>
            )}

            {off.length > 0 && (
              <section aria-label="Not monitored" className="rounded-2xl border border-gray-100 bg-white px-4 py-3">
                <p className="text-sm font-bold text-gray-900">Not monitored ({off.length})</p>
                <p className="text-xs text-gray-500 mt-0.5">Switched off: not scanned and not counted. Switch one back on in <Link href="/settings?tab=repositories" className="text-indigo-700 underline">Settings</Link>.</p>
                <ul className="mt-2 flex flex-wrap gap-2">
                  {off.map(r => <li key={r.repo}><Link href={repoHref(r.repo)} className="text-xs font-mono text-gray-600 hover:underline">{r.repo}</Link></li>)}
                </ul>
              </section>
            )}

            <details className="rounded-2xl border border-gray-100 bg-white px-4 py-3">
              <summary className="cursor-pointer text-xs font-bold text-gray-700">How these numbers are worked out</summary>
              <ul className="mt-2 space-y-1 text-xs text-gray-600 list-disc pl-5">
                <li>Risk adds the latest completed scan&apos;s open findings, scored as on Fix First (severity × reachability × evidence), to the default branch&apos;s open findings weighted by severity (critical 40, high 20, medium 8, low 2). Only the order means anything.</li>
                <li>A queued, running or failed scan doesn&apos;t replace the last completed one: its findings stay until a newer scan finishes.</li>
                <li>Accepted and false-positive findings, tests and vendored code don&apos;t count.</li>
                {!data.baselines && <li>Default-branch scans aren&apos;t set up on this database yet, so that column is empty and “Default branch not scanned” isn&apos;t checked.</li>}
              </ul>
            </details>
          </>
        )}
      </div>
    </AuthGuard>
  );
}

function Row({ r, baselines }: { r: RepoRow; baselines: boolean }) {
  const pending = r.signoff.required - r.signoff.attested;
  return (
    <tr className="align-top">
      <td className="px-4 py-2.5">
        <Link href={repoHref(r.repo)} className="font-mono font-semibold text-indigo-700 hover:underline">{r.repo}</Link>
        {r.gaps.length > 0 && (
          <div className="mt-1 flex flex-wrap gap-1">
            {r.gaps.map(g => (
              <Tip key={g} tip={`${GAP_INFO[g].why} ${GAP_INFO[g].action}`}>
                <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 ring-1 ring-rose-200">{GAP_INFO[g].label}</span>
              </Tip>
            ))}
          </div>
        )}
      </td>
      <td className="px-3 py-2.5 font-black tabular-nums text-gray-900">{r.risk > 0 ? r.risk : <span className="text-gray-300">0</span>}</td>
      <td className="px-3 py-2.5 tabular-nums">
        {r.debt ? (
          <>
            <span className="font-bold text-gray-900">{plural(r.debt.open, "open")}</span>
            {r.debt.delta != null && r.debt.delta !== 0 && (
              <span className={`ml-1.5 font-bold ${r.debt.delta > 0 ? "text-rose-600" : "text-emerald-600"}`} aria-label={`${r.debt.delta > 0 ? "up" : "down"} ${Math.abs(r.debt.delta)} in ${TREND_DAYS} days`}>
                {r.debt.delta > 0 ? "▲" : "▼"}{Math.abs(r.debt.delta)}
              </span>
            )}
            <div className="text-[11px] text-gray-500">{r.debt.critical} critical · {r.debt.high} high{r.debt.complete ? "" : " · partial"}</div>
          </>
        ) : <span className="text-gray-400">{baselines ? "Not scanned" : "—"}</span>}
      </td>
      <td className="px-3 py-2.5">
        {r.lastScan ? (
          <>
            <span className="text-gray-900">{relativeTime(r.lastScan.at)}</span>
            {r.lastScan.status !== "completed" && <span className={`ml-1.5 text-[10px] font-bold ${r.lastScan.status === "failed" ? "text-rose-600" : "text-amber-600"}`}>{r.lastScan.status}</span>}
            <div className="text-[11px] text-gray-500">{plural(r.scans30d, "scan")} in 30 days</div>
          </>
        ) : <span className="text-gray-400">Never</span>}
      </td>
      <td className="px-3 py-2.5 tabular-nums">
        {r.findings.total > 0 ? (
          <Link href={`/fix-first?repo=${encodeURIComponent(r.repo)}`} className="font-bold text-indigo-700 hover:underline">
            {r.findings.total}
          </Link>
        ) : <span className="text-gray-400">{r.scanId ? "0" : "—"}</span>}
        {(r.findings.bySeverity.critical > 0 || r.findings.bySeverity.high > 0) && (
          <div className="text-[11px] text-gray-500">{r.findings.bySeverity.critical} critical · {r.findings.bySeverity.high} high</div>
        )}
      </td>
      <td className="px-3 py-2.5 tabular-nums">
        {r.signoff.required > 0 ? (
          <span className={pending > 0 ? "font-bold text-amber-700" : "font-bold text-emerald-700"}>{r.signoff.attested}/{r.signoff.required}</span>
        ) : <span className="text-gray-400">—</span>}
      </td>
      <td className="px-3 py-2.5 tabular-nums">{r.secrets > 0 ? <span className="font-bold text-rose-600">{r.secrets}</span> : <span className="text-gray-400">0</span>}</td>
      <td className="px-3 py-2.5 text-gray-600">{r.contributors.length ? r.contributors.join(", ") : <span className="text-gray-400">—</span>}</td>
    </tr>
  );
}

function Stat({ label, value, sub, tone, tip }: { label: string; value: string; sub: string; tone?: "warn" | "bad" | "good"; tip: string }) {
  return (
    <Tip tip={tip} className="flex">
      <div tabIndex={0} className="w-full cursor-help rounded-2xl border border-gray-100 bg-white px-4 py-3 focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-200">
        <p className="text-[10px] font-black uppercase tracking-widest text-gray-400">{label}</p>
        <p className={`text-2xl font-black tabular-nums mt-1 ${tone === "bad" ? "text-rose-600" : tone === "warn" ? "text-amber-600" : tone === "good" ? "text-emerald-600" : "text-gray-900"}`}>{value}</p>
        <p className="text-[11px] text-gray-500 mt-0.5 leading-snug">{sub}</p>
      </div>
    </Tip>
  );
}
