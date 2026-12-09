"use client";

/**
 * The default branch's security debt (/api/repos/security-debt, lib/baselineScan.ts): what the branch itself carries, apart
 * from what any pull request adds. Hidden entirely while baselines are not set up on the database; says plainly when the
 * branch has not been baselined yet.
 */
import { useEffect, useState } from "react";
import { authedFetch } from "@/lib/useRealData";
import { relativeTime, formatDateOnly } from "@/lib/timezone";
import type { DebtSummary } from "@/lib/baselineScan";

export interface SecurityDebtResponse {
  available: boolean;
  latest: { branch: string; commit_sha: string; created_at: string; complete: boolean; files_scanned: number; files_inherited: number; summary: DebtSummary | null } | null;
  trend: Array<{ created_at: string; commit_sha: string; open: number; total: number; critical: number; high: number }>;
  top_files: Array<{ path: string; critical: number; high: number; medium: number; low: number }>;
}

/** "down 5 since 12 Nov" / "up 2 since …" / "unchanged since …"; null with fewer than two points. */
export function trendLine(trend: SecurityDebtResponse["trend"], fmt: (iso: string) => string): string | null {
  if (trend.length < 2) return null;
  const first = trend[0], last = trend[trend.length - 1];
  const d = last.open - first.open;
  const since = `since ${fmt(first.created_at)}`;
  return d === 0 ? `Unchanged ${since}` : d < 0 ? `Down ${-d} ${since}` : `Up ${d} ${since}`;
}

export default function SecurityDebtPanel({ repo, tz }: { repo: string; tz: string }) {
  const [data, setData] = useState<SecurityDebtResponse | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    authedFetch<SecurityDebtResponse>(`/api/repos/security-debt?repo=${encodeURIComponent(repo)}`)
      .then(d => { if (live) { setData(d); setFailed(false); } })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [repo]);

  if (failed) return <section aria-label="Default-branch security debt" className="section-card px-5 py-4 text-xs text-gray-500">Couldn&apos;t load the default branch&apos;s security debt.</section>;
  if (!data || !data.available) return null;

  const s = data.latest?.summary;
  const trend = trendLine(data.trend, iso => formatDateOnly(iso, tz));
  return (
    <section aria-label="Default-branch security debt" className="section-card overflow-hidden">
      <div className="px-5 py-4 border-b border-gray-100">
        <h2 className="font-bold text-gray-900 text-sm">Security debt on the default branch</h2>
        {data.latest ? (
          <p className="text-xs text-gray-500 mt-0.5">
            <span className="font-mono">{data.latest.branch}</span> at commit <span className="font-mono">{data.latest.commit_sha.slice(0, 9)}</span>, baselined {relativeTime(data.latest.created_at, tz)}
            {!data.latest.complete && <> · <span className="text-amber-700 font-semibold">partial: some files could not be read or analysed</span></>}
          </p>
        ) : (
          <p className="text-xs text-gray-500 mt-0.5">Not baselined yet. The next push to the default branch is scanned in full; after that, only the files each push changes.</p>
        )}
      </div>
      {s && (
        <div className="px-5 py-4 grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm">
          <div><p className="text-[10px] font-black uppercase tracking-widest text-gray-400">Open findings</p><p className="text-2xl font-black tabular-nums text-gray-900">{s.open}</p>{trend && <p className="text-[11px] text-gray-500">{trend}</p>}</div>
          <div><p className="text-[10px] font-black uppercase tracking-widest text-gray-400">Critical / High</p><p className={`text-2xl font-black tabular-nums ${s.critical + s.high ? "text-rose-600" : "text-emerald-600"}`}>{s.critical} / {s.high}</p></div>
          <div><p className="text-[10px] font-black uppercase tracking-widest text-gray-400">Medium / Low</p><p className="text-2xl font-black tabular-nums text-gray-900">{s.medium} / {s.low}</p></div>
          <div><p className="text-[10px] font-black uppercase tracking-widest text-gray-400">Accepted or false positive</p><p className="text-2xl font-black tabular-nums text-gray-900">{s.suppressed}</p><p className="text-[11px] text-gray-500">In {s.files} file{s.files === 1 ? "" : "s"} with findings</p></div>
        </div>
      )}
      {data.top_files.length > 0 && (
        <ul className="border-t border-gray-100 divide-y divide-gray-50">
          {data.top_files.map(f => (
            <li key={f.path} className="px-5 py-2 flex items-center justify-between gap-3 text-xs">
              <span className="font-mono text-gray-700 break-all">{f.path}</span>
              <span className="tabular-nums text-gray-500 shrink-0">
                {f.critical ? <span className="text-rose-600 font-bold">{f.critical} critical · </span> : null}
                {f.high ? <span className="text-rose-500 font-semibold">{f.high} high · </span> : null}
                {f.medium + f.low} other
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
