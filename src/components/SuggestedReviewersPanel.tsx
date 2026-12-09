"use client";
/**
 * Suggested reviewers for the files that block this PR (GET /api/scans/:id/reviewers, lib/reviewerRouting.ts), with a
 * one-click "Request on GitHub" for members allowed to route reviews.
 */
import { useCallback, useEffect, useState } from "react";
import { authedFetch } from "@/lib/useRealData";
import type { ReviewerSuggestion } from "@/lib/reviewerRouting";

interface RoutedFile { file_path: string; risk: string; owners: string[]; teams: string[]; suggestions: ReviewerSuggestion[] }
interface Routing {
  codeowners: { status: "found"; path: string } | { status: "none" } | { status: "unreadable" };
  can_request: boolean;
  total_files: number;
  files: RoutedFile[];
}

export default function SuggestedReviewersPanel({ scanId }: { scanId: string }) {
  const [data, setData] = useState<Routing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [requested, setRequested] = useState<Record<string, "pending" | "done" | string>>({});

  const load = useCallback(() => {
    setError(null);
    authedFetch<Routing>(`/api/scans/${encodeURIComponent(scanId)}/reviewers`).then(setData, (e: Error) => setError(e.message));
  }, [scanId]);
  useEffect(() => { load(); }, [load]);

  const request = async (f: RoutedFile, s: ReviewerSuggestion) => {
    const key = `${f.file_path}::${s.github_login}`;
    setRequested(r => ({ ...r, [key]: "pending" }));
    try {
      await authedFetch(`/api/scans/${encodeURIComponent(scanId)}/reviewers`, {
        method: "POST", body: JSON.stringify({ github_login: s.github_login, file_path: f.file_path, reasons: s.reasons }),
      });
      setRequested(r => ({ ...r, [key]: "done" }));
    } catch (e) {
      setRequested(r => ({ ...r, [key]: (e as Error).message }));
    }
  };

  if (error) return (
    <div role="alert" className="section-card p-4 text-xs text-rose-700 flex items-center justify-between gap-3">
      <span>Couldn&apos;t load suggested reviewers. {error}</span><button onClick={load} className="font-bold">Retry</button>
    </div>
  );
  if (!data || !Array.isArray(data.files) || data.files.length === 0) return null;

  return (
    <div className="animate-fade-up section-card p-5" data-testid="suggested-reviewers">
      <div className="mb-3">
        <p className="font-bold text-gray-900 text-sm">Suggested reviewers</p>
        <p className="text-xs text-gray-400 mt-0.5">
          For the {data.total_files} file{data.total_files === 1 ? "" : "s"} blocking this merge: CODEOWNERS first, then who has signed off
          this code before, favouring reviewers with less open work.{" "}
          {data.codeowners.status === "found" ? <>Owners from <code className="font-mono">{data.codeowners.path}</code> on the default branch.</>
            : data.codeowners.status === "none" ? "This repository has no CODEOWNERS file."
            : "CODEOWNERS couldn't be read, so owners aren't considered."}
        </p>
      </div>
      <div className="space-y-3">
        {data.files.map(f => (
          <div key={f.file_path} className="rounded-lg border border-gray-100 px-3 py-2">
            <p className="text-xs font-mono font-semibold text-gray-800 break-all">
              <span className="mr-2 text-[10px] font-black px-1.5 py-0.5 rounded bg-gray-100 text-gray-700">{f.risk}</span>{f.file_path}
            </p>
            {f.teams.length > 0 && <p className="text-[11px] text-gray-500 mt-1">Owning team{f.teams.length === 1 ? "" : "s"}: {f.teams.join(", ")}</p>}
            {f.suggestions.length === 0 ? (
              <p className="text-[11px] text-amber-700 mt-1">No member other than the author can sign off a {f.risk} file.</p>
            ) : (
              <ul className="mt-1.5 space-y-1">
                {f.suggestions.map(s => {
                  const key = `${f.file_path}::${s.github_login}`;
                  const state = requested[key];
                  return (
                    <li key={s.email} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                      <span className="font-semibold text-gray-900">{s.name || s.email}{s.github_login ? <span className="text-gray-500 font-normal"> @{s.github_login}</span> : null}</span>
                      <span className="text-gray-500">{s.reasons.join(" · ")}</span>
                      {data.can_request && s.github_login && (
                        state === "done" ? <span className="text-emerald-700 font-semibold">Requested on GitHub</span>
                          : state === "pending" ? <span className="text-gray-500">Requesting…</span>
                          : <>
                              <button onClick={() => request(f, s)} className="font-bold text-indigo-600 hover:text-indigo-800">Request on GitHub</button>
                              {state && <span role="alert" className="text-rose-600">{state}</span>}
                            </>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
