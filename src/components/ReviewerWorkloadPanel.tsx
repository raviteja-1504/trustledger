"use client";
/**
 * Reviewer workload (GET /api/reviewers/workload): each reviewer's open assigned review work and recent sign-offs, so
 * work can be rebalanced. Hidden for members who can't route reviews (the route answers 403).
 */
import { useEffect, useState } from "react";
import { authedFetch } from "@/lib/useRealData";
import type { ReviewerLoad } from "@/lib/reviewerRouting";

const hours = (h: number) => (h < 48 ? `${h}h` : `${Math.round(h / 24)}d`);

export default function ReviewerWorkloadPanel() {
  const [data, setData] = useState<{ reviewers: ReviewerLoad[]; unassignable: number } | null>(null);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    authedFetch<{ reviewers: ReviewerLoad[]; unassignable: number }>("/api/reviewers/workload").then(setData, (e: Error & { status?: number }) => {
      if (e.status === 403) setHidden(true); else setError(e.message);
    });
  }, []);

  if (hidden) return null;
  if (error) return <div role="alert" className="section-card p-4 text-xs text-rose-700">Couldn&apos;t load reviewer workload. {error}</div>;
  if (!data) return null;

  return (
    <section aria-label="Reviewer workload" className="section-card overflow-hidden" data-testid="reviewer-workload">
      <div className="px-6 pt-5 pb-3 border-b border-gray-100">
        <h2 className="text-sm font-bold text-gray-900">Reviewer workload</h2>
        <p className="text-xs text-gray-500 mt-0.5">
          Open review work assigned to each person who can sign off files, largest debt first. It shows queues to rebalance, not anyone&apos;s performance.
          {data.unassignable > 0 && <span className="text-amber-700"> {data.unassignable} open item{data.unassignable === 1 ? " is" : "s are"} assigned to someone who can&apos;t sign off: reassign {data.unassignable === 1 ? "it" : "them"}.</span>}
        </p>
      </div>
      {data.reviewers.length === 0 ? (
        <p className="px-6 py-4 text-sm text-gray-600">No member can sign off files yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-[11px] uppercase tracking-wide text-gray-500">
                <th className="px-6 py-2 font-semibold">Reviewer</th>
                <th className="px-3 py-2 font-semibold text-right">Open</th>
                <th className="px-3 py-2 font-semibold text-right">Critical</th>
                <th className="px-3 py-2 font-semibold text-right">Overdue</th>
                <th className="px-3 py-2 font-semibold text-right">Oldest</th>
                <th className="px-3 py-2 font-semibold text-right">Debt</th>
                <th className="px-6 py-2 font-semibold text-right">Signed off (30d)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-50 tabular-nums">
              {data.reviewers.map(r => (
                <tr key={r.email}>
                  <td className="px-6 py-2"><span className="font-semibold text-gray-900">{r.name || r.email}</span>{r.github_login && <span className="text-gray-500"> @{r.github_login}</span>}</td>
                  <td className="px-3 py-2 text-right">{r.open}</td>
                  <td className="px-3 py-2 text-right">{r.critical}</td>
                  <td className={`px-3 py-2 text-right ${r.overdue ? "text-rose-600 font-bold" : ""}`}>{r.overdue}</td>
                  <td className="px-3 py-2 text-right">{r.open ? hours(r.oldest_hours) : "—"}</td>
                  <td className="px-3 py-2 text-right font-bold">{r.debt.toLocaleString()}</td>
                  <td className="px-6 py-2 text-right">{r.signed_off_30d}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
