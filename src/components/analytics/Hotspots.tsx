"use client";

/**
 * Hotspots: files flagged CRITICAL/HIGH by several pull requests in the period (lib/orgAnalytics.ts). Each row opens
 * the file in the scan that last flagged it. A file that keeps coming back needs an owner, tests or a refactor --
 * another one-off sign-off won't stop the next one.
 */
import Link from "next/link";
import type { Hotspot } from "@/lib/orgAnalytics";
import { fileReviewHref } from "@/lib/reviewLinks";

const day = (iso: string) => new Date(iso).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });

export default function Hotspots({ hotspots }: { hotspots: readonly Hotspot[] }) {
  if (hotspots.length === 0) {
    return <p className="text-sm text-gray-400">No file was flagged high-risk by more than one pull request this period.</p>;
  }
  const max = Math.max(...hotspots.map(h => h.prs));
  return (
    <ul className="space-y-3">
      {hotspots.map(h => (
        <li key={`${h.repo}::${h.file_path}`}>
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-sm">
            <span className="min-w-0 flex flex-wrap items-baseline gap-x-2">
              <span className={`text-[10px] font-black px-1.5 py-0.5 rounded ${h.worst === "CRITICAL" ? "bg-violet-100 text-violet-700" : "bg-orange-100 text-orange-700"}`}>{h.worst}</span>
              <Link href={fileReviewHref(h.scan_id, h.file_path, false)} className="font-mono text-[13px] font-semibold text-gray-800 hover:text-indigo-600 break-all">{h.file_path}</Link>
              <span className="text-xs text-gray-400 break-all">{h.repo}</span>
            </span>
            <span className="shrink-0 text-xs text-gray-500 tabular-nums">
              <strong className="text-gray-900">{h.prs}</strong> pull requests · last {day(h.last_flagged)}
              {h.open && <span className="ml-2 font-bold text-rose-600">waiting now</span>}
            </span>
          </div>
          <div className="mt-1 h-1.5 rounded-full bg-gray-100 overflow-hidden">
            <div className={`h-full rounded-full ${h.worst === "CRITICAL" ? "bg-violet-400" : "bg-orange-300"}`} style={{ width: `${(h.prs / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}
