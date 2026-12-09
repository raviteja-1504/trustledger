"use client";

/**
 * The merge gate this repository is held to: the organisation's Settings, tightened by the repository's own
 * `.trustledger.yml` on its default branch (lib/repoPolicy.ts). Shows a rejected file's error and any setting in the file
 * that has no effect because the organisation is already stricter.
 */
import { relativeTime } from "@/lib/timezone";
import type { RepoPolicyView } from "@/lib/repoPolicySync";

const cap = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();

export default function RepoPolicyPanel({ view, tz }: { view: RepoPolicyView; tz: string }) {
  const e = view.effective;
  const gate = e.block_on.length
    ? e.block_on.map(r => `${cap(r)} (${e.signoffs[r] ?? 1} sign-off${(e.signoffs[r] ?? 1) === 1 ? "" : "s"})`).join(", ")
    : "nothing (no risk level blocks the merge)";
  return (
    <section aria-label="Merge policy" className="section-card px-5 py-4 space-y-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-bold text-gray-900 text-sm">Merge policy</h2>
        <span className="text-[11px] text-gray-500">
          {view.policy
            ? <>From <span className="font-mono">.trustledger.yml</span>{view.sha ? <> at <span className="font-mono">{view.sha.slice(0, 9)}</span></> : null}{view.synced_at ? `, synced ${relativeTime(view.synced_at, tz)}` : ""}</>
            : <>Organisation settings. Add a <span className="font-mono">.trustledger.yml</span> on the default branch to tighten them for this repository.</>}
        </span>
      </div>
      <p className="text-xs text-gray-700">
        Blocks the merge on: <span className="font-semibold">{gate}</span>
        {" · "}PR authors {e.allow_self_attestation ? "may" : <span className="font-semibold">may not</span>} sign off their own files
      </p>
      {view.error && (
        <p role="alert" className="text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2">
          The latest <span className="font-mono">.trustledger.yml</span> was rejected ({view.error}). {view.policy ? "The previous valid policy is still in force." : "The organisation's settings apply."}
        </p>
      )}
      {view.ignored.length > 0 && (
        <ul className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2 list-disc list-inside">
          {view.ignored.map(i => <li key={i}>No effect: {i}. A repository policy can only make the gate stricter.</li>)}
        </ul>
      )}
    </section>
  );
}
