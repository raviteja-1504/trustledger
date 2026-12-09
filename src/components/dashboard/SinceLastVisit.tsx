"use client";

/** One line under the header: what moved since the viewer's previous visit (lib/sinceLastVisit.ts). */
import { agoLabel, type VisitDiff } from "@/lib/sinceLastVisit";

export default function SinceLastVisit({ diff, now }: { diff: VisitDiff | null; now: number }) {
  if (!diff) return null;
  const ago = agoLabel(diff.since, now);
  return (
    <section aria-label="Since your last visit"
      className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border px-4 py-2.5 text-xs"
      style={{ borderColor: "rgba(255,255,255,0.12)", background: "rgba(255,255,255,0.045)" }}>
      <span className="font-bold uppercase tracking-wider text-slate-400">Since your last visit <span className="normal-case tracking-normal font-semibold text-slate-500">{ago}</span></span>
      {diff.changes.length === 0
        ? <span className="text-slate-400">No changes</span>
        : (
          <ul className="flex flex-wrap items-center gap-2">
            {diff.changes.map(c => (
              <li key={c.key} data-good={c.good === null ? "neutral" : String(c.good)}
                className={`rounded-full px-2.5 py-1 font-semibold ring-1 ${
                  c.good === true ? "text-emerald-300 bg-emerald-400/10 ring-emerald-400/30"
                  : c.good === false ? "text-rose-300 bg-rose-400/10 ring-rose-400/30"
                  : "text-cyan-200 bg-cyan-400/10 ring-cyan-400/25"}`}>
                {c.text}
              </li>
            ))}
          </ul>
        )}
    </section>
  );
}
