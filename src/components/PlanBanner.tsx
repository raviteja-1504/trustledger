"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { authedFetch, isSeedMode } from "@/lib/useRealData";
import { limitStatus } from "@/lib/limits";
import { UPGRADE_LINE } from "@/lib/planGate-text";

const DISMISS_KEY = "tl_plan_banner_dismissed";

/** What a dismissal is about: this level at this usage. If either changes (a new scan used, the limit reached) the notice is news again and comes back. */
export const dismissalKey = (level: string, used: number, limit: number) => `${level}:${used}/${limit}`;

const readDismissed = (): string | null => { try { return sessionStorage.getItem(DISMISS_KEY); } catch { return null; } };
const writeDismissed = (v: string) => { try { sessionStorage.setItem(DISMISS_KEY, v); } catch { /* private mode: it simply comes back next time */ } };

/** "Free trial: 2 of 3 scans used this month", amber from 80%, and what happens at the limit. Renders nothing until it knows. Can be closed for the session. */
export default function PlanBanner() {
  const [u, setU] = useState<{ used: number; limit: number } | null>(null);
  const [dismissed, setDismissed] = useState<string | null>(null);
  useEffect(() => {
    if (isSeedMode()) return;
    let live = true;
    Promise.resolve(authedFetch<{ usage: { used: number; limit: number } | null }>("/api/plan-usage")).then(r => {
      if (live && r?.usage) { setDismissed(readDismissed()); setU(r.usage); }
    }).catch(() => {});
    return () => { live = false; };
  }, []);
  if (!u) return null;
  const s = limitStatus(u.used, u.limit);
  const key = dismissalKey(s.level, s.used, s.limit);
  if (dismissed === key) return null;
  const tone = s.level === "ok" ? "border-gray-200 bg-white text-gray-700"
    : s.level === "warn" ? "border-amber-200 bg-amber-50 text-amber-800" : "border-rose-200 bg-rose-50 text-rose-800";
  return (
    <div role="status" data-level={s.level} className={`flex flex-wrap items-center gap-x-3 gap-y-1 rounded-xl border pl-4 pr-2 py-2 text-sm ${tone}`}>
      <span className="font-semibold">Free trial: {s.used} of {s.limit} scans used this month</span>
      {s.level === "warn" && <span>{s.remaining} left. {UPGRADE_LINE}</span>}
      {(s.level === "full" || s.level === "over") && <span>New pull requests are not scanned until the 1st. Existing scans can still be viewed and attested. {UPGRADE_LINE}</span>}
      <Link href="/billing" className="ml-auto text-xs font-bold underline underline-offset-2">Usage</Link>
      <button type="button" aria-label="Close usage notice" title="Close"
        onClick={() => { writeDismissed(key); setDismissed(key); }}
        className="w-7 h-7 flex items-center justify-center rounded-lg opacity-70 hover:opacity-100 hover:bg-black/5 transition-opacity shrink-0">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" aria-hidden="true"><line x1="6" y1="6" x2="18" y2="18" /><line x1="18" y1="6" x2="6" y2="18" /></svg>
      </button>
    </div>
  );
}
