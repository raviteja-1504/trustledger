/**
 * "Before you send it": what an auditor will notice about a report before reading its controls.
 *
 *   periodCheck   -- the period's length (a SOC 2 Type II period is normally at least three months), and how it joins
 *                    the last signed report for the same framework: a gap between the two periods is time no report
 *                    covers; the same period again means a report for it was already signed.
 *   openControls  -- controls that will appear failing or partial, failing first, with the first gap of the check
 *                    behind each.
 * Dates are YYYY-MM-DD (UTC days). Pure.
 */
import type { CheckResult, EvidenceStatus } from "./controlEvidence";

const DAY = 86_400_000;
const day = (iso: string) => Date.parse(`${iso.slice(0, 10)}T00:00:00Z`);
/** Whole days from a to b. */
const between = (a: string, b: string) => Math.round((day(b) - day(a)) / DAY);

export interface HistoryLike { framework: string; period_start: string; period_end: string; created_at: string }

export interface PeriodCheck {
  days: number;
  /** SOC 2 only: shorter than the usual minimum Type II period. */
  shortForType2: boolean;
  /** The same framework's last signed period that ended before this one does. */
  previous: { start: string; end: string } | null;
  /** Days between the previous period's end and this one's start that no report covers (0 when they join or overlap). */
  gapDays: number;
  /** A report for exactly this period was already signed (on that date). */
  duplicateOf: string | null;
}

export const TYPE2_MIN_DAYS = 90;

export function periodCheck(history: readonly HistoryLike[], framework: string, start: string, end: string): PeriodCheck | null {
  if (!start || !end || Number.isNaN(day(start)) || Number.isNaN(day(end)) || day(end) < day(start)) return null;
  const same = history.filter(h => h.framework.toUpperCase() === framework.toUpperCase());
  const dup = same.find(h => h.period_start.slice(0, 10) === start && h.period_end.slice(0, 10) === end);
  const previous = same
    .filter(h => day(h.period_end) < day(end))          // a duplicate ends on the same day, so it is never "previous"
    .sort((a, b) => day(b.period_end) - day(a.period_end))[0];
  const gap = previous ? between(previous.period_end, start) - 1 : 0;
  return {
    days: between(start, end) + 1,
    shortForType2: framework.toUpperCase() === "SOC2" && between(start, end) + 1 < TYPE2_MIN_DAYS,
    previous: previous ? { start: previous.period_start.slice(0, 10), end: previous.period_end.slice(0, 10) } : null,
    gapDays: Math.max(0, gap),
    duplicateOf: dup ? dup.created_at.slice(0, 10) : null,
  };
}

export interface OpenControl { control_id: string; control_name: string; status: EvidenceStatus; gap: string | null }

export function openControls(controls: ReadonlyArray<{ control_id: string; control_name: string; status: EvidenceStatus; checks: CheckResult[] }>): OpenControl[] {
  const rank: Partial<Record<EvidenceStatus, number>> = { fail: 0, partial: 1 };
  return controls
    .filter(c => c.status === "fail" || c.status === "partial")
    .map(c => {
      const worst = [...c.checks].filter(k => k.status === "fail" || k.status === "partial").sort((a, b) => rank[a.status]! - rank[b.status]!)[0];
      return { control_id: c.control_id, control_name: c.control_name, status: c.status, gap: worst?.gaps[0] ?? null };
    })
    .sort((a, b) => rank[a.status]! - rank[b.status]!);
}
