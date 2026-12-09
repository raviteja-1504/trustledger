/**
 * Fix-deadline insights for the SLA page, from the same items it lists (hours_overdue: positive = past the
 * deadline, negative = hours left):
 *
 *   breachForecast -- deadlines still ahead, bucketed by when they land: the next 6 hours (act now), 6-24 hours
 *                     (today), 24-48 hours (tomorrow). What will turn red if nobody acts.
 *   byOwner        -- per assignee: how many are overdue and how many are due within a day, unassigned included as
 *                     its own row -- who to chase, and what nobody owns.
 * Pure.
 */

export interface SlaItemLike { hours_overdue: number; assigned_email?: string | null }

export interface ForecastBucket { key: "6h" | "24h" | "48h"; label: string; count: number }

export function breachForecast(items: readonly SlaItemLike[]): ForecastBucket[] {
  const left = items.filter(i => i.hours_overdue <= 0).map(i => -i.hours_overdue);
  return [
    { key: "6h", label: "Next 6 hours", count: left.filter(h => h < 6).length },
    { key: "24h", label: "6–24 hours", count: left.filter(h => h >= 6 && h < 24).length },
    { key: "48h", label: "24–48 hours", count: left.filter(h => h >= 24 && h < 48).length },
  ];
}

export interface OwnerLoad { owner: string | null; overdue: number; dueSoon: number; total: number }

export function byOwner(items: readonly SlaItemLike[]): OwnerLoad[] {
  const m = new Map<string | null, OwnerLoad>();
  for (const i of items) {
    const owner = i.assigned_email?.trim() ? i.assigned_email.trim().toLowerCase() : null;
    let o = m.get(owner);
    if (!o) { o = { owner, overdue: 0, dueSoon: 0, total: 0 }; m.set(owner, o); }
    o.total++;
    if (i.hours_overdue > 0) o.overdue++;
    else if (i.hours_overdue > -24) o.dueSoon++;
  }
  return [...m.values()]
    .filter(o => o.overdue + o.dueSoon > 0)
    .sort((a, b) => b.overdue - a.overdue || b.dueSoon - a.dueSoon || (a.owner === null ? -1 : b.owner === null ? 1 : a.owner.localeCompare(b.owner)));
}
