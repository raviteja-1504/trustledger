/**
 * The notification list made readable: grouped by when (today, yesterday, earlier this week, older -- in the viewer's
 * local days), and the same alert repeated (same level, title and link) shown once with how many times it came, the
 * newest on top. Pure.
 */
import type { Notification } from "./notifications";

export type DayGroup = "Today" | "Yesterday" | "Earlier this week" | "Older";
export interface NotificationRow { n: Notification; repeats: Notification[]; unread: number }
export interface NotificationGroup { label: DayGroup; rows: NotificationRow[] }

const DAY = 86_400_000;
const ORDER: DayGroup[] = ["Today", "Yesterday", "Earlier this week", "Older"];

function dayGroup(t: number, now: Date): DayGroup {
  const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  if (t >= midnight) return "Today";
  if (t >= midnight - DAY) return "Yesterday";
  if (t >= midnight - 6 * DAY) return "Earlier this week";
  return "Older";
}

export function groupNotifications(list: readonly Notification[], now = new Date()): NotificationGroup[] {
  const byGroup = new Map<DayGroup, Map<string, NotificationRow>>();
  for (const n of [...list].sort((a, b) => b.time - a.time)) {
    const g = dayGroup(n.time, now);
    const rows = byGroup.get(g) ?? new Map<string, NotificationRow>();
    const key = `${n.level}\u0000${n.title}\u0000${n.href ?? ""}`;
    const row = rows.get(key);
    if (row) row.repeats.push(n);
    else rows.set(key, { n, repeats: [], unread: 0 });
    rows.get(key)!.unread += n.read ? 0 : 1;
    byGroup.set(g, rows);
  }
  return ORDER.filter(g => byGroup.has(g)).map(label => ({ label, rows: [...byGroup.get(label)!.values()] }));
}

/** Unread critical and high alerts: what needs the viewer now. */
export const urgentUnread = (list: readonly Notification[]) => list.filter(n => !n.read && (n.level === "critical" || n.level === "high")).length;
