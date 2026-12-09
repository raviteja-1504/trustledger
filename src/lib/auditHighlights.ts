/**
 * What an auditor samples first from an audit trail, over the entries the page has loaded:
 *
 *   controlChanges -- changes to who can do what and how the controls are set (access, settings, integrations,
 *                     evidence): grouped by event, with how many people made them and when the latest was. These are
 *                     the changes SOC 2 CC6.2/CC8.1 testing asks to see approved.
 *   people         -- who appears most, and how many of their entries are control changes: one person making most of
 *                     the control changes is worth a look (separation of duties).
 * Pure.
 */
import type { AuditCategory, AuditView } from "./auditEvents";

export const CONTROL_CATEGORIES: ReadonlySet<AuditCategory> = new Set<AuditCategory>(["access", "settings", "integrations", "evidence"]);

export interface ControlChange { type: string; label: string; category: AuditCategory; count: number; people: number; latestAt: string }
export interface PersonActivity { actor: string; total: number; controlChanges: number }

export const PEOPLE_LIMIT = 5;

export function controlChanges(views: readonly AuditView[]): ControlChange[] {
  const m = new Map<string, ControlChange & { who: Set<string> }>();
  for (const v of views) {
    if (!CONTROL_CATEGORIES.has(v.category)) continue;
    let c = m.get(v.type);
    if (!c) { c = { type: v.type, label: v.label, category: v.category, count: 0, people: 0, latestAt: v.at, who: new Set() }; m.set(v.type, c); }
    c.count++;
    if (v.actor) c.who.add(v.actor.toLowerCase());
    if (v.at > c.latestAt) c.latestAt = v.at;
  }
  return [...m.values()]
    .map(({ who, ...c }) => ({ ...c, people: who.size }))
    .sort((a, b) => b.count - a.count || b.latestAt.localeCompare(a.latestAt) || a.label.localeCompare(b.label));
}

export function people(views: readonly AuditView[]): PersonActivity[] {
  const m = new Map<string, PersonActivity>();
  for (const v of views) {
    if (!v.actor) continue;
    const p = m.get(v.actor) ?? { actor: v.actor, total: 0, controlChanges: 0 };
    p.total++;
    if (CONTROL_CATEGORIES.has(v.category)) p.controlChanges++;
    m.set(v.actor, p);
  }
  return [...m.values()].sort((a, b) => b.controlChanges - a.controlChanges || b.total - a.total || a.actor.localeCompare(b.actor)).slice(0, PEOPLE_LIMIT);
}
