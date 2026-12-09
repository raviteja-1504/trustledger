/**
 * How far each AI tool has spread, from the explicit evidence (hints are guesses, so they don't count):
 *
 *   toolReach        -- per tool: distinct developers, repositories and pull requests, when it was first and last
 *                       seen, and whether it only appeared in the last week (new).
 *   pendingDecisions -- named tools nobody has approved (not on the list, or no list yet) that still have evidence
 *                       nobody accepted or resolved, the most widely used first: a tool four developers already use is
 *                       a policy decision, not a one-off violation.
 * Pure.
 */
import type { Detection } from "./shadowAi";

export interface ToolReach {
  tool: string; label: string; approval: Detection["approval"];
  developers: number; repos: number; pullRequests: number;
  firstSeen: string; lastSeen: string; isNew: boolean;
  /** Detections not yet accepted or resolved. */
  undecided: number;
}

export const NEW_TOOL_DAYS = 7;

export function toolReach(detections: readonly Detection[], now = Date.now()): ToolReach[] {
  const m = new Map<string, { r: ToolReach; devs: Set<string>; repos: Set<string>; prs: Set<string> }>();
  for (const d of detections) {
    if (d.tier !== "explicit") continue;
    let e = m.get(d.tool);
    if (!e) {
      e = { r: { tool: d.tool, label: d.tool_label, approval: d.approval, developers: 0, repos: 0, pullRequests: 0, firstSeen: d.first_seen, lastSeen: d.last_seen, isNew: false, undecided: 0 }, devs: new Set(), repos: new Set(), prs: new Set() };
      m.set(d.tool, e);
    }
    d.developers.forEach(x => e!.devs.add(x.toLowerCase()));
    e.repos.add(d.repo);
    d.pull_requests.forEach(n => e!.prs.add(`${d.repo}#${n}`));
    if (d.first_seen < e.r.firstSeen) e.r.firstSeen = d.first_seen;
    if (d.last_seen > e.r.lastSeen) e.r.lastSeen = d.last_seen;
    if (d.status !== "acceptable" && d.status !== "resolved") e.r.undecided++;
  }
  return [...m.values()].map(({ r, devs, repos, prs }) => ({
    ...r, developers: devs.size, repos: repos.size, pullRequests: prs.size,
    isNew: now - Date.parse(r.firstSeen) < NEW_TOOL_DAYS * 86_400_000,
  })).sort((a, b) => b.developers - a.developers || b.repos - a.repos || a.label.localeCompare(b.label));
}

export function pendingDecisions(reach: readonly ToolReach[]): ToolReach[] {
  return reach
    .filter(r => (r.approval === "unapproved" || r.approval === "unreviewed") && r.undecided > 0)
    .sort((a, b) => b.developers - a.developers || b.repos - a.repos || b.pullRequests - a.pullRequests || a.label.localeCompare(b.label));
}
