/**
 * "Best fixes for the effort": of the rules firing in your code, the ones where one fix pattern clears the most risk
 * for the least work. Payoff = severity weight x files it fires in (new files count double: they are regressions,
 * cheapest to fix while the change is fresh); cost = the rule's fix effort (low 1, medium 2, high 4; unknown counts as
 * medium). Pure.
 */
import type { CatalogRule } from "./ruleCatalog";
import type { RuleUsage } from "./ruleUsage";

const SEV_WEIGHT: Record<string, number> = { critical: 10, high: 5, medium: 2, low: 1 };
const EFFORT_COST: Record<string, number> = { low: 1, medium: 2, high: 4 };

export interface FixPick { rule: CatalogRule; files: number; repos: number; newFiles: number; effort: "low" | "medium" | "high" | null; value: number; quickWin: boolean }

export const FIX_PLAN_LIMIT = 5;

export function fixPlan(rules: readonly CatalogRule[], usage: Record<string, RuleUsage>): FixPick[] {
  return rules
    .map(rule => {
      const u = usage[rule.id];
      const files = u?.files ?? 0;
      if (files === 0) return null;
      const newFiles = Math.min(u?.new ?? 0, files);
      const effort = rule.fix?.effort ?? null;
      const value = ((SEV_WEIGHT[rule.severity ?? ""] ?? 1) * (files + newFiles)) / EFFORT_COST[effort ?? "medium"];
      return { rule, files, repos: u?.repos ?? 0, newFiles, effort, value, quickWin: effort === "low" && (rule.severity === "critical" || rule.severity === "high" || files >= 3) };
    })
    .filter((p): p is FixPick => p != null)
    .sort((a, b) => b.value - a.value || b.files - a.files || a.rule.id.localeCompare(b.rule.id))
    .slice(0, FIX_PLAN_LIMIT);
}
