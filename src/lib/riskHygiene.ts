/**
 * Register hygiene: the gaps an auditor (ISO 27001 6.1.2-6.1.3 / 8.2-8.3, SOC 2 CC3.2) points at in a risk
 * register before reading a single risk -- a serious risk nobody owns or has a date for, a treatment with no plan,
 * mitigation with no residual score to show it worked, and acceptances that need a reason or a sign-off above the team.
 * Only active (not closed) risks; each check lists the risk ids so the page can filter to them. Pure.
 */
import type { RiskItem } from "./riskRegister";
import { inherent, residual } from "./riskInsights";

export type HygieneKey = "unowned_high" | "no_due_high" | "no_plan" | "no_residual" | "accepted_critical" | "accepted_no_reason";

export interface HygieneCheck { key: HygieneKey; label: string; why: string; ids: string[] }

const CHECKS: Array<{ key: HygieneKey; label: string; why: string; test: (r: RiskItem) => boolean }> = [
  { key: "unowned_high", label: "High or critical with no owner", why: "Every significant risk needs a named owner who is accountable for treating it.",
    test: r => inherent(r) >= 12 && r.owner === "unassigned" },
  { key: "no_due_high", label: "High or critical with no due date", why: "Without a date, treatment can't be tracked or shown to be late.",
    test: r => inherent(r) >= 12 && r.status !== "accepted" && !r.due_date },
  { key: "no_plan", label: "Being treated with no plan written", why: "Mitigate or avoid needs the plan recorded, so its progress can be checked.",
    test: r => (r.treatment === "mitigate" || r.treatment === "avoid") && r.status !== "accepted" && !r.mitigation.trim() },
  { key: "no_residual", label: "Mitigating, residual not scored", why: "A residual score is how the register shows the controls actually lowered the risk.",
    test: r => r.status === "mitigating" && residual(r) == null },
  { key: "accepted_critical", label: "Critical risk accepted", why: "Accepting a critical risk is usually beyond a team's risk appetite: record who above the team approved it.",
    test: r => r.status === "accepted" && inherent(r) >= 20 },
  { key: "accepted_no_reason", label: "Accepted with no reason", why: "An acceptance should leave a note or a plan saying why the risk is tolerable.",
    test: r => r.status === "accepted" && r.notes.length === 0 && (r.auto_derived || !r.mitigation.trim()) },
];

/** The checks that find something, in a fixed order (ownership and dates first). */
export function registerHygiene(risks: readonly RiskItem[]): HygieneCheck[] {
  const active = risks.filter(r => r.status !== "closed");
  return CHECKS
    .map(({ key, label, why, test }) => ({ key, label, why, ids: active.filter(test).map(r => r.id) }))
    .filter(c => c.ids.length > 0);
}
