/**
 * "Fix once, close many": each TrustLedger check backs controls in several frameworks at once (secrets resolved
 * supports SOC 2, ISO 27001, PCI DSS...). This ranks the checks that are failing or partial by how many controls,
 * across every framework in scope, they hold back -- and how many of those would have evidence if this check alone
 * were fixed (it is their only gap). One engineering fix, several audit gaps closed. Pure.
 */
import type { CheckKey, CheckResult, FrameworkDef } from "./controlEvidence";

export interface LeverageItem {
  check: CheckResult;
  /** Controls (in every framework given) that use this check and don't have full evidence. */
  affected: Array<{ framework: FrameworkDef["id"]; short: string; control_id: string }>;
  /** Of those, how many it is the only gap for: they'd have evidence once it's fixed. */
  clears: number;
  /** Where the work behind the check is done. */
  href: string;
}

export const CHECK_HREF: Record<CheckKey, string> = {
  review: "/threats?tab=violations", independent_review: "/settings/team", scanning: "/settings", remediation: "/sla",
  secrets: "/secrets", audit_trail: "/audit", approval_access: "/settings/team", ai_policy: "/shadow-ai", ai_review: "/threats?tab=violations",
  ai_provenance: "/scans",
};

const BLOCKING = new Set(["fail", "partial"]);

export function complianceLeverage(frameworks: readonly FrameworkDef[], checks: Record<CheckKey, CheckResult>): LeverageItem[] {
  const byCheck = new Map<CheckKey, LeverageItem>();
  for (const fw of frameworks) {
    for (const c of fw.controls) {
      const gaps = c.checks.filter(k => BLOCKING.has(checks[k]?.status));
      for (const k of gaps) {
        let item = byCheck.get(k);
        if (!item) { item = { check: checks[k], affected: [], clears: 0, href: CHECK_HREF[k] }; byCheck.set(k, item); }
        item.affected.push({ framework: fw.id, short: fw.short, control_id: c.id });
        if (gaps.length === 1) item.clears++;
      }
    }
  }
  return [...byCheck.values()].sort((a, b) =>
    b.clears - a.clears || b.affected.length - a.affected.length
    || (a.check.status === b.check.status ? 0 : a.check.status === "fail" ? -1 : 1) || a.check.label.localeCompare(b.check.label));
}
