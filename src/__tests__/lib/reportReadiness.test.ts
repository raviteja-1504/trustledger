import { openControls, periodCheck, TYPE2_MIN_DAYS } from "@/lib/reportReadiness";
import type { CheckResult, EvidenceStatus } from "@/lib/controlEvidence";

const h = (framework: string, start: string, end: string, created = end) => ({ framework, period_start: `${start}T00:00:00Z`, period_end: `${end}T23:59:59Z`, created_at: `${created}T09:00:00Z` });

describe("periodCheck", () => {
  it("length in days, inclusive; SOC 2 under 90 days is short for Type II, other frameworks never", () => {
    expect(periodCheck([], "SOC2", "2026-01-01", "2026-01-31")).toMatchObject({ days: 31, shortForType2: true, previous: null, gapDays: 0, duplicateOf: null });
    expect(periodCheck([], "SOC2", "2026-01-01", "2026-03-31")!.shortForType2).toBe(false);          // 90 days
    expect(periodCheck([], "soc2", "2026-01-01", "2026-03-30")!.shortForType2).toBe(true);           // 89
    expect(periodCheck([], "ISO27001", "2026-01-01", "2026-01-31")!.shortForType2).toBe(false);
    expect(TYPE2_MIN_DAYS).toBe(90);
  });

  it("the gap after the same framework's latest earlier report; joining or overlapping is no gap", () => {
    const hist = [h("SOC2", "2025-01-01", "2025-06-30"), h("SOC2", "2025-07-01", "2025-09-30"), h("ISO27001", "2025-10-01", "2025-12-31")];
    expect(periodCheck(hist, "SOC2", "2025-10-11", "2026-01-31")).toMatchObject({ previous: { start: "2025-07-01", end: "2025-09-30" }, gapDays: 10 });
    expect(periodCheck(hist, "SOC2", "2025-10-01", "2026-01-31")!.gapDays).toBe(0);
    expect(periodCheck(hist, "SOC2", "2025-09-01", "2026-01-31")!.gapDays).toBe(0);
    expect(periodCheck(hist, "SOC2", "2025-10-02", "2026-01-31")!.gapDays).toBe(1);
    // a report that ends after this one isn't "previous"
    expect(periodCheck(hist, "SOC2", "2025-03-01", "2025-05-31")).toMatchObject({ previous: null, gapDays: 0 });
  });

  it("the same period again is a duplicate (and not its own predecessor)", () => {
    const hist = [h("SOC2", "2025-01-01", "2025-03-31", "2025-04-02"), h("SOC2", "2025-04-01", "2025-06-30", "2025-07-01")];
    expect(periodCheck(hist, "SOC2", "2025-04-01", "2025-06-30")).toMatchObject({ duplicateOf: "2025-07-01", previous: { end: "2025-03-31" }, gapDays: 0 });
  });

  it("no answer for a missing, unreadable or backwards period", () => {
    expect(periodCheck([], "SOC2", "", "2026-01-01")).toBeNull();
    expect(periodCheck([], "SOC2", "2026-01-01", "nope")).toBeNull();
    expect(periodCheck([], "SOC2", "2026-02-01", "2026-01-01")).toBeNull();
    expect(periodCheck([], "SOC2", "2026-01-01", "2026-01-01")!.days).toBe(1);
  });
});

describe("openControls", () => {
  const check = (status: EvidenceStatus, gaps: string[] = []): CheckResult => ({ key: "review", label: "", basis: "period", status, score: 0, summary: "", gaps } as CheckResult);
  it("failing first, then partial, each with the first gap of its worst check; passing and untested left out", () => {
    expect(openControls([
      { control_id: "P", control_name: "Partial one", status: "partial", checks: [check("pass"), check("partial", ["half reviewed"])] },
      { control_id: "F", control_name: "Failing one", status: "fail", checks: [check("partial", ["minor"]), check("fail", ["2 self-approvals", "more"])] },
      { control_id: "OK", control_name: "Fine", status: "pass", checks: [check("pass")] },
      { control_id: "NT", control_name: "Untested", status: "not_tested", checks: [check("not_tested")] },
      { control_id: "G", control_name: "No gap text", status: "fail", checks: [check("fail")] },
    ])).toEqual([
      { control_id: "F", control_name: "Failing one", status: "fail", gap: "2 self-approvals" },
      { control_id: "G", control_name: "No gap text", status: "fail", gap: null },
      { control_id: "P", control_name: "Partial one", status: "partial", gap: "half reviewed" },
    ]);
  });
});
