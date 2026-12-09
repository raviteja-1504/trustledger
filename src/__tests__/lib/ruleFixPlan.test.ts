import { fixPlan, FIX_PLAN_LIMIT } from "@/lib/ruleFixPlan";
import type { CatalogRule } from "@/lib/ruleCatalog";

const rule = (id: string, severity: CatalogRule["severity"], effort?: "low" | "medium" | "high"): CatalogRule =>
  ({ id, title: id, description: "", cwe: null, severity, detection: "pattern", appliesTo: [], fix: effort === undefined ? null : { title: "", description: "", effort } });

describe("fixPlan", () => {
  it("severity x (files + new) / effort; rules not firing are left out", () => {
    const got = fixPlan(
      [rule("crit-high-effort", "critical", "high"), rule("high-low", "high", "low"), rule("med-nofix", "medium"), rule("low-many", "low", "low"), rule("idle", "critical", "low")],
      {
        "crit-high-effort": { files: 2, repos: 1 },           // 10*2/4 = 5
        "high-low": { files: 1, repos: 1, new: 1 },            // 5*2/1 = 10
        "med-nofix": { files: 4, repos: 2 },                   // 2*4/2 = 4 (unknown effort = medium)
        "low-many": { files: 6, repos: 3, new: 9 },            // new capped at files: 1*12/1 = 12
        idle: { files: 0, repos: 0 },
      },
    );
    expect(got.map(p => [p.rule.id, p.value, p.newFiles, p.effort, p.quickWin])).toEqual([
      ["low-many", 12, 6, "low", true],          // low severity, but 3+ files and a small fix
      ["high-low", 10, 1, "low", true],
      ["crit-high-effort", 5, 0, "high", false],
      ["med-nofix", 4, 0, null, false],
    ]);
  });

  it("no severity weighs 1; a low-effort fix of one low-severity file is not a 'quick win'", () => {
    const [a, b] = fixPlan([rule("none", null, "low"), rule("one-low", "low", "low")], { none: { files: 2, repos: 1 }, "one-low": { files: 1, repos: 1 } });
    expect([a.rule.id, a.value, a.quickWin]).toEqual(["none", 2, false]);
    expect([b.rule.id, b.value, b.quickWin]).toEqual(["one-low", 1, false]);
  });

  it("ties: more files first, then by id; at most the limit", () => {
    const rs = ["b", "a", "0"].map(id => rule(id, "medium", "medium"));
    expect(fixPlan(rs, { a: { files: 2, repos: 1 }, b: { files: 2, repos: 1 }, "0": { files: 1, repos: 1, new: 1 } }).map(p => p.rule.id)).toEqual(["a", "b", "0"]);
    const many = Array.from({ length: 8 }, (_, i) => rule(`r${i}`, "high", "low"));
    expect(fixPlan(many, Object.fromEntries(many.map(r => [r.id, { files: 1, repos: 1 }])))).toHaveLength(FIX_PLAN_LIMIT);
  });
});
