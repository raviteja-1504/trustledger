import { registerHygiene } from "@/lib/riskHygiene";
import { computeInsights } from "@/lib/riskInsights";
import type { RiskItem } from "@/lib/riskRegister";

const risk = (o: Partial<RiskItem> & { id: string }): RiskItem => ({
  title: o.id, description: "", category: "ai-code", likelihood: 3, impact: 3, status: "open", treatment: "mitigate", owner: "ana@x.io",
  due_date: "2030-01-01", mitigation: "plan", identified_at: "2026-01-01", auto_derived: true, notes: [], ...o,
});
const keys = (rs: RiskItem[]) => registerHygiene(rs).map(h => [h.key, h.ids]);

describe("registerHygiene", () => {
  it("high or critical (12+) with no owner, or no due date (accepted risks need no date)", () => {
    expect(keys([
      risk({ id: "a", likelihood: 3, impact: 4, owner: "unassigned" }),
      risk({ id: "b", likelihood: 3, impact: 3, owner: "unassigned", due_date: undefined }),   // 9: medium, not flagged
      risk({ id: "c", likelihood: 4, impact: 4, due_date: undefined }),
      risk({ id: "d", likelihood: 4, impact: 4, due_date: undefined, status: "accepted", notes: ["ok"] }),
      risk({ id: "e", likelihood: 5, impact: 5, owner: "unassigned", status: "closed", due_date: undefined }), // closed: history
    ])).toEqual([["unowned_high", ["a"]], ["no_due_high", ["c"]]]);
  });

  it("mitigate/avoid with a blank plan; transfer and accepted risks are not asked for one", () => {
    expect(keys([
      risk({ id: "m", mitigation: "  " }), risk({ id: "v", treatment: "avoid", mitigation: "" }),
      risk({ id: "t", treatment: "transfer", mitigation: "" }), risk({ id: "x", status: "accepted", mitigation: "", auto_derived: true, notes: ["why"] }),
    ])).toEqual([["no_plan", ["m", "v"]]]);
  });

  it("mitigating with no residual score (both parts needed)", () => {
    expect(keys([
      risk({ id: "r1", status: "mitigating" }), risk({ id: "r2", status: "mitigating", residual_likelihood: 2 }),
      risk({ id: "r3", status: "mitigating", residual_likelihood: 2, residual_impact: 2 }), risk({ id: "r4", status: "open" }),
    ])).toEqual([["no_residual", ["r1", "r2"]]]);
  });

  it("accepted critical (20+), and accepted with no reason: a derived risk needs a note, a manual one a note or its plan", () => {
    expect(keys([
      risk({ id: "c20", status: "accepted", likelihood: 4, impact: 5, notes: ["board approved"] }),
      risk({ id: "c16", status: "accepted", likelihood: 4, impact: 4, notes: ["ok"] }),
      risk({ id: "d", status: "accepted" }),
      risk({ id: "m1", status: "accepted", auto_derived: false }),
      risk({ id: "m2", status: "accepted", auto_derived: false, mitigation: "" }),
    ])).toEqual([["accepted_critical", ["c20"]], ["accepted_no_reason", ["d", "m2"]]]);
  });

  it("a tidy register has nothing to show", () => {
    expect(registerHygiene([risk({ id: "ok", likelihood: 5, impact: 5 })])).toEqual([]);
  });
});

describe("exposure by owner", () => {
  it("active risks per owner, unassigned included, heaviest first, top 5", () => {
    const rs = [
      risk({ id: "1", owner: "unassigned", likelihood: 5, impact: 5 }), risk({ id: "2", owner: "ana@x.io" }), risk({ id: "3", owner: "ana@x.io" }),
      risk({ id: "4", owner: "bo@x.io", status: "closed", likelihood: 5, impact: 5 }),
      ...["c", "d", "e", "f", "g"].map(o => risk({ id: o, owner: `${o}@x.io`, likelihood: 1, impact: 1 })),
    ];
    const by = computeInsights(rs).byOwner;
    expect(by.slice(0, 2)).toEqual([{ key: "unassigned", active: 1, critical: 1, score: 25 }, { key: "ana@x.io", active: 2, critical: 0, score: 18 }]);
    expect(by).toHaveLength(5);
    expect(by.map(b => b.key)).not.toContain("bo@x.io");
  });
});
