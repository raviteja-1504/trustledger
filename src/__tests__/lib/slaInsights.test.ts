import { breachForecast, byOwner } from "@/lib/slaInsights";

describe("breachForecast", () => {
  it("buckets deadlines still ahead; overdue and later than two days are left out", () => {
    const f = breachForecast([0, -0.5, -5.9, -6, -23.9, -24, -47.9, -48, -100, 1, 30].map(h => ({ hours_overdue: h })));
    expect(f.map(b => [b.key, b.count])).toEqual([["6h", 3], ["24h", 2], ["48h", 2]]);
  });
});

describe("byOwner", () => {
  it("overdue and due within a day per assignee (case-insensitive), unassigned as its own row; on-track-only owners left out", () => {
    const o = byOwner([
      { hours_overdue: 3, assigned_email: "bz@x.io" }, { hours_overdue: 4, assigned_email: "bz@x.io" },   // ties bo: by name
      { hours_overdue: 5, assigned_email: "Ana@x.io" }, { hours_overdue: -3, assigned_email: "ana@x.io " },
      { hours_overdue: 2, assigned_email: "bo@x.io" }, { hours_overdue: 9, assigned_email: "bo@x.io" },
      { hours_overdue: -10, assigned_email: null }, { hours_overdue: -30, assigned_email: "" }, { hours_overdue: -40, assigned_email: "  " },
      { hours_overdue: -30, assigned_email: "cy@x.io" },
      { hours_overdue: -24, assigned_email: "di@x.io" },
      { hours_overdue: -1, assigned_email: "al@x.io" },
      { hours_overdue: -1, assigned_email: "zed@x.io" }, { hours_overdue: -2, assigned_email: "zed@x.io" },
    ]);
    expect(o).toEqual([
      { owner: "bo@x.io", overdue: 2, dueSoon: 0, total: 2 },
      { owner: "bz@x.io", overdue: 2, dueSoon: 0, total: 2 },
      { owner: "ana@x.io", overdue: 1, dueSoon: 1, total: 2 },
      { owner: "zed@x.io", overdue: 0, dueSoon: 2, total: 2 },
      { owner: null, overdue: 0, dueSoon: 1, total: 3 },      // on a tie, nobody's files first
      { owner: "al@x.io", overdue: 0, dueSoon: 1, total: 1 },
    ]);
  });
});
