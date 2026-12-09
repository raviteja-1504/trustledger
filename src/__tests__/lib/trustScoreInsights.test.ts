import { nextBand, scoreDrivers } from "@/lib/trustScoreInsights";
import type { Dimension } from "@/lib/governanceScore";

const dim = (key: Dimension["key"], label: string, value: number, max: number, actions: Array<[string, number]> = [], gain?: number): Dimension => ({
  key, label, weight: max / 1000, value, points: Math.round(value * max), max_points: max,
  gain: gain ?? max - Math.round(value * max), grade: "C", formula: "", facts: [],
  actions: actions.map(([label, g]) => ({ label, href: `/${key}`, gain: g })),
});

describe("scoreDrivers", () => {
  const dims = [dim("review", "Review coverage", 0.5, 250), dim("sla", "Fix deadlines", 0.9, 200), dim("secrets", "Secrets", 1, 100), dim("coverage", "Scan coverage", 0.8, 150)];

  it("each part's point change, biggest first, unchanged and unknown parts left out", () => {
    expect(scoreDrivers(dims, { dimensions: { review: 0.9, sla: 0.8, secrets: 1, shadow_ai: 0.1 } })).toEqual([
      { key: "review", label: "Review coverage", points: -100 },
      { key: "sla", label: "Fix deadlines", points: 20 },
    ]);
  });

  it("no snapshot, or a malformed value → nothing", () => {
    expect(scoreDrivers(dims, null)).toEqual([]);
    expect(scoreDrivers(dims, { dimensions: { review: Number.NaN } })).toEqual([]);
    expect(scoreDrivers(dims, {} as { dimensions: Record<string, number> })).toEqual([]);
  });
});

describe("nextBand", () => {
  it("the fewest biggest wins that reach the next band", () => {
    const plan = nextBand(660, [dim("review", "Review", 0.5, 250, [["Sign off 3 files", 30], ["Sign off 1 file", 10]]), dim("sla", "SLA", 0.8, 200, [["Fix overdue", 25]])])!;
    expect(plan).toMatchObject({ band: "Good", needed: 40, reachable: true });
    expect(plan.steps.map(s => [s.label, s.gain, s.dim])).toEqual([["Sign off 3 files", 30, "Review"], ["Fix overdue", 25, "SLA"]]);
  });

  it("never counts more than a dimension still has to give", () => {
    // Two actions of 30 in a dimension with only 35 left: 30 + 5.
    const plan = nextBand(500, [dim("review", "Review", 0.86, 250, [["A", 30], ["B", 30]], 35)])!;
    expect(plan).toMatchObject({ band: "Fair", needed: 50, reachable: false });
    expect(plan.steps.map(s => s.gain)).toEqual([30, 5]);
  });

  it("each band's floor; Excellent has nowhere to go; exactly at a floor aims for the next", () => {
    expect(nextBand(120, [])).toMatchObject({ band: "Poor", needed: 280, steps: [], reachable: false });
    expect(nextBand(700, [])!.band).toBe("Excellent");
    expect(nextBand(849, [])).toMatchObject({ band: "Excellent", needed: 1 });
    expect(nextBand(850, [])).toBeNull();
  });
});
