import { rates, BENCHMARK_REPORT } from "@/lib/benchmarkReport";

describe("benchmark precision", () => {
  it("is TP / (TP + FP): of everything flagged, the share that was a labelled vulnerability", () => {
    const r = rates([{ name: "x", tp: 90, fn: 10, fp: 30, tn: 70 }]);
    expect(r.precision).toBeCloseTo(0.75, 10);   // 90 / 120
    expect(r.tpr).toBeCloseTo(0.9, 10);
    expect(r.fpr).toBeCloseTo(0.3, 10);
  });
  it("pools counts across categories before dividing (not an average of category ratios)", () => {
    const r = rates([{ name: "a", tp: 10, fn: 0, fp: 0, tn: 10 }, { name: "b", tp: 10, fn: 0, fp: 30, tn: 0 }]);
    expect(r.precision).toBeCloseTo(20 / 50, 10);
  });
  it("is 0, not NaN, when nothing was flagged, and for an empty corpus", () => {
    expect(rates([{ name: "x", tp: 0, fn: 5, fp: 0, tn: 5 }]).precision).toBe(0);
    expect(rates([]).precision).toBe(0);
  });
  it("is perfect when every flagged case is a real vulnerability", () => {
    expect(rates([{ name: "x", tp: 7, fn: 3, fp: 0, tn: 10 }]).precision).toBe(1);
  });
  it("is computed for every published corpus and stays within [0, 1]", () => {
    for (const c of BENCHMARK_REPORT.corpora) {
      const p = rates(c.categories).precision;
      expect(p).toBeGreaterThanOrEqual(0);
      expect(p).toBeLessThanOrEqual(1);
    }
  });
});

import { peakMemoryMb } from "@/lib/benchmarkReport";
import fs from "fs";
import path from "path";

describe("benchmark peak memory", () => {
  it("is the highest of any run (capacity is sized to the worst case), not an average", () => {
    expect(peakMemoryMb([{ peakRssMb: 400 }, { peakRssMb: 900 }, { peakRssMb: 650 }])).toBe(900);
  });
  it("ignores runs where it was not recorded, and is null when none were", () => {
    expect(peakMemoryMb([{ peakRssMb: null }, {}, { peakRssMb: 512 }])).toBe(512);
    expect(peakMemoryMb([{ peakRssMb: null }, {}])).toBeNull();
    expect(peakMemoryMb([])).toBeNull();
  });
  it("rejects nonsense values rather than reporting them", () => {
    expect(peakMemoryMb([{ peakRssMb: 0 }, { peakRssMb: -5 }])).toBeNull();
  });
  it("the harness that produces the figure reports it in the line the refresh script parses", () => {
    const root = path.join(__dirname, "../../..");
    const harness = fs.readFileSync(path.join(root, "benchmarks/harness/probe.test.ts.txt"), "utf8");
    const refresh = fs.readFileSync(path.join(root, "benchmarks/refresh-sast-benchmark.mjs"), "utf8");
    expect(harness).toMatch(/rssMb=\$\{/);
    expect(refresh).toContain("rssMb=(");
    expect(refresh).toContain("peakRssMb");
    expect(fs.readFileSync(path.join(root, "benchmarks/build-report.mjs"), "utf8")).toContain("peakRssMb");
  });
});
