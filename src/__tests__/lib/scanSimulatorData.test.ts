/**
 * @jest-environment node
 *
 * The home page's scan simulator animates what the engine returns. These run the REAL scanner on every demo sample and check the simulator can
 * draw it: each trace starts at a source and ends at a sink, every step points at a line of a file the simulator shows, and the fixed version is
 * clean. If an engine change ever broke that, the home page would stop being able to show the sample, and this would say so first.
 */
import { scanDemo, type DemoScanResponse } from "@/lib/demoScan";
import { DEMO_SAMPLES } from "@/lib/demoSamples";
import { findingsOf, matchSamplePath } from "@/components/marketing/ScanSimulator";

const scan = async (sampleId: string, variant: "vulnerable" | "fixed") => {
  const r = await scanDemo({ sampleId, variant });
  if ("error" in r) throw new Error(`${sampleId} ${variant}: ${r.error}`);
  return r as DemoScanResponse;
};

describe.each(DEMO_SAMPLES.map(s => [s.id, s] as const))("%s", (_id, sample) => {
  const paths = sample.files.map(f => f.path);
  const lineCount = (p: string) => sample.files.find(f => f.path === p)!.vulnerable.replace(/\n$/, "").split("\n").length;

  it("the vulnerable version reports the expected finding, worst first, with a trace the simulator can draw", async () => {
    const rows = findingsOf(await scan(sample.id, "vulnerable"));
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.map(r => r.id)).toContain(sample.expectRule);
    const main = rows[0];
    expect(main.trace.length).toBeGreaterThan(1);
    expect(main.trace[0].kind).toBe("source");
    expect(main.trace[main.trace.length - 1].kind).toBe("sink");
    for (const st of main.trace) {
      const file = matchSamplePath(paths, st.file);
      expect(file).toBeDefined();                                  // the code panel can switch to it
      expect(st.line).toBeGreaterThanOrEqual(1);
      expect(st.line).toBeLessThanOrEqual(lineCount(file!));       // and the line exists there
      expect(st.label.length).toBeGreaterThan(0);
    }
  });

  it("the merge is held for the vulnerable version and the fixed version is clean and allowed", async () => {
    const bad = await scan(sample.id, "vulnerable");
    const good = await scan(sample.id, "fixed");
    expect(bad.mergeBlocked).toBe(true);
    expect(findingsOf(good).map(r => r.id)).not.toContain(sample.expectRule);
    expect(good.mergeBlocked).toBe(false);
    expect(bad.durationMs).toBeGreaterThanOrEqual(0);
  });
});

describe("findingsOf", () => {
  const f = (severity: string, n: number) => ({ id: "x", label: "x", severity, line: 1, cwe: null, detail: "", sourceExpr: null, sinkExpr: null,
    trace: Array.from({ length: n }, (_, i) => ({ file: "a.ts", line: i + 1, kind: "call", label: "l", snippet: "" })) });
  const resp = (findings: ReturnType<typeof f>[]) => ({ files: [{ path: "a.ts", findings }] }) as unknown as DemoScanResponse;
  it("orders by severity, then by the longer trace", () => {
    const rows = findingsOf(resp([f("medium", 5), f("critical", 2), f("high", 9), f("critical", 6)]));
    expect(rows.map(r => `${r.severity}:${r.trace.length}`)).toEqual(["critical:6", "critical:2", "high:9", "medium:5"]);
  });
  it("is empty for a clean scan", () => {
    expect(findingsOf(resp([]))).toEqual([]);
  });
});

describe("matchSamplePath", () => {
  const paths = ["src/routes/users.ts", "src/db/users.ts"];
  it("matches exactly, or by one path ending the other, and never invents a file", () => {
    expect(matchSamplePath(paths, "src/db/users.ts")).toBe("src/db/users.ts");
    expect(matchSamplePath(paths, "db/users.ts")).toBe("src/db/users.ts");
    expect(matchSamplePath(paths, "src/other.ts")).toBeUndefined();
    expect(matchSamplePath(paths, undefined)).toBeUndefined();
  });
});
