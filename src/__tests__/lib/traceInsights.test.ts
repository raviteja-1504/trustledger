import { diagnose, failurePatterns, messageShape, type TraceLike } from "@/lib/traceInsights";

const ev = (kind: string, at: string, o: Partial<TraceLike["events"][number]> = {}) => ({ kind, level: "info", message: null, created_at: `2026-10-01T10:${at}Z`, duration_ms: null, ...o });
const tr = (id: string, status: string, events: TraceLike["events"], repo: string | null = "o/api", last_at: string | null = "2026-10-01T10:00:00Z"): TraceLike =>
  ({ trace_id: id, status, repo, started_at: "2026-10-01T10:00:00Z", last_at, events });

describe("diagnose", () => {
  it("a failed trace: the first error step (whatever order events came in), elapsed time, slowest timed step, next step", () => {
    const d = diagnose(tr("a", "failed", [
      ev("checkrun.failed", "00:09", { level: "error" }),
      ev("scan.files_fetched", "00:02", { duration_ms: 1500 }),
      ev("scan.started", "00:00"),
      ev("scan.failed", "00:05", { level: "error", duration_ms: 900 }),
    ]));
    expect(d).toEqual({ stoppedAt: "scan.failed", failedKind: "scan.failed", elapsedMs: 9000, slowest: { kind: "scan.files_fetched", ms: 1500 }, nextStep: expect.stringMatching(/^The scanner stopped/) });
  });

  it("stuck with no error: stopped at the last step, the stuck advice; an unknown failing kind gives no advice", () => {
    expect(diagnose(tr("s", "stuck", [ev("scan.started", "00:03"), ev("scan.queued", "00:00")]))).toMatchObject({ stoppedAt: "scan.started", failedKind: null, slowest: null, nextStep: expect.stringMatching(/^Queued but never finished/) });
    expect(diagnose(tr("q", "failed", [ev("scan.started", "00:00")]))!.nextStep).toBeNull();   // failed, but no step says why
    expect(diagnose(tr("e", "error", [ev("x.weird", "00:00", { level: "error" })]))!.nextStep).toBeNull();
    expect(diagnose(tr("f", "failed", [ev("checkrun.failed", "00:00", { level: "error" })]))!.nextStep).toMatch(/Checks permission/);
  });

  it("completed, running or empty traces need no diagnosis; zero-length steps aren't 'slowest'", () => {
    expect(diagnose(tr("c", "completed", [ev("scan.completed", "00:00")]))).toBeNull();
    expect(diagnose(tr("r", "running", [ev("scan.started", "00:00")]))).toBeNull();
    expect(diagnose(tr("n", "failed", []))).toBeNull();
    expect(diagnose(tr("z", "failed", [ev("scan.failed", "00:00", { level: "error", duration_ms: 0 })]))!.slowest).toBeNull();
  });

  it("a bad timestamp gives no elapsed time", () => {
    expect(diagnose(tr("b", "failed", [{ ...ev("scan.failed", "00:00", { level: "error" }), created_at: "garbage" }]))!.elapsedMs).toBeNull();
  });
});

describe("messageShape", () => {
  it("blanks ids, hashes, numbers and quoted values", () => {
    expect(messageShape("Scan 3f2a8b1c-1111-2222-3333-444455556666 failed: GitHub returned 502 for 'src/a.ts' at deadbeef12")).toBe('Scan … failed: GitHub returned # for "…" at …');
    expect(messageShape(null)).toBe("");
    expect(messageShape("  a \n b ")).toBe("a b");
  });
});

describe("failurePatterns", () => {
  it("groups problem traces by failing step and message shape, most frequent then most recent first, repos once each", () => {
    const p = failurePatterns([
      tr("1", "failed", [ev("scan.failed", "00:00", { level: "error", message: "GitHub returned 502" })], "o/api", "2026-10-01T09:00:00Z"),
      tr("2", "failed", [ev("scan.failed", "00:00", { level: "error", message: "GitHub returned 503" })], "o/web", "2026-10-01T08:00:00Z"),
      tr("3", "failed", [ev("scan.failed", "00:00", { level: "error", message: "GitHub returned 504" })], "o/api", "2026-10-01T07:00:00Z"),
      tr("4", "stuck", [ev("scan.queued", "00:00")], null, "2026-10-01T11:00:00Z"),
      tr("5", "error", [ev("api.error", "00:00", { level: "error", message: "boom" })], "o/x", "2026-10-01T10:30:00Z"),
      tr("6", "completed", [ev("scan.completed", "00:00")]),
      tr("7", "failed", [ev("scan.started", "00:00")], "o/y", null),
    ]);
    expect(p.map(x => [x.kind, x.message, x.count, x.repos, x.traceIds, x.lastAt])).toEqual([
      ["scan.failed", "GitHub returned #", 3, ["o/api", "o/web"], ["1", "2", "3"], "2026-10-01T09:00:00Z"],
      ["stuck", "", 1, [], ["4"], "2026-10-01T11:00:00Z"],
      ["api.error", "boom", 1, ["o/x"], ["5"], "2026-10-01T10:30:00Z"],
      ["scan.started", "", 1, ["o/y"], ["7"], "2026-10-01T10:00:00Z"],   // no last_at: started_at
    ]);
  });
});
