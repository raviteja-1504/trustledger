import { buildInventory, sortInventory, summarize, type InvBaseline, type InvScan, type InventoryInput, type RepoRow } from "@/lib/repoInventory";
import type { FixItem } from "@/lib/fixFirst";

const NOW = Date.parse("2026-12-10T12:00:00Z");
const ago = (d: number) => new Date(NOW - d * 86_400_000).toISOString();
const repo = (name: string, is_active = true) => ({ repo_full_name: name, is_active, default_branch: "main", created_at: ago(200) });
const scan = (id: string, r: string, d: number, o: Partial<InvScan> = {}): InvScan => ({ id, repo_full_name: r, created_at: ago(d), status: "completed", pr_author: "ana", ...o });
const base = (r: string, d: number, summary: InvBaseline["summary"], complete = true): InvBaseline => ({ repo_full_name: r, created_at: ago(d), complete, summary });
const fix = (r: string, score: number, o: Partial<FixItem> = {}): FixItem => ({
  key: `${r}${score}${Math.random()}`, repo: r, file_path: "f", scan_id: "s", ruleId: "x", label: "x", severity: "high", cwe: null, lines: [],
  reachability: "reachable", reachReason: null, confidence: null, introduced: false, score, why: [], ...o,
});
const build = (o: Partial<InventoryInput>) => buildInventory({ repos: [], scans: [], findings: [], signoff: new Map(), secrets: new Map(), baselines: [], now: NOW, ...o });
const one = (o: Partial<InventoryInput>) => build(o)[0];

describe("buildInventory", () => {
  it("risk = Fix First score + the default branch's open findings by severity (scaled to the open share)", () => {
    const r = one({
      repos: [repo("o/api")], scans: [scan("s1", "o/api", 1)],
      findings: [fix("o/api", 10, { severity: "critical" }), fix("o/api", 2.5, { reachability: "unknown" }), fix("o/api", 1, { reachability: "unreachable", severity: "low" }), fix("o/web", 99)],
      baselines: [base("o/api", 2, { critical: 1, high: 2, medium: 0, low: 0, total: 4, open: 2 })],      // (40 + 40) * 2/4 = 40
    });
    expect(r.findings).toEqual({ total: 3, bySeverity: { critical: 1, high: 1, medium: 0, low: 1 }, reachable: 1, score: 13.5 });
    expect(r.risk).toBe(53.5);
    expect(r.debt).toEqual({ open: 2, critical: 1, high: 2, at: ago(2), complete: true, delta: null });
  });

  it("debt: open share capped at all; no total means no debt points; a malformed summary reads as zeros", () => {
    expect(one({ repos: [repo("a")], scans: [scan("s", "a", 1)], baselines: [base("a", 1, { high: 1, total: 1, open: 5 })] }).risk).toBe(20);
    expect(one({ repos: [repo("a")], scans: [scan("s", "a", 1)], baselines: [base("a", 1, { high: 3, total: 0, open: 3 })] }).risk).toBe(0);
    const bad = one({ repos: [repo("a")], scans: [scan("s", "a", 1)], baselines: [base("a", 1, null, false)] });
    expect(bad.debt).toEqual({ open: 0, critical: 0, high: 0, at: ago(1), complete: false, delta: null });
    expect(bad.risk).toBe(0);
  });

  it("debt trend: against the oldest baseline in the last 30 days", () => {
    const r = one({
      repos: [repo("o/api")], scans: [scan("s1", "o/api", 1)],
      baselines: [base("o/api", 40, { open: 1 }), base("o/api", 25, { open: 4 }), base("o/api", 3, { open: 9 }), base("o/api", 10, { open: 7 })],
    });
    expect(r.debt).toMatchObject({ open: 9, delta: 5 });
  });

  it("latest scan of any status; findings from the newest completed one; scans in 30 days; contributors of 90 days", () => {
    const r = one({
      repos: [repo("o/api")],
      scans: [
        scan("q", "o/api", 0.5, { status: "queued", pr_author: "bo" }), scan("c1", "o/api", 2, { pr_author: "bo" }), scan("c0", "o/api", 5, { status: null, pr_author: "cy" }),
        scan("old", "o/api", 45, { pr_author: "dee" }), scan("ancient", "o/api", 100, { pr_author: "eve" }), scan("ancient2", "o/api", 95, { pr_author: "eve" }), scan("ancient3", "o/api", 91, { pr_author: "eve" }), scan("x", "o/api", 3, { pr_author: "ana" }), scan("y", "o/api", 4, { pr_author: "ana" }),
        scan("z", "o/api", 6, { pr_author: null }),
      ],
    });
    expect(r.lastScan).toEqual({ id: "q", at: ago(0.5), status: "queued" });
    expect(r.scanId).toBe("c1");
    expect(r.scans30d).toBe(6);       // not old (45 days) nor the three of 91+ days
    expect(r.contributors).toEqual(["ana", "bo", "cy"]);    // 2, 2 (name order), 1; dee is the 4th; eve is too old
    expect(r.lastActivity).toBe(ago(0.5));
  });

  it("a status-less scan counts as completed; last activity is the later of scan and baseline", () => {
    const r = one({ repos: [repo("a")], scans: [scan("s", "a", 9, { status: null })], baselines: [base("a", 2, { open: 0 })] });
    expect(r.scanId).toBe("s");
    expect(r.lastScan!.status).toBe("completed");
    expect(r.lastActivity).toBe(ago(2));
  });

  it("sign-off and secrets per repository", () => {
    const r = one({ repos: [repo("a")], signoff: new Map([["a", { required: 3, attested: 1 }]]), secrets: new Map([["a", 2]]) });
    expect([r.signoff, r.secrets]).toEqual([{ required: 3, attested: 1 }, 2]);
    expect(one({ repos: [repo("b")] })).toMatchObject({ signoff: { required: 0, attested: 0 }, secrets: 0, lastScan: null, scanId: null, debt: null, lastActivity: null });
  });

  describe("gaps", () => {
    const gaps = (o: Partial<InventoryInput>) => one(o).gaps;
    it("never scanned: no scan and no baseline", () => {
      expect(gaps({ repos: [repo("a")] })).toEqual(["never_scanned"]);
      expect(gaps({ repos: [repo("a")], baselines: [base("a", 1, { open: 0 })] })).toEqual([]);
    });
    it("stale: nothing for more than 30 days", () => {
      expect(gaps({ repos: [repo("a")], scans: [scan("s", "a", 31)], baselines: [base("a", 31, {})] })).toEqual(["stale"]);
      expect(gaps({ repos: [repo("a")], scans: [scan("s", "a", 29)], baselines: [base("a", 31, {})] })).toEqual([]);
      expect(gaps({ repos: [repo("a")], scans: [scan("s", "a", 31)], baselines: [base("a", 29, {})] })).toEqual([]);
    });
    it("last scan failed; partial reads the newest completed scan", () => {
      expect(gaps({ repos: [repo("a")], scans: [scan("f", "a", 1, { status: "failed" }), scan("c", "a", 2, { files_total: 10, files_scanned: 7 })], baselines: [base("a", 1, {})] })).toEqual(["last_failed", "partial"]);
      expect(gaps({ repos: [repo("a")], scans: [scan("c", "a", 2, { files_total: 10, files_scanned: 10 }), scan("o", "a", 3, { files_total: 10, files_scanned: 1 })], baselines: [base("a", 1, {})] })).toEqual([]);
      expect(gaps({ repos: [repo("a")], scans: [scan("c", "a", 2, { files_total: null, files_scanned: 1 })], baselines: [base("a", 1, {})] })).toEqual([]);
      expect(gaps({ repos: [repo("a")], scans: [scan("c", "a", 2, { files_total: 10, files_scanned: null })], baselines: [base("a", 1, {})] })).toEqual([]);
    });
    it("default branch never scanned: only when baselines exist on the database and the repo has scans", () => {
      expect(gaps({ repos: [repo("a")], scans: [scan("s", "a", 1)] })).toEqual(["no_baseline"]);
      expect(gaps({ repos: [repo("a")], scans: [scan("s", "a", 1)], baselines: null })).toEqual([]);
    });
    it("switched-off repositories aren't judged", () => {
      expect(gaps({ repos: [repo("a", false)], scans: [scan("s", "a", 90, { status: "failed" })] })).toEqual([]);
    });
  });
});

const row = (name: string, o: Partial<RepoRow> = {}): RepoRow => ({
  repo: name, active: true, defaultBranch: "main", connectedAt: ago(100), lastActivity: ago(1), lastScan: null, scanId: null, scans30d: 0,
  findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0 }, reachable: 0, score: 0 }, debt: null,
  signoff: { required: 0, attested: 0 }, secrets: 0, contributors: [], gaps: [], risk: 0, ...o,
});

describe("summarize", () => {
  it("coverage, gaps and concentration over monitored repositories only", () => {
    const s = summarize([
      row("a", { risk: 70, gaps: ["stale"], lastActivity: ago(40) }),
      row("b", { risk: 20, lastActivity: ago(7) }),
      row("c", { risk: 10, gaps: ["stale", "partial"], lastActivity: ago(8) }),
      row("d", { lastActivity: null, gaps: ["never_scanned"] }),
      row("off", { active: false, risk: 1000, gaps: ["stale"], lastActivity: ago(1) }),
    ], NOW);
    expect(s).toEqual({
      monitored: 4, off: 1, recent: 1, withGaps: 3,
      gapCounts: { never_scanned: 1, stale: 2, last_failed: 0, partial: 1, no_baseline: 0 },
      concentration: { repos: 2, of: 4 },          // 70 is under 80%; 70 + 20 = 90
    });
  });
  it("exactly 80% stops there; no risk, no concentration", () => {
    expect(summarize([row("b", { risk: 20 }), row("a", { risk: 80 })], NOW).concentration).toEqual({ repos: 1, of: 2 });    // biggest first, whatever the input order
    expect(summarize([row("a")], NOW).concentration).toBeNull();
  });
});

describe("sortInventory", () => {
  const rows = [
    row("b", { risk: 5, gaps: ["stale", "partial"], lastActivity: ago(9) }),
    row("a", { risk: 5, lastActivity: ago(1) }),
    row("off", { active: false, risk: 99 }),
    row("c", { risk: 9, gaps: ["stale"], lastActivity: null }),
    row("d", { risk: 20, gaps: ["partial"], lastActivity: ago(5) }),
  ];
  const names = (by: Parameters<typeof sortInventory>[1]) => sortInventory(rows, by).map(r => r.repo);
  it("monitored first, then the key, then name", () => {
    expect(names("risk")).toEqual(["d", "c", "a", "b", "off"]);
    expect(names("gaps")).toEqual(["b", "d", "c", "a", "off"]);      // same number of gaps: riskier first
    expect(names("activity")).toEqual(["a", "d", "b", "c", "off"]);
    expect(names("name")).toEqual(["a", "b", "c", "d", "off"]);
  });
});
