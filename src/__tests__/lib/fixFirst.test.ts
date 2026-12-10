import { burnDown, checklist, fixesForShare, rankFindings, splitByReach, type FindingFileRow, type FixItem } from "@/lib/fixFirst";
import type { TriageDecision } from "@/lib/findingLifecycle";

const NOW = new Date("2026-12-10T12:00:00Z");
const latest = new Map([["s-api", "o/api"], ["s-web", "o/web"]]);
const ind = (id: string, o: Record<string, unknown> = {}) => ({ id, label: id.toUpperCase(), severity: "high", cwe: "CWE-89", line: 10, ...o });
const row = (scan_id: string, file_path: string, indicators: unknown): FindingFileRow => ({ scan_id, file_path, indicators });
const rank = (rows: FindingFileRow[], triage = new Map<string, TriageDecision>()) => rankFindings(rows, latest, triage, NOW);

describe("rankFindings", () => {
  it("scores severity x reachability x confidence, with the reasons in words", () => {
    const [a, b, c] = rank([
      row("s-api", "db.py", [ind("sqli", { severity: "critical", reachability: "unreachable", confidence: 95 })]),          // 40*0.1*0.975 = 3.9
      row("s-api", "q.py", [ind("sqli", { reachability: "tainted-path", reachability_reason: "req.body reaches it", confidence: 95 })]), // 20*1*0.975 = 19.5
      row("s-web", "x.ts", [ind("xss", { severity: "medium", reachability: "reachable", confidence: 50 })]),                  // 8*0.75*0.75 = 4.5
    ]);
    expect([a.file_path, a.score, a.reachReason]).toEqual(["q.py", 19.5, "req.body reaches it"]);
    expect(a.why).toEqual(["High severity", "user input reaches it (traced)", "data-flow evidence (95%)"]);
    expect([b.file_path, b.score]).toEqual(["x.ts", 4.5]);
    expect(b.why).toContain("pattern match (50%)");
    expect([c.file_path, c.score, c.why[1]]).toEqual(["db.py", 3.9, "in code nothing calls"]);
  });

  it("unknown reachability halves; no confidence counts as 0.8; entry point is full weight", () => {
    const items = rank([
      row("s-api", "a.py", [ind("r1", { reachability: "entry-point", confidence: 100 })]),     // 20
      row("s-api", "b.py", [ind("r2")]),                                                      // 20*0.5*0.8 = 8
      row("s-api", "c.py", [ind("r3", { reachability: "bogus", confidence: 0 })]),            // unknown: 20*0.5*0.5 = 5
    ]);
    expect(items.map(i => [i.ruleId, i.score, i.reachability, i.confidence])).toEqual([["r1", 20, "entry-point", 100], ["r2", 8, "unknown", null], ["r3", 5, "unknown", 0]]);
    expect(items[1].why).toEqual(["High severity", "reachability not known"]);
  });

  it("one item per rule per file: its lines together, worst severity and reachability, strongest evidence, repeats count", () => {
    const [i] = rank([row("s-api", "a.py", [
      ind("sqli", { line: 30, severity: "medium", reachability: "unreachable", confidence: 60 }),
      ind("sqli", { line: 12, reachability: "reachable", reachability_reason: "called by handler", confidence: 90 }),
      ind("sqli", { line: 30, introduced: true }),
    ])]);
    expect(i).toMatchObject({ key: "o/api::a.py::sqli", lines: [12, 30], severity: "high", reachability: "reachable", reachReason: "called by handler", confidence: 90, introduced: true });
    // 20 * 0.75 * (0.5 + 90/200) * 1.2 * 1.1
    expect(i.score).toBe(Math.round(20 * 0.75 * 0.95 * 1.2 * 1.1 * 10) / 10);
    expect(i.why).toEqual(["High severity", "called from application code", "data-flow evidence (90%)", "3 places in this file", "added by the latest pull request"]);
  });

  it("reachability not known outranks code nothing calls", () => {
    const [i] = rank([row("s-api", "a.py", [ind("r", { line: 1, reachability: "unreachable" }), ind("r", { line: 2 })])]);
    expect(i.reachability).toBe("unknown");
  });

  it("repeats add at most half again", () => {
    const [i] = rank([row("s-api", "a.py", Array.from({ length: 9 }, (_, k) => ind("r", { line: k, reachability: "entry-point", confidence: 100 })))]);
    expect(i.score).toBe(30);
  });

  it("leaves out non-security signals, other scans, tests, vendored code and active triage; an expired decision counts again", () => {
    const triage = new Map<string, TriageDecision>([
      ["o/api::fp-accepted", { status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "" }],
      ["o/api::fp-expired", { status: "false_positive", reason: null, expires_at: "2026-12-01T00:00:00Z", set_by_email: null, set_at: "" }],
      ["o/web::fp-other-repo", { status: "accepted", reason: null, expires_at: null, set_by_email: null, set_at: "" }],
    ]);
    const items = rank([
      row("s-api", "a.py", [
        ind("ai-style", { severity: "medium", cwe: undefined }),           // medium without a CWE: an AI-style signal
        ind("crit-nocwe", { severity: "critical", cwe: undefined }),        // critical counts even without a CWE
        ind("t", { codeCategory: "test_code" }), ind("v", { codeCategory: "third_party" }),
        ind("acc", { fingerprint: "fp-accepted" }), ind("exp", { fingerprint: "fp-expired" }), ind("other", { fingerprint: "fp-other-repo" }),
        ind("", {}), ind("nosev", { severity: "urgent" }), null, "junk",
      ]),
      row("s-old", "b.py", [ind("old")]),
      row("s-web", "c.py", "not-an-array"),
    ], triage);
    expect(items.map(i => i.ruleId).sort()).toEqual(["crit-nocwe", "exp", "other"]);
  });

  it("label falls back to the id; ties order by severity, then repo, file and rule", () => {
    const items = rank([
      row("s-web", "z.py", [ind("b", { label: "" })]),
      row("s-web", "y.py", [ind("c")]),
      row("s-api", "z.py", [ind("b")]),
      row("s-api", "z.py", [ind("a")]),
      row("s-api", "a.py", [ind("y", { severity: "critical", reachability: "unreachable", confidence: 100 }), ind("d", { severity: "medium", reachability: "unknown", confidence: 100 })]),
    ]);
    expect(items.map(i => `${i.repo}/${i.file_path}#${i.ruleId}`)).toEqual(["o/api/z.py#a", "o/api/z.py#b", "o/web/y.py#c", "o/web/z.py#b", "o/api/a.py#y", "o/api/a.py#d"]);
    expect(items[3].label).toBe("b");
    expect(items[4].score).toBe(items[5].score);       // 40*0.1 = 8*0.5: the critical one goes first
  });
});

const item = (score: number, reachability: FixItem["reachability"] = "reachable", o: Partial<FixItem> = {}): FixItem => ({
  key: String(score), repo: "o/api", file_path: "f.py", scan_id: "s", ruleId: "r", label: "SQL injection", severity: "high", cwe: "CWE-89",
  lines: [], reachability, reachReason: null, confidence: null, introduced: false, score, why: ["High severity", "called from application code"], ...o,
});

describe("burnDown / fixesForShare / splitByReach", () => {
  const items = [item(50), item(30), item(15), item(5)];
  it("share of the total removed by the top n", () => {
    expect(burnDown(items, 2)).toEqual({ fixed: 2, share: 80 });
    expect(burnDown(items, 10)).toEqual({ fixed: 4, share: 100 });
    expect(burnDown(items, -1)).toEqual({ fixed: 0, share: 0 });
    expect(burnDown([], 3)).toEqual({ fixed: 0, share: 0 });
    expect(burnDown([item(2), item(1)], 1).share).toBe(67);       // rounded, not cut
  });
  it("fewest from the top to reach a share", () => {
    expect(fixesForShare(items, 50)).toBe(1);
    expect(fixesForShare(items, 51)).toBe(2);
    expect(fixesForShare(items, 80)).toBe(2);
    expect(fixesForShare(items, 101)).toBe(4);
    expect(fixesForShare([], 50)).toBe(0);
    expect(fixesForShare([item(0)], 50)).toBe(0);                 // nothing to remove
  });
  it("unreachable findings can wait; order kept", () => {
    const s = splitByReach([item(9, "unreachable"), item(8, "unknown"), item(7, "unreachable"), item(6)]);
    expect(s.now.map(i => i.score)).toEqual([8, 6]);
    expect(s.deferred.map(i => i.score)).toEqual([9, 7]);
  });
});

describe("checklist", () => {
  it("a Markdown task per finding, the top n only", () => {
    const md = checklist([item(9, "reachable", { lines: [4, 8] }), item(5, "reachable", { cwe: null, severity: "low", why: ["Low severity", "x"] }), item(1)], 2);
    expect(md).toBe([
      "- [ ] **SQL injection** (high, CWE-89) in `o/api/f.py:4,8` -- called from application code",
      "- [ ] **SQL injection** (low) in `o/api/f.py` -- x",
    ].join("\n"));
  });
});
