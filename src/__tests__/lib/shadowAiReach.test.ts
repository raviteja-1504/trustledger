import { NEW_TOOL_DAYS, pendingDecisions, toolReach } from "@/lib/shadowAiReach";
import type { Detection } from "@/lib/shadowAi";

const NOW = Date.parse("2026-10-20T12:00:00Z");
const ago = (d: number) => new Date(NOW - d * 86_400_000).toISOString();
const det = (tool: string, o: Partial<Detection> = {}): Detection => ({
  key: `${tool}-${Math.random()}`, tier: "explicit", tool, tool_label: tool.toUpperCase(), repo: "o/a", location: "f", evidence: [], confidence: 1,
  developers: ["ana"], pull_requests: [1], scans: 1, first_seen: ago(20), last_seen: ago(1), approval: "unapproved", violation: true,
  status: "open", reopened: false, notes: [], ...o,
});

describe("toolReach", () => {
  it("distinct developers (any case), repos and pull requests per repo; seen range; hints ignored", () => {
    const r = toolReach([
      det("cursor", { developers: ["Ana", "bo"], pull_requests: [1, 2], first_seen: ago(30), last_seen: ago(5) }),
      det("cursor", { repo: "o/b", developers: ["ana"], pull_requests: [1], first_seen: ago(10), last_seen: ago(2) }),   // PR #1 of another repo is another PR
      det("cursor", { tier: "hint", developers: ["zed"], repo: "o/z" }),
      det("copilot", { approval: "approved", violation: false, developers: ["cy"], first_seen: ago(3), last_seen: ago(3) }),
    ], NOW);
    expect(r).toEqual([
      { tool: "cursor", label: "CURSOR", approval: "unapproved", developers: 2, repos: 2, pullRequests: 3, firstSeen: ago(30), lastSeen: ago(2), isNew: false, undecided: 2 },
      { tool: "copilot", label: "COPILOT", approval: "approved", developers: 1, repos: 1, pullRequests: 1, firstSeen: ago(3), lastSeen: ago(3), isNew: true, undecided: 1 },
    ]);
  });

  it("new means first seen within the last week; accepted and resolved evidence isn't undecided", () => {
    const [a] = toolReach([det("x", { first_seen: ago(NEW_TOOL_DAYS) }), det("x", { first_seen: ago(NEW_TOOL_DAYS - 0.5), status: "acceptable" }), det("x", { status: "resolved", first_seen: ago(1) }), det("x", { status: "investigating", first_seen: ago(1) })], NOW);
    expect(a.isNew).toBe(false);          // the earliest sighting is exactly a week old
    expect(a.undecided).toBe(2);
    expect(toolReach([det("y", { first_seen: ago(NEW_TOOL_DAYS - 0.5) })], NOW)[0].isNew).toBe(true);
  });

  it("first seen is the earliest sighting whatever order the evidence comes in", () => {
    expect(toolReach([det("x", { first_seen: ago(5) }), det("x", { first_seen: ago(9) }), det("x", { first_seen: ago(7) })], NOW)[0].firstSeen).toBe(ago(9));
  });

  it("ties on developers: more repos, then by name", () => {
    expect(toolReach([det("b"), det("a"), det("c", { repo: "o/x" }), det("c", { repo: "o/y" })], NOW).map(r => r.tool)).toEqual(["c", "a", "b"]);
  });
});

describe("pendingDecisions", () => {
  it("unapproved or unreviewed tools with undecided evidence, widest reach first", () => {
    const reach = toolReach([
      det("ok", { approval: "approved", violation: false, developers: ["a", "b", "c"] }),
      det("anon", { approval: "unidentified", developers: ["a", "b", "c"] }),
      det("settled", { status: "acceptable", developers: ["a", "b"] }),
      det("one"),
      det("two", { approval: "unreviewed", developers: ["a", "b"] }),
      det("prs", { pull_requests: [1, 2, 3] }),
      det("repos", { repo: "o/q" }), det("repos", { repo: "o/r" }),
    ], NOW);
    expect(pendingDecisions(reach).map(r => r.tool)).toEqual(["two", "repos", "prs", "one"]);
  });
});
