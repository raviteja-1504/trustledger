import { aiCommitShas, buildAiProvenance, parseAiAssisted, readStoredProvenance, type ProvenanceCommit } from "@/lib/aiProvenance";
import { detectCommitEvidence } from "@/lib/aiTools";

const c = (sha: string, message: string, extra: Partial<ProvenanceCommit> = {}): ProvenanceCommit => ({ sha, message, ...extra });

describe("parseAiAssisted", () => {
  it("reads tools, aliases and unknown names", () => {
    expect(parseAiAssisted("fix\n\nAI-Assisted: cursor, Copilot")).toEqual(["cursor", "github-copilot"]);
    expect(parseAiAssisted("x\n\nai-assisted: SomeNewTool")).toEqual(["unspecified"]);
  });
  it("reads an explicit none", () => {
    expect(parseAiAssisted("x\n\nAI-Assisted: none")).toBe("none");
  });
  it("a tool wins over none in the same message", () => {
    expect(parseAiAssisted("AI-Assisted: none\nAI-Assisted: claude")).toEqual(["claude"]);
  });
  it("needs the trailer at the start of a line", () => {
    expect(parseAiAssisted("mentions AI-Assisted: claude inline")).toBeNull();
    expect(parseAiAssisted("plain message")).toBeNull();
  });
});

describe("buildAiProvenance strength", () => {
  it("bot author with a GitHub-verified signature is verified", () => {
    const p = buildAiProvenance([c("a1", "agent work", { author_login: "copilot-swe-agent[bot]", author_type: "Bot", verified: true })]);
    expect(p.declarations).toEqual([expect.objectContaining({ sha: "a1", tool: "github-copilot", strength: "verified", sources: ["bot_author"] })]);
  });
  it("bot login without a verified signature is only declared", () => {
    const p = buildAiProvenance([c("a1", "x", { author_login: "copilot-swe-agent[bot]", author_type: "Bot", verified: false })]);
    expect(p.declarations[0].strength).toBe("declared");
  });
  it("bot login on a non-Bot account is not verified even when signed", () => {
    const p = buildAiProvenance([c("a1", "x", { author_login: "copilot-swe-agent[bot]", author_type: "User", verified: true })]);
    expect(p.declarations[0].strength).toBe("signed");
  });
  it("a trailer in a signed commit is signed, in an unsigned one declared", () => {
    const p = buildAiProvenance([
      c("s1", "feat\n\nCo-Authored-By: Claude <noreply@anthropic.com>", { verified: true }),
      c("u1", "feat\n\nCo-authored-by: Cursor Agent <x@y>", { verified: false }),
    ]);
    expect(p.declarations.map(d => [d.sha, d.tool, d.strength])).toEqual([["s1", "claude", "signed"], ["u1", "cursor", "declared"]]);
  });
  it("one commit with several sources for a tool keeps one declaration with the strongest grade", () => {
    const p = buildAiProvenance([c("a1", "x\n\nCo-authored-by: Claude <n@a>\nAI-Assisted: claude", { author_login: "claude[bot]", author_type: "Bot", verified: true })]);
    expect(p.declarations).toHaveLength(1);
    expect(p.declarations[0].strength).toBe("verified");
    expect(p.declarations[0].sources.sort()).toEqual(["ai_assisted_trailer", "bot_author", "co_author_trailer"]);
  });
});

describe("buildAiProvenance aggregation", () => {
  const commits = [
    c("a1", "x\n\nAI-Assisted: cursor", { verified: true }),
    c("a2", "y\n\nCo-authored-by: Cursor <c@c>"),
    c("h1", "z\n\nAI-Assisted: none"),
    c("p1", "plain"),
  ];

  it("counts AI commits and explicit human declarations", () => {
    const p = buildAiProvenance(commits);
    expect(p.commits_examined).toBe(4);
    expect(p.ai_commits).toBe(2);
    expect(p.human_declared_commits).toEqual(["h1"]);
    expect(p.tools).toEqual([{ tool: "cursor", commits: 2, strength: "signed" }]);
  });

  it("maps files, limited to the PR's final diff, with the strongest grade per file", () => {
    const commitFiles = new Map([["a1", ["src/a.ts", "src/gone.ts"]], ["a2", ["src/a.ts", "src/b.ts"]]]);
    const p = buildAiProvenance(commits, { commitFiles, prPaths: new Set(["src/a.ts", "src/b.ts"]) });
    expect(p.files).toEqual([
      { path: "src/a.ts", tools: ["cursor"], strength: "signed" },
      { path: "src/b.ts", tools: ["cursor"], strength: "declared" },
    ]);
    expect(p.files_known).toBe(true);
  });

  it("files_known is false when a declaring commit's files weren't read", () => {
    const p = buildAiProvenance(commits, { commitFiles: new Map([["a1", ["src/a.ts"]]]) });
    expect(p.files_known).toBe(false);
    expect(p.declarations.find(d => d.sha === "a2")!.files).toBeNull();
  });

  it("records truncation", () => {
    expect(buildAiProvenance(commits, { truncated: true }).commits_truncated).toBe(true);
  });

  it("aiCommitShas lists only declaring commits, capped", () => {
    expect(aiCommitShas(commits)).toEqual(["a1", "a2"]);
    expect(aiCommitShas(commits, 1)).toEqual(["a1"]);
  });
});

describe("readStoredProvenance", () => {
  it("round-trips a built record and rejects other shapes", () => {
    const p = buildAiProvenance([c("a1", "AI-Assisted: claude")]);
    expect(readStoredProvenance(JSON.parse(JSON.stringify(p)))).toEqual(p);
    expect(readStoredProvenance(null)).toBeNull();
    expect(readStoredProvenance({ ...p, version: 2 })).toBeNull();
    expect(readStoredProvenance({ ...p, declarations: "x" })).toBeNull();
  });
});

describe("detectCommitEvidence after the refactor", () => {
  it("still yields one entry per (commit, tool)", () => {
    const ev = detectCommitEvidence([{ sha: "a1", message: "Co-authored-by: Claude <n@a>\n🤖 Generated with [Claude Code]", author_login: "claude[bot]" }]);
    expect(ev).toEqual([{ tool: "claude", sha: "a1", label: "Claude co-author trailer on commit" }]);
  });
});
