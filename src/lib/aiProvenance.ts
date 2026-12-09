/**
 * Verifiable AI provenance: what a PR's commits DECLARE about AI use, graded by how far the declaration can be checked.
 *
 * The style guesser (aiAttribution.ts) infers AI use from how code looks; this records what the commits themselves
 * say, so a reviewer or auditor can tell "a tool or a person stated this" apart from "TrustLedger guessed this":
 *
 *   verified  -- the commit was authored by an AI tool's bot account (copilot-swe-agent[bot], devin-ai-integration[bot]...)
 *                AND GitHub verified its signature. A person can put a bot's email on a commit, but can't produce
 *                GitHub's signature for it.
 *   signed    -- a declaration (Co-authored-by trailer, "Generated with" line, AI-Assisted trailer) inside a commit whose
 *                signature GitHub verified: the signer vouches for the message, trailer included.
 *   declared  -- the same declaration in an unsigned commit: stated, but anyone with push access could have written it.
 *
 * Teams can also declare explicitly with a trailer of their own:  `AI-Assisted: cursor, claude`  or  `AI-Assisted: none`.
 *
 * Absence proves nothing: a commit with no declaration may still contain AI-written code. Only commits the GitHub API
 * returned are examined (`commits_truncated` says when the PR had more). Client-safe: no server imports.
 */
import { AI_TOOLS, UNSPECIFIED_TOOL, commitDeclarations, toolId, type CommitDeclarationSource } from "./aiTools";

export const AI_PROVENANCE_VERSION = 1;
/** Commits whose changed files are fetched (one GitHub request each) to say which files the declarations cover. */
export const AI_PROVENANCE_COMMIT_FILE_LIMIT = 10;

export type ProvenanceStrength = "verified" | "signed" | "declared";
export type ProvenanceSource = CommitDeclarationSource;

export const STRENGTH_LABEL: Record<ProvenanceStrength, string> = {
  verified: "Verified bot commit",
  signed: "Signed declaration",
  declared: "Unsigned declaration",
};

export const SOURCE_LABEL: Record<ProvenanceSource, string> = {
  bot_author: "authored by the tool's bot account",
  co_author_trailer: "Co-authored-by trailer",
  generated_marker: "\"Generated with\" line",
  ai_assisted_trailer: "AI-Assisted trailer",
};

const RANK: Record<ProvenanceStrength, number> = { declared: 1, signed: 2, verified: 3 };
const stronger = (a: ProvenanceStrength, b: ProvenanceStrength) => (RANK[a] >= RANK[b] ? a : b);

export interface ProvenanceCommit {
  sha: string;
  message: string;
  author_login?: string | null;
  /** GitHub's `author.type`: "Bot" for App accounts. */
  author_type?: string | null;
  /** GitHub's `commit.verification.verified`. */
  verified?: boolean | null;
}

export interface ProvenanceDeclaration {
  sha: string;
  tool: string;
  sources: ProvenanceSource[];
  strength: ProvenanceStrength;
  /** Files the commit changed (limited to the PR's final diff); null when they were not fetched. */
  files: string[] | null;
}

export interface AiProvenance {
  version: typeof AI_PROVENANCE_VERSION;
  commits_examined: number;
  commits_truncated: boolean;
  ai_commits: number;
  /** Commits that explicitly declare `AI-Assisted: none` (and carry no AI declaration). */
  human_declared_commits: string[];
  declarations: ProvenanceDeclaration[];
  /** Per tool: how many commits declare it and the strongest evidence for it. */
  tools: Array<{ tool: string; commits: number; strength: ProvenanceStrength }>;
  /** Per file, from the declaring commits' file lists. Complete only when `files_known`. */
  files: Array<{ path: string; tools: string[]; strength: ProvenanceStrength }>;
  files_known: boolean;
}

// ── AI-Assisted trailer ─────────────────────────────────────────────────────────

const AI_ASSISTED_RE = /^ai-assisted:[ \t]*(.+)$/gim;
const NONE_VALUES = new Set(["none", "no", "false", "human", "0"]);
const ALIASES: Record<string, string> = {
  copilot: "github-copilot", openai: "chatgpt", codex: "chatgpt", "openai codex": "chatgpt",
  "amazon q": "codewhisperer", "claude-code": "claude", codeium: "windsurf",
};

function resolveTool(raw: string): string {
  const v = raw.trim().toLowerCase();
  return toolId(v) ?? ALIASES[v] ?? AI_TOOLS.find(t => t.id === v || t.label.toLowerCase() === v)?.id ?? UNSPECIFIED_TOOL;
}

/** The tools an `AI-Assisted:` trailer names, or "none" when it declares no AI use; null when there is no such trailer. */
export function parseAiAssisted(message: string): string[] | "none" | null {
  const tools = new Set<string>();
  let none = false, any = false;
  for (const m of (message ?? "").matchAll(AI_ASSISTED_RE)) {
    any = true;
    for (const part of m[1].split(",")) {
      const v = part.trim().toLowerCase();
      if (!v) continue;
      if (NONE_VALUES.has(v)) none = true;
      else tools.add(resolveTool(v));
    }
  }
  if (!any) return null;
  if (tools.size > 0) return [...tools];
  return none ? "none" : null;
}

// ── Building the record ─────────────────────────────────────────────────────────

function strengthOf(source: ProvenanceSource, c: ProvenanceCommit): ProvenanceStrength {
  if (c.verified !== true) return "declared";
  if (source === "bot_author") return c.author_type === "Bot" ? "verified" : "signed";
  return "signed";
}

/** Every (tool, source) a commit declares, including the AI-Assisted trailer. */
function declarationsOf(c: ProvenanceCommit): Array<{ tool: string; source: ProvenanceSource }> {
  const out: Array<{ tool: string; source: ProvenanceSource }> = commitDeclarations(c).map(d => ({ tool: d.tool, source: d.source }));
  const assisted = parseAiAssisted(c.message);
  if (Array.isArray(assisted)) for (const tool of assisted) out.push({ tool, source: "ai_assisted_trailer" });
  return out;
}

/** SHAs of the commits that declare AI use, in order, capped -- the ones whose file lists are worth fetching. */
export function aiCommitShas(commits: readonly ProvenanceCommit[], limit = AI_PROVENANCE_COMMIT_FILE_LIMIT): string[] {
  return commits.filter(c => declarationsOf(c).length > 0).slice(0, limit).map(c => c.sha);
}

export function buildAiProvenance(
  commits: readonly ProvenanceCommit[],
  opts: { truncated?: boolean; commitFiles?: ReadonlyMap<string, readonly string[]>; prPaths?: ReadonlySet<string> } = {},
): AiProvenance {
  const declarations: ProvenanceDeclaration[] = [];
  const human: string[] = [];
  const aiShas = new Set<string>();

  for (const c of commits) {
    const decl = declarationsOf(c);
    if (decl.length === 0) {
      if (parseAiAssisted(c.message) === "none") human.push(c.sha);
      continue;
    }
    aiShas.add(c.sha);
    const fetched = opts.commitFiles?.get(c.sha);
    const files = fetched ? [...new Set(fetched)].filter(p => !opts.prPaths || opts.prPaths.has(p)).sort() : null;
    const byTool = new Map<string, ProvenanceDeclaration>();
    for (const d of decl) {
      const s = strengthOf(d.source, c);
      const cur = byTool.get(d.tool);
      if (!cur) byTool.set(d.tool, { sha: c.sha, tool: d.tool, sources: [d.source], strength: s, files });
      else {
        if (!cur.sources.includes(d.source)) cur.sources.push(d.source);
        cur.strength = stronger(cur.strength, s);
      }
    }
    declarations.push(...byTool.values());
  }

  const toolMap = new Map<string, { commits: Set<string>; strength: ProvenanceStrength }>();
  const fileMap = new Map<string, { tools: Set<string>; strength: ProvenanceStrength }>();
  for (const d of declarations) {
    const t = toolMap.get(d.tool) ?? { commits: new Set<string>(), strength: d.strength };
    t.commits.add(d.sha);
    t.strength = stronger(t.strength, d.strength);
    toolMap.set(d.tool, t);
    for (const p of d.files ?? []) {
      const f = fileMap.get(p) ?? { tools: new Set<string>(), strength: d.strength };
      f.tools.add(d.tool);
      f.strength = stronger(f.strength, d.strength);
      fileMap.set(p, f);
    }
  }

  return {
    version: AI_PROVENANCE_VERSION,
    commits_examined: commits.length,
    commits_truncated: !!opts.truncated,
    ai_commits: aiShas.size,
    human_declared_commits: human,
    declarations,
    tools: [...toolMap].map(([tool, v]) => ({ tool, commits: v.commits.size, strength: v.strength }))
      .sort((a, b) => RANK[b.strength] - RANK[a.strength] || b.commits - a.commits || a.tool.localeCompare(b.tool)),
    files: [...fileMap].map(([path, v]) => ({ path, tools: [...v.tools].sort(), strength: v.strength }))
      .sort((a, b) => a.path.localeCompare(b.path)),
    files_known: declarations.every(d => d.files !== null),
  };
}

/** A stored record, or null when absent or not in a shape this version understands. */
export function readStoredProvenance(raw: unknown): AiProvenance | null {
  const r = raw as Partial<AiProvenance> | null | undefined;
  if (!r || typeof r !== "object" || r.version !== AI_PROVENANCE_VERSION) return null;
  if (!Array.isArray(r.declarations) || !Array.isArray(r.tools) || !Array.isArray(r.files) || !Array.isArray(r.human_declared_commits)) return null;
  return r as AiProvenance;
}
