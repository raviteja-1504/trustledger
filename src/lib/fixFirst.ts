/**
 * Fix First: the open security findings in the code as it is now (the latest scan of each repository), ranked by how
 * much fixing each one lowers real risk -- not by severity alone. A critical finding in code nothing calls matters less
 * than a high one that user input reaches.
 *
 *   rankFindings   -- one item per finding (a rule in a file; its lines together), scored
 *                       severity x reachability x confidence x (a little more when it repeats or is brand new),
 *                     with the reasons behind the score in words. Accepted or false-positive findings (active triage),
 *                     test code and vendored code are left out.
 *   burnDown       -- what fixing the top N removes: their share of the total score.
 *   splitByReach   -- the findings worth fixing now, and those in code nothing calls (safe to schedule later).
 *   checklist      -- the top N as a Markdown task list, to paste into a ticket or sprint.
 *
 * The score is relative (only the order and the shares mean anything). Pure, client-safe.
 */
import type { TriageDecision } from "./findingLifecycle";
import { isActive } from "./findingLifecycle";

export type Severity = "critical" | "high" | "medium" | "low";
export type Reach = "entry-point" | "tainted-path" | "reachable" | "unknown" | "unreachable";

export interface FindingFileRow { scan_id: string; file_path: string; indicators: unknown }

export interface FixItem {
  key: string;
  repo: string;
  file_path: string;
  scan_id: string;
  ruleId: string;
  label: string;
  severity: Severity;
  cwe: string | null;
  lines: number[];
  reachability: Reach;
  reachReason: string | null;
  /** Strongest evidence among its lines, 0-100; null when the scanner didn't say. */
  confidence: number | null;
  /** On lines the latest pull request added or changed. */
  introduced: boolean;
  score: number;
  why: string[];
}

export const SEVERITY_WEIGHT: Record<Severity, number> = { critical: 40, high: 20, medium: 8, low: 2 };
export const REACH_FACTOR: Record<Reach, number> = { "entry-point": 1, "tainted-path": 1, reachable: 0.75, unknown: 0.5, unreachable: 0.1 };
const REACH_RANK: Record<Reach, number> = { "entry-point": 4, "tainted-path": 3, reachable: 2, unknown: 1, unreachable: 0 };
const SEV_RANK: Record<Severity, number> = { critical: 3, high: 2, medium: 1, low: 0 };
const REACH_WHY: Record<Reach, string> = {
  "entry-point": "reachable from an entry point",
  "tainted-path": "user input reaches it (traced)",
  reachable: "called from application code",
  unknown: "reachability not known",
  unreachable: "in code nothing calls",
};
/** Evidence of unknown strength counts as fairly sure; 0 confidence still halves, never zeroes, a finding. */
const confidenceFactor = (c: number | null) => (c == null ? 0.8 : 0.5 + Math.min(100, Math.max(0, c)) / 200);
/** Each repeat of the same finding in a file adds a tenth, up to half again. */
const repeatFactor = (n: number) => Math.min(1.5, 1 + 0.1 * (n - 1));
/** New code is cheapest to fix while its author still has it in mind. */
export const NEW_CODE_FACTOR = 1.1;

interface Raw {
  id?: unknown; label?: unknown; severity?: unknown; cwe?: unknown; line?: unknown; reachability?: unknown;
  reachability_reason?: unknown; confidence?: unknown; introduced?: unknown; fingerprint?: unknown; codeCategory?: unknown;
}

const isSeverity = (s: unknown): s is Severity => s === "critical" || s === "high" || s === "medium" || s === "low";
const isReach = (s: unknown): s is Reach => typeof s === "string" && s in REACH_FACTOR;

/** A security finding (it maps to a CWE, or is rated critical or high), not an AI-style signal or a hint. */
function isSecurityFinding(i: Raw): boolean {
  return typeof i.id === "string" && !!i.id && isSeverity(i.severity) && (typeof i.cwe === "string" && !!i.cwe || i.severity === "critical" || i.severity === "high");
}

/**
 * `scanRepo` maps each repository's latest scan id to the repository (rows of other scans are ignored); `triage` maps
 * "repo::fingerprint" to the decision on it.
 */
export function rankFindings(
  rows: readonly FindingFileRow[], scanRepo: ReadonlyMap<string, string>,
  triage: ReadonlyMap<string, TriageDecision> = new Map(), now: Date = new Date(),
): FixItem[] {
  const groups = new Map<string, { repo: string; row: FindingFileRow; items: Raw[] }>();
  for (const row of rows) {
    const repo = scanRepo.get(row.scan_id);
    if (!repo || !Array.isArray(row.indicators)) continue;
    for (const i of row.indicators as Raw[]) {
      if (!i || typeof i !== "object" || !isSecurityFinding(i)) continue;
      if (i.codeCategory === "third_party" || i.codeCategory === "test_code") continue;
      if (typeof i.fingerprint === "string" && isActive(triage.get(`${repo}::${i.fingerprint}`), now)) continue;
      const key = `${repo}::${row.file_path}::${i.id as string}`;
      const g = groups.get(key) ?? { repo, row, items: [] };
      g.items.push(i);
      groups.set(key, g);
    }
  }

  const out: FixItem[] = [];
  for (const [key, { repo, row, items }] of groups) {
    const severity = items.map(i => i.severity as Severity).reduce((a, b) => (SEV_RANK[b] > SEV_RANK[a] ? b : a));
    const worst = items.reduce<Raw>((a, b) => (REACH_RANK[isReach(b.reachability) ? b.reachability : "unknown"] > REACH_RANK[isReach(a.reachability) ? a.reachability : "unknown"] ? b : a), items[0]);
    const reachability: Reach = isReach(worst.reachability) ? worst.reachability : "unknown";
    const confs = items.map(i => i.confidence).filter((c): c is number => typeof c === "number" && Number.isFinite(c));
    const confidence = confs.length ? Math.max(...confs) : null;
    const introduced = items.some(i => i.introduced === true);
    const lines = [...new Set(items.map(i => i.line).filter((l): l is number => typeof l === "number"))].sort((a, b) => a - b);
    const score = SEVERITY_WEIGHT[severity] * REACH_FACTOR[reachability] * confidenceFactor(confidence) * repeatFactor(items.length) * (introduced ? NEW_CODE_FACTOR : 1);
    const why = [
      `${severity[0].toUpperCase()}${severity.slice(1)} severity`,
      REACH_WHY[reachability],
      ...(confidence == null ? [] : [confidence >= 90 ? `data-flow evidence (${confidence}%)` : `pattern match (${confidence}%)`]),
      ...(items.length > 1 ? [`${items.length} places in this file`] : []),
      ...(introduced ? ["added by the latest pull request"] : []),
    ];
    const first = items[0];
    out.push({
      key, repo, file_path: row.file_path, scan_id: row.scan_id, ruleId: first.id as string,
      label: typeof first.label === "string" && first.label ? first.label : (first.id as string),
      severity, cwe: items.map(i => i.cwe).find((c): c is string => typeof c === "string" && !!c) ?? null,
      lines, reachability, reachReason: typeof worst.reachability_reason === "string" ? worst.reachability_reason : null,
      confidence, introduced, score: Math.round(score * 10) / 10, why,
    });
  }
  return out.sort((a, b) => b.score - a.score || SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.repo.localeCompare(b.repo) || a.file_path.localeCompare(b.file_path) || a.ruleId.localeCompare(b.ruleId));
}

/** Fixing the first `n` of a ranked list: how much of the list's total score that removes (0-100, whole percent). */
export function burnDown(items: readonly FixItem[], n: number): { fixed: number; share: number } {
  const total = items.reduce((s, i) => s + i.score, 0);
  const top = items.slice(0, Math.max(0, n));
  const removed = top.reduce((s, i) => s + i.score, 0);
  return { fixed: top.length, share: total > 0 ? Math.round((removed / total) * 100) : 0 };
}

/** The fewest findings, from the top, whose fixing removes at least `target` percent of the total score. */
export function fixesForShare(items: readonly FixItem[], target: number): number {
  const total = items.reduce((s, i) => s + i.score, 0);
  if (total <= 0) return 0;
  let sum = 0;
  for (let k = 0; k < items.length; k++) {
    sum += items[k].score;
    if (sum / total * 100 >= target) return k + 1;
  }
  return items.length;
}

/** Findings to fix now, and those in code nothing calls (deferred), each keeping the ranked order. */
export function splitByReach(items: readonly FixItem[]): { now: FixItem[]; deferred: FixItem[] } {
  return { now: items.filter(i => i.reachability !== "unreachable"), deferred: items.filter(i => i.reachability === "unreachable") };
}

const where = (i: FixItem) => `${i.repo}/${i.file_path}${i.lines.length ? `:${i.lines.join(",")}` : ""}`;

/** The first `n` as a Markdown task list, one finding per line. */
export function checklist(items: readonly FixItem[], n: number): string {
  return items.slice(0, n).map(i => `- [ ] **${i.label}** (${i.severity}${i.cwe ? `, ${i.cwe}` : ""}) in \`${where(i)}\` -- ${i.why.slice(1).join("; ")}`).join("\n");
}
