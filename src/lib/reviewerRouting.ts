/**
 * Reviewer routing and workload: who should sign off a risky file, and how loaded each reviewer already is.
 *
 * A file that blocks the merge goes to the people best placed to judge it:
 *   - its CODEOWNERS (read from the repository's DEFAULT branch, as GitHub does, so a PR can't route itself);
 *   - people who have signed off this file, or files in the same directory, before (history);
 *   - and, among those, the ones with the least open review work, so routing doesn't pile onto one person.
 * Only members whose role lets them attest the file's risk level are suggested, never the PR's author.
 *
 * The score is a ranking aid with its reasons shown, not a judgement of anyone. Pure, client-safe.
 */
import { DEBT_WEIGHT } from "./reviewDebt";

// ── CODEOWNERS ──────────────────────────────────────────────────────────────────

export interface CodeownersRule { pattern: string; owners: string[]; re: RegExp }

/** Where GitHub looks for CODEOWNERS, in its order. */
export const CODEOWNERS_PATHS = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"] as const;

function patternToRegex(raw: string): RegExp | null {
  let p = raw;
  if (p.startsWith("\\#")) p = p.slice(1);
  const anchored = p.startsWith("/");
  if (anchored) p = p.slice(1);
  const dirOnly = p.endsWith("/");
  if (dirOnly) p = p.slice(0, -1);
  if (!p) return anchored ? /^.*$/ : null;          // "/" alone: everything
  // A pattern with a slash anywhere but the end is relative to the root; without one it matches at any depth.
  const rooted = anchored || p.includes("/");
  let body = "";
  for (let i = 0; i < p.length; i++) {
    const ch = p[i];
    if (ch === "*") {
      if (p[i + 1] === "*") {
        const slashAfter = p[i + 2] === "/";
        body += slashAfter ? "(?:.*/)?" : ".*";
        i += slashAfter ? 2 : 1;
      } else body += "[^/]*";
    } else if (ch === "?") body += "[^/]";
    else body += ch.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  const prefix = rooted ? "^" : "^(?:.*/)?";
  // A match on a directory covers everything inside it; a file pattern also matches only itself.
  return new RegExp(`${prefix}${body}${dirOnly ? "/.*" : "(?:/.*)?"}$`);
}

export function parseCodeowners(text: string): CodeownersRule[] {
  const rules: CodeownersRule[] = [];
  for (const line of (text ?? "").split(/\r?\n/)) {
    const t = line.replace(/(^|\s)#.*$/, "").trim();
    if (!t) continue;
    const [pattern, ...owners] = t.split(/\s+/);
    const re = patternToRegex(pattern);
    if (re) rules.push({ pattern, owners, re });
  }
  return rules;
}

/** The owners of a path: the LAST matching rule wins (GitHub semantics); a rule with no owners un-owns the path. */
export function ownersFor(path: string, rules: readonly CodeownersRule[]): string[] {
  let owners: string[] = [];
  for (const r of rules) if (r.re.test(path)) owners = r.owners;
  return owners;
}

// ── Ranking ─────────────────────────────────────────────────────────────────────

export interface RoutingMember {
  email: string;
  name: string | null;
  github_login: string | null;
  can_attest: { critical: boolean; high: boolean; medium: boolean };
}

export interface ReviewHistoryItem { reviewer_email: string; file_path: string }
export interface WorkloadItem { assigned_email: string; risk_score: string; created_at: string; sla_deadline: string | null }

export interface ReviewerSuggestion {
  email: string; name: string | null; github_login: string | null;
  score: number;
  codeowner: boolean;
  reviewed_file: number;
  reviewed_dir: number;
  open_items: number;
  overdue_items: number;
  reasons: string[];
}

export const ROUTING_WEIGHTS = { codeowner: 100, sameFile: 6, sameDir: 2, openItem: -4, overdueItem: -10 } as const;
const MAX_HISTORY_BONUS = 40;

const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
const lower = (s: string | null | undefined) => (s ?? "").trim().toLowerCase();

function canAttest(m: RoutingMember, risk: string): boolean {
  const r = risk.toUpperCase();
  return r === "CRITICAL" ? m.can_attest.critical : r === "HIGH" ? m.can_attest.high : m.can_attest.medium;
}

function isOwner(m: RoutingMember, owners: readonly string[]): boolean {
  const login = lower(m.github_login), email = lower(m.email);
  return owners.some(o => {
    const v = lower(o);
    return (login && v === `@${login}`) || (email && v === email);
  });
}

/**
 * Suggested reviewers for one file, best first, with the reasons. `teams` are CODEOWNERS entries that name a team
 * (@org/team): TrustLedger can't expand them, so they're returned for the reviewer to see.
 */
export function rankReviewers(input: {
  path: string; risk: string; owners: readonly string[];
  members: readonly RoutingMember[]; history: readonly ReviewHistoryItem[]; workload: readonly WorkloadItem[];
  author: string | null; now?: number; limit?: number;
}): { suggestions: ReviewerSuggestion[]; teams: string[] } {
  const now = input.now ?? Date.now();
  const dir = dirOf(input.path);
  const author = lower(input.author);
  const out: ReviewerSuggestion[] = [];
  for (const m of input.members) {
    if (!canAttest(m, input.risk)) continue;
    if (author && lower(m.github_login) === author) continue;
    const email = lower(m.email);
    const mine = input.history.filter(h => lower(h.reviewer_email) === email);
    const sameFile = mine.filter(h => h.file_path === input.path).length;
    const sameDir = mine.filter(h => h.file_path !== input.path && dirOf(h.file_path) === dir).length;
    const load = input.workload.filter(w => lower(w.assigned_email) === email);
    const overdue = load.filter(w => w.sla_deadline && Date.parse(w.sla_deadline) < now).length;
    const owner = isOwner(m, input.owners);
    const history = Math.min(MAX_HISTORY_BONUS, sameFile * ROUTING_WEIGHTS.sameFile + sameDir * ROUTING_WEIGHTS.sameDir);
    const score = (owner ? ROUTING_WEIGHTS.codeowner : 0) + history + load.length * ROUTING_WEIGHTS.openItem + overdue * ROUTING_WEIGHTS.overdueItem;
    const reasons: string[] = [];
    if (owner) reasons.push("CODEOWNER");
    if (sameFile) reasons.push(`signed off this file ${sameFile}×`);
    if (sameDir) reasons.push(`signed off ${sameDir} file${sameDir === 1 ? "" : "s"} in ${dir || "the root"}`);
    reasons.push(load.length ? `${load.length} open item${load.length === 1 ? "" : "s"}${overdue ? `, ${overdue} overdue` : ""}` : "no open items");
    out.push({ email: m.email, name: m.name, github_login: m.github_login, score, codeowner: owner, reviewed_file: sameFile, reviewed_dir: sameDir, open_items: load.length, overdue_items: overdue, reasons });
  }
  out.sort((a, b) => b.score - a.score || a.open_items - b.open_items || a.email.localeCompare(b.email));
  const teams = input.owners.filter(o => /^@[^/\s]+\/[^/\s]+$/.test(o));
  return { suggestions: out.slice(0, input.limit ?? 3), teams };
}

// ── Workload ────────────────────────────────────────────────────────────────────

export interface ReviewerLoad {
  email: string; name: string | null; github_login: string | null;
  open: number; critical: number; overdue: number;
  /** Review debt of their open CRITICAL/HIGH items: hours waiting × weight (reviewDebt.ts). */
  debt: number;
  oldest_hours: number;
  signed_off_30d: number;
}

export function reviewerWorkload(
  members: readonly RoutingMember[], open: readonly WorkloadItem[], signoffs: ReadonlyArray<{ reviewer_email: string; created_at: string }>, now = Date.now(),
): ReviewerLoad[] {
  const since = now - 30 * 86_400_000;
  return members
    .filter(m => m.can_attest.critical || m.can_attest.high || m.can_attest.medium)
    .map(m => {
      const email = lower(m.email);
      const mine = open.filter(w => lower(w.assigned_email) === email);
      let debt = 0, oldest = 0;
      for (const w of mine) {
        const hours = Math.max(0, (now - Date.parse(w.created_at)) / 3600_000);
        oldest = Math.max(oldest, hours);
        const weight = DEBT_WEIGHT[w.risk_score.toUpperCase() as keyof typeof DEBT_WEIGHT];
        if (weight) debt += hours * weight;
      }
      return {
        email: m.email, name: m.name, github_login: m.github_login,
        open: mine.length,
        critical: mine.filter(w => w.risk_score.toUpperCase() === "CRITICAL").length,
        overdue: mine.filter(w => w.sla_deadline && Date.parse(w.sla_deadline) < now).length,
        debt: Math.round(debt), oldest_hours: Math.round(oldest),
        signed_off_30d: signoffs.filter(s => lower(s.reviewer_email) === email && Date.parse(s.created_at) >= since).length,
      };
    })
    .sort((a, b) => b.debt - a.debt || b.open - a.open || a.email.localeCompare(b.email));
}
