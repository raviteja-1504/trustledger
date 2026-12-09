/**
 * Default-branch baseline scans: the security debt a repository's default branch carries, and how it moves.
 *
 * A push to the default branch (webhook/github, event `push`) queues one of these; the scan worker runs it here instead of
 * the pull-request pipeline. Results go to `baseline_scans` (migration 20261210), never to `scans`: a baseline is not a PR
 * scan, does not count toward the plan's monthly scans, raises no violations, alerts or incidents, and never gates a merge.
 * It is a measurement.
 *
 * Cost:
 *  - A repository is scanned in full once (its first baseline, or after a force push rewrote history, or a push touching
 *    300+ files). After that only the files a push changed are re-read and re-scanned; the rest carry over from the
 *    previous baseline (`files` on the repository's latest row).
 *  - At most one baseline per repository every BASELINE_MIN_INTERVAL_MS: a merge-heavy day queues a few, not one per merge.
 *    Pushes skipped this way are still covered: the next baseline compares against the last one, not the last push.
 *  - Only repositories the organisation already scans (an active `repositories` row) are baselined.
 *
 * Known limit: a delta re-scans only the changed files, so a data flow that starts in an unchanged file and now reaches
 * a changed one is found only at the next full scan. Debt figures are counts, not a merge decision, so that is accepted.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import type { FileIndicator } from "@/types";
import { isActive, type TriageDecision } from "./findingLifecycle";
import { findingMeta } from "./findingCatalog";

type Db = SupabaseClient;

export const BASELINE_MIN_INTERVAL_MS = 6 * 3600_000;
export const BASELINE_MAX_FILES = 3000;
export const BASELINE_TREND_DAYS = 90;

export type DebtSeverity = "critical" | "high" | "medium" | "low";
/** One security finding, compactly: rule id, severity, fingerprint, line. */
export interface StoredBaselineFinding { id: string; s: DebtSeverity; fp?: string; l?: number }
/** A file with at least one security finding (clean files are not stored: unchanged and clean stays clean). */
export interface StoredBaselineFile { p: string; f: StoredBaselineFinding[] }
export interface DebtSummary { critical: number; high: number; medium: number; low: number; total: number; open: number; suppressed: number; files: number }

const sev = (s: string | undefined): DebtSeverity => (s === "critical" || s === "high" || s === "medium" ? s : "low");
const isSecurity = (i: Pick<FileIndicator, "id" | "label" | "cwe">) => !!(i.cwe ?? findingMeta(i.id, i.label).cwe);

/** The stored form of one scanned file; null when it has no security finding. */
export function compactFile(path: string, indicators: readonly FileIndicator[] | null | undefined): StoredBaselineFile | null {
  const f = (indicators ?? []).filter(isSecurity).map(i => ({
    id: i.id, s: sev(i.severity),
    ...(i.fingerprint ? { fp: i.fingerprint } : {}),
    ...(typeof i.line === "number" ? { l: i.line } : {}),
  }));
  return f.length ? { p: path, f } : null;
}

/** Only well-formed stored files (the column is jsonb: never trust its shape). */
export function readStoredFiles(raw: unknown): StoredBaselineFile[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((x): x is StoredBaselineFile =>
    !!x && typeof x === "object" && typeof (x as StoredBaselineFile).p === "string" && Array.isArray((x as StoredBaselineFile).f));
}

/**
 * The branch's files after this push: the previous baseline's files the push did not touch, plus what was scanned now.
 * A path that was changed or removed never carries over, even if it could not be re-read (it is then simply absent).
 */
export function mergeBaseline(
  prev: readonly StoredBaselineFile[],
  delta: { changed: ReadonlySet<string>; removed: ReadonlySet<string> } | null,
  scanned: readonly StoredBaselineFile[],
): { files: StoredBaselineFile[]; inherited: number } {
  const fresh = new Set(scanned.map(f => f.p));
  const inherited = delta ? prev.filter(f => !delta.changed.has(f.p) && !delta.removed.has(f.p) && !fresh.has(f.p)) : [];
  const files = [...inherited, ...scanned].sort((a, b) => (a.p < b.p ? -1 : a.p > b.p ? 1 : 0));
  return { files, inherited: inherited.length };
}

/** Counts by severity; `suppressed` = under an active accepted-risk / false-positive decision, `open` = the rest. */
export function summarize(files: readonly StoredBaselineFile[], triage: ReadonlyMap<string, TriageDecision>, now = new Date()): DebtSummary {
  const s: DebtSummary = { critical: 0, high: 0, medium: 0, low: 0, total: 0, open: 0, suppressed: 0, files: files.length };
  for (const file of files) for (const i of file.f) {
    s[sev(i.s)]++; s.total++;
    if (i.fp && isActive(triage.get(i.fp), now)) s.suppressed++; else s.open++;
  }
  return s;
}

export type QueueVerdict = { ok: true } | { ok: false; reason: "repo_not_tracked" | "baseline_recent" | "baseline_unavailable" };

/** Should a push to this repository's default branch queue a baseline now? Cheap reads only (the webhook calls it). */
export async function shouldQueueBaseline(db: Db, orgId: string, repoFullName: string, now = Date.now()): Promise<QueueVerdict> {
  const { data: repo } = await db.from("repositories").select("id, is_active")
    .eq("org_id", orgId).eq("repo_full_name", repoFullName).maybeSingle() as { data: { id: string; is_active: boolean | null } | null };
  if (!repo || repo.is_active === false) return { ok: false, reason: "repo_not_tracked" };
  const { data: last, error } = await db.from("baseline_scans").select("created_at")
    .eq("org_id", orgId).eq("repo_full_name", repoFullName)
    .order("created_at", { ascending: false }).limit(1).maybeSingle() as { data: { created_at: string } | null; error: unknown };
  // No table yet (migration 20261210 not applied) or any read error: do no work rather than scan into nowhere.
  if (error) return { ok: false, reason: "baseline_unavailable" };
  if (last && now - Date.parse(last.created_at) < BASELINE_MIN_INTERVAL_MS) return { ok: false, reason: "baseline_recent" };
  return { ok: true };
}

/** What the baseline run needs from the outside world (GitHub, the scanner, triage): injected so it can be tested. */
export interface BaselineDeps {
  listRepoTree(sha: string): Promise<{ paths: string[]; truncated: boolean } | null>;
  compareCommits(base: string, head: string): Promise<{ changed: Set<string>; removed: Set<string> } | null>;
  fetchFileContents(sha: string, paths: string[]): Promise<Array<{ path: string; content: string }>>;
  scan(files: Array<{ path: string; content: string }>, missing: string[]): { files: Array<{ file_path: string; indicators: FileIndicator[] }>; health?: { status?: string } };
  loadTriage(): Promise<Map<string, TriageDecision>>;
  isScannable(path: string): boolean;
}

export interface BaselineJob { org_id: string; repo_full_name: string; branch: string; head_sha: string }

export type BaselineOutcome =
  | { status: "saved"; id: string; mode: "full" | "delta"; files_scanned: number; files_inherited: number; complete: boolean; summary: DebtSummary }
  | { status: "skipped"; reason: "already_scanned" | "baseline_unavailable" };

/** Thrown when the scan could not run (GitHub unreadable): the worker answers 5xx so the queue retries. */
export class BaselineRetryableError extends Error {}

export async function runBaselineScan(db: Db, job: BaselineJob, deps: BaselineDeps, now = new Date()): Promise<BaselineOutcome> {
  const { org_id: orgId, repo_full_name: repo, branch, head_sha: sha } = job;

  const { data: existing, error: exErr } = await db.from("baseline_scans").select("id")
    .eq("org_id", orgId).eq("repo_full_name", repo).eq("commit_sha", sha).maybeSingle() as { data: { id: string } | null; error: unknown };
  if (exErr) return { status: "skipped", reason: "baseline_unavailable" };
  if (existing) return { status: "skipped", reason: "already_scanned" };

  const { data: prev } = await db.from("baseline_scans").select("commit_sha, files, complete")
    .eq("org_id", orgId).eq("repo_full_name", repo).eq("branch", branch)
    .order("created_at", { ascending: false }).limit(1).maybeSingle() as { data: { commit_sha: string; files: unknown; complete: boolean | null } | null };

  // A delta builds on the previous baseline, so only on a complete one: files it could not read or reach would otherwise
  // stay missing until someone happened to change them.
  const delta = prev && prev.complete !== false ? await deps.compareCommits(prev.commit_sha, sha) : null;
  let paths: string[];
  let complete = true;
  if (delta) {
    paths = [...delta.changed].filter(deps.isScannable).sort();
  } else {
    const tree = await deps.listRepoTree(sha);
    if (!tree) throw new BaselineRetryableError("could not list the repository tree");
    const all = tree.paths.filter(deps.isScannable).sort();
    paths = all.slice(0, BASELINE_MAX_FILES);
    complete = !tree.truncated && all.length <= BASELINE_MAX_FILES;
  }

  const contents = paths.length ? await deps.fetchFileContents(sha, paths) : [];
  if (paths.length > 0 && contents.length === 0) throw new BaselineRetryableError(`could not read any of ${paths.length} files`);
  const read = new Set(contents.map(c => c.path));
  const missing = paths.filter(p => !read.has(p));
  if (missing.length) complete = false;

  const result = contents.length ? deps.scan(contents, missing) : null;
  if (result?.health?.status && result.health.status !== "complete") complete = false;
  const scanned = (result?.files ?? []).map(f => compactFile(f.file_path, f.indicators)).filter((f): f is StoredBaselineFile => !!f);
  const merged = mergeBaseline(delta ? readStoredFiles(prev?.files) : [], delta, scanned);
  const summary = summarize(merged.files, await deps.loadTriage(), now);

  const { data: row, error } = await db.from("baseline_scans").insert({
    id: crypto.randomUUID(), created_at: now.toISOString(), org_id: orgId, repo_full_name: repo, branch, commit_sha: sha,
    files_scanned: contents.length, files_inherited: merged.inherited, complete,
    summary, files: merged.files,
  }).select("id").single() as { data: { id: string } | null; error: { code?: string } | null };
  if (error?.code === "23505") return { status: "skipped", reason: "already_scanned" };
  if (error || !row) throw new BaselineRetryableError("could not save the baseline");

  // Only the latest row's files are ever read (the next delta's starting point): drop them from older rows.
  await db.from("baseline_scans").update({ files: [] }).eq("org_id", orgId).eq("repo_full_name", repo).neq("id", row.id);

  return { status: "saved", id: row.id, mode: delta ? "delta" : "full", files_scanned: contents.length, files_inherited: merged.inherited, complete, summary };
}
