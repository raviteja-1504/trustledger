/**
 * @jest-environment node
 *
 * Default-branch baseline scans (lib/baselineScan.ts): full scan first, then only what each push changed, carrying the
 * rest over; counts are security findings only, triage-aware; nothing is saved when GitHub can't be read.
 */
import { fakeSupabase } from "../helpers/fakeSupabase";
import {
  runBaselineScan, shouldQueueBaseline, summarize, mergeBaseline, compactFile, readStoredFiles,
  BaselineRetryableError, BASELINE_MAX_FILES, BASELINE_MIN_INTERVAL_MS, type BaselineDeps, type StoredBaselineFile,
} from "@/lib/baselineScan";
import type { FileIndicator } from "@/types";

const SHA1 = "a".repeat(40), SHA2 = "b".repeat(40);
const job = (sha = SHA2) => ({ org_id: "org-1", repo_full_name: "acme/app", branch: "main", head_sha: sha });
const sqli = (fp: string, severity = "high", line = 3): FileIndicator => ({ id: "sql-injection", label: "SQL injection", severity, cwe: "CWE-89", fingerprint: fp, line } as FileIndicator);
const aiHint: FileIndicator = { id: "ai-comment-style", label: "AI-style comment", severity: "low" } as FileIndicator;

function deps(over: Partial<BaselineDeps> & { findings?: Record<string, FileIndicator[]> } = {}) {
  const findings = over.findings ?? {};
  const d = {
    listRepoTree: jest.fn(async () => ({ paths: ["src/a.ts", "src/b.ts", "README.md", "logo.png"], truncated: false })),
    compareCommits: jest.fn(async () => null as { changed: Set<string>; removed: Set<string> } | null),
    fetchFileContents: jest.fn(async (_sha: string, paths: string[]) => paths.map(p => ({ path: p, content: "x" }))),
    scan: jest.fn((files: Array<{ path: string }>) => ({ files: files.map(f => ({ file_path: f.path, indicators: findings[f.path] ?? [] })), health: { status: "complete" } })),
    loadTriage: jest.fn(async () => new Map()),
    isScannable: (p: string) => p.endsWith(".ts"),
    ...over,
  };
  return d;
}

describe("runBaselineScan: first baseline", () => {
  it("reads the whole tree (scannable files only), stores only files with security findings, counts security findings only", async () => {
    const db = fakeSupabase({ baseline_scans: [] });
    const d = deps({ findings: { "src/a.ts": [sqli("fp1"), aiHint], "src/b.ts": [aiHint] } });
    const out = await runBaselineScan(db.client as never, job(), d);
    expect(out).toMatchObject({ status: "saved", mode: "full", files_scanned: 2, files_inherited: 0, complete: true });
    expect(d.fetchFileContents).toHaveBeenCalledWith(SHA2, ["src/a.ts", "src/b.ts"]);
    const row = db.tables.baseline_scans[0];
    expect(row).toMatchObject({ org_id: "org-1", repo_full_name: "acme/app", branch: "main", commit_sha: SHA2, complete: true });
    expect(row.files).toEqual([{ p: "src/a.ts", f: [{ id: "sql-injection", s: "high", fp: "fp1", l: 3 }] }]);
    expect(row.summary).toEqual({ critical: 0, high: 1, medium: 0, low: 0, total: 1, open: 1, suppressed: 0, files: 1 });
  });

  it("a truncated tree or one past the file cap is saved as partial", async () => {
    let db = fakeSupabase({ baseline_scans: [] });
    await runBaselineScan(db.client as never, job(), deps({ listRepoTree: jest.fn(async () => ({ paths: ["src/a.ts"], truncated: true })) }));
    expect(db.tables.baseline_scans[0].complete).toBe(false);

    db = fakeSupabase({ baseline_scans: [] });
    const many = Array.from({ length: BASELINE_MAX_FILES + 5 }, (_, i) => `src/f${String(i).padStart(5, "0")}.ts`);
    const fetchFileContents = jest.fn(async (_sha: string, paths: string[]) => paths.map(p => ({ path: p, content: "x" })));
    await runBaselineScan(db.client as never, job(), deps({ listRepoTree: jest.fn(async () => ({ paths: many, truncated: false })), fetchFileContents }));
    expect(fetchFileContents.mock.calls[0][1].length).toBe(BASELINE_MAX_FILES);
    expect(db.tables.baseline_scans[0].complete).toBe(false);
  });

  it("files that could not be read, or a scan that was not complete, make the baseline partial", async () => {
    let db = fakeSupabase({ baseline_scans: [] });
    await runBaselineScan(db.client as never, job(), deps({ fetchFileContents: jest.fn(async () => [{ path: "src/a.ts", content: "x" }]) }));
    expect(db.tables.baseline_scans[0].complete).toBe(false);

    db = fakeSupabase({ baseline_scans: [] });
    await runBaselineScan(db.client as never, job(), deps({ scan: jest.fn(() => ({ files: [], health: { status: "partial" } })) }));
    expect(db.tables.baseline_scans[0].complete).toBe(false);
  });

  it("GitHub unreadable (no tree, or none of the files): throws for a retry and saves nothing", async () => {
    const db = fakeSupabase({ baseline_scans: [] });
    await expect(runBaselineScan(db.client as never, job(), deps({ listRepoTree: jest.fn(async () => null) }))).rejects.toBeInstanceOf(BaselineRetryableError);
    await expect(runBaselineScan(db.client as never, job(), deps({ fetchFileContents: jest.fn(async () => []) }))).rejects.toBeInstanceOf(BaselineRetryableError);
    expect(db.tables.baseline_scans).toHaveLength(0);
  });

  it("the same commit twice is skipped; a missing table is skipped without work", async () => {
    const db = fakeSupabase({ baseline_scans: [{ id: "b1", org_id: "org-1", repo_full_name: "acme/app", commit_sha: SHA2 }] });
    const d = deps();
    expect(await runBaselineScan(db.client as never, job(), d)).toEqual({ status: "skipped", reason: "already_scanned" });
    expect(d.listRepoTree).not.toHaveBeenCalled();

    const missing = fakeSupabase({}, { errorFor: t => (t === "baseline_scans" ? { code: "42P01", message: "relation does not exist" } : null) });
    const d2 = deps();
    expect(await runBaselineScan(missing.client as never, job(), d2)).toEqual({ status: "skipped", reason: "baseline_unavailable" });
    expect(d2.listRepoTree).not.toHaveBeenCalled();
  });
});

describe("runBaselineScan: later pushes", () => {
  const prevFiles: StoredBaselineFile[] = [
    { p: "src/gone.ts", f: [{ id: "sql-injection", s: "high", fp: "g" }] },
    { p: "src/kept.ts", f: [{ id: "sql-injection", s: "critical", fp: "k" }] },
    { p: "src/fixed.ts", f: [{ id: "sql-injection", s: "high", fp: "x" }] },
  ];
  const prevRow = (complete = true) => ({ id: "old", org_id: "org-1", repo_full_name: "acme/app", branch: "main", commit_sha: SHA1, created_at: "2026-12-01T00:00:00Z", complete, files: prevFiles });

  it("re-scans only the changed files, carries the untouched ones, drops removed ones, and clears the older row's files", async () => {
    const db = fakeSupabase({ baseline_scans: [prevRow()] });
    const d = deps({
      compareCommits: jest.fn(async () => ({ changed: new Set(["src/fixed.ts", "src/new.ts", "docs/x.md"]), removed: new Set(["src/gone.ts"]) })),
      findings: { "src/new.ts": [sqli("n", "medium")] },
    });
    const out = await runBaselineScan(db.client as never, job(), d);
    expect(d.compareCommits).toHaveBeenCalledWith(SHA1, SHA2);
    expect(d.listRepoTree).not.toHaveBeenCalled();
    expect(d.fetchFileContents).toHaveBeenCalledWith(SHA2, ["src/fixed.ts", "src/new.ts"]);
    expect(out).toMatchObject({ status: "saved", mode: "delta", files_scanned: 2, files_inherited: 1 });
    const row = db.tables.baseline_scans.find(r => r.commit_sha === SHA2)!;
    expect((row.files as StoredBaselineFile[]).map(f => f.p)).toEqual(["src/kept.ts", "src/new.ts"]);
    expect(row.summary).toMatchObject({ critical: 1, medium: 1, high: 0, total: 2 });
    expect(db.tables.baseline_scans.find(r => r.id === "old")!.files).toEqual([]);
  });

  it("history rewritten (no comparison) or a partial previous baseline: full scan instead", async () => {
    let db = fakeSupabase({ baseline_scans: [prevRow()] });
    let d = deps();
    expect(await runBaselineScan(db.client as never, job(), d)).toMatchObject({ mode: "full" });
    expect(d.listRepoTree).toHaveBeenCalled();

    db = fakeSupabase({ baseline_scans: [prevRow(false)] });
    d = deps({ compareCommits: jest.fn(async () => ({ changed: new Set<string>(), removed: new Set<string>() })) });
    expect(await runBaselineScan(db.client as never, job(), d)).toMatchObject({ mode: "full" });
    expect(d.compareCommits).not.toHaveBeenCalled();
  });

  it("a push that changed no scannable file still saves a point, carrying everything over", async () => {
    const db = fakeSupabase({ baseline_scans: [prevRow()] });
    const d = deps({ compareCommits: jest.fn(async () => ({ changed: new Set(["README.md"]), removed: new Set<string>() })) });
    expect(await runBaselineScan(db.client as never, job(), d)).toMatchObject({ mode: "delta", files_scanned: 0, files_inherited: 3 });
    expect(d.scan).not.toHaveBeenCalled();
  });
});

describe("summarize / merge / compact", () => {
  it("an active accepted-risk decision counts as suppressed; an expired one does not", () => {
    const files: StoredBaselineFile[] = [{ p: "a", f: [{ id: "r", s: "high", fp: "f1" }, { id: "r", s: "low", fp: "f2" }, { id: "r", s: "medium" }] }];
    const now = new Date("2026-12-10T00:00:00Z");
    const triage = new Map([
      ["f1", { status: "accepted", expires_at: null }],
      ["f2", { status: "accepted", expires_at: "2026-12-01T00:00:00Z" }],
    ]) as never;
    expect(summarize(files, triage, now)).toEqual({ critical: 0, high: 1, medium: 1, low: 1, total: 3, open: 2, suppressed: 1, files: 1 });
  });

  it("a changed path never carries over, even when it could not be re-scanned", () => {
    const prev: StoredBaselineFile[] = [{ p: "a", f: [{ id: "r", s: "high" }] }, { p: "b", f: [{ id: "r", s: "high" }] }];
    expect(mergeBaseline(prev, { changed: new Set(["a"]), removed: new Set() }, []).files.map(f => f.p)).toEqual(["b"]);
    expect(mergeBaseline(prev, null, []).files).toEqual([]);
  });

  it("compactFile keeps security findings only; readStoredFiles drops malformed entries", () => {
    expect(compactFile("a", [aiHint])).toBeNull();
    expect(compactFile("a", [sqli("z", "critical")])).toEqual({ p: "a", f: [{ id: "sql-injection", s: "critical", fp: "z", l: 3 }] });
    expect(readStoredFiles([{ p: "a", f: [] }, { p: 1 }, null, "x"])).toEqual([{ p: "a", f: [] }]);
    expect(readStoredFiles({})).toEqual([]);
  });
});

describe("shouldQueueBaseline", () => {
  const now = Date.parse("2026-12-10T12:00:00Z");
  const repoRow = { id: "r1", org_id: "org-1", repo_full_name: "acme/app", is_active: true };
  it("only repositories the organisation scans, at most one baseline per interval", async () => {
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [], baseline_scans: [] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: false, reason: "repo_not_tracked" });
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [{ ...repoRow, is_active: false }], baseline_scans: [] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: false, reason: "repo_not_tracked" });
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [{ ...repoRow, org_id: "org-2" }], baseline_scans: [] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: false, reason: "repo_not_tracked" });
    const recent = new Date(now - BASELINE_MIN_INTERVAL_MS + 60_000).toISOString();
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [repoRow], baseline_scans: [{ org_id: "org-1", repo_full_name: "acme/app", created_at: recent }] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: false, reason: "baseline_recent" });
    const old = new Date(now - BASELINE_MIN_INTERVAL_MS - 60_000).toISOString();
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [repoRow], baseline_scans: [{ org_id: "org-1", repo_full_name: "acme/app", created_at: old }] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: true });
    expect(await shouldQueueBaseline(fakeSupabase({ repositories: [repoRow], baseline_scans: [] }).client as never, "org-1", "acme/app", now)).toEqual({ ok: true });
  });

  it("no baseline table yet: queues nothing", async () => {
    const db = fakeSupabase({ repositories: [repoRow] }, { errorFor: t => (t === "baseline_scans" ? { code: "42P01" } : null) });
    expect(await shouldQueueBaseline(db.client as never, "org-1", "acme/app", now)).toEqual({ ok: false, reason: "baseline_unavailable" });
  });
});
