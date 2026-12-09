/**
 * GitHub App integration helpers
 * - Webhook signature verification (HMAC-SHA256)
 * - Installation access token fetch
 * - PR check run creation / update
 * - File content fetching from GitHub API
 */

import crypto from "crypto";
import type { CheckAnnotation } from "./checkAnnotations";
import { findingMeta } from "./findingCatalog";
import { DEFAULT_GATE, blockingRisks, blocksMerge, type GateSettings } from "./mergeGate";
import { readTarGz } from "./tarArchive";
import type { RawClassicProtection, RawProtection, RawRulesetRule } from "./branchProtection";
import { CAPS } from "@/lib/limits";

const GITHUB_API = "https://api.github.com";

// ── Webhook verification ───────────────────────────────────────────────────────

/** Verify GitHub webhook HMAC-SHA256 signature. */
export function verifyWebhookSignature(
  payload: string,
  signature: string | null,
  secret: string,
): boolean {
  // No secret configured: an HMAC with an empty key can be computed by anyone, so nothing is verified. Fail closed.
  if (!signature || !secret) return false;
  const expected = `sha256=${crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("hex")}`;
  try {
    return crypto.timingSafeEqual(
      Buffer.from(signature),
      Buffer.from(expected),
    );
  } catch {
    return false;
  }
}

// ── Installation token ─────────────────────────────────────────────────────────

interface InstallationToken { token: string; expires_at: string }

export async function getInstallationToken(
  installationId: number,
): Promise<InstallationToken> {
  const jwt = buildAppJWT();
  const res = await fetch(
    `${GITHUB_API}/app/installations/${installationId}/access_tokens`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept:        "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    },
  );
  if (!res.ok) throw new Error(`GitHub token fetch failed: ${res.status}`);
  return res.json() as Promise<InstallationToken>;
}

/** Fetch the GitHub org/user login an installation belongs to. */
export async function getInstallationAccount(installationId: number): Promise<string> {
  const jwt = buildAppJWT();
  const res = await fetch(`${GITHUB_API}/app/installations/${installationId}`, {
    headers: {
      Authorization: `Bearer ${jwt}`,
      Accept:        "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
  });
  if (!res.ok) throw new Error(`GitHub installation lookup failed: ${res.status}`);
  const data = await res.json() as { account: { login: string } };
  return data.account.login;
}

/** Build a short-lived JWT for the GitHub App. */
function buildAppJWT(): string {
  // Trim \r from App ID (Windows CLI piping adds carriage returns to env vars)
  const appId      = (process.env.GITHUB_APP_ID ?? "").replace(/\r/g, "").trim();
  // Strip \r and convert escaped \n back to real newlines for the RSA key
  const privateKey = (process.env.GITHUB_APP_PRIVATE_KEY ?? "")
    .replace(/\r/g, "")
    .replace(/\\n/g, "\n");

  const now  = Math.floor(Date.now() / 1000);
  const exp  = now + 540;           // 9 minutes
  const header  = b64({ alg:"RS256", typ:"JWT" });
  const payload = b64({ iat: now - 60, exp, iss: appId });
  const unsigned = `${header}.${payload}`;
  const sig = crypto.createSign("RSA-SHA256").update(unsigned).sign(privateKey, "base64url");
  return `${unsigned}.${sig}`;
}

function b64(obj: object): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

// ── Bounded concurrency ───────────────────────────────────────────────────────
// A worker-pool mapper: at most `limit` calls to `fn` are ever in flight at
// once, regardless of how many `items` there are. Plain `Promise.all` has no
// such bound -- for a 1,700-file PR that means 1,700 simultaneous requests
// fired at once, which risks tripping GitHub's secondary rate limit / abuse
// detection (and gets worse now that multiple scans can run concurrently
// against the same shared installation token -- see queue.ts flowControl).
export async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

// ── File content ───────────────────────────────────────────────────────────────

export interface GitHubFile { path: string; content: string }

const FILE_FETCH_CONCURRENCY = 15;

// From this many files up, the commit is fetched as one tarball instead of one contents-API call per file: a
// 2,800-file PR made 2,800 calls per attempt, and with the queue's retries that exhausted the installation's
// 5,000/hour quota, so every read failed. Below it, per-file reads fetch less than the whole repository would.
export const ARCHIVE_MIN_FILES = 100;
// Caps for the tarball: past them it is not read (the per-file path is used instead) rather than exhausting the
// function's memory on a very large repository.
const ARCHIVE_MAX_DOWNLOAD_BYTES = 150 * 1024 * 1024;
const ARCHIVE_MAX_UNPACKED_BYTES = 600 * 1024 * 1024;
// The contents API returns no content for files over 1 MB; the archive path leaves them out too.
const MAX_FILE_BYTES = CAPS.maxFileBytes.value;

async function readCapped(res: Response, max: number): Promise<Buffer | null> {
  const declared = Number(res.headers.get("content-length") ?? 0);
  if (declared > max) { await res.body?.cancel(); return null; }
  if (!res.body) return Buffer.from(await res.arrayBuffer());
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) { await reader.cancel(); return null; }
    parts.push(value);
  }
  return Buffer.concat(parts);
}

/**
 * The given paths at `ref`, from the repository's tarball (one request). Null when the archive can't be
 * fetched or read, or is over the size caps -- the caller then reads file by file.
 */
export async function fetchFilesFromArchive(
  token: string | undefined,
  owner: string,
  repo: string,
  ref: string,
  paths: string[],
): Promise<GitHubFile[] | null> {
  try {
    // GitHub answers with a redirect to a short-lived codeload URL that carries its own credential.
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tarball/${encodeURIComponent(ref)}`, {
      headers: {
        ...(token ? { Authorization: `token ${token}` } : {}),
        Accept:        "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    });
    if (!res.ok) { await res.body?.cancel(); return null; }
    const gz = await readCapped(res, ARCHIVE_MAX_DOWNLOAD_BYTES);
    if (!gz) return null;
    const files = readTarGz(gz, new Set(paths), { maxUnpackedBytes: ARCHIVE_MAX_UNPACKED_BYTES, maxFileBytes: MAX_FILE_BYTES });
    return paths.filter(p => files.has(p)).map(p => ({ path: p, content: files.get(p)!.toString("utf8") }));
  } catch {
    return null;
  }
}

/**
 * Fetch file contents for a list of paths at a given commit.
 * `token` is optional so whole-repo scans of a public repo with no
 * connected GitHub App installation can still fetch content (unauthenticated
 * GitHub API access works for public repos, just at a lower rate limit).
 * Paths missing from the result could not be read (callers report them, see scan-worker).
 */
export async function fetchFileContents(
  token: string | undefined,
  owner: string,
  repo: string,
  ref: string,
  paths: string[],
): Promise<GitHubFile[]> {
  if (paths.length >= ARCHIVE_MIN_FILES) {
    const archived = await fetchFilesFromArchive(token, owner, repo, ref, paths);
    if (archived) return archived;
  }
  return fetchEachFile(token, owner, repo, ref, paths);
}

/** The check-run text for PR files that couldn't be fetched from GitHub (and so weren't scanned). */
export function unreadSummary(unread: number, requested: number): string {
  return `TrustLedger couldn't read ${unread} of ${requested} files in this PR from GitHub (rate limit, timeout or an outage), ` +
    `so ${unread === requested ? "nothing was" : "those files weren't"} scanned. The scan is retried automatically; ` +
    `if this persists, re-run it from the PR page or push a new commit.`;
}

async function fetchEachFile(
  token: string | undefined,
  owner: string,
  repo: string,
  ref: string,
  paths: string[],
): Promise<GitHubFile[]> {
  const results: GitHubFile[] = [];

  await mapWithConcurrency(paths, FILE_FETCH_CONCURRENCY, async path => {
    try {
      // File names come from the repository (attacker-controlled): encode each segment so a name containing
      // `?`, `#` or `%` can't rewrite the query (e.g. `x?ref=other-branch#`).
      const res = await fetch(
        `${GITHUB_API}/repos/${owner}/${repo}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(ref)}`,
        {
          headers: {
            ...(token ? { Authorization: `token ${token}` } : {}),
            Accept:        "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
          },
        },
      );
      if (!res.ok) return;
      const data = await res.json() as { content?: string; encoding?: string };
      if (data.content && data.encoding === "base64") {
        results.push({ path, content: Buffer.from(data.content, "base64").toString("utf8") });
      }
    } catch { /* skip unreadable files */ }
  });

  return results;
}

// ── Changed files in a PR ──────────────────────────────────────────────────────

// `patch`: the file's unified diff against the PR base, omitted by GitHub for very large or binary diffs.
export interface PRFile { filename: string; status: string; additions: number; deletions: number; patch?: string }

export async function getPRFiles(
  token: string,
  owner: string,
  repo: string,
  prNumber: number,
): Promise<PRFile[]> {
  const files: PRFile[] = [];
  let page = 1;

  while (true) {
    const res = await fetch(
      `${GITHUB_API}/repos/${owner}/${repo}/pulls/${prNumber}/files?per_page=100&page=${page}`,
      {
        headers: {
          Authorization: `token ${token}`,
          Accept:        "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
        },
      },
    );
    if (!res.ok) break;
    const data = await res.json() as PRFile[];
    if (data.length === 0) break;
    files.push(...data);
    if (data.length < 100) break;
    page++;
  }

  return files;
}

/**
 * Returns the PR's CURRENT head commit SHA, straight from GitHub.
 *
 * Used for scan supersession: a scan-worker invocation queued for commit X
 * can take tens of seconds, during which a developer may push commit Y. If
 * this returns something other than the SHA the caller was processing, a
 * newer scan for this PR is either already running or about to be queued,
 * so the caller should bail out rather than finish and present commit X's
 * (now stale) results as current. Returns null on any API failure so
 * callers fail open (proceed with the scan) rather than silently dropping
 * work over a transient GitHub API blip.
 */
export async function getPRHeadSha(
  token: string,
  owner: string,
  repo: string,
  prNumber: number,
): Promise<string | null> {
  try {
    const res = await fetch(
      `${GITHUB_API}/repos/${owner}/${repo}/pulls/${prNumber}`,
      {
        headers: {
          Authorization: `token ${token}`,
          Accept:        "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
        },
      },
    );
    if (!res.ok) return null;
    const data = await res.json() as { head?: { sha?: string } };
    return data.head?.sha ?? null;
  } catch {
    return null;
  }
}

/**
 * Returns the set of file paths that changed between two commits.
 * Used for delta scanning: on a `synchronize` event we only need to re-scan
 * files that appeared in the new push, not the entire PR.
 */
export async function getCommitDiff(
  token: string,
  owner: string,
  repo: string,
  before: string,
  after: string,
): Promise<Set<string>> {
  try {
    const res = await fetch(
      `${GITHUB_API}/repos/${owner}/${repo}/compare/${before}...${after}`,
      {
        headers: {
          Authorization: `token ${token}`,
          Accept:        "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
        },
      },
    );
    if (!res.ok) return new Set();
    const data = await res.json() as { files?: PRFile[] };
    return new Set((data.files ?? []).map(f => f.filename));
  } catch {
    return new Set();
  }
}

const ghHeaders = (token: string) => ({
  Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
});

/**
 * Every file path at `sha` (one request: the recursive tree). `truncated` is GitHub saying the tree was too large to list in
 * full. Null when the tree can't be read.
 */
export async function listRepoTree(token: string, owner: string, repo: string, sha: string): Promise<{ paths: string[]; truncated: boolean } | null> {
  try {
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(sha)}?recursive=1`, { headers: ghHeaders(token) });
    if (!res.ok) { await res.body?.cancel(); return null; }
    const data = await res.json() as { tree?: Array<{ path?: string; type?: string }>; truncated?: boolean };
    return { paths: (data.tree ?? []).filter(t => t.type === "blob" && typeof t.path === "string").map(t => t.path!), truncated: !!data.truncated };
  } catch { return null; }
}

/**
 * One file's text at `ref`. null = the file does not exist there (404); undefined = it could not be read (any other
 * failure, or over `maxBytes`) -- callers must not treat a read failure as "the file was deleted". An empty `ref` reads
 * the repository's default branch (GitHub's own default).
 */
export async function fetchRepoFile(token: string, owner: string, repo: string, path: string, ref: string, maxBytes: number): Promise<string | null | undefined> {
  try {
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${path.split("/").map(encodeURIComponent).join("/")}${ref ? `?ref=${encodeURIComponent(ref)}` : ""}`, { headers: ghHeaders(token) });
    if (res.status === 404) { await res.body?.cancel(); return null; }
    if (!res.ok) { await res.body?.cancel(); return undefined; }
    const data = await res.json() as { type?: string; size?: number; content?: string; encoding?: string };
    if (data.type !== "file" || data.encoding !== "base64" || typeof data.content !== "string" || (data.size ?? 0) > maxBytes) return undefined;
    return Buffer.from(data.content, "base64").toString("utf8");
  } catch { return undefined; }
}

// The compare API lists at most this many files; at or past it the list may be cut short.
export const COMPARE_MAX_FILES = 300;

/**
 * What changed between two commits: paths whose content changed (added, modified, renamed-to) and paths that are gone
 * (removed, renamed-from). Null when the comparison can't be made (unknown commit, history rewritten by a force push) or
 * the file list may be incomplete -- the caller then reads the whole tree instead of trusting a partial diff.
 */
export async function compareCommits(token: string, owner: string, repo: string, base: string, head: string): Promise<{ changed: Set<string>; removed: Set<string> } | null> {
  try {
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/compare/${encodeURIComponent(base)}...${encodeURIComponent(head)}`, { headers: ghHeaders(token) });
    if (!res.ok) { await res.body?.cancel(); return null; }
    const data = await res.json() as { status?: string; files?: Array<{ filename: string; status: string; previous_filename?: string }> };
    // "diverged" / "behind": head is not a descendant of base (a force push), so base's results don't describe head's history.
    if (data.status !== "ahead" && data.status !== "identical") return null;
    const files = data.files ?? [];
    if (files.length >= COMPARE_MAX_FILES) return null;
    const changed = new Set<string>(), removed = new Set<string>();
    for (const f of files) {
      if (f.status === "removed") removed.add(f.filename);
      else changed.add(f.filename);
      if (f.previous_filename) removed.add(f.previous_filename);
    }
    return { changed, removed };
  } catch { return null; }
}

/** Paths one commit changed (added, modified, removed, renamed-to). Null when it can't be read. GitHub lists up to
 * 300 files per page; a commit larger than that is rare enough that its first page is what we record. */
export async function getCommitFiles(token: string, owner: string, repo: string, sha: string): Promise<string[] | null> {
  try {
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(sha)}`, { headers: ghHeaders(token) });
    if (!res.ok) { await res.body?.cancel(); return null; }
    const data = await res.json() as { files?: Array<{ filename: string }> };
    return Array.isArray(data.files) ? data.files.map(f => f.filename) : null;
  } catch { return null; }
}

/** Bodies of a PR's review (line) comments, up to `maxPages` pages of 100. Null when they can't be read. */
export async function listPullReviewCommentBodies(token: string, owner: string, repo: string, prNumber: number, maxPages = 3): Promise<string[] | null> {
  const out: string[] = [];
  try {
    for (let page = 1; page <= maxPages; page++) {
      const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/comments?per_page=100&page=${page}`, { headers: ghHeaders(token) });
      if (!res.ok) { await res.body?.cancel(); return null; }
      const data = await res.json() as Array<{ body?: string }>;
      out.push(...data.map(c => c.body ?? ""));
      if (data.length < 100) break;
    }
    return out;
  } catch { return null; }
}

/**
 * Posts line comments on a PR as one review (event COMMENT: it never approves or requests changes). If GitHub rejects the
 * batch (a line no longer in the diff fails the whole review), each comment is posted on its own so the valid ones land.
 * Returns how many were posted.
 */
export async function postPullReviewComments(
  token: string, owner: string, repo: string, prNumber: number, commitSha: string, body: string,
  comments: ReadonlyArray<{ path: string; line: number; body: string }>,
): Promise<number> {
  if (comments.length === 0) return 0;
  const base = `${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}`;
  const headers = { ...ghHeaders(token), "Content-Type": "application/json" };
  try {
    const res = await fetch(`${base}/reviews`, {
      method: "POST", headers,
      body: JSON.stringify({ commit_id: commitSha, event: "COMMENT", body, comments: comments.map(c => ({ path: c.path, line: c.line, side: "RIGHT", body: c.body })) }),
    });
    if (res.ok) { await res.body?.cancel(); return comments.length; }
    await res.body?.cancel();
    if (res.status !== 422) return 0;
  } catch { return 0; }
  let posted = 0;
  for (const c of comments) {
    try {
      const res = await fetch(`${base}/comments`, {
        method: "POST", headers, body: JSON.stringify({ commit_id: commitSha, path: c.path, line: c.line, side: "RIGHT", body: c.body }),
      });
      await res.body?.cancel();
      if (res.ok) posted++;
    } catch { /* skip this one */ }
  }
  return posted;
}

/** Asks GitHub to request a review from these users. Returns GitHub's status (201 on success; 422 when a login can't
 * review: the PR's author, or not a collaborator), or 0 when GitHub couldn't be reached. */
export async function requestPullReviewers(token: string, owner: string, repo: string, prNumber: number, logins: readonly string[]): Promise<number> {
  try {
    const res = await fetch(`${GITHUB_API}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/requested_reviewers`, {
      method: "POST", headers: { ...ghHeaders(token), "Content-Type": "application/json" }, body: JSON.stringify({ reviewers: logins }),
    });
    await res.body?.cancel();
    return res.status;
  } catch { return 0; }
}

// ── Check runs ────────────────────────────────────────────────────────────────

export type CheckConclusion = "success" | "failure" | "neutral" | "cancelled" | "action_required";

interface CheckRunPayload {
  name:       string;
  head_sha:   string;
  status:     "queued" | "in_progress" | "completed";
  conclusion?: CheckConclusion;
  output?: {
    title:   string;
    summary: string;
    text?:   string;
    annotations?: CheckAnnotation[];
  };
}

export async function createCheckRun(
  token: string,
  owner: string,
  repo: string,
  payload: CheckRunPayload,
): Promise<{ id: number }> {
  const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/check-runs`, {
    method: "POST",
    headers: {
      Authorization: `token ${token}`,
      Accept:        "application/vnd.github+json",
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`GitHub check-run failed: ${res.status}`);
  return res.json() as Promise<{ id: number }>;
}

export async function updateCheckRun(
  token: string,
  owner: string,
  repo: string,
  checkRunId: number | string,
  payload: Omit<CheckRunPayload, "head_sha">,
): Promise<void> {
  const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/check-runs/${checkRunId}`, {
    method: "PATCH",
    headers: {
      Authorization: `token ${token}`,
      Accept:        "application/vnd.github+json",
      "Content-Type": "application/json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(`GitHub updateCheckRun failed: ${res.status} — ${detail.slice(0, 200)}`);
  }
}

/** Reviewer-facing names for a file's finding ids, security findings first. */
function findingTitles(ids: readonly string[]): string {
  const metas = [...new Set(ids)].map(id => findingMeta(id));
  return [...metas.filter(m => m.cwe), ...metas.filter(m => !m.cwe)].map(m => m.title).join(", ");
}

const CHECK_TABLE_ROWS = 15;
const tableCell = (t: string) => t.replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");

/** Build a human-readable check-run summary from scan results. */
export function buildCheckSummary(scan: {
  overall_risk: string;
  total_ai_percentage: number;
  files: Array<{ file_path: string; risk_score: string; risk_indicators: string[]; ai_percentage?: number; attested?: boolean }>;
}, gate: GateSettings = DEFAULT_GATE): { title: string; summary: string; conclusion: CheckConclusion } {
  const critFiles = scan.files.filter(f => f.risk_score === "CRITICAL");
  const highFiles = scan.files.filter(f => f.risk_score === "HIGH");
  // Blocked by the org's merge gate (lib/mergeGate.ts): HIGH files hold the merge only while "Block HIGH" is on.
  const blockingCount = scan.files.filter(f => blocksMerge(f.risk_score, gate)).length;
  const blocked = blockingCount > 0;
  const aiPct     = (scan.total_ai_percentage * 100).toFixed(0);

  const title = blocked
    ? `TrustLedger: ${scan.overall_risk} risk — ${blockingCount} file(s) require attestation`
    : `TrustLedger: ${scan.overall_risk} — ${aiPct}% AI evidence`;

  const lines = [
    `**Overall Risk:** ${scan.overall_risk}`,
    `**Average AI evidence:** ${aiPct}% (an estimate from style signals, not proof of authorship)`,
    `**Files Scanned:** ${scan.files.length}`,
    "",
  ];

  // Critical and High files as one table: what is wrong in each, how much is AI-written, whether it is signed off.
  // The source-to-sink detail stays on TrustLedger's review page.
  const listed = [...critFiles, ...highFiles];
  if (listed.length > 0) {
    lines.push(gate.block_on_high || highFiles.length === 0
      ? `### Critical and High files (${listed.length})`
      : `### Critical and High files (${listed.length}) — HIGH is review-recommended; your policy doesn't block on it`);
    lines.push("", "| File | Risk | Issues | AI | Status |", "|---|---|---|---|---|");
    for (const f of listed.slice(0, CHECK_TABLE_ROWS)) {
      const names = findingTitles(f.risk_indicators).split(", ").filter(Boolean);
      const issues = names.slice(0, 2).join(", ") + (names.length > 2 ? ` +${names.length - 2} more` : "") || "—";
      const status = f.attested === undefined ? "—" : f.attested ? "✅ attested" : "⏳ to attest";
      const ai = f.ai_percentage === undefined ? "—" : `${Math.round(f.ai_percentage * 100)}%`;
      const short = f.file_path.split("/").slice(-2).join("/");
      lines.push(`| \`${tableCell(short)}\` | ${f.risk_score === "CRITICAL" ? "🔴" : "🟠"} ${f.risk_score} | ${tableCell(issues)} | ${ai} | ${status} |`);
    }
    if (listed.length > CHECK_TABLE_ROWS) lines.push("", `_…and ${listed.length - CHECK_TABLE_ROWS} more. The full list is in TrustLedger._`);
    lines.push("");
  }

  if (blocked) {
    lines.push(`**Action required:** Attest all ${blockingRisks(gate).join(" and ")} files in TrustLedger before this PR can merge.`);
    lines.push(`Review at: ${process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev"}`);
  }

  return {
    title,
    summary:    lines.join("\n"),
    conclusion: blocked ? "action_required" : "success",
  };
}

export interface PullRequestSummary {
  number:     number;
  title:      string;
  author:     string | null;
  branch:     string;
  head_sha:   string;
  draft:      boolean;
  state:      string;
  updated_at: string;
  additions?:     number;
  deletions?:     number;
  commits?:       number;
  changed_files?: number;
  created_at?:    string;
}

type GhPull = {
  number: number; title: string; draft?: boolean; state: string; updated_at: string; created_at?: string;
  user?: { login?: string } | null; head: { ref: string; sha: string };
  additions?: number; deletions?: number; commits?: number; changed_files?: number;
};

function toSummary(p: GhPull): PullRequestSummary {
  return {
    number: p.number, title: p.title, author: p.user?.login ?? null, branch: p.head.ref, head_sha: p.head.sha,
    draft: !!p.draft, state: p.state, updated_at: p.updated_at, created_at: p.created_at,
    additions: p.additions, deletions: p.deletions, commits: p.commits, changed_files: p.changed_files,
  };
}

/** One pull request (head commit, branch, author, size), or null when GitHub says it doesn't exist. */
export async function getPullRequest(token: string, owner: string, repo: string, prNumber: number): Promise<PullRequestSummary | null> {
  const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/pulls/${prNumber}`, {
    headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub GET pull ${owner}/${repo}#${prNumber} failed: ${res.status}`);
  return toSummary(await res.json() as GhPull);
}

/** The repository's open pull requests, most recently updated first. */
export async function listOpenPullRequests(token: string, owner: string, repo: string, perPage = 30): Promise<PullRequestSummary[]> {
  const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/pulls?state=open&sort=updated&direction=desc&per_page=${perPage}`, {
    headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
  });
  if (!res.ok) throw new Error(`GitHub GET pulls ${owner}/${repo} failed: ${res.status}`);
  return (await res.json() as GhPull[]).map(toSummary);
}

/**
 * The raw protection of a repository's default branch (lib/branchProtection.ts normalises it): its rulesets, and
 * classic branch protection when the App may read it (404 = none, 403 = not permitted). Never throws: a failure is
 * returned as `error` so the snapshot says what couldn't be read.
 */
export async function readBranchProtection(token: string, owner: string, repo: string): Promise<RawProtection> {
  const headers = { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  const full = `${owner}/${repo}`;
  try {
    const repoRes = await fetch(`${GITHUB_API}/repos/${owner}/${repo}`, { headers });
    if (!repoRes.ok) return { repo: full, branch: null, protected: null, rules: null, classic: "unreadable", error: `repository ${repoRes.status}` };
    const branch = (await repoRes.json() as { default_branch?: string }).default_branch ?? null;
    if (!branch) return { repo: full, branch: null, protected: null, rules: null, classic: "unreadable", error: "no default branch" };
    const b = encodeURIComponent(branch);
    const [branchRes, rulesRes, classicRes] = await Promise.all([
      fetch(`${GITHUB_API}/repos/${owner}/${repo}/branches/${b}`, { headers }),
      fetch(`${GITHUB_API}/repos/${owner}/${repo}/rules/branches/${b}?per_page=100`, { headers }),
      fetch(`${GITHUB_API}/repos/${owner}/${repo}/branches/${b}/protection`, { headers }),
    ]);
    const isProtected = branchRes.ok ? !!(await branchRes.json() as { protected?: boolean }).protected : null;
    const rules = rulesRes.ok ? await rulesRes.json() as RawRulesetRule[] : null;
    const classic: RawProtection["classic"] = classicRes.ok ? await classicRes.json() as RawClassicProtection
      : classicRes.status === 404 ? "none" : "unreadable";
    return { repo: full, branch, protected: isProtected, rules, classic };
  } catch (err) {
    return { repo: full, branch: null, protected: null, rules: null, classic: "unreadable", error: err instanceof Error ? err.message : "error" };
  }
}

/** A pull request merged in a period: the change-management register's population (lib/changeRegister.ts). */
export interface MergedPullRequest {
  number: number; title: string; author: string | null; merged_at: string; merged_by: string | null; head_sha: string; url: string;
}

/**
 * Pull requests merged between `since` and `until`, newest first. Closed pull requests are read most-recently-updated
 * first and paging stops at the first page whose last item was updated before `since` (a merge updates the pull
 * request, so nothing merged in the period comes later). `truncated` is set when `max` merged pull requests were
 * collected before the pages ran out -- the population is then incomplete and the caller must say so.
 */
export async function listMergedPullRequests(
  token: string, owner: string, repo: string, since: string, until: string, max = 1000,
): Promise<{ pulls: MergedPullRequest[]; truncated: boolean }> {
  type GhClosed = { number: number; title: string; user?: { login?: string } | null; merged_at: string | null; updated_at: string;
    merged_by?: { login?: string } | null; head: { sha: string }; html_url: string };
  const pulls: MergedPullRequest[] = [];
  for (let page = 1; page <= 50; page++) {
    const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100&page=${page}`, {
      headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
    });
    if (!res.ok) throw new Error(`GitHub GET closed pulls ${owner}/${repo} failed: ${res.status}`);
    const batch = await res.json() as GhClosed[];
    for (const p of batch) {
      if (!p.merged_at || p.merged_at < since || p.merged_at > until) continue;
      pulls.push({ number: p.number, title: p.title, author: p.user?.login ?? null, merged_at: p.merged_at,
        merged_by: p.merged_by?.login ?? null, head_sha: p.head.sha, url: p.html_url });
      if (pulls.length >= max) return { pulls, truncated: true };
    }
    if (batch.length < 100 || batch[batch.length - 1].updated_at < since) break;
  }
  return { pulls, truncated: false };
}

/** A pull request's reviews (who approved, requested changes or commented; when; on which commit). */
export async function listPullReviews(token: string, owner: string, repo: string, prNumber: number): Promise<Array<{
  reviewer: string | null; state: string; submitted_at: string | null; commit_id: string | null;
}>> {
  type GhReview = { user?: { login?: string } | null; state: string; submitted_at?: string | null; commit_id?: string | null };
  const out: Array<{ reviewer: string | null; state: string; submitted_at: string | null; commit_id: string | null }> = [];
  for (let page = 1; page <= 5; page++) {
    const res = await fetch(`${GITHUB_API}/repos/${owner}/${repo}/pulls/${prNumber}/reviews?per_page=100&page=${page}`, {
      headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
    });
    if (!res.ok) throw new Error(`GitHub GET reviews ${owner}/${repo}#${prNumber} failed: ${res.status}`);
    const batch = await res.json() as GhReview[];
    out.push(...batch.map(r => ({ reviewer: r.user?.login ?? null, state: r.state, submitted_at: r.submitted_at ?? null, commit_id: r.commit_id ?? null })));
    if (batch.length < 100) break;
  }
  return out;
}

let appInfoCache: { slug: string; html_url: string } | null = null;
/** The GitHub App's public slug and page (for "Install on GitHub" links). Cached for the process. */
export async function getAppPublicInfo(): Promise<{ slug: string; html_url: string; install_url: string }> {
  if (!appInfoCache) {
    const res = await fetch(`${GITHUB_API}/app`, {
      headers: { Authorization: `Bearer ${buildAppJWT()}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
    });
    if (!res.ok) throw new Error(`GitHub app lookup failed: ${res.status}`);
    const data = await res.json() as { slug: string; html_url: string };
    appInfoCache = { slug: data.slug, html_url: data.html_url };
  }
  return { ...appInfoCache, install_url: `https://github.com/apps/${appInfoCache.slug}/installations/new` };
}

/** Every repository an installation of the App can read. */
export async function listInstallationRepos(token: string): Promise<Array<{ full_name: string; default_branch: string; private: boolean }>> {
  const repos: Array<{ full_name: string; default_branch: string; private: boolean }> = [];
  for (let page = 1; page <= 20; page++) {
    const res = await fetch(`${GITHUB_API}/installation/repositories?per_page=100&page=${page}`, {
      headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
    });
    if (!res.ok) throw new Error(`GitHub installation repositories failed: ${res.status}`);
    const data = await res.json() as { repositories: typeof repos; total_count: number };
    repos.push(...data.repositories);
    if (repos.length >= data.total_count || data.repositories.length < 100) break;
  }
  return repos;
}
