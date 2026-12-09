/**
 * POST /api/scan-worker
 *
 * Invoked asynchronously by Upstash QStash (or directly in local dev).
 * Runs the full scan pipeline for one PR event:
 *   fetch files → scanner → persist → update check run → post PR comment
 *
 * The webhook handler enqueues a job and returns 200 immediately; this
 * endpoint does all the CPU-heavy work in its own Vercel function invocation
 * with a 300s timeout budget, isolated per org.
 */

import { readTextLimited } from "@/lib/readBody";
import { claimJob, finishJob, failureReason } from "@/lib/scanJobs";
import { NextRequest, NextResponse } from "next/server";
import { Receiver } from "@upstash/qstash";
import { createServiceClient } from "@/lib/supabase";
import {
  getInstallationToken,
  getPRFiles,
  getPRHeadSha,
  getCommitDiff,
  listRepoTree,
  compareCommits,
  getCommitFiles,
  listPullReviewCommentBodies,
  postPullReviewComments,
  fetchFileContents,
  updateCheckRun,
  buildCheckSummary,
  unreadSummary,
} from "@/lib/github";
import { runScan, getFixSuggestions, calculateRisk } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";
import { addedLinesByPath, markIntroduced } from "@/lib/prDiff";
import { securityRegression, regressionMarkdown } from "@/lib/securityRegression";
import { loadTriage } from "@/lib/findingTriageStore";
import { unsuppressed, type TriageDecision } from "@/lib/findingLifecycle";
import { collectFindingReports } from "@/lib/findingReport";
import type { FileIndicator } from "@/types";
import { toStoredIndicators } from "@/lib/indicatorStorage";
import { safeEqual } from "@/lib/safeEqual";
import { internalSecret } from "@/lib/internalSecret";
import { detectCommitEvidence, type CommitEvidence } from "@/lib/aiTools";
import { aiCommitShas, buildAiProvenance, type AiProvenance, type ProvenanceCommit } from "@/lib/aiProvenance";
import { buildFixSuggestions, postedMarkers } from "@/lib/prFixSuggestions";

/** PR commits read per scan (one page). A PR with more is marked `commits_truncated` in its AI provenance. */
const PR_COMMITS_PAGE = 50;
import { unapprovedToolsInScan, shadowAiCheckMarkdown } from "@/lib/shadowAi";
import { loadPolicy, loadTriage as loadShadowTriage, notifyUnapprovedTools } from "@/lib/shadowAiStore";
import { writeAuditLog } from "@/lib/audit";
import { cacheDel, cacheKeys, invalidateSecretsCache, invalidateViolationsCache } from "@/lib/cache";
import { isScannablePath as isScannable } from "@/lib/scannableFiles";
import { expandWithDependents } from "@/lib/dependencyInvalidation";
import { hasOpenRepoViolations } from "@/lib/repoViolations";
import { blockingRisks, countOpenBlocking, loadGate } from "@/lib/mergeGate";
import { ensurePolicyAlerts } from "@/lib/policyAlerts";
import { openSlaDeadlines } from "@/lib/slaCarryover";
import { inheritedViolations } from "@/lib/inheritedViolations";
import { syncAutoIncidents } from "@/lib/autoIncidents";
import { safeError } from "@/lib/errors";
import { insertInChunks, type Inserter } from "@/lib/chunkedInsert";
import { allRows } from "@/lib/allRows";
import type { ScanJob } from "@/lib/queue";
import { runWithTrace, newTraceId, adoptTraceId, annotateTrace } from "@/lib/trace";
import { recordEvent } from "@/lib/opsEvents";
import { reportServerError } from "@/lib/serverErrors";
import { logger } from "@/lib/logger";
import { runBaselineScan, BaselineRetryableError } from "@/lib/baselineScan";

const MAX_WORKER_BODY_BYTES = 10 * 1024 * 1024;

// The "300s timeout budget" this file's own header comment describes was
// never actually configured anywhere -- without this export, the route ran
// on whatever the platform's unconfigured default is instead. Vercel clamps
// this to the account's actual plan maximum regardless of what's set here,
// so this is safe to set at the originally-intended value either way.
export const maxDuration = 300;
// Share of maxDuration the data-flow stage may use, counted from the worker's start (the rest: post-passes, saving, GitHub).
const SCAN_BUDGET_MS = Number(process.env.SCAN_BUDGET_MS) > 0 ? Number(process.env.SCAN_BUDGET_MS) : 240_000;
const MIN_ANALYSIS_BUDGET_MS = 30_000;

const DASHBOARD_CACHE_DAYS = [7, 30, 90];

async function verifyRequest(req: NextRequest, rawBody: string): Promise<boolean> {
  // Internal secret (the queue's direct-call fallback when QStash isn't used) -- only when one is configured;
  // in production without INTERNAL_SECRET only QStash signatures are accepted (lib/internalSecret.ts).
  const expectedSecret = internalSecret();
  if (expectedSecret && safeEqual(req.headers.get("x-internal-secret") ?? "", expectedSecret)) {
    return true;
  }
  // QStash signature verification
  // Strip BOM/\r that Windows CLI piping adds to env vars in Vercel (same
  // issue documented for INTERNAL_SECRET/GITHUB_APP_PRIVATE_KEY) -- these
  // keys are hashed byte-for-byte, so a single stray character breaks
  // verification for every request, not just some.
  const currentSigningKey = (process.env.QSTASH_CURRENT_SIGNING_KEY ?? "").replace(/^﻿/, "").replace(/\r/g, "").trim();
  const nextSigningKey    = (process.env.QSTASH_NEXT_SIGNING_KEY ?? "").replace(/^﻿/, "").replace(/\r/g, "").trim();
  if (currentSigningKey && nextSigningKey) {
    logger.debug("QStash signing key loaded", { key_length: currentSigningKey.length });
    try {
      const receiver = new Receiver({
        currentSigningKey,
        nextSigningKey,
      });
      // The signature JWT embeds the destination URL as a claim — verify()
      // needs it to check that claim against the actual request, otherwise
      // it fails closed (every delivery gets rejected with 401).
      return await receiver.verify({
        signature: req.headers.get("upstash-signature") ?? "",
        body:      rawBody,
        url:       req.url,
      });
    } catch (err) {
      logger.warn("QStash signature verification failed", { detail: err instanceof Error ? err.message : String(err) });
      return false;
    }
  }
  return false;
}

// webhook_deliveries.processed/scan_id/error were written once at insert
// time (in the github webhook route) and never updated again -- there was
// no way to tell a delivered-and-scanned webhook from one that silently
// failed without reading raw payload JSON. This lets each exit path below
// report its outcome back onto that same row. Best-effort: a bookkeeping
// failure here must never affect the scan's own response to QStash.
async function markDelivery(
  db: ReturnType<typeof createServiceClient>,
  deliveryId: string | null | undefined,
  fields: { processed: boolean; scan_id?: string | null; error?: string | null },
): Promise<void> {
  if (!deliveryId) return;
  try {
    await db.from("webhook_deliveries").update(fields).eq("id", deliveryId);
  } catch { /* best-effort */ }
}

// Each job runs inside its trace (the ID the webhook / dashboard request put on the job), so every log line and
// event below joins that PR's timeline on the Trace page.
/** What the worker learns about the job's ledger row while it runs (lib/scanJobs.ts). */
interface LedgerRun { orgId?: string; jobId?: string; attempts?: number }

export async function POST(req: NextRequest) {
  return runWithTrace({ trace_id: newTraceId() }, async () => {
    const ledger: LedgerRun = {};
    let res: Response;
    try {
      res = await handle(req, ledger);
    } catch (err) {
      await settleLedger(ledger, { ok: false, error: `scan_failed: ${err instanceof Error ? err.message : String(err)}`.slice(0, 300) });
      throw err;
    }
    if (ledger.jobId) {
      const body = await res.clone().json().catch(() => ({})) as { error?: unknown; message?: unknown; skipped?: boolean; reason?: string; superseded_at_finish?: boolean; scan_id?: string };
      // A 5xx is the worker saying "try again" (QStash retries it); anything else is the job done, even when it was a no-op.
      await settleLedger(ledger, res.status >= 500
        ? { ok: false, error: failureReason(body, res.status) }
        : { ok: true, result: body.skipped ? (body.reason ?? "skipped") : body.superseded_at_finish ? "superseded_at_finish" : "scanned", scan_id: body.scan_id ?? null });
    }
    return res;
  });
}

async function settleLedger(ledger: LedgerRun, outcome: Parameters<typeof finishJob>[4]): Promise<void> {
  if (!ledger.jobId || !ledger.orgId) return;
  try { await finishJob(createServiceClient(), ledger.orgId, ledger.jobId, ledger.attempts ?? 1, outcome); } catch { /* the ledger never breaks a scan */ }
}

async function handle(req: NextRequest, ledger: LedgerRun = {}) {
  const rawBody = await readTextLimited(req, MAX_WORKER_BODY_BYTES);
  if (rawBody === null) return NextResponse.json({ error: "payload_too_large" }, { status: 413 });

  if (!await verifyRequest(req, rawBody)) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  const job = JSON.parse(rawBody) as ScanJob;
  const {
    org_id:           orgId,
    installation_id:  installationId,
    repo_full_name:   repoFullName,
    pr_number:        prNumber,
    head_sha:         headSha,
    branch,
    pr_author:        prAuthor,
    before_sha:       beforeSha,
    action,
    check_run_id:     checkRunId,
    delivery_id:      deliveryId,
    pr_additions,
    pr_deletions,
    pr_commits,
    pr_changed_files,
    pr_created_at,
    force,
  } = job;

  if (job.trace_id) adoptTraceId(job.trace_id);
  annotateTrace({ org_id: orgId, repo: repoFullName, pr_number: prNumber, delivery_id: deliveryId });
  const startedAt = Date.now();
  void recordEvent({ kind: "scan.started", data: { head_sha: headSha, action, force: !!force, check_run_id: checkRunId } });

  const [owner, repoName] = repoFullName.split("/");
  const db = createServiceClient();
  let persistedScanId: string | null = null;

  // Claim the job in the ledger: two deliveries of the same job (a QStash retry racing the first run, a duplicate webhook) cannot both
  // run it. No ledger row (or no ledger) means run as before.
  if (job.job_id && orgId) {
    const claim = await claimJob(db, orgId, job.job_id);
    if (!claim.claimed) {
      void recordEvent({ kind: "scan.skipped", message: "This job is already running or finished", data: { head_sha: headSha, job_id: job.job_id } });
      return NextResponse.json({ ok: true, skipped: true, reason: "job_already_handled" });
    }
    if (claim.ledger) { ledger.orgId = orgId; ledger.jobId = job.job_id; ledger.attempts = claim.attempts; }
  }

  // A default-branch baseline (lib/baselineScan.ts): its own pipeline and table, no check run, no PR.
  if (job.kind === "baseline") return runBaselineJob(db, job, startedAt);

  // Idempotency: if a scan for this commit already exists, skip (QStash retry safety). Scoped to this job's
  // org: the same repo connected to two orgs must never have one org's scan count as the other's.
  const { data: existing } = await db
    .from("scans")
    .select("id")
    .eq("org_id", orgId)
    .eq("repo_full_name", repoFullName)
    .eq("commit_sha", headSha)
    .eq("pr_number", prNumber)
    .maybeSingle();

  // A forced rescan deliberately re-scans a commit that already has a scan (e.g. after an engine upgrade).
  if (existing && !force) {
    // Scan already persisted — this is a QStash retry after the first
    // invocation timed out. The check run may still show "in_progress" if
    // the previous invocation timed out after persisting the scan but before
    // calling updateCheckRun. Recover it here so the PR isn't left stuck.
    if (checkRunId) {
      try {
        const { token: retryToken } = await getInstallationToken(installationId);
        // (no org can't happen here -- `existing` was found by org -- but if it did, stay blocked)
        const openViolations = orgId ? await countOpenBlocking(db, existing.id, await loadGate(db, orgId, repoFullName), orgId) : 1;
        const retryConcl: "success" | "action_required" = openViolations > 0 ? "action_required" : "success";
        await updateCheckRun(retryToken, owner, repoName, checkRunId, {
          name: "TrustLedger AI Governance", status: "completed",
          conclusion: retryConcl,
          output: { title: "Scan complete", summary: "TrustLedger has finished analysing this pull request." },
        });
      } catch { /* best-effort — don't block the 200 response */ }
    }
    await markDelivery(db, deliveryId, { processed: true, scan_id: existing.id });
    await recordEvent({ kind: "scan.skipped", scan_id: existing.id, message: "This commit was already scanned", data: { head_sha: headSha } });
    return NextResponse.json({ ok: true, skipped: true, reason: "already_scanned" });
  }

  try {
    const { token } = await getInstallationToken(installationId);

    // ── Supersession check ────────────────────────────────────────────────────
    // A rapid sequence of pushes to the same PR fires one webhook (and one
    // scan-worker job) per push, all enqueued independently with no
    // awareness of each other. Without this check, all of them run their
    // full scan concurrently -- wasting GitHub API quota and compute -- and
    // whichever happens to finish LAST wins the "latest scan" slot in the
    // dashboard, even if it was processing an older, already-superseded
    // commit. Bail out here (before any expensive work) if GitHub's
    // authoritative current head has already moved past what this job was
    // queued for. getPRHeadSha() returns null on API failure, which we
    // treat as "proceed" (fail open) rather than silently dropping work
    // over a transient GitHub blip.
    const currentHeadSha = await getPRHeadSha(token, owner, repoName, prNumber);
    if (currentHeadSha && currentHeadSha !== headSha) {
      void recordEvent({ kind: "scan.superseded", message: "A newer commit was pushed before the scan started", data: { queued_for: headSha, pr_head_now: currentHeadSha } });
      if (checkRunId) {
        try {
          await updateCheckRun(token, owner, repoName, checkRunId, {
            name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
            output: { title: "Superseded by a newer push", summary: "A newer commit was pushed to this PR before this scan started; see the check for the latest commit instead." },
          });
        } catch { /* best-effort — don't block the response */ }
      }
      await markDelivery(db, deliveryId, { processed: true });
      return NextResponse.json({ ok: true, skipped: true, reason: "superseded" });
    }

    // ── Delta scanning ────────────────────────────────────────────────────────
    const isDelta = action === "synchronize" && !!beforeSha && !!orgId;

    type PrevScanFile = {
      file_path: string; language: string; ai_percentage: number;
      risk_score: string; risk_indicators: unknown; content_hash: string;
      line_count: number; indicators: unknown;
      attribution: unknown;
    };
    type PrevScan = { id: string; files: PrevScanFile[] };
    let prevScan: PrevScan | null = null;

    if (isDelta) {
      const { data: prevScanRow } = await db
        .from("scans")
        .select("id")
        .eq("org_id", orgId!)
        .eq("repo_full_name", repoFullName)
        .eq("pr_number", prNumber)
        .order("created_at", { ascending: false })
        .limit(1)
        .single();

      if (prevScanRow) {
        // Paged (lib/allRows.ts): with one plain select a push to a 1000+ file PR inherited only the first 1000
        // unchanged files -- the rest silently left the scan.
        const { data: prevFiles } = await allRows((f, t) => db
          .from("scan_files")
          // No `content`: inherited rows are stored without it (see below), and pulling every file's source
          // on every delta scan was pure database egress.
          .select("file_path, language, ai_percentage, risk_score, risk_indicators, content_hash, line_count, indicators, attribution")
          .eq("scan_id", prevScanRow.id)
          .eq("org_id", orgId!)
          .order("file_path", { ascending: true })
          .range(f, t));
        prevScan = { id: prevScanRow.id, files: prevFiles as PrevScanFile[] };
      }
    }

    let changedPaths = new Set<string>();
    if (isDelta && prevScan && beforeSha) {
      const rawChanged = await getCommitDiff(token, owner, repoName, beforeSha, headSha);
      if (rawChanged.size === 0) {
        prevScan = null;
      } else {
        changedPaths = rawChanged;
      }
    }

    const prFiles = await getPRFiles(token, owner, repoName, prNumber);
    const allScannablePaths = prFiles
      .filter(f => f.status !== "removed" && isScannable(f.filename))
      .map(f => f.filename);

    const pathsToFetch = (isDelta && prevScan && changedPaths.size > 0)
      ? allScannablePaths.filter(p => changedPaths.has(p))
      : allScannablePaths;

    const fetchStarted = Date.now();
    let fileContents = pathsToFetch.length > 0
      ? await fetchFileContents(token, owner, repoName, headSha, pathsToFetch)
      : [];
    void recordEvent({ kind: "scan.files_fetched", duration_ms: Date.now() - fetchStarted, data: { pr_files: prFiles.length, scannable: allScannablePaths.length, requested: pathsToFetch.length, fetched: fileContents.length, delta: isDelta } });
    let fetchedPaths = new Set(fileContents.map(f => f.path));
    let unreadPaths = pathsToFetch.filter(p => !fetchedPaths.has(p));

    // ── Dependency-aware delta invalidation ──────────────────────────────────
    // A changed helper/module must also invalidate files that import it, even
    // when those files are unchanged in the git diff. Strategy: build the
    // reverse import graph from all PR files we now have content for (fetched
    // files) PLUS a second pass to fetch any newly-discovered dependents.
    if (isDelta && prevScan && changedPaths.size > 0) {
      const contentMap = new Map<string, string | null>(fileContents.map(f => [f.path, f.content]));
      // Also add prev-scan files at null content so the graph knows they exist
      // (import-resolution needs the full path set even when content isn't available).
      for (const f of prevScan.files) {
        if (!contentMap.has(f.file_path)) contentMap.set(f.file_path, null);
      }
      const expanded = expandWithDependents(changedPaths, contentMap);
      if (expanded.size > changedPaths.size) {
        // Some unchanged files were found to depend on changed files. Fetch their
        // content now so the scanner can re-analyse them.
        const newlyInvalidated = [...expanded].filter(
          p => !changedPaths.has(p) && allScannablePaths.includes(p) && !fetchedPaths.has(p),
        );
        if (newlyInvalidated.length > 0) {
          const extra = await fetchFileContents(token, owner, repoName, headSha, newlyInvalidated);
          fileContents = [...fileContents, ...extra];
          for (const f of extra) fetchedPaths.add(f.path);
          unreadPaths = pathsToFetch.filter(p => !fetchedPaths.has(p));
        }
        changedPaths = expanded;
        void recordEvent({
          kind: "scan.dep_invalidation",
          data: { raw_changed: changedPaths.size - (expanded.size - changedPaths.size), expanded: expanded.size, extra: newlyInvalidated.length },
        });
      }
    }

    // Files to scan but none readable (rate limit, timeout, GitHub outage) is NOT "no scannable files": that
    // used to complete the check as neutral, so an unscanned PR could merge. Fail closed and let the queue retry.
    if (pathsToFetch.length > 0 && fileContents.length === 0) {
      const summary = unreadSummary(unreadPaths.length, pathsToFetch.length);
      if (checkRunId) {
        await updateCheckRun(token, owner, repoName, checkRunId, {
          name: "TrustLedger AI Governance", status: "completed", conclusion: "failure",
          output: { title: "Couldn't read this PR's files", summary },
        });
      }
      await markDelivery(db, deliveryId, { processed: false, error: `could not read any of ${pathsToFetch.length} files` });
      await recordEvent({ kind: "scan.failed", duration_ms: Date.now() - startedAt, message: summary, data: { requested: pathsToFetch.length, fetched: 0 } });
      return NextResponse.json({ error: "files_unreadable", requested: pathsToFetch.length }, { status: 503 });
    }

    if (fileContents.length === 0 && (!prevScan || allScannablePaths.length === 0)) {
      if (checkRunId) {
        await updateCheckRun(token, owner, repoName, checkRunId, {
          name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
          output: { title: "No scannable files", summary: "No source files to analyse in this PR." },
        });
      }
      await markDelivery(db, deliveryId, { processed: true });
      await recordEvent({ kind: "scan.completed", duration_ms: Date.now() - startedAt, message: "No scannable files in this PR", data: { files_scanned: 0 } });
      return NextResponse.json({ ok: true, files_scanned: 0 });
    }

    // ── Git provenance: fetch PR commit history ───────────────────────────────
    // Build a git log string from the GitHub commits API so analyzeGitProvenance()
    // can score commit velocity, AI commit messages, and signing rate.
    let gitLog: string | undefined;
    // AI tools that signed this PR's commits (co-author trailers, bot authors) -- Shadow AI's strongest evidence.
    let commitEvidence: CommitEvidence[] = [];
    // What the commits declare about AI use, graded by signature (aiProvenance.ts); null when the commits couldn't be read.
    let aiProvenance: AiProvenance | null = null;
    try {
      const commitsRes = await fetch(
        `https://api.github.com/repos/${repoFullName}/pulls/${prNumber}/commits?per_page=${PR_COMMITS_PAGE}`,
        { headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" } },
      );
      if (commitsRes.ok) {
        const commits = await commitsRes.json() as Array<{
          sha: string;
          commit: { author: { name: string; email: string; date: string }; message: string; verification?: { verified?: boolean } | null };
          author?: { login?: string; type?: string } | null;
        }>;
        commitEvidence = detectCommitEvidence(commits.map(c => ({ sha: c.sha, message: c.commit.message, author_login: c.author?.login ?? null })));
        try {
          const provCommits: ProvenanceCommit[] = commits.map(c => ({
            sha: c.sha, message: c.commit.message, author_login: c.author?.login ?? null,
            author_type: c.author?.type ?? null, verified: c.commit.verification?.verified === true,
          }));
          const commitFiles = new Map<string, string[]>();
          await Promise.all(aiCommitShas(provCommits).map(async sha => {
            const files = await getCommitFiles(token, owner, repoName, sha);
            if (files) commitFiles.set(sha, files);
          }));
          aiProvenance = buildAiProvenance(provCommits, {
            truncated: commits.length >= PR_COMMITS_PAGE, commitFiles, prPaths: new Set(prFiles.map(f => f.filename)),
          });
        } catch { /* provenance is best-effort: the scan goes on without it */ }
        // Format: "%H|%an|%ae|%at|%G?|%s"  (G? = GPG status, use N = no sig)
        gitLog = commits.map(c => {
          const ts = Math.floor(new Date(c.commit.author.date).getTime() / 1000);
          const subject = c.commit.message.split("\n")[0].replace(/\|/g, " ");
          return `${c.sha}|${c.commit.author.name}|${c.commit.author.email}|${ts}|N|${subject}`;
        }).join("\n");
      }
    } catch { /* non-fatal — git provenance just won't be scored */ }

    // ── Developer baseline (Phase 3) ─────────────────────────────────────────
    // Fetch the PR author's historical patterns to detect deviation
    let developerBaseline = null;
    if (orgId && prAuthor) {
      const { data: baselineRow } = await db
        .from("developer_baselines")
        .select("pr_count, avg_loc_per_pr, avg_commits_per_pr, avg_files_per_pr, avg_ai_percentage")
        .eq("org_id", orgId)
        .eq("github_login", prAuthor)
        .maybeSingle();
      developerBaseline = baselineRow ?? null;
    }

    // ── Run scanner ───────────────────────────────────────────────────────────
    const prMeta = pr_additions != null ? {
      additions:     pr_additions,
      deletions:     pr_deletions ?? 0,
      commits:       pr_commits ?? 1,
      changed_files: pr_changed_files ?? 0,
      created_at:    pr_created_at,
    } : undefined;

    // Load the data-flow engines first: on a cold start they may still be loading (see engineWarmup.ts).
    const warm = await ensureTaintEngines();
    if (!warm.ready) logger.warn("Data-flow engines not all ready; scan health will report it", { engines_warm_ms: warm.ms });

    // The function is killed at maxDuration with nothing saved. Keep the data-flow stage inside SCAN_BUDGET_MS of the worker's
    // start (fetching already used part of it) so the post-passes, persistence and the GitHub check update still fit; files the
    // budget did not reach get pattern checks only and are listed in scan health.
    const timeBudgetMs = Math.max(MIN_ANALYSIS_BUDGET_MS, SCAN_BUDGET_MS - (Date.now() - startedAt));
    const result = runScan({
      time_budget_ms: timeBudgetMs,
      repo: repoFullName, pr_number: prNumber, commit_sha: headSha, branch,
      missing_content_paths: unreadPaths,
      pr_metadata:         prMeta,
      developer_baseline:  developerBaseline ?? undefined,
      git_log:             gitLog,
      // Pass ALL PR file paths (not just scannable) so .claude/, .cursorrules etc. are detected
      all_file_paths:      prFiles.map(f => f.filename),
      files: fileContents.map(f => ({ path: f.path, content: f.content })),
    });

    // Commit signatures join the scan's AI-tool evidence (stored in scans.ai_tooling, read by Shadow AI).
    for (const e of commitEvidence) result.ai_tooling.push({ tool: e.tool, file: `commit:${e.sha.slice(0, 7)}`, label: e.label });

    // Which findings this PR introduced, from its own diff (prDiff.ts) -- stored with each finding.
    const addedByPath = addedLinesByPath(prFiles);
    for (const f of result.files) markIntroduced(f.indicators, f.file_path, addedByPath.get(f.file_path));

    const inheritedFiles: PrevScanFile[] = (isDelta && prevScan)
      ? prevScan.files.filter(f => !changedPaths.has(f.file_path))
      : [];

    const autoAttestedPaths = new Set<string>();
    // Triage decisions for this repo (empty before the migration, or on any read error).
    const triage: Map<string, TriageDecision> = orgId ? await loadTriage(db, orgId, repoFullName) : new Map();

    // ── Persist ───────────────────────────────────────────────────────────────
    if (orgId) {
      const { data: repoRec } = await db
        .from("repositories")
        .upsert({ org_id: orgId, repo_full_name: repoFullName, default_branch: "main" },
          { onConflict: "org_id,repo_full_name" })
        .select("id").single();

      const riskOrder = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
      const inheritedMaxRisk = inheritedFiles.reduce<string>((max, f) =>
        riskOrder.indexOf(f.risk_score) > riskOrder.indexOf(max) ? f.risk_score : max, "LOW");
      const overallRisk = riskOrder.indexOf(result.overall_risk) >= riskOrder.indexOf(inheritedMaxRisk)
        ? result.overall_risk : inheritedMaxRisk as typeof result.overall_risk;

      const { data: scan } = await db.from("scans").insert({
        id:                  result.scan_id,
        org_id:              orgId,
        repo_id:             repoRec?.id ?? null,
        repo_full_name:      repoFullName,
        pr_number:           prNumber,
        commit_sha:          headSha,
        branch,
        overall_risk:        overallRisk,
        total_ai_percentage: result.total_ai_percentage,
        file_count:          result.files.length + inheritedFiles.length,
        pr_author:           prAuthor,
        triggered_by:        force ? "manual" : "webhook",
        duration_ms:         result.duration_ms,
        check_run_id:        checkRunId,
        installation_id:     installationId,
        evidence_breakdown:  result.evidence_breakdown,
        ai_tooling:          result.ai_tooling,
      }).select("id").single();

      if (scan) {
        persistedScanId = scan.id;
        annotateTrace({ scan_id: scan.id });
        // Health and telemetry (scanHealth.ts): a separate, best-effort write so a database without the
        // columns yet (migration 20260930) still records the scan itself.
        try {
          // Enrich telemetry with scan reproducibility fields (task 5 §C).
          const telemetryWithRepro = result.telemetry ? {
            ...result.telemetry,
            base_commit_sha:   beforeSha ?? null,
            files_skipped:     prFiles.length - allScannablePaths.length,
            completion_status: (result.health?.gap_counts?.["time-budget"] ?? 0) > 0
              ? ("timeout" as const) : result.health?.status === "complete"
              ? ("complete" as const) : ("partial" as const),
            dep_expanded_files: isDelta ? Math.max(0, changedPaths.size - (isDelta && beforeSha ? 0 : changedPaths.size)) : 0,
          } : null;
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          await (db.from("scans") as any).update({ health: result.health ?? null, telemetry: telemetryWithRepro }).eq("id", scan.id);
        } catch { /* best-effort */ }
        // AI provenance: its own best-effort write, so a database without the column (migration 20261211) loses only this.
        if (aiProvenance) {
          try {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            await (db.from("scans") as any).update({ ai_provenance: aiProvenance }).eq("id", scan.id).eq("org_id", orgId);
          } catch { /* best-effort */ }
        }
        if (result.telemetry) {
          logger.info("Scan telemetry", { event: "scan_telemetry", health: result.health?.status, engines_warm_ms: warm.ms, ...result.telemetry });
        }
        await Promise.all(DASHBOARD_CACHE_DAYS.map(days => cacheDel(cacheKeys.dashboard(orgId, days))));
        await cacheDel(cacheKeys.dependencies(orgId));

        if (result.files.length > 0) {
          const contentByPath = new Map(fileContents.map(f => [f.path, f.content]));
          const fileErrors = await insertInChunks(db as unknown as Inserter, "scan_files", result.files.map(f => ({
            scan_id: scan.id, org_id: orgId,
            file_path: f.file_path, language: f.language,
            ai_percentage: f.ai_percentage, risk_score: f.risk_score,
            risk_indicators: f.risk_indicators, content_hash: f.content_hash, line_count: f.line_count,
            content: contentByPath.get(f.file_path) ?? null,
            // Store detailed indicators (with line numbers) so the PR page
            // can show exact locations without re-running the scanner.
            indicators: toStoredIndicators(f.indicators),
            attribution: f.attribution,
          })), { size: r => (r.content?.length ?? 0) + 2048 });
          if (fileErrors.length) logger.error("scan_files insert failed", { scan_id: scan.id, batches_failed: fileErrors.length, detail: fileErrors[0] });
        }

        // Create secret finding records — mirrors the manual/API scan path
        // (api/scans/route.ts). This was missing here entirely, which meant
        // secrets were never recorded for scans triggered by the GitHub
        // webhook (the actual production path) — the /secrets page and its
        // sidebar badge had nothing to show no matter what was scanned.
        const secretFiles = result.files.filter(f => f.risk_indicators.includes("hardcoded-secret"));
        if (secretFiles.length > 0) {
          const { error: secretErr } = await db.from("secret_findings").insert(
            secretFiles.flatMap(f =>
              f.indicators
                .filter(i => i.id === "hardcoded-secret")
                .map(i => ({
                  org_id: orgId,
                  scan_id:      scan.id,
                  file_path:    f.file_path,
                  secret_type:  "detected",
                  severity:     (i.severity === "critical" ? "CRITICAL" : i.severity === "high" ? "HIGH" : "MEDIUM") as "CRITICAL"|"HIGH"|"MEDIUM",
                  label:        i.label,
                  masked_value: "detected",
                  line_number:  i.line ?? null,
                }))
            ),
          );
          if (secretErr) logger.error("secret_findings insert failed", { detail: secretErr.message });
          else await invalidateSecretsCache(orgId);
        }

        // Inherited files whose attestation carried over to this scan; the rest may still block the merge.
        const inheritedAttested = new Set<string>();
        if (inheritedFiles.length > 0) {
          // content is NOT re-copied here -- an unchanged file across N pushes
          // to the same PR used to store its full source N times (once per
          // scan_files row), the single largest avoidable storage-growth
          // source found in the cost audit. Since content is unchanged by
          // definition (that's what "inherited" means), content_hash already
          // uniquely identifies it; readers that need the source
          // (api/scans/[id], api/dependencies) look it up by content_hash
          // from any row that still has it once and cache the result.
          // indicators IS still forwarded from the previous scan's row so
          // this file's findings keep showing up without needing content at
          // all -- they can't have changed either, since the content hasn't.
          const inheritErrors = await insertInChunks(db as unknown as Inserter, "scan_files", inheritedFiles.map(f => ({
            scan_id: scan.id, org_id: orgId,
            file_path: f.file_path, language: f.language,
            ai_percentage: f.ai_percentage, risk_score: f.risk_score,
            risk_indicators: f.risk_indicators, content_hash: f.content_hash, line_count: f.line_count,
            content: null,
            indicators: f.indicators ?? [],
            attribution: f.attribution ?? null,
          })));
          if (inheritErrors.length) logger.error("inherited scan_files insert failed", { scan_id: scan.id, batches_failed: inheritErrors.length, detail: inheritErrors[0] });

          // For inherited (unchanged) files, copy attestations from any prior
          // scan of this same PR — not just the immediately previous scan.
          // Checking only prevScan.id meant that if the prior scan had zero
          // attestation rows (e.g. due to the now-fixed ON CONFLICT insert bug),
          // no attestations were inherited even though the files are guaranteed
          // unchanged and were attested in some earlier scan of the same PR.
          if (prevScan) {
            const unInherited = new Set(inheritedFiles.map(f => f.file_path));

            const { data: prScans } = await db
              .from("scans")
              .select("id, created_at")
              .eq("org_id", orgId)
              .eq("repo_full_name", repoFullName)
              .eq("pr_number", prNumber)
              .neq("id", scan.id)
              .order("created_at", { ascending: false });

            // Pre-load which file_paths already have attestation rows for this
            // new scan (single query) instead of checking per-file inside the
            // loop. Previously each file did a separate SELECT+INSERT which
            // produced O(prior_scans × inherited_files) sequential DB roundtrips
            // — ~2600 queries for a PR with 8 prior scans and 166 files, making
            // the scan-worker extremely slow. One upfront query reduces this to
            // O(prior_scans + inherited_files).
            const { data: existingForScan } = await db
              .from("attestations")
              .select("file_path")
              .eq("scan_id", scan.id);
            const alreadyInherited = new Set((existingForScan ?? []).map(a => a.file_path as string));

            for (const priorScan of (prScans ?? [])) {
              if (unInherited.size === 0) break;
              const { data: priorAtts } = await db
                .from("attestations")
                .select("file_path, risk_score, reviewer_id, reviewer_email, reviewer_github, payload_hash")
                .eq("scan_id", priorScan.id)
                .in("file_path", [...unInherited]);
              if (!priorAtts || priorAtts.length === 0) continue;
              // Batch insert all new attestations in one query instead of one
              // per file. The table rule blocks ON CONFLICT (upsert) but plain
              // INSERT is fine — .insert([array]) generates a single multi-row
              // INSERT with no ON CONFLICT clause.
              const toInsert = priorAtts.filter(a => !alreadyInherited.has(a.file_path as string));
              if (toInsert.length > 0) {
                await db.from("attestations").insert(
                  toInsert.map(a => ({
                    org_id: orgId, scan_id: scan.id,
                    file_path: a.file_path, risk_score: a.risk_score,
                    reviewer_id: a.reviewer_id, reviewer_email: a.reviewer_email,
                    reviewer_github: a.reviewer_github, payload_hash: a.payload_hash,
                  }))
                );
                toInsert.forEach(a => alreadyInherited.add(a.file_path as string));
              }
              priorAtts.forEach(a => unInherited.delete(a.file_path as string));
            }
            alreadyInherited.forEach(p => inheritedAttested.add(p));
          }
        }

        // Merge gating counts only findings not under an active triage decision (accepted risk / false
        // positive -- findingLifecycle.ts): a file whose HIGH/CRITICAL findings were all accepted no longer
        // raises a violation. The stored scan_files keep every finding either way.
        // MEDIUM files are violations too while the org's gate blocks them (organizations.block_on_medium, lib/mergeGate.ts).
        const blockMedium = (await loadGate(db, orgId, repoFullName)).block_on_medium === true;
        const violationFiles = result.files.filter(f => {
          const risk = triage.size ? calculateRisk(unsuppressed(f.indicators, triage), f.ai_percentage) : f.risk_score;
          return risk === "CRITICAL" || risk === "HIGH" || (blockMedium && risk === "MEDIUM");
        });
        // A delta scan inherits the PR's unchanged files; an unattested HIGH/CRITICAL one still blocks the merge
        // (lib/inheritedViolations.ts) -- otherwise pushing any unrelated change turned the check green.
        const slaH = overallRisk === "CRITICAL" ? 24 : 48;
        const defaultDeadline = new Date(Date.now() + slaH * 3600_000).toISOString();
        const inheritedCandidates = inheritedFiles.filter(f => !inheritedAttested.has(f.file_path) && (f.risk_score === "CRITICAL" || f.risk_score === "HIGH" || (blockMedium && f.risk_score === "MEDIUM")));
        const priorDeadlines = new Map<string, string>();
        if (prevScan && inheritedCandidates.length > 0) {
          const { data: priorViolations } = await db
            .from("violations")
            .select("file_path, sla_deadline")
            .eq("org_id", orgId)
            .eq("scan_id", prevScan.id)
            .in("file_path", inheritedCandidates.map(f => f.file_path));
          for (const v of priorViolations ?? []) if (v.sla_deadline) priorDeadlines.set(v.file_path as string, v.sla_deadline as string);
        }
        const carriedViolations = inheritedViolations(
          inheritedCandidates, inheritedAttested,
          f => {
            const stored = inheritedFiles.find(x => x.file_path === f.file_path);
            // the stored findings are the scanner's own indicators, persisted as JSON
            const indicators = Array.isArray(stored?.indicators) ? stored!.indicators as Parameters<typeof calculateRisk>[0] : [];
            return triage.size ? calculateRisk(unsuppressed(indicators, triage), stored?.ai_percentage ?? 0) : f.risk_score;
          },
          priorDeadlines, defaultDeadline, blockMedium,
        );
        // A file still waiting for review from an earlier scan of this PR keeps its deadline: a rescan or a new
        // push must not restart the clock (it used to, so a rescan postponed every overdue CRITICAL file's incident).
        const openDeadlines = violationFiles.length > 0
          ? await openSlaDeadlines(db, orgId, repoFullName, prNumber, scan.id, violationFiles.map(f => f.file_path))
          : new Map<string, string>();
        if (violationFiles.length > 0 || carriedViolations.length > 0) {
          const { error: violationsErr } = await db.from("violations").insert([
            ...violationFiles.map(f => ({
              org_id: orgId, scan_id: scan.id, file_path: f.file_path, risk_score: f.risk_score,
              sla_deadline: openDeadlines.get(f.file_path) ?? defaultDeadline,
            })),
            ...carriedViolations.map(v => ({ ...v, org_id: orgId, scan_id: scan.id })),
          ]);
          if (violationsErr) logger.error("violations insert failed", { scan_id: scan.id, detail: violationsErr.message });
          await invalidateViolationsCache(orgId);

          // The PR's "merge blocked" alert, from the open blocking violations just recorded (lib/policyAlerts.ts):
          // only what the org's gate blocks on counts, and with none there is no alert. Also re-checked whenever
          // the alerts are read, so an alert that fails here isn't lost.
          await ensurePolicyAlerts(db, orgId, { scanIds: [scan.id] });
        }

        // Auto-generate/resolve incidents for CRITICAL unattested files and
        // the org-wide unattested-deploy backlog, now that this scan's
        // violations are recorded. Best-effort — syncAutoIncidents swallows
        // its own errors so a failure here never breaks the scan response.
        await syncAutoIncidents(db, orgId);

        // ── Cross-PR attestation inheritance ──────────────────────────────────
        const allScanFiles = [
          ...result.files.map(f => ({ file_path: f.file_path, content_hash: f.content_hash, risk_score: f.risk_score })),
          ...inheritedFiles.map(f => ({ file_path: f.file_path, content_hash: f.content_hash, risk_score: f.risk_score })),
        ];

        if (allScanFiles.length > 0) {
          const uniqueHashes = [...new Set(allScanFiles.map(f => f.content_hash))];
          // Scoped to THIS repo's own scan history only. Without this, two
          // different repos in the same org that happen to share a byte-
          // identical file (a vendored library, a boilerplate config, a
          // shared license header) would silently inherit one repo's human
          // attestation into the other -- auto-resolving that file's
          // violation, and the alert along with it, for a file nobody
          // actually reviewed in THIS repo. "Cross-PR" inheritance was
          // always meant to mean "an earlier PR of the same repo," never
          // "any repo in the org."
          const { data: repoScansForInherit } = await db
            .from("scans")
            .select("id")
            .eq("org_id", orgId)
            .eq("repo_full_name", repoFullName);
          const repoScanIdsForInherit = (repoScansForInherit ?? []).map(s => s.id as string);

          const { data: prevScanFileMatches } = repoScanIdsForInherit.length === 0 ? { data: [] } : await db
            .from("scan_files")
            .select("file_path, content_hash, scan_id")
            .eq("org_id", orgId)
            .neq("scan_id", scan.id)
            .in("scan_id", repoScanIdsForInherit)
            .in("content_hash", uniqueHashes);

          if (prevScanFileMatches && prevScanFileMatches.length > 0) {
            const prevScanIds = [...new Set(prevScanFileMatches.map(f => f.scan_id as string))];
            const { data: prevAtts } = await db
              .from("attestations")
              .select("scan_id, file_path, risk_score, reviewer_email, reviewer_github")
              .eq("org_id", orgId)
              .in("scan_id", prevScanIds)
              .limit(10000);

            const autoAttest = new Map<string, { risk_score: string; reviewer_email: string; reviewer_github: string | null }>();
            for (const att of (prevAtts ?? [])) {
              const match = prevScanFileMatches.find(pf => pf.scan_id === att.scan_id && pf.file_path === att.file_path);
              if (!match) continue;
              const ourFile = allScanFiles.find(f => f.file_path === att.file_path && f.content_hash === match.content_hash);
              if (ourFile && !autoAttest.has(att.file_path)) {
                autoAttest.set(att.file_path, {
                  risk_score:      att.risk_score as string,
                  reviewer_email:  att.reviewer_email as string,
                  reviewer_github: att.reviewer_github as string | null,
                });
              }
            }

            if (autoAttest.size > 0) {
              const now = new Date().toISOString();
              autoAttest.forEach((_, fp) => autoAttestedPaths.add(fp));
              // Batch insert all inherited attestations in one query.
              // The table rule blocks ON CONFLICT (upsert) but plain INSERT
              // works fine. Pre-filter against existing rows (loaded once
              // above in the within-PR inheritance block via existingForScan).
              const { data: existingCrossPR } = await db
                .from("attestations").select("file_path").eq("scan_id", scan.id);
              const existingCrossPRSet = new Set((existingCrossPR ?? []).map(a => a.file_path as string));
              const crossPRToInsert = [...autoAttest.entries()]
                .filter(([fp]) => !existingCrossPRSet.has(fp));
              if (crossPRToInsert.length > 0) {
                await db.from("attestations").insert(
                  crossPRToInsert.map(([fp, att]) => ({
                    org_id: orgId, scan_id: scan.id, file_path: fp,
                    risk_score: att.risk_score, reviewer_email: att.reviewer_email,
                    reviewer_github: att.reviewer_github,
                    payload_hash: `inherited:${scan.id}:${fp}`,
                  }))
                );
              }
              await db.from("violations")
                .update({ status: "resolved", resolved_at: now })
                .eq("scan_id", scan.id)
                .in("file_path", [...autoAttest.keys()]);

              // Resolve ALL policy alerts for this repo if no open violations remain
              // (check repo-wide, not just this scan, because multiple scans of the
              // same PR each create their own alert). Dedup-aware: see
              // lib/repoViolations.ts for why a naive row count is wrong here.
              if (!(await hasOpenRepoViolations(db, orgId, repoFullName, blockingRisks(await loadGate(db, orgId, repoFullName))))) {
                await db.from("alerts")
                  .update({ status: "resolved", resolved_at: now })
                  .eq("org_id", orgId)
                  .eq("repo", repoFullName)
                  .eq("alert_type", "policy")
                  .in("status", ["firing", "acknowledged", "snoozed"]);
              }
            }
          }
        }

        await writeAuditLog(db, {
          org_id: orgId, event_type: "scan_complete", actor_email: "github-webhook",
          resource_type: "scan", resource_id: scan.id,
          payload: {
            repo: repoFullName, pr_number: prNumber, overall_risk: overallRisk,
            delta: isDelta, files_rescanned: result.files.length, files_inherited: inheritedFiles.length,
          },
        });

        // ── Update developer baseline (rolling average) ───────────────────
        // After each scan, update the author's historical metrics so future
        // scans can detect deviation. Uses exponential moving average to
        // give more weight to recent PRs and handle new developers gracefully.
        // Not on a rescan (force): it is the same pull request again, already counted in the author's averages --
        // counting it once per rescan skewed the baseline every later PR is compared with.
        if (prAuthor && prMeta && !force) {
          const prev = developerBaseline;
          const n    = (prev?.pr_count ?? 0) + 1;
          const alpha = Math.min(0.3, 1 / n); // decaying weight; caps at 30%
          const newBaseline = {
            org_id:              orgId,
            github_login:        prAuthor,
            pr_count:            n,
            avg_loc_per_pr:      prev ? prev.avg_loc_per_pr    * (1 - alpha) + prMeta.additions   * alpha : prMeta.additions,
            avg_commits_per_pr:  prev ? prev.avg_commits_per_pr * (1 - alpha) + prMeta.commits    * alpha : prMeta.commits,
            avg_files_per_pr:    prev ? prev.avg_files_per_pr   * (1 - alpha) + prMeta.changed_files * alpha : prMeta.changed_files,
            avg_ai_percentage:   prev ? prev.avg_ai_percentage  * (1 - alpha) + result.total_ai_percentage * alpha : result.total_ai_percentage,
            last_updated:        new Date().toISOString(),
          };
          await db.from("developer_baselines")
            .upsert(newBaseline, { onConflict: "org_id,github_login" });
        }
      }
    }

    // ── Shadow AI: unapproved AI tools in this PR (lib/shadowAi.ts) ────────────
    // Computed once: a warning section on the check run below, and one alert per PR and set of tools through the
    // org's own channels -- whether or not this scan has a check run. Never affects the merge decision.
    let unapproved: ReturnType<typeof unapprovedToolsInScan> = [];
    if (orgId) {
      try {
        // Evidence a reviewer has accepted for this repository isn't flagged again on every pull request.
        const [shadowPolicy, shadowTriage] = await Promise.all([loadPolicy(db, orgId), loadShadowTriage(db, orgId)]);
        unapproved = unapprovedToolsInScan(result.ai_tooling, shadowPolicy?.allowed ?? null, { repo: repoFullName, triage: shadowTriage });
        if (prNumber) await notifyUnapprovedTools(db, orgId, { repo: repoFullName, pr_number: prNumber, scan_id: result.scan_id, author: prAuthor ?? null }, unapproved);
      } catch { /* best-effort */ }
    }

    // ── Update check run ──────────────────────────────────────────────────────
    const mergedFiles = [
      ...result.files,
      ...inheritedFiles.map(f => ({
        file_path: f.file_path, language: f.language,
        ai_percentage: f.ai_percentage,
        risk_score: f.risk_score as "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",
        risk_indicators: f.risk_indicators as typeof result.files[0]["risk_indicators"],
        content_hash: f.content_hash, line_count: f.line_count, attested: true,
      })),
    ];
    const mergedResult = { ...result, files: mergedFiles };
    // Unified finding evidence for the check-run annotations and PR comment: freshly scanned files plus
    // unchanged files carried over from the previous scan (their stored indicators), so a delta push doesn't
    // drop the inline annotations of files it didn't touch.
    // Every finding (suppressed ones included) of this scan -- what the regression check compares.
    const evidenceFilesWithSuppressed = [
      ...result.files.map(f => ({ file_path: f.file_path, indicators: f.indicators })),
      ...inheritedFiles.map(f => ({ file_path: f.file_path, indicators: Array.isArray(f.indicators) ? f.indicators as FileIndicator[] : [] })),
    ];
    // Suppressed findings (active triage decisions) are left out of annotations and the PR comment.
    const evidenceFiles = [
      ...result.files.map(f => triage.size ? { ...f, indicators: unsuppressed(f.indicators, triage) } : f),
      ...inheritedFiles.map(f => ({ file_path: f.file_path, indicators: unsuppressed(Array.isArray(f.indicators) ? f.indicators as FileIndicator[] : [], triage) })),
    ];
    const fixesById = new Map(getFixSuggestions(evidenceFiles.flatMap<{ id: string }>(f => f.indicators ?? [])).map(fix => [fix.vuln_id, fix]));

    // Re-check supersession before finalizing -- the scan itself (fetch +
    // analyze + persist) can take tens of seconds, long enough for another
    // push to land mid-run. The scan_files/violations rows already written
    // above stay as a valid historical record either way; what we skip here
    // is presenting a now-stale commit's results as the PR's current state
    // (updating the check run, posting a comment) when a newer scan is
    // already in flight or about to be.
    const headAtFinish = await getPRHeadSha(token, owner, repoName, prNumber);
    if (headAtFinish && headAtFinish !== headSha) {
      void recordEvent({ kind: "scan.superseded", message: "A newer commit was pushed while scanning; result kept, check run skipped", data: { queued_for: headSha, pr_head_now: headAtFinish } });
      if (checkRunId) {
        try {
          await updateCheckRun(token, owner, repoName, checkRunId, {
            name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
            output: { title: "Superseded by a newer push", summary: "A newer commit was pushed to this PR while this scan was running; see the check for the latest commit instead." },
          });
        } catch { /* best-effort */ }
      }
      await markDelivery(db, deliveryId, { processed: true, scan_id: persistedScanId });
      return NextResponse.json({ ok: true, superseded_at_finish: true, scan_id: result.scan_id });
    }

    if (checkRunId) {
      let conclusion: "success" | "action_required" | "neutral" = "success";
      // The org's merge gate: HIGH files block only while "Block HIGH" is on (lib/mergeGate.ts).
      const gate = await loadGate(db, orgId, repoFullName);
      if (orgId) {
        if (await countOpenBlocking(db, result.scan_id, gate, orgId)) conclusion = "action_required";
      } else {
        const { conclusion: c } = buildCheckSummary(mergedResult, gate);
        conclusion = c === "action_required" ? "action_required" : c === "neutral" ? "neutral" : "success";
      }
      const { title, summary: baseSummary } = buildCheckSummary(mergedResult, gate);
      // Regression check after every scan: new security findings since this PR's previous scan (securityRegression.ts).
      let summary = baseSummary;
      if (orgId) {
        try {
          const { data: prior } = await db.from("scans").select("id")
            .eq("org_id", orgId).eq("repo_full_name", repoFullName).eq("pr_number", prNumber).neq("id", result.scan_id)
            .order("created_at", { ascending: false }).limit(1);
          const previous = prior?.[0]
            ? (await allRows((f, t) => db.from("scan_files").select("file_path, indicators").eq("scan_id", prior[0].id).eq("org_id", orgId)
                .order("file_path", { ascending: true }).range(f, t))).data
                .map(f => ({ file_path: f.file_path as string, indicators: Array.isArray(f.indicators) ? f.indicators as FileIndicator[] : [] }))
            : null;
          summary += regressionMarkdown(securityRegression(evidenceFilesWithSuppressed, previous, triage));
        } catch { /* best-effort: the check run still completes without the section */ }
        // Unapproved AI tools in this PR: a warning section only -- never changes the conclusion.
        summary += shadowAiCheckMarkdown(unapproved, process.env.NEXT_PUBLIC_APP_URL ? `${process.env.NEXT_PUBLIC_APP_URL}/shadow-ai` : "");
      }
      // Files the time budget cut to pattern checks were not fully analysed: say so rather than let the check read as a full pass.
      const cutByBudget = result.health?.gap_counts?.["time-budget"] ?? 0;
      if (cutByBudget > 0) summary += `

### ⏱️ Analysis hit the time limit
${cutByBudget} file${cutByBudget === 1 ? "" : "s"} got pattern checks only. Push a commit or re-run the check to analyse ${cutByBudget === 1 ? "it" : "them"} fully.`;
      // Files that couldn't be read weren't scanned: the check can't pass on them.
      if (unreadPaths.length > 0) {
        if (conclusion === "success") conclusion = "action_required";
        summary += `\n\n### ⚠️ Not every file was scanned\n${unreadSummary(unreadPaths.length, pathsToFetch.length)}`;
      }
      await updateCheckRun(token, owner, repoName, checkRunId, {
        name: "TrustLedger AI Governance", status: "completed", conclusion,
        output: { title, summary },
      });
      void recordEvent({ kind: "checkrun.updated", data: { check_run_id: checkRunId, conclusion, title } });
    }

    // ── Post PR comment ───────────────────────────────────────────────────────
    if (prNumber && orgId) {
      try {
        const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";
        const { buildPRCommentDirect } = await import("@/lib/githubComment");
        const comment = buildPRCommentDirect({
          scan_id: result.scan_id, repo: repoFullName, pr_number: prNumber,
          overall_risk: mergedResult.overall_risk,
          total_ai_percentage: result.total_ai_percentage,
          evidence_breakdown: result.evidence_breakdown,
          findings: collectFindingReports(evidenceFiles, fixesById),
          files: mergedResult.files.map(f => ({
            file_path: f.file_path, risk_score: f.risk_score,
            ai_percentage: f.ai_percentage, risk_indicators: f.risk_indicators,
            attested: autoAttestedPaths.has(f.file_path) ||
              (("attested" in f) ? !!(f as { attested?: boolean }).attested : false),
            // `f` is a union of freshly re-analyzed FileAnalysis (has
            // .indicators) and inherited/unchanged-file entries carried over
            // from a prior scan (no .indicators at all) -- the "indicators"
            // in f narrowing is required for both, not just style.
            reachable_indicator_labels: "indicators" in f
              ? Array.from(new Set(
                  (f.indicators ?? [])
                    .filter(i => i.reachability === "entry-point" || i.reachability === "tainted-path")
                    .map(i => i.label),
                ))
              : undefined,
          })),
          appUrl,
        });
        const commentsRes = await fetch(
          `https://api.github.com/repos/${repoFullName}/issues/${prNumber}/comments?per_page=30`,
          { headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json" } },
        );
        let existingId: number | null = null;
        if (commentsRes.ok) {
          const comments = await commentsRes.json() as Array<{ id: number; body: string }>;
          existingId = comments.find(c => c.body.includes("TrustLedger AI Governance"))?.id ?? null;
        }
        const commentUrl = existingId
          ? `https://api.github.com/repos/${repoFullName}/issues/comments/${existingId}`
          : `https://api.github.com/repos/${repoFullName}/issues/${prNumber}/comments`;
        await fetch(commentUrl, {
          method:  existingId ? "PATCH" : "POST",
          headers: { Authorization: `token ${token}`, Accept: "application/vnd.github+json", "Content-Type": "application/json" },
          body:    JSON.stringify({ body: comment }),
        });
      } catch { /* non-fatal */ }
    }

    // ── One-click fixes: GitHub suggested changes on lines this PR added (prFixSuggestions.ts) ──
    if (prNumber && orgId) {
      try {
        const contentByPath = new Map(fileContents.map(f => [f.path, f.content]));
        const files = result.files.flatMap(f => {
          const content = contentByPath.get(f.file_path);
          return content ? [{ path: f.file_path, content, findings: triage.size ? unsuppressed(f.indicators, triage) : f.indicators }] : [];
        });
        const posted = files.length ? await listPullReviewCommentBodies(token, owner, repoName, prNumber) : null;
        // Unreadable existing comments: post nothing rather than risk repeating suggestions on every push.
        const suggestions = posted ? buildFixSuggestions({ files, added: addedByPath, posted: postedMarkers(posted) }) : [];
        if (suggestions.length > 0) {
          const n = await postPullReviewComments(token, owner, repoName, prNumber, headSha,
            `TrustLedger suggested ${suggestions.length === 1 ? "a fix" : `${suggestions.length} fixes`} you can apply with one click. Each is a mechanical rewrite of the flagged line; review it before committing.`,
            suggestions);
          void recordEvent({ kind: "pr.fix_suggestions", data: { repo: repoFullName, pr_number: prNumber, suggested: suggestions.length, posted: n } });
        }
      } catch { /* non-fatal */ }
    }

    await markDelivery(db, deliveryId, { processed: true, scan_id: persistedScanId });
    await recordEvent({
      kind: "scan.completed", scan_id: persistedScanId, duration_ms: Date.now() - startedAt,
      data: { files_scanned: result.files.length, files_inherited: inheritedFiles.length, delta: isDelta, overall_risk: mergedResult.overall_risk, health: result.health?.status ?? null },
    });
    return NextResponse.json({
      ok:              true,
      scan_id:         result.scan_id,
      files_scanned:   result.files.length,
      files_inherited: inheritedFiles.length,
      delta:           isDelta,
    });

  } catch (err) {
    reportServerError(err, { code: "scan_failed" });
    await recordEvent({
      kind: "scan.failed", scan_id: persistedScanId, duration_ms: Date.now() - startedAt, message: err instanceof Error ? err.message : String(err),
      data: { head_sha: headSha, stack: err instanceof Error ? err.stack?.split("\n").slice(0, 5).join(" | ") : undefined, persisted: !!persistedScanId },
    });
    await markDelivery(db, deliveryId, { processed: true, scan_id: persistedScanId, error: String(err).slice(0, 500) });
    // Best-effort: mark the check run as failed so the PR isn't left stuck
    // in "Scanning…" indefinitely. Do this before returning 500 (which
    // causes QStash to retry) — on retry the idempotency block above
    // handles updating the check run if the scan was already persisted.
    if (checkRunId) {
      try {
        const { token: errToken } = await getInstallationToken(installationId);
        await updateCheckRun(errToken, owner, repoName, checkRunId, {
          name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
          output: {
            title: "Scan error",
            summary: "TrustLedger encountered an error while analysing this PR. Push a new commit to trigger a fresh scan.",
          },
        });
      } catch { /* don't mask the original error */ }
    }
    return safeError(err, { code: "scan_failed", message: "The scan could not be completed due to an internal error. Push a new commit to retry." });
  }
}

/** A default-branch baseline scan (lib/baselineScan.ts). 5xx = GitHub was unreadable, so the queue retries it. */
async function runBaselineJob(db: ReturnType<typeof createServiceClient>, job: ScanJob, startedAt: number): Promise<NextResponse> {
  if (!job.org_id) return NextResponse.json({ ok: true, skipped: true, reason: "no_org" });
  const [owner, repoName] = job.repo_full_name.split("/");
  try {
    const { token } = await getInstallationToken(job.installation_id);
    const warm = await ensureTaintEngines();
    if (!warm.ready) logger.warn("Data-flow engines not all ready for a baseline scan", { engines_warm_ms: warm.ms });
    const orgId = job.org_id;
    const outcome = await runBaselineScan(db, { org_id: orgId, repo_full_name: job.repo_full_name, branch: job.branch, head_sha: job.head_sha }, {
      listRepoTree:      sha => listRepoTree(token, owner, repoName, sha),
      compareCommits:    (base, head) => compareCommits(token, owner, repoName, base, head),
      fetchFileContents: (sha, paths) => fetchFileContents(token, owner, repoName, sha, paths),
      scan: (files, missing) => runScan({
        time_budget_ms: Math.max(MIN_ANALYSIS_BUDGET_MS, SCAN_BUDGET_MS - (Date.now() - startedAt)),
        repo: job.repo_full_name, pr_number: 0, commit_sha: job.head_sha, branch: job.branch,
        missing_content_paths: missing, all_file_paths: files.map(f => f.path), files,
      }),
      loadTriage:  () => loadTriage(db, orgId, job.repo_full_name),
      isScannable,
    });
    await recordEvent({
      kind: "scan.completed", duration_ms: Date.now() - startedAt, message: "Default-branch baseline",
      data: outcome.status === "saved"
        ? { baseline: true, mode: outcome.mode, files_scanned: outcome.files_scanned, files_inherited: outcome.files_inherited, complete: outcome.complete, open: outcome.summary.open }
        : { baseline: true, skipped: outcome.reason },
    });
    return outcome.status === "saved"
      ? NextResponse.json({ ok: true, baseline_id: outcome.id, mode: outcome.mode, files_scanned: outcome.files_scanned })
      : NextResponse.json({ ok: true, skipped: true, reason: outcome.reason });
  } catch (err) {
    reportServerError(err, { code: "baseline_scan_failed" });
    await recordEvent({ kind: "scan.failed", duration_ms: Date.now() - startedAt, message: "Default-branch baseline failed", data: { baseline: true, error: err instanceof Error ? err.message : String(err) } });
    // A fixed code, not the error's text: the details are in the ops event and the error report above.
    return NextResponse.json({ error: err instanceof BaselineRetryableError ? "baseline_github_unreadable" : "baseline_scan_failed" }, { status: 503 });
  }
}
