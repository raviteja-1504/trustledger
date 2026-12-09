/**
 * GitHub App Webhook Receiver
 *
 * Intentionally thin — heavy work is offloaded to /api/scan-worker via QStash:
 *   1. Verify HMAC-SHA256 signature
 *   2. Rate-limit by installation ID
 *   3. Look up org, create GitHub check run (in_progress)
 *   4. Enqueue scan job → return 200 immediately (< 500ms)
 *
 * The scan-worker route does: fetch files, run scanner, persist, update check run, post comment.
 */

import { readTextLimited } from "@/lib/readBody";
import { NextRequest, NextResponse } from "next/server";
import { waitUntil } from "@vercel/functions";
import { createServiceClient } from "@/lib/supabase";
import { checkRateLimit, RATE_LIMITS } from "@/lib/rateLimit";
import { verifyWebhookSignature, getInstallationToken, createCheckRun, updateCheckRun, fetchRepoFile } from "@/lib/github";
import { enqueueScan } from "@/lib/queue";
import { runWithTrace, annotateTrace, traceIdFrom, currentTrace } from "@/lib/trace";
import { recordEvent } from "@/lib/opsEvents";
import { checkScanAllowed } from "@/lib/planGate";
import { reportServerError } from "@/lib/serverErrors";
import { shouldQueueBaseline } from "@/lib/baselineScan";
import { syncRepoPolicy, pushTouchesPolicy } from "@/lib/repoPolicySync";
import { POLICY_PATH } from "@/lib/repoPolicy";

// Trace ID = GitHub's delivery GUID (X-GitHub-Delivery), the same ID shown under the App's "Recent Deliveries",
// so a delivery seen on GitHub can be looked up on the Trace page and vice versa.
export async function POST(req: NextRequest) {
  return runWithTrace({ trace_id: traceIdFrom(req.headers.get("x-github-delivery") ?? req.headers.get("x-request-id")) }, () => handle(req));
}

// Maximum webhook body size: 10 MB. GitHub's documented max payload is ~25 MB for
// push events; TrustLedger acts on pull_request, check_run and default-branch push events, and a push too large for
// this cap only loses that one baseline (the next push's baseline compares against the last saved one). Reject anything larger before HMAC
// computation so a malformed or malicious large body can't exhaust CPU.
const MAX_WEBHOOK_BODY_BYTES = 10 * 1024 * 1024;

// In-process delivery GUID cache: evict entries after 10 minutes. Provides fast
// same-process dedup for rapid retries. Cross-instance dedup is handled by the
// webhook_deliveries table lookup below.
const recentGuids = new Map<string, number>();
const GUID_TTL_MS = 10 * 60 * 1000;
function seenGuid(guid: string): boolean {
  const now = Date.now();
  // Evict stale entries while we're here (amortised; runs at most once per request)
  for (const [k, ts] of recentGuids) if (now - ts > GUID_TTL_MS) recentGuids.delete(k);
  if (recentGuids.has(guid)) return true;
  recentGuids.set(guid, now);
  return false;
}

// A delivery id stays in the cache only if this request succeeded. If handling throws or answers an error, GitHub's retry of
// the same delivery (same GUID) must be processed, not dropped as a duplicate of a scan that never happened.
async function handle(req: NextRequest) {
  const ctx: { registeredGuid?: string } = {};
  let res: NextResponse;
  try { res = await handleDelivery(req, ctx); }
  catch (err) { if (ctx.registeredGuid) recentGuids.delete(ctx.registeredGuid); throw err; }
  if (ctx.registeredGuid && res.status >= 300) recentGuids.delete(ctx.registeredGuid);
  return res;
}

// The scan never ran: say so on the check run instead of leaving GitHub spinning on "in_progress" forever. The re-run button
// (check_run.rerequested) then works. Skipped when the worker itself answered with a failure, since it updates the check run.
async function closeCheckRunAfterEnqueueFailure(
  err: unknown, installationId: number | undefined, owner: string, repoName: string, checkRunId: number | null,
) {
  if (!checkRunId || !installationId || (err as { workerResponded?: boolean } | null)?.workerResponded) return;
  try {
    const { token } = await getInstallationToken(installationId);
    await updateCheckRun(token, owner, repoName, checkRunId, {
      name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
      output: { title: "Scan could not be started", summary: "TrustLedger could not queue this scan. Use \"Re-run\" on this check to try again." },
    });
  } catch { /* the failure is already recorded as an ops event */ }
}

async function handleDelivery(req: NextRequest, ctx: { registeredGuid?: string }) {
  // ── 0a. Request size limit (enforced while streaming) ──────────────────────
  const rawBody = await readTextLimited(req, MAX_WEBHOOK_BODY_BYTES);
  if (rawBody === null) return NextResponse.json({ error: "payload_too_large" }, { status: 413 });

  const sig          = req.headers.get("x-hub-signature-256");
  const event        = req.headers.get("x-github-event");
  const deliveryGuid = req.headers.get("x-github-delivery") ?? "";
  // Trim any stray \r characters added by Windows CLI piping into Vercel env vars
  const secret  = (process.env.GITHUB_WEBHOOK_SECRET ?? "").trim();

  // ── 1. Verify signature ────────────────────────────────────────────────────
  if (!verifyWebhookSignature(rawBody, sig, secret)) {
    return NextResponse.json({ error: "invalid_signature" }, { status: 401 });
  }

  // ── 1a. Event deduplication ────────────────────────────────────────────────
  // Reject duplicate delivery GUIDs within the same process (rapid GitHub
  // retries / misconfigured mirrors). The scan-worker's idempotency check on
  // (org_id, repo, commit_sha, pr_number) handles cross-process / cross-instance
  // duplicates; both guards together prevent double-scanning under all conditions.
  if (deliveryGuid) {
    if (seenGuid(deliveryGuid)) return NextResponse.json({ ok: true, skipped: true, reason: "duplicate_delivery" });
    ctx.registeredGuid = deliveryGuid;
  }

  const payload = JSON.parse(rawBody) as Record<string, unknown>;

  // ── 2. Rate-limit by installation ID ──────────────────────────────────────
  const installationId = (payload.installation as Record<string, unknown>)?.id as number | undefined;
  const rl = await checkRateLimit(String(installationId ?? "unknown"), RATE_LIMITS.webhook);
  if (!rl.success) {
    return NextResponse.json({ error: "rate_limit_exceeded" }, { status: 429, headers: rl.headers });
  }

  // ── 3. Handle PR events ────────────────────────────────────────────────────
  if (event === "pull_request") {
    // Reject well-signed but structurally malformed payloads early.
    const _pr   = payload.pull_request as Record<string, unknown> | null | undefined;
    const _repo = payload.repository   as Record<string, unknown> | null | undefined;
    if (!_pr || !_repo || !(_pr.head as Record<string, unknown>)?.sha || !_repo.full_name) {
      return NextResponse.json({ error: "malformed_payload" }, { status: 422 });
    }
    const action = payload.action as string;
    if (!["opened", "synchronize", "reopened"].includes(action)) {
      return NextResponse.json({ ok: true, skipped: true });
    }

    const pr    = payload.pull_request as Record<string, unknown>;
    const repo  = payload.repository   as Record<string, unknown>;

    const repoFullName  = repo.full_name as string;
    const prNumber      = pr.number     as number;
    const headSha       = (pr.head as Record<string, string>).sha;
    const branch        = (pr.head as Record<string, string>).ref;
    const prAuthor      = (pr.user as Record<string, string> | null)?.login ?? null;
    const beforeSha     = (payload.before as string | undefined) ?? null;
    // PR behavior metadata for multi-signal AI evidence scoring
    const prAdditions   = pr.additions   as number | undefined;
    const prDeletions   = pr.deletions   as number | undefined;
    const prCommits     = pr.commits     as number | undefined;
    const prChangedFiles = pr.changed_files as number | undefined;
    const prCreatedAt   = pr.created_at  as string | undefined;
    const [owner, repoName] = repoFullName.split("/");

    const db = createServiceClient();

    // Look up org. The handle is saved lower case (GitHub names are case-insensitive) but an older one may hold GitHub's own
    // capitals, so both spellings of the owner are tried.
    const { data: orgRecord } = await db
      .from("organizations")
      .select("id")
      .in("github_org", [...new Set([owner, owner.toLowerCase()])])
      .limit(1)
      .maybeSingle();

    const orgId = orgRecord?.id ?? null;
    annotateTrace({ org_id: orgId, repo: repoFullName, pr_number: prNumber });
    void recordEvent({ kind: "webhook.received", message: `pull_request.${action}`, data: { head_sha: headSha, branch, author: prAuthor, installation_id: installationId ?? null, org_matched: !!orgId } });

    // The app is public, so anyone can install it. A pull request from an installation no TrustLedger organisation has claimed
    // gets no check run, no comment and no scan: there is no organisation to save the results to or to count the scan against,
    // and TrustLedger must not post on a stranger's pull requests or spend compute on them.
    if (!orgId) {
      void recordEvent({ kind: "webhook.ignored", message: "pull_request from an installation not linked to an organisation", data: { installation_id: installationId ?? null, repo: repoFullName } });
      return NextResponse.json({ ok: true, skipped: true, reason: "installation_not_linked" });
    }

    // Plan limit (scans a month, repositories): over it, no scan is queued, and the check says why instead of failing silently.
    const verdict = await checkScanAllowed(db, orgId, repoFullName);
    if (!verdict.allowed) {
      void recordEvent({ kind: "webhook.ignored", message: `plan limit: ${verdict.reason}`, data: { repo: repoFullName, head_sha: headSha } });
      if (installationId) {
        try {
          const { token } = await getInstallationToken(installationId);
          await createCheckRun(token, owner, repoName, {
            name: "TrustLedger AI Governance", head_sha: headSha, status: "completed", conclusion: "neutral",
            output: { title: verdict.title!, summary: verdict.summary! },
          });
        } catch { /* the check is a courtesy; the skip is what matters */ }
      }
      return NextResponse.json({ ok: true, skipped: true, reason: `plan_limit_${verdict.reason}` });
    }

    let checkRunId: number | null = null;

    // Create "in_progress" check run immediately so GitHub shows a spinner
    if (installationId) {
      try {
        const { token } = await getInstallationToken(installationId);
        const check = await createCheckRun(token, owner, repoName, {
          name:     "TrustLedger AI Governance",
          head_sha: headSha,
          status:   "in_progress",
          output: {
            title:   "Scanning for AI-generated code…",
            summary: "TrustLedger is analysing files in this pull request.",
          },
        });
        checkRunId = check.id;
      } catch (err) {
        void recordEvent({ kind: "checkrun.failed", message: "Couldn't create the in-progress check run", data: { error: err instanceof Error ? err.message : String(err) } });
      }
    }

    // Log delivery receipt — include check_run_id so recovery is possible
    // even if the scan-worker crashes before persisting the scan row.
    // Captures its own id so scan-worker can report processed/scan_id/error
    // back onto this same row once the job finishes, instead of leaving
    // those columns permanently at their insert-time defaults.
    const { data: deliveryRow } = await db.from("webhook_deliveries").insert({
      org_id:          orgId,
      source:          "github",
      event_type:      `pull_request.${action}`,
      repo_full_name:  repoFullName,
      payload:         { ...payload, tl_check_run_id: checkRunId, tl_github_delivery_id: deliveryGuid || null },
      signature_ok:    true,
      processed:       false,
    }).select("id").single();
    annotateTrace({ delivery_id: deliveryRow?.id ?? null });

    // ── 4. Enqueue scan job ────────────────────────────────────────────────
    // Deferred via waitUntil rather than awaited: the response below doesn't
    // depend on enqueueScan's outcome (it already reports queued: true
    // unconditionally), so there's no reason to hold the webhook response on
    // it. This matters even with QStash working correctly, because
    // enqueueScan() has its own directFetch() fallback that runs the entire
    // scan inline if QStash is ever unavailable for any reason -- awaiting
    // that here is exactly what caused real GitHub webhook deliveries to
    // time out ("context deadline exceeded... awaiting headers") the last
    // time QStash's publish call started failing. waitUntil keeps this
    // function alive to finish the work after the response is already sent,
    // instead of a bare un-awaited promise that Vercel could kill outright.
    waitUntil(
      enqueueScan({
        org_id:           orgId,
        installation_id:  installationId!,
        repo_full_name:   repoFullName,
        pr_number:        prNumber,
        head_sha:         headSha,
        branch,
        pr_author:        prAuthor,
        before_sha:       beforeSha,
        action,
        check_run_id:     checkRunId,
        delivery_id:      deliveryRow?.id ?? null,
        pr_additions:     prAdditions,
        pr_deletions:     prDeletions,
        pr_commits:       prCommits,
        pr_changed_files: prChangedFiles,
        pr_created_at:    prCreatedAt,
        trace_id:         currentTrace()?.trace_id,
      }).then(
        () => recordEvent({ kind: "scan.queued", data: { head_sha: headSha, check_run_id: checkRunId, action } }),
        async err => {
          reportServerError(err, { code: "enqueue_failed" });
          await closeCheckRunAfterEnqueueFailure(err, installationId, owner, repoName, checkRunId);
          return recordEvent({ kind: "scan.enqueue_failed", message: "Couldn't queue the scan", data: { error: err instanceof Error ? err.message : String(err) } });
        },
      ),
    );

    return NextResponse.json({ ok: true, queued: true, check_run_id: checkRunId });
  }

  // ── Handle a developer clicking GitHub's native "Re-run" button ───────────
  // GitHub sends check_run/rerequested for this -- previously unhandled, so
  // the button was a dead click. Looks up the scan this check run belongs
  // to (check_run_id is globally unique) and re-enqueues a scan the same
  // way a fresh pull_request event does.
  if (event === "check_run") {
    const action = payload.action as string;
    if (action !== "rerequested") {
      return NextResponse.json({ ok: true, skipped: true });
    }

    const checkRun     = payload.check_run as Record<string, unknown>;
    const checkRunId   = checkRun.id as number;
    const headSha      = checkRun.head_sha as string;
    const checkSuite   = checkRun.check_suite as Record<string, unknown> | undefined;
    const branch       = (checkSuite?.head_branch as string | undefined) ?? "";
    const repo         = payload.repository as Record<string, unknown>;
    const repoFullName = repo.full_name as string;

    const db = createServiceClient();
    annotateTrace({ repo: repoFullName });
    const { data: scan } = await db
      .from("scans")
      .select("org_id, pr_number, installation_id, repo_full_name")
      .eq("check_run_id", checkRunId)
      .eq("repo_full_name", repoFullName)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (!scan || !scan.installation_id) {
      return NextResponse.json({ ok: true, skipped: true, reason: "scan_not_found" });
    }

    annotateTrace({ org_id: scan.org_id, pr_number: scan.pr_number });
    void recordEvent({ kind: "webhook.received", message: "check_run.rerequested", data: { head_sha: headSha, check_run_id: checkRunId } });
    const [owner, repoName] = repoFullName.split("/");
    const rerunVerdict = await checkScanAllowed(createServiceClient(), scan.org_id, repoFullName);
    if (!rerunVerdict.allowed) {
      try {
        const { token } = await getInstallationToken(scan.installation_id);
        await updateCheckRun(token, owner, repoName, checkRunId, {
          name: "TrustLedger AI Governance", status: "completed", conclusion: "neutral",
          output: { title: rerunVerdict.title!, summary: rerunVerdict.summary! },
        });
      } catch { /* courtesy only */ }
      return NextResponse.json({ ok: true, skipped: true, reason: `plan_limit_${rerunVerdict.reason}` });
    }
    try {
      const { token } = await getInstallationToken(scan.installation_id);
      await updateCheckRun(token, owner, repoName, checkRunId, {
        name:   "TrustLedger AI Governance",
        status: "in_progress",
        output: {
          title:   "Re-scanning for AI-generated code…",
          summary: "TrustLedger is re-analysing files in this pull request.",
        },
      });
    } catch (err) {
      void recordEvent({ kind: "checkrun.failed", message: "Couldn't mark the check run as re-running", data: { error: err instanceof Error ? err.message : String(err) } });
    }

    waitUntil(
      enqueueScan({
        org_id:           scan.org_id,
        installation_id:  scan.installation_id,
        repo_full_name:   repoFullName,
        pr_number:        scan.pr_number,
        head_sha:         headSha,
        branch,
        pr_author:        null,
        before_sha:       null,
        action:           "rerequested",
        check_run_id:     checkRunId,
        delivery_id:      null,
        trace_id:         currentTrace()?.trace_id,
      }).then(
        () => recordEvent({ kind: "scan.queued", data: { head_sha: headSha, check_run_id: checkRunId, action: "rerequested" } }),
        async err => {
          reportServerError(err, { code: "enqueue_failed" });
          await closeCheckRunAfterEnqueueFailure(err, scan.installation_id, owner, repoName, checkRunId);
          return recordEvent({ kind: "scan.enqueue_failed", message: "Couldn't queue the re-run", data: { error: err instanceof Error ? err.message : String(err) } });
        },
      ),
    );

    return NextResponse.json({ ok: true, queued: true, check_run_id: checkRunId });
  }

  // ── Push to the default branch: queue a baseline scan (lib/baselineScan.ts) ─────────────────────────────────────────
  // Measures the security debt the branch carries; no check run, no comment, not counted toward the plan's scans.
  if (event === "push") {
    const repo = payload.repository as Record<string, unknown> | null | undefined;
    const repoFullName = typeof repo?.full_name === "string" ? repo.full_name : "";
    const defaultBranch = typeof repo?.default_branch === "string" ? repo.default_branch : "";
    const after = typeof payload.after === "string" ? payload.after : "";
    if (!repoFullName || !defaultBranch || payload.ref !== `refs/heads/${defaultBranch}`) {
      return NextResponse.json({ ok: true, skipped: true, reason: "not_default_branch" });
    }
    if (payload.deleted === true || !/^[0-9a-f]{40}$/.test(after) || /^0+$/.test(after)) {
      return NextResponse.json({ ok: true, skipped: true, reason: "no_commit" });
    }
    if (!installationId) return NextResponse.json({ ok: true, skipped: true, reason: "installation_not_linked" });
    const owner = repoFullName.split("/")[0];
    const db = createServiceClient();
    const { data: orgRecord } = await db
      .from("organizations")
      .select("id")
      .in("github_org", [...new Set([owner, owner.toLowerCase()])])
      .limit(1)
      .maybeSingle();
    const orgId = orgRecord?.id ?? null;
    annotateTrace({ org_id: orgId, repo: repoFullName });
    if (!orgId) return NextResponse.json({ ok: true, skipped: true, reason: "installation_not_linked" });

    // Policy as code (lib/repoPolicy.ts): sync .trustledger.yml from the default branch when this push touched it, or the
    // repository has never been synced. Independent of the baseline throttle below: a policy change is never skipped.
    let policySync = false;
    const { data: policyRow } = await db.from("repositories").select("policy_sha")
      .eq("org_id", orgId).eq("repo_full_name", repoFullName).maybeSingle() as { data: { policy_sha: string | null } | null };
    if (policyRow && (pushTouchesPolicy(payload) || !policyRow.policy_sha)) {
      policySync = true;
      const pusher = typeof (payload.sender as Record<string, unknown> | undefined)?.login === "string" ? (payload.sender as { login: string }).login : null;
      const [o, n] = repoFullName.split("/");
      waitUntil(
        syncRepoPolicy(db, { orgId, repo: repoFullName, sha: after, pusher }, async () => {
          const { token } = await getInstallationToken(installationId);
          return fetchRepoFile(token, o, n, POLICY_PATH, after, 1024 * 1024);
        }).then(
          out => recordEvent({ kind: "webhook.received", message: `repository policy sync: ${out.status}`, data: { head_sha: after, ...("error" in out && out.error ? { error: out.error } : {}) } }),
          err => { reportServerError(err, { code: "repo_policy_sync_failed" }); },
        ),
      );
    }

    const verdict = await shouldQueueBaseline(db, orgId, repoFullName);
    if (!verdict.ok) return NextResponse.json({ ok: true, skipped: true, reason: verdict.reason, policy_sync: policySync });

    void recordEvent({ kind: "webhook.received", message: "push to the default branch", data: { head_sha: after, branch: defaultBranch } });
    waitUntil(
      enqueueScan({
        kind:             "baseline",
        org_id:           orgId,
        installation_id:  installationId,
        repo_full_name:   repoFullName,
        pr_number:        0,
        head_sha:         after,
        branch:           defaultBranch,
        pr_author:        null,
        before_sha:       null,
        action:           "push",
        check_run_id:     null,
        delivery_id:      null,
        trace_id:         currentTrace()?.trace_id,
      }).then(
        () => recordEvent({ kind: "scan.queued", data: { head_sha: after, action: "push", baseline: true } }),
        err => {
          reportServerError(err, { code: "enqueue_failed" });
          return recordEvent({ kind: "scan.enqueue_failed", message: "Couldn't queue the baseline scan", data: { error: err instanceof Error ? err.message : String(err) } });
        },
      ),
    );
    return NextResponse.json({ ok: true, queued: true, baseline: true, policy_sync: policySync });
  }

  // Unknown event — ack
  return NextResponse.json({ ok: true, event });
}
