/**
 * GitLab Webhook Receiver
 * Handles: Merge Request events (opened/reopened/updated)
 *
 * Setup: an admin connects the GitLab group (or user) in Settings → Integrations with the org's own access token;
 * TrustLedger shows a webhook secret for that connection. In GitLab: Settings → Webhooks →
 *   URL: https://<your TrustLedger>/api/webhook/gitlab · Secret token: that secret · Trigger: Merge request events
 *
 * An event is accepted only when its X-Gitlab-Token matches the secret of an organisation that connected the event's
 * namespace (lib/repoHostIntegrations.ts). There is no platform-wide secret or token: one shared secret let anyone who
 * had it post events "from" another customer's namespace, and the platform token scanned with TrustLedger's own access.
 *
 * Differences from GitHub:
 *   - Auth: X-Gitlab-Token header (not HMAC, token equality)
 *   - API: GitLab REST API v4 (not GitHub API) · Status: Commit status API (not Check Runs)
 *   - The scan runs in this request (no queue); at most CAPS.providerFilesRead files are read, the rest are reported
 *     as unscanned. Saving follows GitHub's rules (lib/providerScanPersist.ts).
 */

import { readTextLimited } from "@/lib/readBody";
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";
import { safeEqual } from "@/lib/safeEqual";
import { checkRateLimit, RATE_LIMITS } from "@/lib/rateLimit";
import { isScannablePath as isScannable } from "@/lib/scannableFiles";
import { logger } from "@/lib/logger";
import { reportServerError } from "@/lib/serverErrors";
import { coverageFailure, scanCoverage } from "@/lib/scanCoverage";
import { CAPS } from "@/lib/limits";
import { checkScanAllowed } from "@/lib/planGate";
import { repoHostEnabled, resolveWebhookOrg } from "@/lib/repoHostIntegrations";
import { persistProviderScan } from "@/lib/providerScanPersist";

const MAX_WEBHOOK_BODY_BYTES = 10 * 1024 * 1024;
const MAX_FILES_READ = CAPS.providerFilesRead.value;
const GITLAB_API = "https://gitlab.com/api/v4";

async function fetchGitLabFiles(
  token: string,
  projectId: string | number,
  mrIid: number,
  headSha: string,
): Promise<{ files: Array<{ path: string; content: string }>; wanted: number } | null> {
  const headers = { "PRIVATE-TOKEN": token };

  // Get MR changes (null: the list itself couldn't be read -- not the same as an MR with nothing to scan)
  const changesRes = await fetch(`${GITLAB_API}/projects/${projectId}/merge_requests/${mrIid}/changes`, { headers });
  if (!changesRes.ok) return null;

  const changesData = await changesRes.json() as { changes?: Array<{ new_path: string; deleted_file: boolean }> };
  const scannable = (changesData.changes ?? [])
    .filter(c => !c.deleted_file && isScannable(c.new_path))
    .map(c => c.new_path);
  // At most MAX_FILES_READ are read here (this runs inside the webhook request); `wanted` counts them all, so the rest
  // show up as unscanned instead of the status passing on a partial read.
  const paths = scannable.slice(0, MAX_FILES_READ);

  if (paths.length === 0) return { files: [], wanted: 0 };

  const files = await Promise.all(
    paths.map(async p => {
      try {
        const res = await fetch(`${GITLAB_API}/projects/${projectId}/repository/files/${encodeURIComponent(p)}/raw?ref=${headSha}`, { headers });
        if (!res.ok) return null;
        return { path: p, content: await res.text() };
      } catch { return null; }
    }),
  );

  return { files: files.filter(Boolean) as Array<{ path: string; content: string }>, wanted: scannable.length };
}

async function postGitLabStatus(
  token: string,
  projectId: string | number,
  sha: string,
  state: "pending" | "running" | "success" | "failed" | "canceled",
  description: string,
  targetUrl?: string,
) {
  await fetch(`${GITLAB_API}/projects/${projectId}/statuses/${sha}`, {
    method:  "POST",
    headers: { "PRIVATE-TOKEN": token, "Content-Type": "application/json" },
    body:    JSON.stringify({ state, description: description.slice(0, 140), name: "TrustLedger AI Governance", target_url: targetUrl }),
  });
}

export async function POST(req: NextRequest) {
  // Off unless explicitly enabled (ENABLE_GITLAB_WEBHOOK=true), so an unconfigured deployment exposes nothing here.
  if (!repoHostEnabled("gitlab")) return NextResponse.json({ error: "not_found" }, { status: 404 });

  const rawBody = await readTextLimited(req, MAX_WEBHOOK_BODY_BYTES);
  if (rawBody === null) return NextResponse.json({ error: "payload_too_large" }, { status: 413 });
  const presented = req.headers.get("x-gitlab-token") ?? "";
  const event     = req.headers.get("x-gitlab-event") ?? "";

  let payload: Record<string, unknown>;
  try { payload = JSON.parse(rawBody) as Record<string, unknown>; } catch { return NextResponse.json({ error: "invalid_token" }, { status: 401 }); }

  const project   = (payload.project ?? {}) as Record<string, unknown>;
  const repoPath  = typeof project.path_with_namespace === "string" ? project.path_with_namespace : "";
  const namespace = repoPath.split("/")[0] ?? "";

  // ── 1. Whose event is it? Only an org that connected this namespace, and only with that org's own secret. ────────
  const db  = createServiceClient();
  const org = presented ? await resolveWebhookOrg(db, "gitlab", namespace, s => safeEqual(presented, s)) : null;
  if (!org) return NextResponse.json({ error: "invalid_token" }, { status: 401 });

  const rl = await checkRateLimit(`gl:${repoPath}`, RATE_LIMITS.webhook);
  if (!rl.success) return NextResponse.json({ error: "rate_limit_exceeded" }, { status: 429, headers: rl.headers });

  // Only MR events. GitLab names them "Merge Request Hook" (header) / object_kind "merge_request" (body).
  const isMergeRequest = /^merge request hook$/i.test(event.trim()) || payload.object_kind === "merge_request";
  if (!isMergeRequest) return NextResponse.json({ ok: true, skipped: true, event });

  const mr     = (payload.object_attributes ?? {}) as Record<string, unknown>;
  const action = mr.action as string;
  if (!["open", "reopen", "update"].includes(action)) return NextResponse.json({ ok: true, skipped: true, action });

  const projectId = project.id as number;
  const mrIid     = mr.iid as number;
  const headSha   = (mr.last_commit as Record<string, string> | undefined)?.id ?? "";
  const prAuthor  = ((payload.user ?? {}) as Record<string, unknown>).username as string | undefined;
  const apiUrl    = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";
  const { orgId, token } = org;
  if (!projectId || !mrIid || !headSha) return NextResponse.json({ ok: true, skipped: true, reason: "missing_fields" });

  // Plan limit (scans a month, repositories), as for GitHub pull requests: over it, nothing is scanned and the status says why.
  const verdict = await checkScanAllowed(db, orgId, repoPath);
  if (!verdict.allowed) {
    try { await postGitLabStatus(token, projectId, headSha, "canceled", `TrustLedger: ${verdict.title}`); } catch { /* courtesy only */ }
    return NextResponse.json({ ok: true, skipped: true, reason: `plan_limit_${verdict.reason}` });
  }

  await postGitLabStatus(token, projectId, headSha, "running", "TrustLedger: Scanning files…").catch(() => {});

  try {
    const fetched  = await fetchGitLabFiles(token, projectId, mrIid, headSha);
    const files    = fetched?.files ?? [];
    const wanted   = fetched?.wanted ?? 0;
    const coverage = scanCoverage(!!fetched, wanted, files.length);

    if (coverage === "none") {
      await postGitLabStatus(token, projectId, headSha, "success", "TrustLedger: No scannable files");
      return NextResponse.json({ ok: true, files_scanned: 0 });
    }
    if (coverage === "unlisted" || coverage === "unreadable") {
      // A failed status, not a passing one; still a 200 so GitLab doesn't count the hook as failing.
      await postGitLabStatus(token, projectId, headSha, "failed", coverageFailure(coverage, wanted, 0)!);
      return NextResponse.json({ ok: false, reason: "files_unreadable", files_scanned: 0 });
    }

    await ensureTaintEngines();
    const result = runScan({ repo: repoPath, pr_number: mrIid, commit_sha: headSha, branch: mr.source_branch as string, files });
    const saved  = await persistProviderScan(db, {
      orgId, source: "gitlab", repo: repoPath, prNumber: mrIid, headSha,
      branch: (mr.source_branch as string) ?? null, prAuthor: prAuthor ?? null, files, result,
    });

    // Files that weren't read weren't scanned: the status can't pass on them.
    const partial = coverageFailure(coverage, wanted, files.length);
    const blocked = saved.blocking > 0 || !!partial;
    const desc    = saved.blocking > 0
      ? `Blocked: ${saved.blocking} file(s) need attestation (${result.overall_risk})${partial ? `; ${files.length} of ${wanted} files scanned` : ""}`
      : partial ?? `Passed: ${result.files.length} files · ${(result.total_ai_percentage * 100).toFixed(0)}% AI evidence`;
    await postGitLabStatus(token, projectId, headSha, blocked ? "failed" : "success", desc, `${apiUrl}/pr/${result.scan_id}`);

    return NextResponse.json({ ok: true, scan_id: result.scan_id, overall_risk: result.overall_risk, files_scanned: result.files.length });
  } catch (err) {
    await postGitLabStatus(token, projectId, headSha, "failed", "TrustLedger: Scan error — retry").catch(() => {});
    logger.error("GitLab webhook failed", { detail: err instanceof Error ? err.message : String(err) });
    reportServerError(err, { code: "gitlab_webhook_failed" });
    return NextResponse.json({ error: "scan_failed" }, { status: 500 });
  }
}
