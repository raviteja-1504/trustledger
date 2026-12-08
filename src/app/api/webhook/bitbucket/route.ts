/**
 * Bitbucket Webhook Receiver
 * Handles: pullrequest:created, pullrequest:updated
 *
 * Setup in Bitbucket:
 *   Repository Settings → Webhooks → Add webhook
 *   URL: https://app.trustledger.dev/api/webhook/bitbucket
 *   Triggers: Pull Request Created, Pull Request Updated
 *
 * Auth: X-Hub-Signature (HMAC-SHA256 of request body, same pattern as GitHub)
 */

import { readTextLimited } from "@/lib/readBody";
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";
import { toStoredIndicators } from "@/lib/indicatorStorage";
import { writeAuditLog } from "@/lib/audit";
import { fireOrgWebhooks } from "@/lib/outboundWebhook";
import { checkRateLimit, RATE_LIMITS } from "@/lib/rateLimit";
import { cacheDel, cacheKeys, invalidateViolationsCache } from "@/lib/cache";
import { isScannablePath } from "@/lib/scannableFiles";
import crypto from "crypto";
import { logger } from "@/lib/logger";
import { blocksMerge, loadGate } from "@/lib/mergeGate";
import { checkScanAllowed } from "@/lib/planGate";
import { reportServerError } from "@/lib/serverErrors";
import { coverageFailure, scanCoverage } from "@/lib/scanCoverage";
import { CAPS } from "@/lib/limits";

const MAX_WEBHOOK_BODY_BYTES = 10 * 1024 * 1024;

// Day windows the dashboard UI requests (src/app/dashboard/page.tsx DAYS_OPTIONS)
const DASHBOARD_CACHE_DAYS = [7, 30, 90];
const MAX_FILES_READ = CAPS.providerFilesRead.value;

function verifyBitbucketSignature(rawBody: string, signature: string | null, secret: string): boolean {
  if (!signature || !secret) return false;   // no secret configured: nothing can be verified, so nothing is accepted
  const expected = `sha256=${crypto.createHmac("sha256", secret).update(rawBody).digest("hex")}`;
  try { return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected)); } catch { return false; }
}

async function getBitbucketToken(orgId: string): Promise<{ token: string; type: "app_password" | "oauth" } | null> {
  const db = createServiceClient();
  const { data } = await db
    .from("github_installations")
    .select("access_token")
    .eq("org_id", orgId)
    .eq("github_org", "__bitbucket__")
    .single() as { data: { access_token: string | null } | null };
  if (data?.access_token) return { token: data.access_token, type: "app_password" };
  const envToken = process.env.BITBUCKET_APP_PASSWORD ?? "";
  if (envToken) return { token: envToken, type: "app_password" };
  return null;
}

async function fetchBitbucketFiles(
  token: string,
  workspace: string,
  repoSlug: string,
  prId: number,
  headSha: string,
): Promise<{ files: Array<{ path: string; content: string }>; wanted: number } | null> {
  const BBAPI  = "https://api.bitbucket.org/2.0";
  const user   = process.env.BITBUCKET_USERNAME ?? "";
  const authHdr = `Basic ${Buffer.from(`${user}:${token}`).toString("base64")}`;
  const headers  = { Authorization: authHdr };

  // Get PR diff stat
  const diffRes = await fetch(
    `${BBAPI}/repositories/${workspace}/${repoSlug}/pullrequests/${prId}/diffstat`,
    { headers },
  );
  // null: the list itself couldn't be read -- not the same as a PR with nothing to scan
  if (!diffRes.ok) return null;
  const diff = await diffRes.json() as { values?: Array<{ new: { path: string }; status: string }> };

  const scannable = (diff.values ?? [])
    .filter(f => f.status !== "removed" && isScannablePath(f.new?.path ?? ""))
    .map(f => f.new.path);
  // At most 50 are read here (this runs inside the webhook request); `wanted` counts them all, so the rest
  // show up as unscanned instead of the status passing on a partial read.
  const paths = scannable.slice(0, MAX_FILES_READ);

  if (paths.length === 0) return { files: [], wanted: 0 };

  const files = await Promise.all(
    paths.map(async p => {
      try {
        const res = await fetch(
          `${BBAPI}/repositories/${workspace}/${repoSlug}/src/${headSha}/${encodeURIComponent(p)}`,
          { headers },
        );
        if (!res.ok) return null;
        return { path: p, content: await res.text() };
      } catch { return null; }
    }),
  );
  return { files: files.filter(Boolean) as Array<{ path: string; content: string }>, wanted: scannable.length };
}

async function postBitbucketBuildStatus(
  token: string,
  workspace: string,
  repoSlug: string,
  sha: string,
  state: "INPROGRESS" | "SUCCESSFUL" | "FAILED",
  description: string,
  url?: string,
) {
  const user    = process.env.BITBUCKET_USERNAME ?? "";
  const authHdr = `Basic ${Buffer.from(`${user}:${token}`).toString("base64")}`;
  await fetch(
    `https://api.bitbucket.org/2.0/repositories/${workspace}/${repoSlug}/commit/${sha}/statuses/build`,
    {
      method:  "POST",
      headers: { Authorization: authHdr, "Content-Type": "application/json" },
      body:    JSON.stringify({
        state,
        key:         "trustledger",
        name:        "TrustLedger AI Governance",
        description: description.slice(0, 140),
        url:         url ?? "https://app.trustledger.dev",
      }),
    },
  );
}

export async function POST(req: NextRequest) {
  // Bitbucket is not a supported integration (TrustLedger supports GitHub): the endpoint is off unless explicitly enabled
  // (ENABLE_BITBUCKET_WEBHOOK=true), so an unconfigured deployment exposes nothing here.
  if (process.env.ENABLE_BITBUCKET_WEBHOOK !== "true") {
    return NextResponse.json({ error: "not_found" }, { status: 404 });
  }
  const rawBody = await readTextLimited(req, MAX_WEBHOOK_BODY_BYTES);
  if (rawBody === null) return NextResponse.json({ error: "payload_too_large" }, { status: 413 });
  const sig     = req.headers.get("x-hub-signature-256") ?? req.headers.get("x-hub-signature");
  const event   = req.headers.get("x-event-key") ?? "";
  const secret  = process.env.BITBUCKET_WEBHOOK_SECRET ?? "";

  if (!verifyBitbucketSignature(rawBody, sig, secret)) {
    return NextResponse.json({ error: "invalid_signature" }, { status: 401 });
  }

  const payload = JSON.parse(rawBody) as Record<string, unknown>;
  const db      = createServiceClient();

  // Only handle PR events
  if (!event.startsWith("pullrequest:")) {
    return NextResponse.json({ ok: true, skipped: true, event });
  }

  const pr        = payload.pullrequest as Record<string, unknown>;
  const repo      = payload.repository as Record<string, unknown>;
  const workspace = (repo?.full_name as string)?.split("/")?.[0] ?? "";
  const repoSlug  = (repo?.full_name as string)?.split("/")?.[1] ?? "";
  const repoFull  = repo?.full_name as string;
  const prId      = pr?.id as number;
  const headSha   = ((pr?.source as Record<string, unknown>)?.commit as Record<string, string>)?.hash ?? "";

  if (!workspace || !repoSlug || !prId || !headSha) {
    return NextResponse.json({ ok: true, skipped: true, reason: "missing_fields" });
  }

  // Rate limit
  const rl = await checkRateLimit(`bb:${repoFull}`, RATE_LIMITS.webhook);
  if (!rl.success) return NextResponse.json({ error: "rate_limit_exceeded" }, { status: 429 });

  // Find org
  const { data: orgRecord } = await db
    .from("organizations")
    .select("id")
    .eq("github_org", workspace)
    .single() as { data: { id: string } | null };
  const orgId  = orgRecord?.id ?? null;
  const apiUrl = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";

  // A workspace no TrustLedger organisation has claimed gets no scan and no status (as on GitHub); it used to fall back
  // to the platform's own BITBUCKET_APP_PASSWORD and scan a stranger's pull request.
  if (!orgId) return NextResponse.json({ ok: true, skipped: true, reason: "workspace_not_linked" });

  const bbToken: string | null = (await getBitbucketToken(orgId))?.token ?? null;

  // Plan limit (scans a month, repositories), as for GitHub pull requests.
  const verdict = await checkScanAllowed(db, orgId, repoFull);
  if (!verdict.allowed) {
    if (bbToken) {
      try { await postBitbucketBuildStatus(bbToken, workspace, repoSlug, headSha, "FAILED", `TrustLedger: ${verdict.title}`); } catch { /* courtesy only */ }
    }
    return NextResponse.json({ ok: true, skipped: true, reason: `plan_limit_${verdict.reason}` });
  }

  if (bbToken && headSha) {
    await postBitbucketBuildStatus(bbToken, workspace, repoSlug, headSha, "INPROGRESS", "TrustLedger: Scanning…");
  }

  try {
    const fetched = bbToken ? await fetchBitbucketFiles(bbToken, workspace, repoSlug, prId, headSha) : null;
    const files = fetched?.files ?? [];
    const wanted = fetched?.wanted ?? 0;
    const coverage = scanCoverage(!!fetched, wanted, files.length);

    if (coverage === "none") {
      await postBitbucketBuildStatus(bbToken!, workspace, repoSlug, headSha, "SUCCESSFUL", "No scannable files");
      return NextResponse.json({ ok: true, files_scanned: 0 });
    }
    if (coverage === "unlisted" || coverage === "unreadable") {
      // A failed status, not a passing one; still a 200 so Bitbucket doesn't count the hook as failing.
      if (bbToken) await postBitbucketBuildStatus(bbToken, workspace, repoSlug, headSha, "FAILED", coverageFailure(coverage, wanted, 0)!);
      return NextResponse.json({ ok: false, reason: bbToken ? "files_unreadable" : "no_token", files_scanned: 0 });
    }

    await ensureTaintEngines();
    const result = runScan({ repo: repoFull, pr_number: prId, commit_sha: headSha, files });

    if (orgId) {
      const { data: repoRec } = await db.from("repositories").upsert(
        { org_id: orgId, repo_full_name: repoFull, default_branch: "main" },
        { onConflict: "org_id,repo_full_name" },
      ).select("id").single() as { data: { id: string } | null };

      const { data: scan } = await db.from("scans").insert({
        id: result.scan_id, org_id: orgId, repo_id: repoRec?.id ?? null,
        repo_full_name: repoFull, pr_number: prId, commit_sha: headSha,
        overall_risk: result.overall_risk, total_ai_percentage: result.total_ai_percentage,
        file_count: result.files.length, triggered_by: "webhook", duration_ms: result.duration_ms,
        ai_tooling: result.ai_tooling,
      }).select("id").single() as { data: { id: string } | null };

      if (scan) {
        // Invalidate cached dashboard stats so this scan shows up immediately
        await Promise.all(DASHBOARD_CACHE_DAYS.map(days => cacheDel(cacheKeys.dashboard(orgId, days))));
        await cacheDel(cacheKeys.dependencies(orgId));

        const contentByPath = new Map(files.map(f => [f.path, f.content]));
        await db.from("scan_files").insert(result.files.map(f => ({
          scan_id: scan.id, org_id: orgId, file_path: f.file_path, language: f.language,
          ai_percentage: f.ai_percentage, risk_score: f.risk_score,
          risk_indicators: f.risk_indicators, content_hash: f.content_hash, line_count: f.line_count,
          content: contentByPath.get(f.file_path) ?? null,
          // Store detailed indicators (with line numbers), mirroring the
          // GitHub scan-worker path -- previously omitted here, so
          // line-numbered findings (e.g. hallucinated-method-call) silently
          // lost their location for Bitbucket-scanned PRs.
          indicators: toStoredIndicators(f.indicators),
          attribution: f.attribution,
        })));
        const highRisk = result.files.filter(f => f.risk_score === "CRITICAL" || f.risk_score === "HIGH");
        if (highRisk.length > 0) {
          await db.from("violations").insert(highRisk.map(f => ({
            org_id: orgId, scan_id: scan.id, file_path: f.file_path, risk_score: f.risk_score,
            sla_deadline: new Date(Date.now() + (f.risk_score === "CRITICAL" ? 24 : 48) * 3600_000).toISOString(),
          })));
          await invalidateViolationsCache(orgId);
        }
      }

      await writeAuditLog(db, {
        org_id: orgId, event_type: "scan_complete", actor_email: "bitbucket-webhook",
        resource_type: "scan", resource_id: result.scan_id,
        payload: { repo: repoFull, pr: prId, overall_risk: result.overall_risk, source: "bitbucket" },
      });

      await fireOrgWebhooks(db, orgId, {
        type: "scan.completed",
        data: { scan_id: result.scan_id, repo: repoFull, overall_risk: result.overall_risk, source: "bitbucket" },
      });
    }

    if (bbToken && headSha) {
      // The org's merge gate, see lib/mergeGate.ts: HIGH files block only while "Block HIGH" is on.
      const gate    = await loadGate(db, orgId);
      const count   = result.files.filter(f => blocksMerge(f.risk_score, gate)).length;
      // Files that weren't read weren't scanned: the status can't pass on them.
      const partial = coverageFailure(coverage, wanted, files.length);
      const blocked = count > 0 || !!partial;
      await postBitbucketBuildStatus(
        bbToken, workspace, repoSlug, headSha,
        blocked ? "FAILED" : "SUCCESSFUL",
        count > 0 ? `${count} file(s) need attestation — ${result.overall_risk}${partial ? `; ${files.length} of ${wanted} files scanned` : ""}`
          : partial ?? `Passed · ${result.files.length} files · ${(result.total_ai_percentage*100).toFixed(0)}% AI`,
        `${apiUrl}/pr/${result.scan_id}`,
      );
    }

    return NextResponse.json({ ok: true, scan_id: result.scan_id, overall_risk: result.overall_risk });
  } catch (err) {
    if (bbToken) await postBitbucketBuildStatus(bbToken, workspace, repoSlug, headSha, "FAILED", "TrustLedger: Error — retry");
    logger.error("Bitbucket webhook failed", { detail: err instanceof Error ? err.message : String(err) });
    reportServerError(err, { code: "bitbucket_webhook_failed" });
    return NextResponse.json({ error: "scan_failed" }, { status: 500 });
  }
}
