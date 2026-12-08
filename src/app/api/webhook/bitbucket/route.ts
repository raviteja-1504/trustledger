/**
 * Bitbucket Webhook Receiver
 * Handles: pullrequest:created, pullrequest:updated
 *
 * Setup: an admin connects the Bitbucket workspace in Settings → Integrations with the org's own username and app
 * password; TrustLedger shows a webhook secret for that connection. In Bitbucket: Repository settings → Webhooks →
 *   URL: https://<your TrustLedger>/api/webhook/bitbucket · Secret: that secret · Triggers: Pull request created, updated
 *
 * Auth: X-Hub-Signature (HMAC-SHA256 of the body) with the secret of an organisation that connected the event's
 * workspace (lib/repoHostIntegrations.ts). There is no platform-wide secret or app password: one shared secret let
 * anyone who had it post events "from" another customer's workspace.
 *
 * The scan runs in this request (no queue); at most CAPS.providerFilesRead files are read, the rest are reported as
 * unscanned. Saving follows GitHub's rules (lib/providerScanPersist.ts).
 */

import { readTextLimited } from "@/lib/readBody";
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";
import { checkRateLimit, RATE_LIMITS } from "@/lib/rateLimit";
import { isScannablePath } from "@/lib/scannableFiles";
import crypto from "crypto";
import { logger } from "@/lib/logger";
import { checkScanAllowed } from "@/lib/planGate";
import { reportServerError } from "@/lib/serverErrors";
import { coverageFailure, scanCoverage } from "@/lib/scanCoverage";
import { CAPS } from "@/lib/limits";
import { repoHostEnabled, resolveWebhookOrg } from "@/lib/repoHostIntegrations";
import { persistProviderScan } from "@/lib/providerScanPersist";

const MAX_WEBHOOK_BODY_BYTES = 10 * 1024 * 1024;
const MAX_FILES_READ = CAPS.providerFilesRead.value;
const BBAPI = "https://api.bitbucket.org/2.0";

function signatureMatches(rawBody: string, signature: string, secret: string): boolean {
  if (!signature || !secret) return false;
  const expected = `sha256=${crypto.createHmac("sha256", secret).update(rawBody).digest("hex")}`;
  try { return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected)); } catch { return false; }
}

const basicAuth = (username: string, password: string) => `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;

async function fetchBitbucketFiles(
  auth: string,
  workspace: string,
  repoSlug: string,
  prId: number,
  headSha: string,
): Promise<{ files: Array<{ path: string; content: string }>; wanted: number } | null> {
  const headers = { Authorization: auth };
  const diffRes = await fetch(`${BBAPI}/repositories/${workspace}/${repoSlug}/pullrequests/${prId}/diffstat`, { headers });
  // null: the list itself couldn't be read -- not the same as a PR with nothing to scan
  if (!diffRes.ok) return null;
  const diff = await diffRes.json() as { values?: Array<{ new: { path: string }; status: string }> };

  const scannable = (diff.values ?? [])
    .filter(f => f.status !== "removed" && isScannablePath(f.new?.path ?? ""))
    .map(f => f.new.path);
  // At most MAX_FILES_READ are read here; `wanted` counts them all, so the rest show up as unscanned.
  const paths = scannable.slice(0, MAX_FILES_READ);
  if (paths.length === 0) return { files: [], wanted: 0 };

  const files = await Promise.all(
    paths.map(async p => {
      try {
        const res = await fetch(`${BBAPI}/repositories/${workspace}/${repoSlug}/src/${headSha}/${encodeURIComponent(p)}`, { headers });
        if (!res.ok) return null;
        return { path: p, content: await res.text() };
      } catch { return null; }
    }),
  );
  return { files: files.filter(Boolean) as Array<{ path: string; content: string }>, wanted: scannable.length };
}

async function postBitbucketBuildStatus(
  auth: string,
  workspace: string,
  repoSlug: string,
  sha: string,
  state: "INPROGRESS" | "SUCCESSFUL" | "FAILED",
  description: string,
  url?: string,
) {
  await fetch(`${BBAPI}/repositories/${workspace}/${repoSlug}/commit/${sha}/statuses/build`, {
    method:  "POST",
    headers: { Authorization: auth, "Content-Type": "application/json" },
    body:    JSON.stringify({ state, key: "trustledger", name: "TrustLedger AI Governance", description: description.slice(0, 140), url: url ?? "https://app.trustledger.dev" }),
  });
}

export async function POST(req: NextRequest) {
  // Off unless explicitly enabled (ENABLE_BITBUCKET_WEBHOOK=true), so an unconfigured deployment exposes nothing here.
  if (!repoHostEnabled("bitbucket")) return NextResponse.json({ error: "not_found" }, { status: 404 });

  const rawBody = await readTextLimited(req, MAX_WEBHOOK_BODY_BYTES);
  if (rawBody === null) return NextResponse.json({ error: "payload_too_large" }, { status: 413 });
  const sig   = req.headers.get("x-hub-signature-256") ?? req.headers.get("x-hub-signature") ?? "";
  const event = req.headers.get("x-event-key") ?? "";

  let payload: Record<string, unknown>;
  try { payload = JSON.parse(rawBody) as Record<string, unknown>; } catch { return NextResponse.json({ error: "invalid_signature" }, { status: 401 }); }

  const repo      = (payload.repository ?? {}) as Record<string, unknown>;
  const repoFull  = typeof repo.full_name === "string" ? repo.full_name : "";
  const [workspace = "", repoSlug = ""] = repoFull.split("/");

  // ── 1. Whose event is it? Only an org that connected this workspace, and only with that org's own secret. ─────────
  const db  = createServiceClient();
  const org = sig ? await resolveWebhookOrg(db, "bitbucket", workspace, s => signatureMatches(rawBody, sig, s)) : null;
  if (!org) return NextResponse.json({ error: "invalid_signature" }, { status: 401 });

  if (!event.startsWith("pullrequest:")) return NextResponse.json({ ok: true, skipped: true, event });

  const pr       = (payload.pullrequest ?? {}) as Record<string, unknown>;
  const prId     = pr.id as number;
  const headSha  = ((pr.source as Record<string, unknown> | undefined)?.commit as Record<string, string> | undefined)?.hash ?? "";
  const prAuthor = ((pr.author ?? {}) as Record<string, unknown>).nickname as string | undefined;
  const branch   = ((pr.source as Record<string, unknown> | undefined)?.branch as Record<string, string> | undefined)?.name ?? null;
  if (!workspace || !repoSlug || !prId || !headSha) return NextResponse.json({ ok: true, skipped: true, reason: "missing_fields" });

  const rl = await checkRateLimit(`bb:${repoFull}`, RATE_LIMITS.webhook);
  if (!rl.success) return NextResponse.json({ error: "rate_limit_exceeded" }, { status: 429 });

  const { orgId } = org;
  const auth   = basicAuth(org.username, org.token);
  const apiUrl = process.env.NEXT_PUBLIC_APP_URL ?? "https://app.trustledger.dev";

  // Plan limit (scans a month, repositories), as for GitHub pull requests.
  const verdict = await checkScanAllowed(db, orgId, repoFull);
  if (!verdict.allowed) {
    try { await postBitbucketBuildStatus(auth, workspace, repoSlug, headSha, "FAILED", `TrustLedger: ${verdict.title}`); } catch { /* courtesy only */ }
    return NextResponse.json({ ok: true, skipped: true, reason: `plan_limit_${verdict.reason}` });
  }

  await postBitbucketBuildStatus(auth, workspace, repoSlug, headSha, "INPROGRESS", "TrustLedger: Scanning…").catch(() => {});

  try {
    const fetched  = await fetchBitbucketFiles(auth, workspace, repoSlug, prId, headSha);
    const files    = fetched?.files ?? [];
    const wanted   = fetched?.wanted ?? 0;
    const coverage = scanCoverage(!!fetched, wanted, files.length);

    if (coverage === "none") {
      await postBitbucketBuildStatus(auth, workspace, repoSlug, headSha, "SUCCESSFUL", "No scannable files");
      return NextResponse.json({ ok: true, files_scanned: 0 });
    }
    if (coverage === "unlisted" || coverage === "unreadable") {
      // A failed status, not a passing one; still a 200 so Bitbucket doesn't count the hook as failing.
      await postBitbucketBuildStatus(auth, workspace, repoSlug, headSha, "FAILED", coverageFailure(coverage, wanted, 0)!);
      return NextResponse.json({ ok: false, reason: "files_unreadable", files_scanned: 0 });
    }

    await ensureTaintEngines();
    const result = runScan({ repo: repoFull, pr_number: prId, commit_sha: headSha, branch: branch ?? undefined, files });
    const saved  = await persistProviderScan(db, {
      orgId, source: "bitbucket", repo: repoFull, prNumber: prId, headSha, branch, prAuthor: prAuthor ?? null, files, result,
    });

    // Files that weren't read weren't scanned: the status can't pass on them.
    const partial = coverageFailure(coverage, wanted, files.length);
    const blocked = saved.blocking > 0 || !!partial;
    await postBitbucketBuildStatus(
      auth, workspace, repoSlug, headSha,
      blocked ? "FAILED" : "SUCCESSFUL",
      saved.blocking > 0 ? `${saved.blocking} file(s) need attestation — ${result.overall_risk}${partial ? `; ${files.length} of ${wanted} files scanned` : ""}`
        : partial ?? `Passed · ${result.files.length} files · ${(result.total_ai_percentage * 100).toFixed(0)}% AI evidence`,
      `${apiUrl}/pr/${result.scan_id}`,
    );

    return NextResponse.json({ ok: true, scan_id: result.scan_id, overall_risk: result.overall_risk });
  } catch (err) {
    await postBitbucketBuildStatus(auth, workspace, repoSlug, headSha, "FAILED", "TrustLedger: Error — retry").catch(() => {});
    logger.error("Bitbucket webhook failed", { detail: err instanceof Error ? err.message : String(err) });
    reportServerError(err, { code: "bitbucket_webhook_failed" });
    return NextResponse.json({ error: "scan_failed" }, { status: 500 });
  }
}
