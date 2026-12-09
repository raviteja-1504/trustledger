import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission } from "../_middleware";
import { getInstallationToken, updateCheckRun } from "@/lib/github";
import { safeError } from "@/lib/errors";
import { logger } from "@/lib/logger";
import { blockingRisks, loadGate } from "@/lib/mergeGate";

/**
 * POST /api/sync-check-run
 *
 * Manually syncs the GitHub Check Run status for a scan.
 * Useful when the scan-worker timed out and left the check run in "in_progress".
 *
 * Body options:
 *   { scan_id: string }                          — look up by scan ID
 *   { repo_full_name: string, pr_number: number } — look up by repo + PR (latest scan)
 *
 * Optional flags:
 *   force: true          — update to "success" even if files are unattested
 *   force_neutral: true  — mark the check run "neutral" (scan failed, no result)
 */
export async function POST(req: NextRequest) {
  const auth = await verifyApiKey(req);
  const { org_id, error } = auth;
  if (error) return NextResponse.json({ error }, { status: 401 });

  let body: {
    scan_id?: string;
    repo_full_name?: string;
    pr_number?: number;
    force?: boolean;
    force_neutral?: boolean;
  };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid_json" }, { status: 400 });
  }

  // A plain sync only re-derives the check from attestations. Forcing it to "neutral" lifts the merge block
  // without anyone attesting, so it is a triage decision.
  if (body.force_neutral) {
    const permErr = await requirePermission(auth, "can_resolve_violations");
    if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });
  }

  if (!body.scan_id && !(body.repo_full_name && body.pr_number)) {
    return NextResponse.json(
      { error: "provide scan_id or repo_full_name + pr_number" },
      { status: 400 },
    );
  }

  const db = createServiceClient();

  // ── Resolve the scan row ──────────────────────────────────────────────────
  let scan: { id: string; repo_full_name: string; check_run_id: number | null; installation_id: number | null } | null = null;

  if (body.scan_id) {
    const { data } = await db
      .from("scans")
      .select("id, repo_full_name, check_run_id, installation_id")
      .eq("id", body.scan_id)
      .eq("org_id", org_id)
      .single();
    scan = data;
  } else {
    // Latest scan for this repo + PR
    const { data } = await db
      .from("scans")
      .select("id, repo_full_name, check_run_id, installation_id")
      .eq("org_id", org_id)
      .eq("repo_full_name", body.repo_full_name!)
      .eq("pr_number", body.pr_number!)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    scan = data;
  }

  // ── No scan in DB — worker may have crashed before persisting anything.
  // Try to recover the check_run_id from the webhook_deliveries table
  // (we store it there since we can't guarantee the scan row exists).
  if (!scan && body.repo_full_name && body.pr_number) {
    const { data: delivery } = await db
      .from("webhook_deliveries")
      .select("payload, org_id")
      .eq("org_id", org_id)
      .eq("repo_full_name", body.repo_full_name)
      .order("created_at", { ascending: false })
      .limit(5)
      .maybeSingle();

    const deliveryPayload = delivery?.payload as Record<string, unknown> | null;
    const recoveredRunId  = deliveryPayload?.tl_check_run_id ? Number(deliveryPayload.tl_check_run_id) : null;
    const recoveredInstId = (deliveryPayload?.installation as Record<string, unknown> | null)?.id
      ? Number((deliveryPayload!.installation as Record<string, unknown>).id) : null;

    if (recoveredRunId && recoveredInstId) {
      try {
        const { token } = await getInstallationToken(recoveredInstId);
        const [owner, repoName] = body.repo_full_name.split("/");
        await updateCheckRun(token, owner, repoName, String(recoveredRunId), {
          name:       "TrustLedger AI Governance",
          status:     "completed",
          conclusion: "neutral",
          output: {
            title:   "Scan incomplete",
            summary: "TrustLedger encountered an error and could not complete the scan. Push a new commit to re-trigger.",
          },
        });
        return NextResponse.json({
          synced:    true,
          conclusion: "neutral",
          recovered: true,
          message:   "Recovered check run from webhook_deliveries — scan was never persisted.",
        });
      } catch (e) {
        return safeError(e, { code: "github_update_failed", message: "We couldn't update the GitHub check for this PR. Please try again.", status: 502 });
      }
    }

    return NextResponse.json({
      error:  "scan_not_found",
      detail: `No scan or webhook delivery found for ${body.repo_full_name} PR #${body.pr_number}. Push a new commit to re-trigger.`,
    }, { status: 404 });
  }

  if (!scan) {
    return NextResponse.json({ error: "scan_not_found" }, { status: 404 });
  }

  if (!scan.check_run_id || !scan.installation_id) {
    return NextResponse.json({
      synced:  false,
      reason:  "no_check_run",
      message: "This scan has no associated GitHub Check Run.",
    });
  }

  // ── force_neutral: mark stuck check run as neutral (scan failed) ──────────
  if (body.force_neutral) {
    try {
      const { token } = await getInstallationToken(scan.installation_id);
      const [owner, repoName] = scan.repo_full_name.split("/");
      await updateCheckRun(token, owner, repoName, scan.check_run_id, {
        name:       "TrustLedger AI Governance",
        status:     "completed",
        conclusion: "neutral",
        output: {
          title:   "Scan incomplete",
          summary: "TrustLedger encountered an error and could not complete the scan. Push a new commit to re-trigger.",
        },
      });
      return NextResponse.json({ synced: true, conclusion: "neutral", scan_id: scan.id });
    } catch (e) {
      return safeError(e, { code: "github_update_failed", message: "We couldn't update the GitHub check for this PR. Please try again.", status: 502 });
    }
  }

  // ── Count the files the org's merge gate blocks on, and their attestations ──
  // (CRITICAL, and HIGH unless "Block HIGH" is off -- lib/mergeGate.ts). Other HIGH files still need review;
  // they just don't hold the check.
  const risks = blockingRisks(await loadGate(db, org_id, scan.repo_full_name));
  const { count: totalBlocking } = risks.length === 0 ? { count: 0 } : await db
    .from("scan_files")
    .select("id", { count: "exact", head: true })
    .eq("org_id", org_id)
    .eq("scan_id", scan.id)
    .in("risk_score", risks);

  const { count: attestedCount } = risks.length === 0 ? { count: 0 } : await db
    .from("attestations")
    .select("id", { count: "exact", head: true })
    .eq("org_id", org_id)
    .eq("scan_id", scan.id)
    .in("risk_score", risks);

  const total    = totalBlocking ?? 0;
  const attested = attestedCount ?? 0;

  if (total > 0 && attested < total && !body.force) {
    return NextResponse.json({
      synced:   false,
      reason:   "files_pending",
      message:  `${total - attested} of ${total} ${risks.join("/")} files still need attestation. Pass force:true to override.`,
      attested,
      total,
      scan_id:  scan.id,
    });
  }

  // ── All files attested (or forced) — update check run to success ──────────
  try {
    const { token } = await getInstallationToken(scan.installation_id);
    const [owner, repoName] = scan.repo_full_name.split("/");
    const conclusion = (total > 0 && attested >= total) ? "success" : "neutral";
    await updateCheckRun(token, owner, repoName, scan.check_run_id, {
      name:       "TrustLedger AI Governance",
      status:     "completed",
      conclusion,
      output: {
        title:   conclusion === "success"
          ? "TrustLedger: All required files attested"
          : "TrustLedger: No files block this merge",
        summary: conclusion === "success"
          ? `All ${risks.join(" and ")} risk files in this PR have been reviewed and attested.`
          : `No ${risks.length ? risks.join(" or ") : "blocking"} risk files in this PR under this organization's merge policy.`,
      },
    });

    // Resolve this scan's open blocking violations -- only those: a HIGH file the gate doesn't block on was
    // never signed off, so it stays open to review.
    if (risks.length > 0) {
      await db
        .from("violations")
        .update({ status: "resolved", resolved_at: new Date().toISOString() })
        .eq("scan_id", scan.id)
        .neq("status", "resolved")
        .in("risk_score", risks);
    }

    // Clear any previously-recorded sync failure now that this manual
    // retry succeeded — see attestation.ts's syncCheckRunToSuccess for
    // where this gets set. Isolated in its own try/catch: this is a
    // best-effort diagnostic write, and must never turn an otherwise-
    // successful manual sync into a reported failure.
    try {
      await db.from("scans").update({ check_run_sync_error: null }).eq("id", scan.id);
    } catch (err) {
      logger.warn("Failed to clear check_run_sync_error (non-fatal)", { detail: err instanceof Error ? err.message : String(err) });
    }

    return NextResponse.json({
      synced:     true,
      conclusion,
      scan_id:    scan.id,
      message:    "GitHub Check Run updated.",
      attested,
      total,
    });
  } catch (e) {
    return safeError(e, { code: "github_update_failed", message: "We couldn't update the GitHub check for this PR. Please try again.", status: 502 });
  }
}
