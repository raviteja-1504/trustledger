/**
 * Reviewer routing for one scan (lib/reviewerRouting.ts).
 *
 * GET  /api/scans/:id/reviewers  -> for each file that blocks the merge and isn't signed off yet: its CODEOWNERS (default
 *                                   branch) and up to three suggested reviewers, with the reasons.
 * POST /api/scans/:id/reviewers  { github_login, file_path? } -> asks GitHub to request that member's review on the PR.
 *                                   Only an org member's own GitHub login can be requested; written to the audit log.
 */
import { NextRequest, NextResponse } from "next/server";
import { createServiceClient } from "@/lib/supabase";
import { verifyApiKey, requirePermission } from "../../../_middleware";
import { allRows } from "@/lib/allRows";
import { blockingRisks, loadGate } from "@/lib/mergeGate";
import { safeError } from "@/lib/errors";
import { writeAuditLog } from "@/lib/audit";
import { getInstallationToken, requestPullReviewers } from "@/lib/github";
import { ownersFor, parseCodeowners, rankReviewers } from "@/lib/reviewerRouting";
import { loadCodeowners, loadOpenAssigned, loadRepoHistory, loadRoutingMembers } from "@/lib/reviewerRoutingStore";
import { permissionsFor } from "@/lib/permissionResolver";

/** Files routed per request: the riskiest first. */
const MAX_FILES = 50;
const RISK_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2 };

type ScanRow = { id: string; repo_full_name: string; pr_number: number | null; pr_author: string | null; installation_id: number | null };

async function loadScan(db: ReturnType<typeof createServiceClient>, id: string, orgId: string): Promise<ScanRow | null> {
  const { data } = await db.from("scans").select("id, repo_full_name, pr_number, pr_author, installation_id").eq("id", id).eq("org_id", orgId).single();
  return (data as ScanRow | null) ?? null;
}

export async function GET(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const db = createServiceClient();
  try {
    const scan = await loadScan(db, id, auth.org_id);
    if (!scan) return NextResponse.json({ error: "scan_not_found" }, { status: 404 });

    const [{ data: files, error: fErr }, { data: atts, error: aErr }, gate, members, workload, history, codeowners, perms] = await Promise.all([
      allRows((f, t) => db.from("scan_files").select("file_path, risk_score").eq("scan_id", scan.id).eq("org_id", auth.org_id).order("file_path", { ascending: true }).range(f, t)),
      allRows((f, t) => db.from("attestations").select("id, file_path").eq("scan_id", scan.id).eq("org_id", auth.org_id).order("id", { ascending: true }).range(f, t)),
      loadGate(db, auth.org_id, scan.repo_full_name),
      loadRoutingMembers(db, auth.org_id),
      loadOpenAssigned(db, auth.org_id),
      loadRepoHistory(db, auth.org_id, scan.repo_full_name),
      loadCodeowners(scan.installation_id, scan.repo_full_name),
      permissionsFor(auth),
    ]);
    if (fErr || aErr) throw fErr ?? aErr;

    const blocking = new Set<string>(blockingRisks(gate));
    const attested = new Set((atts as Array<{ file_path: string }>).map(a => a.file_path));
    const rules = codeowners ? parseCodeowners(codeowners.text) : [];
    const routed = (files as Array<{ file_path: string; risk_score: string }>)
      .filter(f => blocking.has(f.risk_score) && !attested.has(f.file_path))
      .sort((a, b) => (RISK_ORDER[a.risk_score] ?? 9) - (RISK_ORDER[b.risk_score] ?? 9) || a.file_path.localeCompare(b.file_path));

    return NextResponse.json({
      codeowners: codeowners === undefined ? { status: "unreadable" } : codeowners === null ? { status: "none" } : { status: "found", path: codeowners.path },
      can_request: !!scan.pr_number && !!scan.installation_id && perms.can_resolve_violations,
      total_files: routed.length,
      files: routed.slice(0, MAX_FILES).map(f => {
        const owners = ownersFor(f.file_path, rules);
        const { suggestions, teams } = rankReviewers({ path: f.file_path, risk: f.risk_score, owners, members, history, workload, author: scan.pr_author });
        return { file_path: f.file_path, risk: f.risk_score, owners, teams, suggestions };
      }),
    });
  } catch (err) {
    return safeError(err, { code: "reviewers_failed", message: "We couldn't work out reviewers for this scan. Please try again." });
  }
}

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const auth = await verifyApiKey(req);
  if (auth.error) return NextResponse.json({ error: auth.error }, { status: 401 });
  const permErr = await requirePermission(auth, "can_resolve_violations");
  if (permErr) return NextResponse.json({ error: permErr }, { status: 403 });

  let body: { github_login?: unknown; file_path?: unknown; reasons?: unknown };
  try { body = await req.json(); } catch { return NextResponse.json({ error: "invalid_json" }, { status: 400 }); }
  const login = typeof body.github_login === "string" ? body.github_login.trim().replace(/^@/, "") : "";
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(login)) return NextResponse.json({ error: "invalid_github_login" }, { status: 400 });
  const filePath = typeof body.file_path === "string" ? body.file_path.slice(0, 500) : null;
  const reasons = Array.isArray(body.reasons) ? body.reasons.filter((r): r is string => typeof r === "string").slice(0, 6).map(r => r.slice(0, 120)) : [];

  const db = createServiceClient();
  try {
    const scan = await loadScan(db, id, auth.org_id);
    if (!scan) return NextResponse.json({ error: "scan_not_found" }, { status: 404 });
    if (!scan.pr_number || !scan.installation_id) return NextResponse.json({ error: "not_a_github_pr" }, { status: 409 });
    // Only a member of this org can be requested: the endpoint must not become a way to ping arbitrary GitHub users.
    const members = await loadRoutingMembers(db, auth.org_id);
    const member = members.find(m => (m.github_login ?? "").toLowerCase() === login.toLowerCase());
    if (!member) return NextResponse.json({ error: "not_an_org_member" }, { status: 404 });

    const { token } = await getInstallationToken(scan.installation_id);
    const [owner, repo] = scan.repo_full_name.split("/");
    const status = await requestPullReviewers(token, owner, repo, scan.pr_number, [member.github_login as string]);
    if (status !== 201 && status !== 200) {
      return NextResponse.json({ error: status === 422 ? "github_rejected" : "github_unavailable" }, { status: status === 422 ? 422 : 502 });
    }
    await writeAuditLog(db, {
      org_id: auth.org_id, event_type: "reviewer_requested",
      actor_id: auth.user_id ?? null, actor_email: auth.actor_email ?? null,
      resource_type: "scan", resource_id: scan.id,
      payload: { repo: scan.repo_full_name, pr_number: scan.pr_number, reviewer: member.github_login, reviewer_email: member.email, file_path: filePath, reasons },
    });
    return NextResponse.json({ ok: true, requested: member.github_login });
  } catch (err) {
    return safeError(err, { code: "reviewer_request_failed", message: "We couldn't request the review on GitHub. Please try again." });
  }
}
