/**
 * Saving a GitLab / Bitbucket merge-request scan with the same rules as a GitHub one (api/scan-worker/route.ts):
 *   - findings under an active triage decision (accepted risk / false positive) don't raise a violation;
 *   - MEDIUM files are violations while the org's gate blocks them (block_on_medium);
 *   - a file still waiting for review from an earlier scan of the same MR keeps its SLA deadline;
 *   - secrets are recorded, the "merge blocked" policy alert and the auto-incidents are brought up to date;
 *   - the status posted back counts only open blocking violations, so a suppressed finding doesn't fail the MR.
 * These receivers used to insert every HIGH/CRITICAL file as a violation with a fresh deadline and nothing else.
 */
import { calculateRisk } from "./scanner";
import { toStoredIndicators } from "./indicatorStorage";
import { loadTriage } from "./findingTriageStore";
import { unsuppressed, type TriageDecision } from "./findingLifecycle";
import { countOpenBlocking, loadGate } from "./mergeGate";
import { openSlaDeadlines } from "./slaCarryover";
import { ensurePolicyAlerts } from "./policyAlerts";
import { syncAutoIncidents } from "./autoIncidents";
import { writeAuditLog } from "./audit";
import { fireOrgWebhooks } from "./outboundWebhook";
import { cacheDel, cacheKeys, invalidateSecretsCache, invalidateViolationsCache } from "./cache";
import { insertInChunks, type Inserter } from "./chunkedInsert";
import { logger } from "./logger";
import type { runScan } from "./scanner";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Db = any;
type ScanResult = ReturnType<typeof runScan>;

const DASHBOARD_CACHE_DAYS = [7, 30, 90];

export interface ProviderScanInput {
  orgId: string;
  source: "gitlab" | "bitbucket";
  repo: string;
  prNumber: number;
  headSha: string;
  branch?: string | null;
  prAuthor?: string | null;
  files: Array<{ path: string; content: string }>;
  result: ScanResult;
}

/** Saves the scan and its consequences; returns the scan id and how many of its open violations block the merge. */
export async function persistProviderScan(db: Db, s: ProviderScanInput): Promise<{ scanId: string | null; blocking: number }> {
  const { orgId, result } = s;
  const triage: Map<string, TriageDecision> = await loadTriage(db, orgId, s.repo).catch(() => new Map());
  const gate = await loadGate(db, orgId, s.repo);

  const { data: repoRec } = await db.from("repositories")
    .upsert({ org_id: orgId, repo_full_name: s.repo, default_branch: "main" }, { onConflict: "org_id,repo_full_name" })
    .select("id").single() as { data: { id: string } | null };

  const { data: scan } = await db.from("scans").insert({
    id: result.scan_id, org_id: orgId, repo_id: repoRec?.id ?? null, repo_full_name: s.repo,
    pr_number: s.prNumber, commit_sha: s.headSha, branch: s.branch ?? null, pr_author: s.prAuthor ?? null,
    overall_risk: result.overall_risk, total_ai_percentage: result.total_ai_percentage, file_count: result.files.length,
    triggered_by: "webhook", duration_ms: result.duration_ms, evidence_breakdown: result.evidence_breakdown, ai_tooling: result.ai_tooling,
  }).select("id").single() as { data: { id: string } | null };
  if (!scan) return { scanId: null, blocking: 0 };

  await Promise.all(DASHBOARD_CACHE_DAYS.map(days => cacheDel(cacheKeys.dashboard(orgId, days))));
  await cacheDel(cacheKeys.dependencies(orgId));

  if (result.files.length > 0) {
    const contentByPath = new Map(s.files.map(f => [f.path, f.content]));
    const errs = await insertInChunks(db as Inserter, "scan_files", result.files.map(f => ({
      scan_id: scan.id, org_id: orgId, file_path: f.file_path, language: f.language,
      ai_percentage: f.ai_percentage, risk_score: f.risk_score, risk_indicators: f.risk_indicators,
      content_hash: f.content_hash, line_count: f.line_count, content: contentByPath.get(f.file_path) ?? null,
      indicators: toStoredIndicators(f.indicators), attribution: f.attribution,
    })), { size: r => (r.content?.length ?? 0) + 2048 });
    if (errs.length) logger.error("scan_files insert failed", { scan_id: scan.id, source: s.source, detail: errs[0] });
  }

  const secretRows = result.files.flatMap(f => f.indicators.filter(i => i.id === "hardcoded-secret").map(i => ({
    org_id: orgId, scan_id: scan.id, file_path: f.file_path, secret_type: "detected",
    severity: i.severity === "critical" ? "CRITICAL" : i.severity === "high" ? "HIGH" : "MEDIUM",
    label: i.label, masked_value: "detected", line_number: i.line ?? null,
  })));
  if (secretRows.length > 0) {
    const { error } = await db.from("secret_findings").insert(secretRows.map(r => ({ ...r, org_id: orgId })));
    if (error) logger.error("secret_findings insert failed", { source: s.source, detail: error.message });
    else await invalidateSecretsCache(orgId);
  }

  const blockMedium = gate.block_on_medium === true;
  const violationFiles = result.files.filter(f => {
    const risk = triage.size ? calculateRisk(unsuppressed(f.indicators, triage), f.ai_percentage) : f.risk_score;
    return risk === "CRITICAL" || risk === "HIGH" || (blockMedium && risk === "MEDIUM");
  });
  if (violationFiles.length > 0) {
    const slaH = result.overall_risk === "CRITICAL" ? 24 : 48;
    const defaultDeadline = new Date(Date.now() + slaH * 3600_000).toISOString();
    const open = await openSlaDeadlines(db, orgId, s.repo, s.prNumber, scan.id, violationFiles.map(f => f.file_path));
    const { error } = await db.from("violations").insert(violationFiles.map(f => ({
      org_id: orgId, scan_id: scan.id, file_path: f.file_path, risk_score: f.risk_score, status: "open",
      sla_deadline: open.get(f.file_path) ?? defaultDeadline,
    })));
    if (error) logger.error("violations insert failed", { scan_id: scan.id, source: s.source, detail: error.message });
    await invalidateViolationsCache(orgId);
    await ensurePolicyAlerts(db, orgId, { scanIds: [scan.id] });
  }
  await syncAutoIncidents(db, orgId);

  await writeAuditLog(db, {
    org_id: orgId, event_type: "scan_complete", actor_email: `${s.source}-webhook`,
    resource_type: "scan", resource_id: scan.id,
    payload: { repo: s.repo, pr_number: s.prNumber, overall_risk: result.overall_risk, source: s.source },
  });
  await fireOrgWebhooks(db, orgId, { type: "scan.completed", data: { scan_id: scan.id, repo: s.repo, overall_risk: result.overall_risk, source: s.source } });

  return { scanId: scan.id, blocking: await countOpenBlocking(db, scan.id, gate, orgId) };
}
