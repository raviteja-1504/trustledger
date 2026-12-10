/**
 * Server-side reads of finding triage decisions (see findingLifecycle.ts and the finding_triage migration).
 * Best-effort by design: any error -- including the table not existing before the migration is applied --
 * reads as "no decisions", so scanning and gating behave exactly as they did before triage existed.
 */
import type { createServiceClient } from "./supabase";
import type { TriageDecision, TriageStatus } from "./findingLifecycle";
import type { StoredResolution } from "./api/apiResolution";

type Db = ReturnType<typeof createServiceClient>;

export async function loadTriage(db: Db, orgId: string, repoFullName: string): Promise<Map<string, TriageDecision>> {
  const out = new Map<string, TriageDecision>();
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const { data, error } = await (db.from("finding_triage" as any) as any)
      .select("fingerprint, status, reason, expires_at, set_by_email, set_at")
      .eq("org_id", orgId)
      .eq("repo_full_name", repoFullName);
    if (error || !Array.isArray(data)) return out;
    for (const r of data as Array<{ fingerprint: string; status: TriageStatus; reason: string | null; expires_at: string | null; set_by_email: string | null; set_at: string }>) {
      out.set(r.fingerprint, { status: r.status, reason: r.reason, expires_at: r.expires_at, set_by_email: r.set_by_email, set_at: r.set_at });
    }
  } catch { /* best-effort */ }
  return out;
}

/** Every triage decision of an org, keyed "repo::fingerprint" (paged past the row cap). Best-effort like loadTriage. */
export async function loadOrgTriage(db: Db, orgId: string): Promise<Map<string, TriageDecision>> {
  const out = new Map<string, TriageDecision>();
  try {
    for (let from = 0; from < 20_000; from += 1000) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const { data, error } = await (db.from("finding_triage" as any) as any)
        .select("repo_full_name, fingerprint, status, reason, expires_at, set_by_email, set_at")
        .eq("org_id", orgId)
        .order("fingerprint", { ascending: true })
        .range(from, from + 999);
      if (error || !Array.isArray(data)) return out;
      for (const r of data as Array<{ repo_full_name: string; fingerprint: string; status: TriageStatus; reason: string | null; expires_at: string | null; set_by_email: string | null; set_at: string }>) {
        out.set(`${r.repo_full_name}::${r.fingerprint}`, { status: r.status, reason: r.reason, expires_at: r.expires_at, set_by_email: r.set_by_email, set_at: r.set_at });
      }
      if (data.length < 1000) break;
    }
  } catch { /* best-effort */ }
  return out;
}

/**
 * Every API-security resolution of an org (see lib/api/apiResolution.ts), across its repositories: one query, kept
 * out of the report's cache because a resolution is a decision, not a scan. Best-effort like loadTriage.
 */
export async function loadApiResolutions(db: Db, orgId: string, ruleIds: readonly string[]): Promise<StoredResolution[]> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const { data, error } = await (db.from("finding_triage" as any) as any)
      .select("repo_full_name, fingerprint, rule_id, status, reason, expires_at, set_by_email, set_at")
      .eq("org_id", orgId)
      .in("rule_id", [...ruleIds]);
    if (error || !Array.isArray(data)) return [];
    return (data as Array<{ repo_full_name: string; fingerprint: string; rule_id: string; status: TriageStatus; reason: string | null; expires_at: string | null; set_by_email: string | null; set_at: string }>)
      .map(r => ({ repo: r.repo_full_name, fingerprint: r.fingerprint, rule_id: r.rule_id, status: r.status, reason: r.reason, expires_at: r.expires_at, set_by_email: r.set_by_email, set_at: r.set_at }));
  } catch { return []; }
}
