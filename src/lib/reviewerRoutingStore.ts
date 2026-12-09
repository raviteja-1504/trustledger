/**
 * Database and GitHub reads for reviewer routing (reviewerRouting.ts holds the logic). Server-only.
 */
import type { createServiceClient } from "./supabase";
import { allRows } from "./allRows";
import { memberPermissions, type PermissionKey } from "./permissions";
import { cacheGet, cacheSet } from "./cache";
import { fetchRepoFile, getInstallationToken } from "./github";
import { CODEOWNERS_PATHS, type ReviewHistoryItem, type RoutingMember, type WorkloadItem } from "./reviewerRouting";

type Db = ReturnType<typeof createServiceClient>;

/** Sign-off history used for "has reviewed this before": the last 180 days. */
export const HISTORY_DAYS = 180;
const CODEOWNERS_MAX_BYTES = 256 * 1024;
const CODEOWNERS_TTL_S = 600;

/** Every member with what they may attest (custom roles applied, as in the team route). */
export async function loadRoutingMembers(db: Db, orgId: string): Promise<RoutingMember[]> {
  type Row = { email: string; name: string | null; role: string; github_login: string | null; custom_role_id?: string | null };
  let { data, error } = await db.from("org_members").select("email, name, role, github_login, custom_role_id").eq("org_id", orgId) as { data: Row[] | null; error: unknown };
  // Before the custom-roles migration the column doesn't exist.
  if (error) ({ data, error } = await db.from("org_members").select("email, name, role, github_login").eq("org_id", orgId) as { data: Row[] | null; error: unknown });
  if (error) throw error;
  const roleIds = [...new Set((data ?? []).map(m => m.custom_role_id).filter((x): x is string => !!x))];
  const { data: roles } = roleIds.length
    ? await db.from("custom_roles").select("*").eq("org_id", orgId).in("id", roleIds) as { data: Array<{ id: string } & Partial<Record<PermissionKey, unknown>>> | null }
    : { data: [] };
  const roleById = new Map((roles ?? []).map(r => [r.id, r]));
  return (data ?? []).map(m => {
    const p = memberPermissions(m.role, m.custom_role_id, m.custom_role_id ? roleById.get(m.custom_role_id) : null);
    return { email: m.email, name: m.name, github_login: m.github_login, can_attest: { critical: p.can_attest_critical, high: p.can_attest_high, medium: p.can_attest_medium } };
  });
}

/** Open review work assigned to someone: open / in-review violations with an assignee. */
export async function loadOpenAssigned(db: Db, orgId: string): Promise<WorkloadItem[]> {
  const { data, error } = await allRows((f, t) => db.from("violations")
    .select("id, assigned_email, risk_score, created_at, sla_deadline")
    .eq("org_id", orgId).in("status", ["open", "in_review"]).not("assigned_email", "is", null)
    .order("id", { ascending: true }).range(f, t));
  if (error) throw error;
  return (data as Array<{ assigned_email: string; risk_score: string | null; created_at: string; sla_deadline: string | null }>)
    .map(v => ({ assigned_email: v.assigned_email, risk_score: v.risk_score ?? "", created_at: v.created_at, sla_deadline: v.sla_deadline ?? null }));
}

/** Who signed off which files of this repository in the last HISTORY_DAYS. */
export async function loadRepoHistory(db: Db, orgId: string, repo: string, now = Date.now()): Promise<ReviewHistoryItem[]> {
  const since = new Date(now - HISTORY_DAYS * 86_400_000).toISOString();
  const { data: scans, error: sErr } = await allRows((f, t) => db.from("scans").select("id")
    .eq("org_id", orgId).eq("repo_full_name", repo).gte("created_at", since).order("id", { ascending: true }).range(f, t));
  if (sErr) throw sErr;
  const ids = new Set((scans as Array<{ id: string }>).map(s => s.id));
  if (ids.size === 0) return [];
  const { data: atts, error: aErr } = await allRows((f, t) => db.from("attestations").select("id, reviewer_email, file_path, scan_id")
    .eq("org_id", orgId).gte("created_at", since).order("id", { ascending: true }).range(f, t));
  if (aErr) throw aErr;
  return (atts as Array<{ reviewer_email: string | null; file_path: string; scan_id: string }>)
    .filter(a => a.reviewer_email && ids.has(a.scan_id))
    .map(a => ({ reviewer_email: a.reviewer_email as string, file_path: a.file_path }));
}

/** Sign-offs by anyone in the org since `sinceIso` (for "signed off in 30 days"). */
export async function loadRecentSignoffs(db: Db, orgId: string, sinceIso: string): Promise<Array<{ reviewer_email: string; created_at: string }>> {
  const { data, error } = await allRows((f, t) => db.from("attestations").select("id, reviewer_email, created_at")
    .eq("org_id", orgId).gte("created_at", sinceIso).order("id", { ascending: true }).range(f, t));
  if (error) throw error;
  return (data as Array<{ reviewer_email: string | null; created_at: string }>)
    .filter(a => a.reviewer_email).map(a => ({ reviewer_email: a.reviewer_email as string, created_at: a.created_at }));
}

export interface CodeownersFile { path: string; text: string }

/**
 * The repository's CODEOWNERS on its default branch, read without a ref so GitHub picks the real default branch
 * (repositories.default_branch isn't reliable). A PR can't change its own routing.
 * null: none found; undefined: couldn't be read (no installation, GitHub error). Cached for 10 minutes.
 */
export async function loadCodeowners(installationId: number | null, repo: string): Promise<CodeownersFile | null | undefined> {
  if (!installationId) return undefined;
  const key = `codeowners:v1:${repo}`;
  const hit = await cacheGet<CodeownersFile | { none: true }>(key);
  if (hit) return "none" in hit ? null : hit;
  try {
    const { token } = await getInstallationToken(installationId);
    const [owner, name] = repo.split("/");
    for (const path of CODEOWNERS_PATHS) {
      const text = await fetchRepoFile(token, owner, name, path, "", CODEOWNERS_MAX_BYTES);   // "": the default branch
      if (text === undefined) return undefined;          // unreadable: don't cache a guess
      if (typeof text === "string") {
        const file = { path, text };
        await cacheSet(key, file, CODEOWNERS_TTL_S);
        return file;
      }
    }
    await cacheSet(key, { none: true }, CODEOWNERS_TTL_S);
    return null;
  } catch { return undefined; }
}
