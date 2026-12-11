/**
 * The scans a page that reads "the code as it is now" works from, shared by /api/rules and /api/fix-first: every scan
 * of the org's ACTIVE repositories that the viewer may see (a developer: their own pull requests' scans only, as on the
 * dashboard), newest first, read past PostgREST's row cap; and the scan_files rows of chosen scans. Server-side (it is
 * given the service client).
 */
import type { createServiceClient } from "./supabase";
import { CAPS } from "./limits";

type Db = ReturnType<typeof createServiceClient>;
type Page<T> = PromiseLike<{ data: T[] | null; error: unknown }>;

const PAGE = 1000;          // the project's PostgREST max_rows
const MAX_ROWS = CAPS.tableRows.value;
const IN_CHUNK = 200;

/** Every row of a paged query, up to the table-rows cap. */
export async function allRows<T>(page: (from: number, to: number) => Page<T>): Promise<T[]> {
  const out: T[] = [];
  for (let from = 0; from < MAX_ROWS; from += PAGE) {
    const { data, error } = await page(from, from + PAGE - 1);
    if (error) throw error;
    out.push(...(data ?? []));
    if (!data || data.length < PAGE) break;
  }
  return out;
}

export interface ScanRef {
  id: string; repo_full_name: string; created_at: string;
  /** queued | analyzing | completed | failed (the column defaults to completed). */
  status?: string | null; pr_author?: string | null; files_total?: number | null; files_scanned?: number | null;
}

/**
 * Only scans that finished. A queued, running or failed scan has no files yet (or never will), so taking one as a
 * repository's latest would make its findings vanish until the next scan completes. A row without a status predates
 * the column and was completed.
 */
export const completedScans = <S extends ScanRef>(scans: readonly S[]): S[] => scans.filter(s => s.status == null || s.status === "completed");

/** The scans a viewer may see, newest first, for active repositories; `scope` says whose they are. */
export async function visibleScans(db: Db, orgId: string, role: string | undefined, userId: string | null | undefined): Promise<{ scans: ScanRef[]; scope: "org" | "own" }> {
  let ownLogin: string | null = null;
  if (role === "developer") {
    const { data: me } = userId
      ? await db.from("org_members").select("github_login").eq("org_id", orgId).eq("user_id", userId).maybeSingle() as { data: { github_login?: string | null } | null }
      : { data: null };
    ownLogin = me?.github_login ?? null;
    if (!ownLogin) return { scans: [], scope: "own" };
  }
  const { data: active } = await db.from("repositories").select("repo_full_name").eq("org_id", orgId).eq("is_active", true) as { data: { repo_full_name: string }[] | null };
  const activeRepos = new Set((active ?? []).map(r => r.repo_full_name));
  const scans = (await allRows<ScanRef>((f, t) => {
    let q = db.from("scans").select("id, repo_full_name, created_at, status, pr_author, files_total, files_scanned").eq("org_id", orgId);
    if (ownLogin) q = q.eq("pr_author", ownLogin);
    return q.order("created_at", { ascending: false }).order("id", { ascending: true }).range(f, t) as unknown as Page<ScanRef>;
  })).filter(s => activeRepos.has(s.repo_full_name));
  return { scans, scope: ownLogin ? "own" : "org" };
}

/** The scan_files rows (the given columns) of these scans, in chunks so the `in` list stays short. */
export async function scanFileRows<T>(db: Db, orgId: string, scanIds: readonly string[], columns: string): Promise<T[]> {
  const rows: T[] = [];
  for (let i = 0; i < scanIds.length; i += IN_CHUNK) {
    const chunk = scanIds.slice(i, i + IN_CHUNK);
    rows.push(...await allRows<T>((f, t) => db.from("scan_files").select(columns)
      .eq("org_id", orgId).in("scan_id", chunk).order("file_path", { ascending: true }).range(f, t) as unknown as Page<T>));
  }
  return rows;
}
