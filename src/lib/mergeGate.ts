/**
 * The merge gate: which unattested files block a PR from merging, and how many sign-offs a file needs. The org chooses
 * in Settings (organizations.block_on_critical / block_on_high / block_on_medium, signoffs_*, require_two_reviewers,
 * allow_self_attestation); every place that decides "blocked" -- the GitHub check, its re-sync after a sign-off, the
 * PR's policy alert, the Trust Record's merge_gate -- and the attestation path ask here, so they can't disagree. Files
 * the gate doesn't block still need review: their violations stay open and listed, they just don't hold the merge.
 *
 * Fails closed: a setting that is missing (an org row from before the columns, a read error) blocks.
 */

import { applyRepoPolicy, readStoredPolicy, type RepoPolicy } from "./repoPolicy";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Db = any;

export type BlockingRisk = "CRITICAL" | "HIGH" | "MEDIUM";

export interface GateSettings {
  block_on_critical: boolean;
  block_on_high: boolean;
  /** Absent on settings from before the column: off. */
  block_on_medium?: boolean;
  /** Distinct reviewers a file of this risk needs before it counts as signed off (1 when absent). */
  signoffs?: Partial<Record<BlockingRisk, number>>;
  /** Whether a PR's author may sign off its files (true when absent -- the behaviour before the setting). */
  allow_self_attestation?: boolean;
}

export const DEFAULT_GATE: GateSettings = { block_on_critical: true, block_on_high: true };

/** The risk levels whose unattested files block the merge. */
export function blockingRisks(s: GateSettings): BlockingRisk[] {
  return [
    ...(s.block_on_critical ? ["CRITICAL" as const] : []),
    ...(s.block_on_high ? ["HIGH" as const] : []),
    ...(s.block_on_medium ? ["MEDIUM" as const] : []),
  ];
}

/** Whether a file of this risk blocks the merge while unattested. */
export function blocksMerge(risk: string | null | undefined, s: GateSettings): boolean {
  return (blockingRisks(s) as string[]).includes(String(risk ?? "").toUpperCase());
}

/** Distinct reviewers a file of this risk needs. A risk the gate does not block needs one (any sign-off records it). */
export function requiredSignoffs(risk: string | null | undefined, s: GateSettings): number {
  const r = String(risk ?? "").toUpperCase() as BlockingRisk;
  if (!blocksMerge(r, s)) return 1;
  const n = Math.trunc(Number(s.signoffs?.[r] ?? 1));
  return Number.isFinite(n) ? Math.min(3, Math.max(1, n)) : 1;
}

type GateRow = {
  block_on_critical?: boolean | null; block_on_high?: boolean | null; block_on_medium?: boolean | null;
  signoffs_critical?: number | null; signoffs_high?: number | null; signoffs_medium?: number | null;
  require_two_reviewers?: boolean | null; allow_self_attestation?: boolean | null;
};

/** The gate an org row describes. `require_two_reviewers` (the older setting) raises CRITICAL and HIGH to two. */
export function gateFromRow(data: GateRow | null | undefined): GateSettings {
  const two = data?.require_two_reviewers === true ? 2 : 1;
  const n = (v: number | null | undefined, floor = 1) => Math.max(floor, typeof v === "number" ? v : 1);
  return {
    block_on_critical: data?.block_on_critical !== false,
    block_on_high: data?.block_on_high !== false,
    block_on_medium: data?.block_on_medium === true,
    signoffs: { CRITICAL: n(data?.signoffs_critical, two), HIGH: n(data?.signoffs_high, two), MEDIUM: n(data?.signoffs_medium) },
    allow_self_attestation: data?.allow_self_attestation !== false,
  };
}

const FULL_COLUMNS = "block_on_critical, block_on_high, block_on_medium, signoffs_critical, signoffs_high, signoffs_medium, require_two_reviewers, allow_self_attestation";

/**
 * The org's gate settings; anything unreadable counts as "blocks". With `repoFullName`, tightened by that repository's
 * `.trustledger.yml` policy (lib/repoPolicy.ts: tighten-only, synced from the default branch).
 */
export async function loadGate(db: Db, orgId: string | null | undefined, repoFullName?: string | null): Promise<GateSettings> {
  if (!orgId) return { ...DEFAULT_GATE };
  const org = await loadOrgGate(db, orgId);
  if (!repoFullName) return org;
  const policies = await loadRepoPolicies(db, orgId, [repoFullName]);
  return applyRepoPolicy(org, policies.get(repoFullName));
}

/** One gate per repository, for code that judges several repositories' scans at once (alerts). One read per table. */
export async function loadRepoGates(db: Db, orgId: string, repos: readonly string[]): Promise<(repo: string | null | undefined) => GateSettings> {
  const org = await loadOrgGate(db, orgId);
  const policies = repos.length ? await loadRepoPolicies(db, orgId, [...new Set(repos)]) : new Map<string, RepoPolicy>();
  const cache = new Map<string, GateSettings>();
  return repo => {
    if (!repo) return org;
    if (!cache.has(repo)) cache.set(repo, applyRepoPolicy(org, policies.get(repo)));
    return cache.get(repo)!;
  };
}

async function loadOrgGate(db: Db, orgId: string): Promise<GateSettings> {
  try {
    const full = await db.from("organizations").select(FULL_COLUMNS).eq("id", orgId).maybeSingle();
    if (!full.error) return gateFromRow(full.data);
    // A database without the 2026-12-08 columns: the two settings it has, so an org that turned HIGH off keeps it off.
    const { data } = await db.from("organizations").select("block_on_critical, block_on_high").eq("id", orgId).maybeSingle();
    return gateFromRow(data);
  } catch {
    return { ...DEFAULT_GATE };
  }
}

// Repository policies only ever tighten the org's gate, so an unreadable one (no column yet, a read error) leaves the org's
// gate in force -- never looser than what the organisation set.
async function loadRepoPolicies(db: Db, orgId: string, repos: string[]): Promise<Map<string, RepoPolicy>> {
  const out = new Map<string, RepoPolicy>();
  try {
    const { data, error } = await db.from("repositories").select("repo_full_name, policy").eq("org_id", orgId).in("repo_full_name", repos);
    if (error) return out;
    for (const r of (data ?? []) as Array<{ repo_full_name: string; policy: unknown }>) {
      const p = readStoredPolicy(r.policy);
      if (p) out.set(r.repo_full_name, p);
    }
  } catch { /* org gate only */ }
  return out;
}

/** Open (unresolved) violations of `scanId` that block its merge. */
export async function countOpenBlocking(db: Db, scanId: string, gate: GateSettings, orgId: string): Promise<number> {
  const risks = blockingRisks(gate);
  if (risks.length === 0) return 0;
  const { count } = await db.from("violations").select("id", { count: "exact", head: true })
    .eq("org_id", orgId).eq("scan_id", scanId).neq("status", "resolved").in("risk_score", risks);
  return count ?? 0;
}
