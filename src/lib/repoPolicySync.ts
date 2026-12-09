/**
 * Sync a repository's `.trustledger.yml` (lib/repoPolicy.ts) from its default branch into `repositories.policy`.
 *
 * Called on a push to the default branch (webhook/github) when the push touched the file, or when the repository has
 * never been synced. Every outcome that changes what is enforced -- a new or changed policy, the file removed -- and
 * every rejected file is written to the audit log FIRST (strict): if the audit entry cannot be written, nothing changes,
 * and the next push tries again.
 */
import type { SupabaseClient } from "@supabase/supabase-js";
import { writeAuditLog, canonicalJson } from "./audit";
import { POLICY_PATH, policyFromYaml, readStoredPolicy, applyRepoPolicy, ignoredLoosenings, PolicyParseError, type RepoPolicy } from "./repoPolicy";
import { loadGate, blockingRisks, requiredSignoffs, type BlockingRisk } from "./mergeGate";

type Db = SupabaseClient;

/** Did this push touch the policy file? `payload.commits` lists at most 20 commits: past that, assume it might have. */
export function pushTouchesPolicy(payload: Record<string, unknown>): boolean {
  const commits = Array.isArray(payload.commits) ? payload.commits as Array<Record<string, unknown>> : [];
  if (commits.length >= 20) return true;
  return commits.some(c => ["added", "modified", "removed"].some(k => Array.isArray(c[k]) && (c[k] as unknown[]).includes(POLICY_PATH)));
}

export type SyncOutcome =
  | { status: "unchanged" | "changed" | "removed" | "invalid"; error?: string }
  | { status: "unreadable" | "unavailable" };

export interface RepoPolicyView {
  /** The policy in force from the file (null = no file, the org's gate applies as is). */
  policy: RepoPolicy | null;
  sha: string | null;
  synced_at: string | null;
  /** Why the file at `sha` was rejected; the previous valid policy (`policy`) is still in force. */
  error: string | null;
  /** The gate actually enforced for this repository. */
  effective: { block_on: BlockingRisk[]; signoffs: Partial<Record<BlockingRisk, number>>; allow_self_attestation: boolean };
  /** Settings in the file that have no effect because the org's gate is already stricter. */
  ignored: string[];
}

/** What the repository page shows about its policy. Null before the migration (no columns) or for an unknown repository. */
export async function repoPolicyView(db: Db, orgId: string, repo: string): Promise<RepoPolicyView | null> {
  const { data, error } = await db.from("repositories").select("policy, policy_sha, policy_error, policy_synced_at")
    .eq("org_id", orgId).eq("repo_full_name", repo).maybeSingle() as { data: { policy: unknown; policy_sha: string | null; policy_error: string | null; policy_synced_at: string | null } | null; error: unknown };
  if (error || !data) return null;
  const policy = readStoredPolicy(data.policy);
  const org = await loadGate(db, orgId);
  const eff = applyRepoPolicy(org, policy);
  return {
    policy, sha: data.policy_sha, synced_at: data.policy_synced_at, error: data.policy_error,
    effective: { block_on: blockingRisks(eff), signoffs: Object.fromEntries(blockingRisks(eff).map(r => [r, requiredSignoffs(r, eff)])), allow_self_attestation: eff.allow_self_attestation !== false },
    ignored: policy ? ignoredLoosenings(org, policy) : [],
  };
}

export async function syncRepoPolicy(
  db: Db,
  args: { orgId: string; repo: string; sha: string; pusher: string | null },
  /** The file's text at `sha`; null = no such file; undefined = could not be read (nothing changes). */
  readFile: () => Promise<string | null | undefined>,
): Promise<SyncOutcome> {
  const { orgId, repo, sha, pusher } = args;
  const { data: row, error } = await db.from("repositories").select("id, policy, policy_error")
    .eq("org_id", orgId).eq("repo_full_name", repo).maybeSingle() as { data: { id: string; policy: unknown; policy_error: string | null } | null; error: unknown };
  if (error || !row) return { status: "unavailable" };

  const text = await readFile();
  if (text === undefined) return { status: "unreadable" };

  const before = readStoredPolicy(row.policy);
  const now = new Date().toISOString();
  const save = (patch: Record<string, unknown>) =>
    db.from("repositories").update({ ...patch, policy_sha: sha, policy_synced_at: now }).eq("org_id", orgId).eq("id", row.id);
  const audit = (change: "updated" | "removed" | "invalid", extra: Record<string, unknown>) => writeAuditLog(db as never, {
    org_id: orgId, event_type: "repo_policy_changed", actor_email: pusher ? `github:${pusher}` : null,
    resource_type: "repository", resource_id: row.id,
    payload: { repo, commit: sha, pusher, change, path: POLICY_PATH, before, ...extra },
  }, { strict: true });

  if (text === null) {
    if (before) {
      await audit("removed", { after: null });
      await save({ policy: null, policy_error: null });
      return { status: "removed" };
    }
    await save({ policy_error: null });
    return { status: "unchanged" };
  }

  let after: RepoPolicy;
  try {
    after = policyFromYaml(text);
  } catch (e) {
    const msg = (e instanceof PolicyParseError ? e.message : "could not read the file").slice(0, 300);
    // The last valid policy stays in force. Audited once per distinct error, not on every push.
    if (msg !== row.policy_error) await audit("invalid", { error: msg });
    await save({ policy_error: msg });
    return { status: "invalid", error: msg };
  }

  if (before && canonicalJson(before) === canonicalJson(after)) {
    await save({ policy_error: null });
    return { status: "unchanged" };
  }
  await audit("updated", { after });
  await save({ policy: after, policy_error: null });
  return { status: "changed" };
}
