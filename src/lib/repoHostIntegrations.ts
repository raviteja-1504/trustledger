/**
 * Each organisation's own GitLab / Bitbucket connection. Server-only.
 *
 * The receivers (api/webhook/gitlab, api/webhook/bitbucket) used one platform-wide webhook secret and picked the
 * organisation from the payload's namespace, so anyone holding that shared secret could post events "from" another
 * customer's namespace; and with no token of its own an org was scanned with the platform's API token. Now:
 *   - an org connects a namespace (GitLab group/user, Bitbucket workspace) with ITS OWN API token;
 *   - TrustLedger generates a webhook secret per connection; an event is accepted only when it verifies against the
 *     secret of an org that connected that namespace -- so a second org claiming the same namespace gets nothing
 *     unless the namespace's owner configured the webhook with that org's secret;
 *   - no platform token or secret is ever used.
 * Both secrets are sealed together (AES-256-GCM, lib/secretBox.ts) in org_integrations.secret, never returned by the API
 * except the webhook secret once, when it is created or rotated, so the admin can paste it into GitLab / Bitbucket.
 */
import crypto from "crypto";
import { z } from "zod";
import { encryptionKey, openSecret, sealSecret } from "./secretBox";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Db = any;

export type RepoHost = "gitlab" | "bitbucket";
export const REPO_HOSTS: readonly RepoHost[] = ["gitlab", "bitbucket"];

/** The receivers stay off unless the deployment enables them. */
export function repoHostEnabled(p: RepoHost): boolean {
  return process.env[p === "gitlab" ? "ENABLE_GITLAB_WEBHOOK" : "ENABLE_BITBUCKET_WEBHOOK"] === "true";
}

const NAMESPACE = z.string().trim().min(1).max(255).regex(/^[A-Za-z0-9_.-]+$/, "The top-level group, user or workspace name, as in its URL");
export const GitLabConnectSchema = z.object({
  provider:  z.literal("gitlab"),
  namespace: NAMESPACE,
  /** Absent on an update that keeps the stored token. */
  api_token: z.string().trim().min(1).max(500).optional(),
  rotate_webhook_secret: z.boolean().optional(),
});
export const BitbucketConnectSchema = z.object({
  provider:     z.literal("bitbucket"),
  namespace:    NAMESPACE,
  username:     z.string().trim().min(1).max(100),
  app_password: z.string().trim().min(1).max(500).optional(),
  rotate_webhook_secret: z.boolean().optional(),
});
export const RepoHostConnectSchema = z.discriminatedUnion("provider", [GitLabConnectSchema, BitbucketConnectSchema]);
export type RepoHostConnectInput = z.infer<typeof RepoHostConnectSchema>;

interface Sealed { token: string; webhook_secret: string }
export interface RepoHostRow { org_id?: string; provider: RepoHost; config: Record<string, string>; secret: string; connected_by: string | null; updated_at: string }

function open(stored: string | null | undefined): Sealed | null {
  const plain = openSecret(stored);
  if (!plain) return null;
  try {
    const v = JSON.parse(plain) as Partial<Sealed>;
    return typeof v.token === "string" && typeof v.webhook_secret === "string" && v.token && v.webhook_secret ? v as Sealed : null;
  } catch { return null; }
}

/** What the browser may see: never the API token, never the webhook secret. */
export function publicRepoHostView(row: Pick<RepoHostRow, "provider" | "config" | "connected_by" | "updated_at">) {
  const c = row.config ?? {};
  return {
    provider: row.provider, connected: true, connected_by: row.connected_by, updated_at: row.updated_at,
    namespace: c.namespace ?? "", ...(row.provider === "bitbucket" ? { username: c.username ?? "" } : {}),
  };
}

export async function listRepoHosts(db: Db, orgId: string): Promise<RepoHostRow[]> {
  const { data } = await db.from("org_integrations").select("provider, config, secret, connected_by, updated_at")
    .eq("org_id", orgId).in("provider", REPO_HOSTS as unknown as string[]);
  return (data ?? []) as RepoHostRow[];
}

export type RepoHostSaveOutcome =
  | { ok: true; created: boolean; webhook_secret?: string }
  | { ok: false; error: "encryption_not_configured" | "token_required" | "save_failed"; message: string };

export async function saveRepoHost(db: Db, orgId: string, input: RepoHostConnectInput, actorEmail: string | null): Promise<RepoHostSaveOutcome> {
  if (!encryptionKey()) {
    return { ok: false, error: "encryption_not_configured", message: "This TrustLedger server has no DATA_ENCRYPTION_KEY, so it will not store an API token. Ask your administrator to set one." };
  }
  const { data: existing } = await db.from("org_integrations").select("secret").eq("org_id", orgId).eq("provider", input.provider).maybeSingle();
  const prior = existing ? open(existing.secret) : null;
  const newToken = input.provider === "gitlab" ? input.api_token : input.app_password;
  const token = newToken || prior?.token;
  if (!token) return { ok: false, error: "token_required", message: input.provider === "gitlab" ? "Enter a GitLab access token to connect." : "Enter a Bitbucket app password to connect." };
  const fresh = !prior?.webhook_secret || input.rotate_webhook_secret === true;
  const webhook_secret = fresh ? crypto.randomBytes(24).toString("hex") : prior!.webhook_secret;
  const config: Record<string, string> = input.provider === "gitlab"
    ? { namespace: input.namespace }
    : { namespace: input.namespace, username: input.username };
  const row = {
    org_id: orgId, provider: input.provider, config,
    secret: sealSecret(JSON.stringify({ token, webhook_secret })),
    connected_by: actorEmail, updated_at: new Date().toISOString(),
  };
  const { error } = existing
    ? await db.from("org_integrations").update(row).eq("org_id", orgId).eq("provider", input.provider)
    : await db.from("org_integrations").insert({ ...row, org_id: orgId });
  if (error) return { ok: false, error: "save_failed", message: "Couldn't save the connection. Please try again." };
  return { ok: true, created: !existing, ...(fresh ? { webhook_secret } : {}) };
}

export async function removeRepoHost(db: Db, orgId: string, provider: RepoHost): Promise<boolean> {
  const { error } = await db.from("org_integrations").delete().eq("org_id", orgId).eq("provider", provider);
  return !error;
}

export interface WebhookOrg { orgId: string; token: string; username: string }

/**
 * The organisation an incoming event belongs to: one that connected `namespace` AND whose own webhook secret the
 * request verifies against (`verify` gets each candidate's secret). Null when none does -- the caller answers 401.
 */
export async function resolveWebhookOrg(db: Db, provider: RepoHost, namespace: string, verify: (webhookSecret: string) => boolean): Promise<WebhookOrg | null> {
  if (!namespace) return null;
  const { data } = await db.from("org_integrations").select("org_id, config, secret").eq("provider", provider);
  const wanted = namespace.toLowerCase();
  for (const r of (data ?? []) as RepoHostRow[]) {
    if (String(r.config?.namespace ?? "").toLowerCase() !== wanted || !r.org_id) continue;
    const s = open(r.secret);
    if (s && verify(s.webhook_secret)) return { orgId: r.org_id, token: s.token, username: r.config?.username ?? "" };
  }
  return null;
}
