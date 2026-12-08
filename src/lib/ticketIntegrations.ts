/**
 * Each organisation's own ticket tracker (Jira, Linear). Server-only.
 *
 * Ticket creation used to read the platform's JIRA_* / LINEAR_* environment variables -- one tracker for every
 * organisation on the hosted service -- while Settings kept the customer's token only in their browser. A connection is
 * now a row of org_integrations: non-secret fields in `config`, the token sealed with AES-256-GCM (lib/secretBox.ts).
 * The token never leaves the server (publicView drops it), and without an encryption key it is not stored at all.
 *
 * Requests go through safeFetch: the Jira address is typed by the customer, so it must not reach the server's own
 * network (cloud metadata, localhost, private ranges), and redirects are not followed.
 */
import { z } from "zod";
import { encryptionKey, openSecret, sealSecret } from "./secretBox";
import { isPublicHttpUrl } from "./outboundUrl";
import { safeFetch } from "./safeFetch";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Db = any;

export type TicketProvider = "jira" | "linear";

export const JiraConnectSchema = z.object({
  provider:    z.literal("jira"),
  base_url:    z.string().trim().max(300).refine(u => u.startsWith("https://") && isPublicHttpUrl(u), "A public https:// address, such as https://yourorg.atlassian.net"),
  email:       z.string().trim().email().max(320),
  project_key: z.string().trim().regex(/^[A-Z][A-Z0-9_]{0,19}$/, "A Jira project key, such as SEC"),
  /** Absent on an update that keeps the stored token. */
  api_token:   z.string().trim().min(1).max(500).optional(),
});
export const LinearConnectSchema = z.object({
  provider: z.literal("linear"),
  team_id:  z.string().trim().min(1).max(100),
  api_key:  z.string().trim().min(1).max(500).optional(),
});
export const ConnectSchema = z.discriminatedUnion("provider", [JiraConnectSchema, LinearConnectSchema]);
export type ConnectInput = z.infer<typeof ConnectSchema>;

export interface StoredIntegration {
  provider: TicketProvider;
  config: Record<string, string>;
  secret: string;
  connected_by: string | null;
  updated_at: string;
}

/** What the browser may see: never the token. */
export function publicView(row: Pick<StoredIntegration, "provider" | "config" | "connected_by" | "updated_at">) {
  const c = row.config ?? {};
  return {
    provider: row.provider,
    connected: true,
    connected_by: row.connected_by,
    updated_at: row.updated_at,
    ...(row.provider === "jira" ? { base_url: c.base_url ?? "", email: c.email ?? "", project_key: c.project_key ?? "" } : { team_id: c.team_id ?? "" }),
  };
}

export async function listIntegrations(db: Db, orgId: string): Promise<StoredIntegration[]> {
  const { data } = await db.from("org_integrations").select("provider, config, secret, connected_by, updated_at")
    .eq("org_id", orgId).in("provider", ["jira", "linear"]); // the table also holds GitLab / Bitbucket connections
  return (data ?? []) as StoredIntegration[];
}

export type SaveOutcome = { ok: true; created: boolean } | { ok: false; error: "encryption_not_configured" | "token_required" | "save_failed"; message: string };

/** Store (or update) the org's connection. A missing token on an update keeps the stored one. */
export async function saveIntegration(db: Db, orgId: string, input: ConnectInput, actorEmail: string | null): Promise<SaveOutcome> {
  if (!encryptionKey()) {
    return { ok: false, error: "encryption_not_configured", message: "This TrustLedger server has no DATA_ENCRYPTION_KEY, so it will not store an API token. Ask your administrator to set one." };
  }
  const { data: existing } = await db.from("org_integrations").select("secret").eq("org_id", orgId).eq("provider", input.provider).maybeSingle();
  const newToken = input.provider === "jira" ? input.api_token : input.api_key;
  if (!newToken && !existing?.secret) return { ok: false, error: "token_required", message: "Enter the API token to connect." };
  const config: Record<string, string> = input.provider === "jira"
    ? { base_url: input.base_url.replace(/\/+$/, ""), email: input.email, project_key: input.project_key }
    : { team_id: input.team_id };
  const row = {
    org_id: orgId, provider: input.provider, config,
    secret: newToken ? sealSecret(newToken) : existing.secret,
    connected_by: actorEmail, updated_at: new Date().toISOString(),
  };
  const { error } = existing
    ? await db.from("org_integrations").update(row).eq("org_id", orgId).eq("provider", input.provider)
    : await db.from("org_integrations").insert({ ...row, org_id: orgId });
  if (error) return { ok: false, error: "save_failed", message: "Couldn't save the connection. Please try again." };
  return { ok: true, created: !existing };
}

export async function removeIntegration(db: Db, orgId: string, provider: TicketProvider): Promise<boolean> {
  const { error } = await db.from("org_integrations").delete().eq("org_id", orgId).eq("provider", provider);
  return !error;
}

export interface TicketInput {
  title: string;
  description: string;
  priority: "highest" | "high" | "medium" | "low";
  labels?: string[];
}
export interface CreatedTicket { id: string; key: string; url: string }

export class TicketError extends Error {
  /** Text written here for the user -- never a provider's or the runtime's own error text -- so it may be shown as is. */
  readonly userMessage: string;
  constructor(readonly code: "not_connected" | "token_unreadable" | "provider_rejected" | "provider_unreachable", userMessage: string) {
    super(`${code}: ${userMessage}`);
    this.name = "TicketError";
    this.userMessage = userMessage;
  }
}

/** Create a ticket in the org's own tracker. Throws TicketError with a message fit to show the user. */
export async function createTicket(db: Db, orgId: string, provider: TicketProvider, t: TicketInput, deps: { fetch?: typeof safeFetch } = {}): Promise<CreatedTicket> {
  const { data: row } = await db.from("org_integrations").select("config, secret").eq("org_id", orgId).eq("provider", provider).maybeSingle();
  if (!row) throw new TicketError("not_connected", `${provider === "jira" ? "Jira" : "Linear"} is not connected for this organisation. Connect it in Settings → Integrations.`);
  const token = openSecret(row.secret);
  if (!token) throw new TicketError("token_unreadable", "The stored token can't be read (the server's encryption key changed). Reconnect the integration in Settings.");
  const send = deps.fetch ?? safeFetch;
  const call = async (url: string, headers: Record<string, string>, body: unknown): Promise<unknown> => {
    let res: Response;
    try {
      res = await send(url, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json", ...headers }, body: JSON.stringify(body), timeoutMs: 15_000 });
    } catch {
      throw new TicketError("provider_unreachable", `Couldn't reach ${provider === "jira" ? "Jira" : "Linear"}. Check the address and try again.`);
    }
    const json = await res.json().catch(() => null);
    if (!res.ok) throw new TicketError("provider_rejected", `${provider === "jira" ? "Jira" : "Linear"} refused the ticket (HTTP ${res.status}). Check the token's permissions and the project.`);
    return json;
  };

  if (provider === "jira") {
    const c = row.config as { base_url: string; email: string; project_key: string };
    const priority = { highest: "Highest", high: "High", medium: "Medium", low: "Low" }[t.priority] ?? "High";
    const data = await call(`${c.base_url}/rest/api/3/issue`, { Authorization: `Basic ${Buffer.from(`${c.email}:${token}`).toString("base64")}` }, {
      fields: {
        project: { key: c.project_key }, summary: t.title, issuetype: { name: "Bug" }, priority: { name: priority },
        labels: ["trustledger", ...(t.labels ?? [])].map(l => l.replace(/\s+/g, "-")),
        description: { type: "doc", version: 1, content: t.description.split("\n").map(line => ({ type: "paragraph", content: line ? [{ type: "text", text: line }] : [] })) },
      },
    }) as { id?: string; key?: string } | null;
    if (!data?.id || !data.key) throw new TicketError("provider_rejected", "Jira did not return the new issue.");
    return { id: data.id, key: data.key, url: `${c.base_url}/browse/${data.key}` };
  }

  const c = row.config as { team_id: string };
  const priority = { highest: 1, high: 2, medium: 3, low: 4 }[t.priority] ?? 2;
  // Linear wants the team's id; people know its key ("PLAT"): a key is looked up among the teams the token sees.
  let teamId = c.team_id;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(teamId)) {
    const teams = await call("https://api.linear.app/graphql", { Authorization: token }, { query: "{ teams { nodes { id key } } }" }) as
      { data?: { teams?: { nodes?: { id: string; key: string }[] } } } | null;
    const match = teams?.data?.teams?.nodes?.find(n => n.key.toUpperCase() === teamId.toUpperCase());
    if (!match) throw new TicketError("provider_rejected", `Linear has no team with the key ${teamId} for this API key.`);
    teamId = match.id;
  }
  const data = await call("https://api.linear.app/graphql", { Authorization: token }, {
    query: "mutation CreateIssue($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }",
    variables: { input: { teamId, title: t.title, description: t.description, priority } },
  }) as { data?: { issueCreate?: { success?: boolean; issue?: { id: string; identifier: string; url: string } } } } | null;
  const issue = data?.data?.issueCreate?.success ? data.data.issueCreate.issue : undefined;
  if (!issue) throw new TicketError("provider_rejected", "Linear did not create the issue. Check the team ID and the key's permissions.");
  return { id: issue.id, key: issue.identifier, url: issue.url };
}
