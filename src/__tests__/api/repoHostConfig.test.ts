/**
 * @jest-environment node
 *
 * Connecting GitLab / Bitbucket (api/integrations/repo-host/config, lib/repoHostIntegrations.ts): admin only; the token
 * and webhook secret are sealed; the webhook secret is returned once (on connect / rotate) and never by GET; an update
 * without a token keeps it; hosts the deployment hasn't enabled can't be connected; the ticket-tracker list ignores them.
 */
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db: ReturnType<typeof fakeSupabase>;
let role = "admin";
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/app/api/_middleware", () => ({
  ...jest.requireActual("@/app/api/_middleware"),
  verifyApiKey: async () => ({ org_id: "org-1", user_id: "u-1", actor_email: "admin@org1.test", role }),
}));
jest.mock("@/lib/auditRequired", () => ({ requireAudit: async () => null }));

import { GET, PUT, DELETE } from "@/app/api/integrations/repo-host/config/route";
import { openSecret } from "@/lib/secretBox";
import { listIntegrations } from "@/lib/ticketIntegrations";

const KEYS = ["DATA_ENCRYPTION_KEY", "ENABLE_GITLAB_WEBHOOK", "ENABLE_BITBUCKET_WEBHOOK"];
const saved: Record<string, string | undefined> = {};
beforeEach(() => {
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  process.env.DATA_ENCRYPTION_KEY = "c".repeat(64);
  process.env.ENABLE_GITLAB_WEBHOOK = "true";
  role = "admin";
  db = fakeSupabase({ org_integrations: [] });
});
afterEach(() => { for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

const req = (method: string, body?: unknown, qs = "") =>
  new NextRequest(new URL(`/api/integrations/repo-host/config${qs}`, "https://app.example"), { method, ...(body ? { body: JSON.stringify(body) } : {}) });
const put = async (body: unknown) => { const r = await PUT(req("PUT", body)); return { status: r.status, body: await r.json() as Record<string, unknown> }; };
const sealed = () => JSON.parse(openSecret(String(db.tables.org_integrations[0].secret))!) as { token: string; webhook_secret: string };

it("connect: token and webhook secret sealed; the secret is returned once, GET never shows either", async () => {
  const r = await put({ provider: "gitlab", namespace: "acme", api_token: "glpat-secret" });
  expect(r.status).toBe(200);
  expect(typeof r.body.webhook_secret).toBe("string");
  expect(String(db.tables.org_integrations[0].secret)).toMatch(/^enc:v1:/);
  expect(sealed()).toEqual({ token: "glpat-secret", webhook_secret: r.body.webhook_secret });

  const g = await (await GET(req("GET"))).json() as Record<string, unknown>;
  expect(g.available).toEqual({ gitlab: true, bitbucket: false });
  expect(g.integrations).toEqual([expect.objectContaining({ provider: "gitlab", namespace: "acme", connected: true })]);
  expect(JSON.stringify(g)).not.toContain("glpat-secret");
  expect(JSON.stringify(g)).not.toContain(String(r.body.webhook_secret));
});

it("update without a token keeps the token and the secret (not shown again); rotate makes a new secret", async () => {
  const first = await put({ provider: "gitlab", namespace: "acme", api_token: "glpat-secret" });
  const again = await put({ provider: "gitlab", namespace: "acme-renamed" });
  expect(again.body.webhook_secret).toBeUndefined();
  expect(sealed()).toEqual({ token: "glpat-secret", webhook_secret: first.body.webhook_secret });

  const rotated = await put({ provider: "gitlab", namespace: "acme-renamed", rotate_webhook_secret: true });
  expect(typeof rotated.body.webhook_secret).toBe("string");
  expect(rotated.body.webhook_secret).not.toBe(first.body.webhook_secret);
  expect(sealed().webhook_secret).toBe(rotated.body.webhook_secret);
});

it("a first connection needs a token; no encryption key: nothing stored", async () => {
  expect((await put({ provider: "gitlab", namespace: "acme" })).body.error).toBe("token_required");
  delete process.env.DATA_ENCRYPTION_KEY;
  expect((await put({ provider: "gitlab", namespace: "acme", api_token: "x" })).body.error).toBe("encryption_not_configured");
  expect(db.tables.org_integrations).toHaveLength(0);
});

it("a host this deployment hasn't enabled can't be connected", async () => {
  const r = await put({ provider: "bitbucket", namespace: "ws", username: "bot", app_password: "pw" });
  expect(r.status).toBe(400);
  expect(r.body.error).toBe("provider_disabled");
});

it("members can't connect or disconnect", async () => {
  role = "developer";
  expect((await put({ provider: "gitlab", namespace: "acme", api_token: "x" })).status).toBe(403);
  expect((await DELETE(req("DELETE", undefined, "?provider=gitlab"))).status).toBe(403);
});

it("the ticket-tracker list ignores GitLab / Bitbucket connections (the Create ticket button reads it)", async () => {
  await put({ provider: "gitlab", namespace: "acme", api_token: "glpat-secret" });
  expect(await listIntegrations(db.client, "org-1")).toEqual([]);
});
