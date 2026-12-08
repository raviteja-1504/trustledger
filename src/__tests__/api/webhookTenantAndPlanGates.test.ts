/**
 * @jest-environment node
 *
 * GitLab and Bitbucket events belong to the organisation that connected the namespace, proven with THAT org's own
 * webhook secret (lib/repoHostIntegrations.ts):
 *   - one platform-wide secret used to let anyone who held it post events "from" another customer's namespace;
 *   - a second org claiming the same namespace gets nothing unless the namespace owner configured its secret;
 *   - the org's own token is used, never the platform's (GITLAB_API_TOKEN / BITBUCKET_APP_PASSWORD are ignored);
 *   - over the plan, nothing is scanned;
 *   - a scan is saved with GitHub's rules (lib/providerScanPersist.ts): triage, the MEDIUM gate, the status counts
 *     only open blocking violations.
 */
import crypto from "crypto";
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db: ReturnType<typeof fakeSupabase>;
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@/lib/rateLimit", () => ({ ...jest.requireActual("@/lib/rateLimit"), checkRateLimit: async () => ({ success: true, headers: {} }) }));
const verdict = jest.fn();
jest.mock("@/lib/planGate", () => ({ checkScanAllowed: (...a: unknown[]) => verdict(...a) }));
const scan = jest.fn();
jest.mock("@/lib/scanner", () => ({ runScan: (...a: unknown[]) => scan(...a), calculateRisk: jest.requireActual("@/lib/scanner").calculateRisk }));
jest.mock("@/lib/engineWarmup", () => ({ ensureTaintEngines: async () => ({ ready: true, ms: 0 }) }));
jest.mock("@/lib/cache", () => ({ cacheDel: jest.fn(), cacheKeys: { dashboard: () => "d", dependencies: () => "p" }, invalidateSecretsCache: jest.fn(), invalidateViolationsCache: jest.fn() }));
jest.mock("@/lib/outboundWebhook", () => ({ fireOrgWebhooks: jest.fn() }));
jest.mock("@/lib/autoIncidents", () => ({ syncAutoIncidents: jest.fn() }));
const alerts = jest.fn();
jest.mock("@/lib/policyAlerts", () => ({ ensurePolicyAlerts: (...a: unknown[]) => alerts(...a) }));

import { sealSecret } from "@/lib/secretBox";
import { POST as gitlab } from "@/app/api/webhook/gitlab/route";
import { POST as bitbucket } from "@/app/api/webhook/bitbucket/route";

const KEYS = ["ENABLE_GITLAB_WEBHOOK", "GITLAB_WEBHOOK_TOKEN", "GITLAB_API_TOKEN", "ENABLE_BITBUCKET_WEBHOOK", "BITBUCKET_WEBHOOK_SECRET", "BITBUCKET_APP_PASSWORD", "DATA_ENCRYPTION_KEY"];
const saved: Record<string, string | undefined> = {};
const realFetch = global.fetch;
type Call = [string, { method?: string; body?: string; headers: Record<string, string> }];
const outbound = jest.fn(async (url: string) => {
  if (url.endsWith("/changes")) return new Response(JSON.stringify({ changes: [{ new_path: "src/a.ts", deleted_file: false }] }));
  if (url.includes("/raw?ref=")) return new Response("export const a = 1;\n");
  return new Response("{}");
});
const conn = (org_id: string, provider: "gitlab" | "bitbucket", namespace: string, token: string, webhook_secret: string) => ({
  org_id, provider, config: provider === "bitbucket" ? { namespace, username: `${org_id}-bot` } : { namespace },
  secret: sealSecret(JSON.stringify({ token, webhook_secret })), connected_by: "admin@x", updated_at: "2026-12-09T00:00:00Z",
});

beforeEach(() => {
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  process.env.DATA_ENCRYPTION_KEY = "a".repeat(64);
  process.env.ENABLE_GITLAB_WEBHOOK = "true"; process.env.ENABLE_BITBUCKET_WEBHOOK = "true";
  // the old platform-wide values: must never be used
  process.env.GITLAB_WEBHOOK_TOKEN = "platform-secret"; process.env.GITLAB_API_TOKEN = "platform-gl";
  process.env.BITBUCKET_WEBHOOK_SECRET = "platform-secret"; process.env.BITBUCKET_APP_PASSWORD = "platform-bb";
  global.fetch = outbound as unknown as typeof fetch;
  outbound.mockClear(); verdict.mockReset(); scan.mockReset(); alerts.mockReset();
  db = fakeSupabase({
    organizations: [{ id: "org-1", block_on_critical: true, block_on_high: true, block_on_medium: true }, { id: "org-2" }],
    org_integrations: [
      conn("org-1", "gitlab", "acme", "org1-gl", "s1"),
      conn("org-2", "gitlab", "evil", "org2-gl", "s2"),
      conn("org-1", "bitbucket", "acme", "org1-bb", "b1"),
      conn("org-2", "bitbucket", "evil", "org2-bb", "b2"),
    ],
  });
});
afterEach(() => {
  global.fetch = realFetch;
  for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
});

const mrEvent = (namespace: string) => JSON.stringify({
  object_kind: "merge_request", user: { username: "dev1" },
  object_attributes: { action: "open", iid: 7, last_commit: { id: "abc123" }, source_branch: "feat" },
  project: { id: 99, path_with_namespace: `${namespace}/api` },
});
const sendGitlab = async (body: string, token: string) => {
  const res = await gitlab(new NextRequest(new URL("/api/webhook/gitlab", "https://app.example"), {
    method: "POST", body, headers: { "x-gitlab-event": "Merge Request Hook", "x-gitlab-token": token },
  }));
  return { status: res.status, body: await res.json() as { reason?: string; error?: string } };
};
const glTokensUsed = () => (outbound.mock.calls as unknown as Call[]).map(([, init]) => init?.headers?.["PRIVATE-TOKEN"]);

const prEvent = (workspace: string) => JSON.stringify({
  pullrequest: { id: 5, author: { nickname: "dev1" }, source: { commit: { hash: "def456" }, branch: { name: "feat" } } },
  repository: { full_name: `${workspace}/api` },
});
const sendBitbucket = async (body: string, secret: string) => {
  const sig = `sha256=${crypto.createHmac("sha256", secret).update(body).digest("hex")}`;
  const res = await bitbucket(new NextRequest(new URL("/api/webhook/bitbucket", "https://app.example"), {
    method: "POST", body, headers: { "x-event-key": "pullrequest:created", "x-hub-signature-256": sig },
  }));
  return { status: res.status, body: await res.json() as { reason?: string; error?: string } };
};

describe("GitLab", () => {
  it("a namespace nobody connected: 401, nothing scanned or posted", async () => {
    const r = await sendGitlab(mrEvent("stranger"), "s1");
    expect(r.status).toBe(401);
    expect(outbound).not.toHaveBeenCalled();
    expect(scan).not.toHaveBeenCalled();
  });

  it("forgery: another org's secret (or the old platform secret) can't post events for acme's namespace", async () => {
    expect((await sendGitlab(mrEvent("acme"), "s2")).status).toBe(401);
    expect((await sendGitlab(mrEvent("acme"), "platform-secret")).status).toBe(401);
    expect(verdict).not.toHaveBeenCalled();
    expect(outbound).not.toHaveBeenCalled();
  });

  it("a second org claiming the same namespace gets nothing: the event goes to the org whose secret it carries", async () => {
    db = fakeSupabase({
      organizations: [{ id: "org-1" }, { id: "org-2" }],
      org_integrations: [conn("org-2", "gitlab", "acme", "org2-gl", "s2"), conn("org-1", "gitlab", "acme", "org1-gl", "s1")],
    });
    verdict.mockResolvedValue({ allowed: false, reason: "scans", title: "Plan limit reached" });
    await sendGitlab(mrEvent("acme"), "s1");
    expect(verdict).toHaveBeenCalledWith(expect.anything(), "org-1", "acme/api");
    expect(glTokensUsed()).toEqual(["org1-gl"]);
  });

  it("over the plan: not scanned; the status is posted with the org's own token, never the platform's", async () => {
    verdict.mockResolvedValue({ allowed: false, reason: "scans", title: "Plan limit reached: 50 of 50 scans used this month" });
    const r = await sendGitlab(mrEvent("acme"), "s1");
    expect(r.body.reason).toBe("plan_limit_scans");
    expect(scan).not.toHaveBeenCalled();
    const [, init] = outbound.mock.calls[0] as unknown as Call;
    expect(JSON.parse(init.body!).state).toBe("canceled");
    expect(glTokensUsed()).toEqual(["org1-gl"]);
  });

  it("a scan follows the org's gate: a MEDIUM file is a violation under block_on_medium, and the status fails", async () => {
    verdict.mockResolvedValue({ allowed: true });
    scan.mockReturnValue({
      scan_id: "11111111-1111-1111-1111-111111111111", overall_risk: "MEDIUM", total_ai_percentage: 0.2, duration_ms: 5,
      evidence_breakdown: null, ai_tooling: [],
      files: [{ file_path: "src/a.ts", language: "typescript", ai_percentage: 0.2, risk_score: "MEDIUM", risk_indicators: [], indicators: [], content_hash: "h", line_count: 1, attribution: null }],
    });
    const r = await sendGitlab(mrEvent("acme"), "s1");
    expect(r.status).toBe(200);
    expect(db.tables.violations).toEqual([expect.objectContaining({ org_id: "org-1", file_path: "src/a.ts", risk_score: "MEDIUM" })]);
    expect(db.tables.scans[0]).toMatchObject({ org_id: "org-1", pr_author: "dev1" });
    expect(alerts).toHaveBeenCalledWith(expect.anything(), "org-1", expect.anything());
    const last = outbound.mock.calls.at(-1) as unknown as Call;
    expect(JSON.parse(last[1].body!).state).toBe("failed");
    expect(new Set(glTokensUsed())).toEqual(new Set(["org1-gl"]));
  });
});

describe("Bitbucket", () => {
  it("a workspace nobody connected: 401, nothing scanned or posted", async () => {
    const r = await sendBitbucket(prEvent("stranger"), "b1");
    expect(r.status).toBe(401);
    expect(outbound).not.toHaveBeenCalled();
  });

  it("forgery: another org's secret (or the old platform secret) is rejected for acme's workspace", async () => {
    expect((await sendBitbucket(prEvent("acme"), "b2")).status).toBe(401);
    expect((await sendBitbucket(prEvent("acme"), "platform-secret")).status).toBe(401);
    expect(verdict).not.toHaveBeenCalled();
  });

  it("over the plan: not scanned; the status uses the org's own username and app password", async () => {
    verdict.mockResolvedValue({ allowed: false, reason: "repos", title: "Plan limit reached: 1 of 1 repository in use" });
    const r = await sendBitbucket(prEvent("acme"), "b1");
    expect(r.body.reason).toBe("plan_limit_repos");
    expect(scan).not.toHaveBeenCalled();
    const [, init] = outbound.mock.calls[0] as unknown as Call;
    expect(init.headers.Authorization).toBe(`Basic ${Buffer.from("org-1-bot:org1-bb").toString("base64")}`);
  });
});
