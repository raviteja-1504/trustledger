/**
 * @jest-environment node
 *
 * GitLab and Bitbucket merge/pull requests follow GitHub's rules before any work is done:
 *   - a namespace / workspace no TrustLedger organisation has claimed gets no scan and no status (they used to fall
 *     back to the platform's own token, scan a stranger's code and post on their pull request);
 *   - a linked organisation over its plan (scans a month, repositories) is not scanned (they used to skip the check).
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
jest.mock("@/lib/scanner", () => ({ runScan: (...a: unknown[]) => scan(...a) }));

import { POST as gitlab } from "@/app/api/webhook/gitlab/route";
import { POST as bitbucket } from "@/app/api/webhook/bitbucket/route";

const KEYS = ["ENABLE_GITLAB_WEBHOOK", "GITLAB_WEBHOOK_TOKEN", "GITLAB_API_TOKEN", "ENABLE_BITBUCKET_WEBHOOK", "BITBUCKET_WEBHOOK_SECRET", "BITBUCKET_APP_PASSWORD"];
const saved: Record<string, string | undefined> = {};
const realFetch = global.fetch;
const outbound = jest.fn(async () => new Response("{}"));
beforeEach(() => {
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  process.env.ENABLE_GITLAB_WEBHOOK = "true"; process.env.GITLAB_WEBHOOK_TOKEN = "gl-secret"; process.env.GITLAB_API_TOKEN = "platform-gl";
  process.env.ENABLE_BITBUCKET_WEBHOOK = "true"; process.env.BITBUCKET_WEBHOOK_SECRET = "bb-secret"; process.env.BITBUCKET_APP_PASSWORD = "platform-bb";
  global.fetch = outbound as unknown as typeof fetch;
  outbound.mockClear(); verdict.mockReset(); scan.mockReset();
  db = fakeSupabase({
    organizations: [{ id: "org-1", github_org: "acme" }],
    github_installations: [
      { org_id: "org-1", github_org: "__gitlab__", access_token: "org1-gl" },
      { org_id: "org-1", github_org: "__bitbucket__", access_token: "org1-bb" },
    ],
  });
});
afterEach(() => {
  global.fetch = realFetch;
  for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
});

const mrEvent = (namespace: string) => JSON.stringify({
  object_attributes: { action: "open", iid: 7, last_commit: { id: "abc123" }, source_branch: "feat" },
  project: { id: 99, path_with_namespace: `${namespace}/api` },
});
const sendGitlab = async (body: string) => {
  const res = await gitlab(new NextRequest(new URL("/api/webhook/gitlab", "https://app.example"), {
    method: "POST", body, headers: { "x-gitlab-event": "Merge Request Hook", "x-gitlab-token": "gl-secret" },
  }));
  return { status: res.status, body: await res.json() as { reason?: string } };
};

const prEvent = (workspace: string) => JSON.stringify({
  pullrequest: { id: 5, source: { commit: { hash: "def456" } } },
  repository: { full_name: `${workspace}/api` },
});
const sendBitbucket = async (body: string) => {
  const sig = `sha256=${crypto.createHmac("sha256", "bb-secret").update(body).digest("hex")}`;
  const res = await bitbucket(new NextRequest(new URL("/api/webhook/bitbucket", "https://app.example"), {
    method: "POST", body, headers: { "x-event-key": "pullrequest:created", "x-hub-signature-256": sig },
  }));
  return { status: res.status, body: await res.json() as { reason?: string } };
};

describe("GitLab", () => {
  it("an unclaimed namespace: nothing is scanned or posted, and the platform token is never used", async () => {
    const r = await sendGitlab(mrEvent("stranger"));
    expect(r.body.reason).toBe("namespace_not_linked");
    expect(outbound).not.toHaveBeenCalled();
    expect(scan).not.toHaveBeenCalled();
    expect(verdict).not.toHaveBeenCalled();
  });

  it("a linked org over its plan: not scanned, and the status says why", async () => {
    verdict.mockResolvedValue({ allowed: false, reason: "scans", title: "Plan limit reached: 50 of 50 scans used this month" });
    const r = await sendGitlab(mrEvent("acme"));
    expect(r.body.reason).toBe("plan_limit_scans");
    expect(verdict).toHaveBeenCalledWith(expect.anything(), "org-1", "acme/api");
    expect(scan).not.toHaveBeenCalled();
    const [, init] = outbound.mock.calls[0] as unknown as [string, { body: string; headers: Record<string, string> }];
    expect(JSON.parse(init.body).state).toBe("canceled");
  });
});

describe("Bitbucket", () => {
  it("an unclaimed workspace: nothing is scanned or posted, and the platform password is never used", async () => {
    const r = await sendBitbucket(prEvent("stranger"));
    expect(r.body.reason).toBe("workspace_not_linked");
    expect(outbound).not.toHaveBeenCalled();
    expect(scan).not.toHaveBeenCalled();
  });

  it("a linked org over its plan: not scanned", async () => {
    verdict.mockResolvedValue({ allowed: false, reason: "repos", title: "Plan limit reached: 1 of 1 repository in use" });
    const r = await sendBitbucket(prEvent("acme"));
    expect(r.body.reason).toBe("plan_limit_repos");
    expect(scan).not.toHaveBeenCalled();
  });
});
