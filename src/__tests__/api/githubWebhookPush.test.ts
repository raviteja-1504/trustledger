/**
 * @jest-environment node
 *
 * GitHub `push` events: a push to the repository's default branch queues a baseline scan (lib/baselineScan.ts) for a
 * linked organisation's tracked repository, throttled; any other push is acknowledged and ignored. No check run either way.
 */
import crypto from "crypto";
import { NextRequest } from "next/server";
import { fakeSupabase } from "../helpers/fakeSupabase";

let db = fakeSupabase({});
jest.mock("@/lib/supabase", () => ({ createServiceClient: () => db.client }));
jest.mock("@vercel/functions", () => ({ waitUntil: (p: Promise<unknown>) => { void p; } }));
const createCheckRun = jest.fn(async () => ({ id: 99 }));
jest.mock("@/lib/github", () => ({
  ...jest.requireActual("@/lib/github"),
  getInstallationToken: async () => ({ token: "t" }),
  createCheckRun: (...a: unknown[]) => createCheckRun(...(a as [])),
}));
const enqueueScan = jest.fn(async () => undefined);
jest.mock("@/lib/queue", () => ({ enqueueScan: (...a: unknown[]) => enqueueScan(...(a as [])) }));
const syncRepoPolicy = jest.fn(async () => ({ status: "changed" }));
jest.mock("@/lib/repoPolicySync", () => ({ ...jest.requireActual("@/lib/repoPolicySync"), syncRepoPolicy: (...a: unknown[]) => syncRepoPolicy(...(a as [])) }));
jest.mock("@/lib/opsEvents", () => ({ recordEvent: jest.fn() }));
jest.mock("@/lib/rateLimit", () => ({ ...jest.requireActual("@/lib/rateLimit"), checkRateLimit: async () => ({ success: true, headers: {} }) }));

import { POST } from "@/app/api/webhook/github/route";

const SECRET = "test-webhook-secret";
const AFTER = "c".repeat(40);
const push = (over: Record<string, unknown> = {}) => JSON.stringify({
  ref: "refs/heads/main", after: AFTER, before: "d".repeat(40), deleted: false, installation: { id: 4242 },
  repository: { full_name: "acme/app", default_branch: "main" }, ...over,
});
let seq = 0;
const send = async (raw: string) => {
  const sig = "sha256=" + crypto.createHmac("sha256", SECRET).update(raw).digest("hex");
  const res = await POST(new NextRequest(new URL("/api/webhook/github", "https://app.example"), { method: "POST", body: raw, headers: { "x-hub-signature-256": sig, "x-github-event": "push", "x-github-delivery": `p-${++seq}` } }));
  return { status: res.status, body: await res.json() as Record<string, unknown> };
};

beforeEach(() => {
  process.env.GITHUB_WEBHOOK_SECRET = SECRET;
  enqueueScan.mockClear(); createCheckRun.mockClear(); syncRepoPolicy.mockClear();
  db = fakeSupabase({
    organizations: [{ id: "org-1", github_org: "acme" }],
    repositories: [{ id: "r1", org_id: "org-1", repo_full_name: "acme/app", is_active: true, policy_sha: "e".repeat(40) }],
    baseline_scans: [],
  });
});

describe("GitHub webhook: push", () => {
  it("to the default branch of a tracked repository: a baseline job is queued, no check run", async () => {
    const r = await send(push());
    expect(r.body).toMatchObject({ ok: true, queued: true, baseline: true });
    expect(enqueueScan).toHaveBeenCalledWith(expect.objectContaining({
      kind: "baseline", org_id: "org-1", installation_id: 4242, repo_full_name: "acme/app", head_sha: AFTER, branch: "main", check_run_id: null,
    }));
    expect(createCheckRun).not.toHaveBeenCalled();
  });

  it("to another branch, a branch deletion, or without a commit: ignored", async () => {
    expect((await send(push({ ref: "refs/heads/feature" }))).body).toMatchObject({ skipped: true, reason: "not_default_branch" });
    expect((await send(push({ ref: "refs/tags/main" }))).body).toMatchObject({ skipped: true, reason: "not_default_branch" });
    expect((await send(push({ deleted: true, after: "0".repeat(40) }))).body).toMatchObject({ skipped: true, reason: "no_commit" });
    expect((await send(push({ after: "not-a-sha" }))).body).toMatchObject({ skipped: true, reason: "no_commit" });
    expect(enqueueScan).not.toHaveBeenCalled();
  });

  it("from an unclaimed installation, or for a repository the organisation does not scan: ignored", async () => {
    expect((await send(push({ repository: { full_name: "stranger/app", default_branch: "main" } }))).body).toMatchObject({ skipped: true, reason: "installation_not_linked" });
    expect((await send(push({ repository: { full_name: "acme/other", default_branch: "main" } }))).body).toMatchObject({ skipped: true, reason: "repo_not_tracked" });
    expect(enqueueScan).not.toHaveBeenCalled();
  });

  it("a baseline saved within the interval: the push is not queued again", async () => {
    db.tables.baseline_scans.push({ org_id: "org-1", repo_full_name: "acme/app", created_at: new Date().toISOString() });
    expect((await send(push())).body).toMatchObject({ skipped: true, reason: "baseline_recent" });
    expect(enqueueScan).not.toHaveBeenCalled();
  });

  it("policy as code: synced when the push touched .trustledger.yml, or the repository was never synced; even when the baseline is throttled", async () => {
    db.tables.baseline_scans.push({ org_id: "org-1", repo_full_name: "acme/app", created_at: new Date().toISOString() });
    expect((await send(push({ commits: [{ modified: ["src/a.ts"] }] }))).body).toMatchObject({ reason: "baseline_recent", policy_sync: false });
    expect(syncRepoPolicy).not.toHaveBeenCalled();

    expect((await send(push({ commits: [{ modified: [".trustledger.yml"] }], sender: { login: "dev" } }))).body).toMatchObject({ reason: "baseline_recent", policy_sync: true });
    expect(syncRepoPolicy).toHaveBeenCalledWith(expect.anything(), { orgId: "org-1", repo: "acme/app", sha: AFTER, pusher: "dev" }, expect.any(Function));

    syncRepoPolicy.mockClear();
    db.tables.repositories[0].policy_sha = null;
    expect((await send(push({ commits: [] }))).body).toMatchObject({ policy_sync: true });
    expect(syncRepoPolicy).toHaveBeenCalledTimes(1);
  });

  it("policy as code: never from another branch or another organisation's repository", async () => {
    await send(push({ ref: "refs/heads/feature", commits: [{ modified: [".trustledger.yml"] }] }));
    await send(push({ repository: { full_name: "acme/other", default_branch: "main" }, commits: [{ modified: [".trustledger.yml"] }] }));
    expect(syncRepoPolicy).not.toHaveBeenCalled();
  });
});
